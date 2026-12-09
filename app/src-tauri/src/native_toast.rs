//! Native Windows toast notifications with action buttons, for firewall
//! ask-mode prompts that must not be missed.
//!
//! WinRT toasts need a thread that (a) initializes COM as STA, (b) owns the
//! ToastNotification objects, and (c) pumps messages — otherwise button
//! activations never dispatch. This module owns exactly one such thread fed
//! by an mpsc channel; the app hands it ask events, and button presses come
//! back as `Activated` callbacks on the same thread, dispatched onto the
//! async runtime.
//!
//! The "DimControl" AUMID is registered under HKCU (no admin) on startup;
//! without it toasts would be generic or silently dropped.

use std::sync::mpsc;
use std::sync::OnceLock;
use tauri::AppHandle;
use windows::core::{IInspectable, Interface, HSTRING};
use windows::Data::Xml::Dom::XmlDocument;
use windows::Foundation::TypedEventHandler;
use windows::UI::Notifications::{
    ToastActivatedEventArgs, ToastNotification, ToastNotificationManager,
};

const AUMID: &str = "app.dimcontrol.desktop";

pub struct AskToast {
    pub title: String,
    pub message: String,
    pub app_path: String,
    pub event_id: u64,
}

static SEND: OnceLock<mpsc::Sender<AskToast>> = OnceLock::new();

/// Start the native toast thread (once). Idempotent.
pub fn spawn(app: AppHandle) {
    let (tx, rx) = mpsc::channel::<AskToast>();
    if SEND.set(tx).is_err() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("native-toast".into())
        .spawn(move || run(app, rx));
}

/// Show an ask toast with Allow/Block/Later buttons (fire-and-forget).
pub fn ask(app_path: String, event_id: u64, title: String, message: String) {
    if let Some(tx) = SEND.get() {
        let _ = tx.send(AskToast {
            title,
            message,
            app_path,
            event_id,
        });
    }
}

fn run(app: AppHandle, rx: mpsc::Receiver<AskToast>) {
    unsafe {
        // STA: the standard apartment for toast event dispatch + pumping.
        let _ = windows::Win32::System::Com::CoInitializeEx(
            None,
            windows::Win32::System::Com::COINIT_APARTMENTTHREADED,
        );
    }
    ensure_aumid();

    let notifier = {
        let aumid = HSTRING::from(AUMID);
        ToastNotificationManager::CreateToastNotifierWithId(&aumid)
    };
    let notifier = match notifier {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!("native toast: CreateToastNotifierWithId failed: {e}");
            return;
        }
    };

    loop {
        // Poll instead of blocking recv: the WinRT activation callbacks only
        // arrive while this thread pumps its message queue.
        let request = match rx.recv_timeout(std::time::Duration::from_millis(200)) {
            Ok(t) => t,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                pump();
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        pump();
        if let Err(e) = show_ask(&notifier, &app, &request) {
            tracing::warn!("native toast: show failed: {e}");
        }
    }
}

/// Pump the thread's message queue (dispatches WinRT completion callbacks).
fn pump() {
    unsafe {
        use windows::Win32::UI::WindowsAndMessaging::{
            DispatchMessageW, PeekMessageW, TranslateMessage, MSG, PM_REMOVE,
        };
        let mut msg = MSG::default();
        while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

fn toast_xml(title: &str, message: &str, app_path: &str) -> XmlDocument {
    // scenario="urgent" bypasses Do Not Disturb: a security ask is exactly
    // the interruption that should get through (banners otherwise never
    // render while DND is on, which is Windows' default after-hours).
    let xml = format!(
        "<toast scenario=\"urgent\" activationType=\"background\" launch=\"later|{}\">\
           <visual><binding template=\"ToastGeneric\">\
             <text>{}</text>\
             <text>{}</text>\
           </binding></visual>\
           <actions>\
             <action activationType=\"background\" content=\"Allow\" arguments=\"allow|{}\"/>\
             <action activationType=\"background\" content=\"Block\" arguments=\"block|{}\"/>\
             <action activationType=\"background\" content=\"Later\" arguments=\"later|{}\"/>\
           </actions>\
         </toast>",
        xml_escape(app_path),
        xml_escape(title),
        xml_escape(message),
        xml_escape(app_path),
        xml_escape(app_path),
        xml_escape(app_path),
    );
    let doc = XmlDocument::new().expect("XmlDocument::new");
    let _ = doc.LoadXml(&HSTRING::from(xml));
    doc
}

fn show_ask(
    notifier: &windows::UI::Notifications::ToastNotifier,
    app: &AppHandle,
    t: &AskToast,
) -> windows::core::Result<()> {
    let xml = toast_xml(&t.title, &t.message, &t.app_path);
    let toast = ToastNotification::CreateToastNotification(&xml)?;

    // Keep every toast object alive forever: dropping it would unsubscribe
    // its activation handler (and could hide the toast). Asks are rare.
    let kept = toast.clone();
    std::mem::forget(kept);

    let app2 = app.clone();
    let path = t.app_path.clone();
    let event_id = t.event_id;
    let handler: TypedEventHandler<ToastNotification, IInspectable> = TypedEventHandler::new(
        move |_sender: &Option<ToastNotification>, args: &Option<IInspectable>| {
            let mut action = String::from("later");
            // Arguments() is on the runtime class ToastActivatedEventArgs.
            if let Some(args) = args {
                if let Ok(activated) = args.cast::<ToastActivatedEventArgs>() {
                    if let Ok(a) = activated.Arguments() {
                        action = a.to_string();
                    }
                }
            }
            let app = app2.clone();
            let path = path.clone();
            tauri::async_runtime::spawn(async move {
                handle_action(&app, &action, &path, event_id);
            });
            Ok(())
        },
    );
    toast.Activated(&handler)?;

    notifier.Show(&toast)
}

/// Execute the action the user picked on the native toast. Mirrors the
/// in-app ask card's behavior exactly (allow-list / WFP block + ack).
fn handle_action(app: &AppHandle, action: &str, app_path: &str, event_id: u64) {
    use tauri::Manager;
    let state = app.state::<crate::state::AppState>();
    let result = match action.split('|').next() {
        Some("allow") => crate::firewall::ask_allow_inner(&state, app_path),
        Some("block") => crate::firewall::apply_block_inner(app, &state, app_path, true),
        _ => Ok(()), // "later": acknowledge nothing, decide in the feed
    };
    if let Err(e) = result {
        tracing::warn!("native toast action failed: {e}");
        return;
    }
    if action.starts_with("allow") || action.starts_with("block") {
        let st = state.store.clone();
        tauri::async_runtime::spawn(async move {
            let _ = tauri::async_runtime::spawn_blocking(move || {
                if let Ok(guard) = st.lock() {
                    let _ = guard.ack_event(event_id);
                }
            })
            .await;
        });
        // Let the frontend drop the in-app prompt for this ask.
        use tauri::Emitter;
        let _ = app.emit("ask-resolved", event_id);
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Register the AUMID under HKCU (no admin): DisplayName only — enough for
/// toasts to show with the app name instead of being dropped.
fn ensure_aumid() {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let key_path = format!(r"Software\Classes\AppUserModelId\{AUMID}");
    let hkcu = match RegKey::predef(HKEY_CURRENT_USER).create_subkey(&key_path) {
        Ok((k, _)) => k,
        Err(e) => {
            tracing::warn!("native toast: cannot create AUMID key: {e}");
            return;
        }
    };
    let _ = hkcu.set_value("DisplayName", &"DimControl");
}
