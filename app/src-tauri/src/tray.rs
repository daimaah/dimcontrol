//! System tray icon, menu, and live tooltip.

use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{App, AppHandle, Manager, Wry};

use crate::commands;
use crate::state::AppState;

pub const TRAY_ID: &str = "main-tray";

pub fn create(app: &App<Wry>) -> tauri::Result<()> {
    let show = MenuItem::with_id(app, "show", "Show DimControl", true, None::<&str>)?;
    let pause =
        CheckMenuItem::with_id(app, "pause", "Pause monitoring", true, false, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, "quit", "Quit DimControl", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &sep1, &pause.clone(), &sep2, &quit])?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .show_menu_on_left_click(false)
        .tooltip("DimControl")
        .on_menu_event(|app: &AppHandle<Wry>, event| match event.id().as_ref() {
            "show" => commands::focus_main(app),
            "pause" => {
                let state = app.state::<AppState>();
                let now = !state.paused.load(std::sync::atomic::Ordering::Relaxed);
                commands::set_paused(app, now);
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                commands::focus_main(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    let _tray = builder.build(app)?;

    // Keep the pause checkbox handle so `set_paused` can sync its state.
    if let Some(state) = app.try_state::<AppState>() {
        if let Ok(mut guard) = state.tray_pause.lock() {
            *guard = Some(pause);
        }
    }

    Ok(())
}
