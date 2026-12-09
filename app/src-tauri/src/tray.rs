//! System tray icon, menu, and live tooltip.

use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{App, AppHandle, Manager, Wry};

use crate::commands;
use crate::state::AppState;

pub const TRAY_ID: &str = "main-tray";

pub fn create(app: &App<Wry>) -> tauri::Result<()> {
    let show = MenuItem::with_id(app, "show", "Show DimControl", true, None::<&str>)?;
    let pause =
        CheckMenuItem::with_id(app, "pause", "Pause monitoring", true, false, None::<&str>)?;
    // Snooze suppresses desktop notifications only (events keep flowing).
    let snooze_menu = Submenu::with_id(app, "snooze", "Snooze notifications", true)?;
    let snooze_1h = MenuItem::with_id(app, "snooze-1h", "1 hour", true, None::<&str>)?;
    let snooze_8h = MenuItem::with_id(app, "snooze-8h", "8 hours", true, None::<&str>)?;
    let snooze_24h = MenuItem::with_id(app, "snooze-24h", "24 hours", true, None::<&str>)?;
    let snooze_off = MenuItem::with_id(app, "snooze-off", "Turn snooze off", true, None::<&str>)?;
    snooze_menu.append_items(&[&snooze_1h, &snooze_8h, &snooze_24h, &snooze_off])?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, "quit", "Quit DimControl", true, None::<&str>)?;
    let menu = Menu::with_items(
        app,
        &[&show, &sep1, &pause.clone(), &snooze_menu, &sep2, &quit],
    )?;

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
            "snooze-1h" => apply_snooze(app, 1.0),
            "snooze-8h" => apply_snooze(app, 8.0),
            "snooze-24h" => apply_snooze(app, 24.0),
            "snooze-off" => apply_snooze(app, 0.0),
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

fn apply_snooze(app: &AppHandle<Wry>, hours: f64) {
    let state = app.state::<AppState>();
    let hours = if hours > 0.0 { Some(hours) } else { None };
    commands::snooze_set(app.clone(), state, hours);
}
