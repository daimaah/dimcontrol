#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! DimControl — open-source Windows monitoring suite.

mod commands;
mod firewall;
mod geo;
mod lan;
mod monitor;
mod native_toast;
mod priority;
mod startup;
mod state;
mod traffic;
mod tray;
mod wel;

use tauri::{Manager, WindowEvent};

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            commands::focus_main(app);
        }))
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            None,
        ))
        .invoke_handler(tauri::generate_handler![
            commands::snapshot,
            commands::processes,
            commands::is_paused,
            commands::end_task,
            commands::history_range,
            commands::events_list,
            commands::events_ack,
            commands::events_digest,
            commands::settings_get,
            commands::settings_set,
            commands::pause_set,
            commands::metrics_catalog,
            commands::app_info,
            firewall::firewall_status,
            firewall::firewall_set_block,
            firewall::firewall_remove_rule,
            firewall::firewall_activity,
            firewall::firewall_cleanup,
            firewall::firewall_profiles,
            firewall::firewall_profile_save,
            firewall::firewall_profile_apply,
            firewall::firewall_profile_delete,
            firewall::ask_allow,
            commands::vt_status,
            commands::snooze_status,
            commands::snooze_set,
            commands::events_range,
            commands::wel_status,
            commands::wel_register_source,
            priority::set_process_priority,
            priority::priority_rules,
            priority::set_priority_rule,
            startup::startup_whitelist_list,
            startup::startup_whitelist_add,
            startup::startup_whitelist_remove,
            startup::startup_whitelist_seed,
            traffic::traffic_status,
            traffic::traffic_start,
            traffic::traffic_stop,
            traffic::traffic_usage,
            traffic::traffic_history,
            geo::geo_status,
            geo::geo_download,
            geo::map_traffic,
            lan::things_status,
            lan::things_list,
            lan::things_scan_now,
            lan::oui_status,
            lan::oui_download,
        ])
        .setup(|app| {
            let app_state = state::init(app.handle())?;
            app.manage(app_state);
            priority::spawn_pinning(app.handle().clone());
            lan::spawn_scanner(app.handle().clone());
            native_toast::spawn(app.handle().clone());

            if let Some(win) = app.get_webview_window("main") {
                let start_minimized = app
                    .state::<state::AppState>()
                    .settings
                    .read()
                    .map(|s| s.start_minimized)
                    .unwrap_or(false);
                if start_minimized {
                    let _ = win.hide();
                } else {
                    let _ = win.show();
                    let _ = win.set_focus();
                }
            }

            tray::create(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let close_to_tray = window
                    .app_handle()
                    .state::<state::AppState>()
                    .settings
                    .read()
                    .map(|s| s.close_to_tray)
                    .unwrap_or(true);
                if close_to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running DimControl");
}
