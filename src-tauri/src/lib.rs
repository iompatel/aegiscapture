pub mod models;
pub mod commands;
pub mod capture;
pub mod parsers;
pub mod alerts;
pub mod storage;
pub mod exporters;
pub mod services;

use services::CaptureService;
use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        // Registered first: a second launch focuses the existing window
        // instead of opening a competing capture session on the same DB.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .plugin(
            tauri_plugin_log::Builder::default()
                .level(log::LevelFilter::Info)
                .max_file_size(5 * 1024 * 1024)
                .rotation_strategy(tauri_plugin_log::RotationStrategy::KeepSome(3))
                .build(),
        )
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            // Fail loudly rather than falling back to an in-memory database:
            // a missing app-data directory would silently lose every capture.
            let data_dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&data_dir)?;
            // Captures are sensitive; keep the directory owner-only.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(
                    &data_dir,
                    std::fs::Permissions::from_mode(0o700),
                );
            }
            // Logs record the paths of imported and exported files; keep the
            // directory owner-only as well.
            let log_dir = app.path().app_log_dir()?;
            std::fs::create_dir_all(&log_dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(
                    &log_dir,
                    std::fs::Permissions::from_mode(0o700),
                );
            }
            let db_path = data_dir.join("aegiscapture.db");
            let db_path = db_path
                .to_str()
                .ok_or("Application data path is not valid UTF-8")?;
            let service = CaptureService::new(db_path)
                .map_err(|e| format!("Failed to open database at {}: {}", db_path, e))?;
            // Apply the configured retention window on every launch.
            service.enforce_retention();
            app.manage(service);

            #[cfg(debug_assertions)]
            {
                if let Some(window) = app.get_webview_window("main") {
                    window.open_devtools();
                }
            }
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::start_capture,
            commands::start_mock_capture,
            commands::stop_mock_capture,
            commands::get_capture_mode,
            commands::pause_capture,
            commands::resume_capture,
            commands::stop_capture,
            commands::get_capture_status,
            commands::list_interfaces,
            commands::get_packets,
            commands::get_packet,
            commands::get_alerts,
            commands::dismiss_alert,
            commands::mark_alert_read,
            commands::get_alert_rules,
            commands::update_alert_rule,
            commands::add_bookmark,
            commands::remove_bookmark,
            commands::get_bookmarks,
            commands::add_note,
            commands::update_note,
            commands::remove_note,
            commands::get_notes,
            commands::export_data,
            commands::export_alerts,
            commands::import_pcap,
            commands::generate_report,
            commands::get_settings,
            commands::update_settings,
            commands::get_session,
            commands::get_sessions,
            commands::delete_session,
            commands::clear_session_data,
            commands::apply_filter,
            commands::get_system_stats,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
