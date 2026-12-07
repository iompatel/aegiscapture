use tauri::{AppHandle, State};
use crate::services::CaptureService;
use crate::models::*;

#[tauri::command]
pub async fn start_capture(
    app: AppHandle,
    state: State<'_, CaptureService>,
    interface_id: String,
    filter: String,
) -> Result<CaptureSession, String> {
    let interface_name = interface_id.clone();
    state.start_capture(app, interface_id, interface_name, filter)
}

#[tauri::command]
pub async fn pause_capture(state: State<'_, CaptureService>) -> Result<(), String> {
    state.pause_capture()
}

#[tauri::command]
pub async fn resume_capture(state: State<'_, CaptureService>) -> Result<(), String> {
    state.resume_capture()
}

#[tauri::command]
pub async fn stop_capture(app: AppHandle, state: State<'_, CaptureService>) -> Result<(), String> {
    state.stop_capture(app)?;
    Ok(())
}

#[tauri::command]
pub async fn get_capture_status(state: State<'_, CaptureService>) -> Result<Statistics, String> {
    Ok(state.get_statistics())
}

#[tauri::command]
pub async fn start_mock_capture(
    app: AppHandle,
    state: State<'_, CaptureService>,
    packets_per_second: u64,
) -> Result<CaptureSession, String> {
    state.start_mock_capture(app, packets_per_second)
}

#[tauri::command]
pub async fn stop_mock_capture(app: AppHandle, state: State<'_, CaptureService>) -> Result<(), String> {
    state.stop_mock_capture(app)?;
    Ok(())
}

#[tauri::command]
pub async fn get_capture_mode(state: State<'_, CaptureService>) -> Result<String, String> {
    Ok(if state.is_mock_active() { "mock".into() } else { "live".into() })
}
