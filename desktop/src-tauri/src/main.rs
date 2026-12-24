#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::Arc;
use tauri::{
    Manager, State,
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
};
use tele2drive_app::{AppStatus, Tele2DriveApp};
use tele2drive_core::{DirEntryInfo, TransferRecord, VirtualPath};
use tokio::sync::Mutex;

struct DesktopState {
    app: Arc<Mutex<Tele2DriveApp>>,
}

#[tauri::command]
async fn get_status(state: State<'_, DesktopState>) -> Result<AppStatus, String> {
    let app = state.app.lock().await;
    app.status().await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn list_directory(
    state: State<'_, DesktopState>,
    path: String,
) -> Result<Vec<DirEntryInfo>, String> {
    let app = state.app.lock().await;
    let (_, ch, _) = app
        .require_account_and_channel()
        .await
        .map_err(|e| e.to_string())?;
    let vp = VirtualPath::parse(&path).map_err(|e| e.to_string())?;
    app.db
        .list_dir(&ch.id, &vp)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn create_folder(state: State<'_, DesktopState>, path: String) -> Result<(), String> {
    let app = state.app.lock().await;
    let (_, ch, _) = app
        .require_account_and_channel()
        .await
        .map_err(|e| e.to_string())?;
    let vp = VirtualPath::parse(&path).map_err(|e| e.to_string())?;
    app.db
        .ensure_folder(&ch.id, &vp)
        .await
        .map_err(|e| e.to_string())?;
    app.db
        .bump_local_revision(&ch.id)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
async fn list_transfers(state: State<'_, DesktopState>) -> Result<Vec<TransferRecord>, String> {
    let app = state.app.lock().await;
    app.db.list_transfers(50).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn clear_cache(state: State<'_, DesktopState>) -> Result<u64, String> {
    let app = state.app.lock().await;
    app.cache.clear().map_err(|e| e.to_string())
}

#[tauri::command]
async fn sync_push(state: State<'_, DesktopState>) -> Result<i64, String> {
    let app = state.app.lock().await;
    let (ptr, _) = app.sync_push().await.map_err(|e| e.to_string())?;
    Ok(ptr.revision)
}

#[tauri::command]
async fn sync_pull(state: State<'_, DesktopState>) -> Result<usize, String> {
    let app = state.app.lock().await;
    let rep = app
        .sync_pull(None, false)
        .await
        .map_err(|e| e.to_string())?;
    Ok(rep.uploaded_files_merged)
}

fn main() {
    tele2drive_core::logging::init_logging("info");
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let app = rt
        .block_on(Tele2DriveApp::open(None))
        .expect("failed to initialize Tele2DriveApp");

    tauri::Builder::default()
        .manage(DesktopState {
            app: Arc::new(Mutex::new(app)),
        })
        .setup(|app| {
            let show = MenuItem::with_id(app, "show", "Open Tele2Drive-RS", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &quit])?;
            let _tray = TrayIconBuilder::new()
                .menu(&menu)
                .on_menu_event(|app, ev| match ev.id().as_ref() {
                    "show" => {
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .build(app)?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            list_directory,
            create_folder,
            list_transfers,
            clear_cache,
            sync_push,
            sync_pull,
        ])
        .run(tauri::generate_context!())
        .expect("error running Tele2Drive-RS desktop app");
}
