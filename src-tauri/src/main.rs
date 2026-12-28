#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod audit;
mod mirror;
mod scanner;
use serde::Serialize;
use std::sync::{atomic::{AtomicBool, Ordering}, Arc};
use tauri::{Emitter, State};
use tauri_plugin_dialog::DialogExt;

// Çalışan taramayı durdurmak için paylaşılan bayrak
#[derive(Default)]
struct Cancel(Arc<AtomicBool>);
// Çalışan site kopyalamayı durdurmak için ayrı bayrak
#[derive(Default)]
struct MirrorCancel(Arc<AtomicBool>);

#[tauri::command]
async fn scan(app: tauri::AppHandle, state: State<'_, Cancel>, url: String, depth: usize, active: bool, token: String) -> Result<scanner::Report, String> {
    state.0.store(false, Ordering::Relaxed);
    let flag = state.0.clone();
    let p = move |m: String| { let _ = app.emit("progress", m); };
    scanner::run(url, depth, active, token, flag, &p).await
}

#[tauri::command]
fn cancel_scan(state: State<'_, Cancel>) { state.0.store(true, Ordering::Relaxed); }

#[derive(Serialize)]
struct MirrorSummary { path: String, pages: usize, assets: usize, bytes: u64 }

#[tauri::command]
async fn mirror_site(app: tauri::AppHandle, state: State<'_, MirrorCancel>, url: String, depth: usize) -> Result<MirrorSummary, String> {
    state.0.store(false, Ordering::Relaxed);
    let flag = state.0.clone();
    let p = move |m: String| { let _ = app.emit("mirror_progress", m); };
    let (path, pages, assets, bytes) = mirror::run(url, depth, flag, &p).await?;
    Ok(MirrorSummary { path, pages, assets, bytes })
}

#[tauri::command]
fn cancel_mirror(state: State<'_, MirrorCancel>) { state.0.store(true, Ordering::Relaxed); }

// Kopyalanan sitenin zip'ini kullanıcının seçtiği klasöre/ada kaydeder (yerel kayıt iletişim kutusu).
#[tauri::command]
async fn save_mirror(app: tauri::AppHandle, zip_path: String) -> Result<String, String> {
    let name = std::path::Path::new(&zip_path).file_name().and_then(|n| n.to_str()).unwrap_or("site.zip").to_string();
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog().file().set_file_name(&name).add_filter("Zip arşivi", &["zip"]).save_file(move |p| { let _ = tx.send(p); });
    let picked = rx.await.map_err(|_| "İşlem tamamlanamadı.".to_string())?;
    let Some(p) = picked else {
        let _ = std::fs::remove_file(&zip_path);
        return Err("İndirme iptal edildi.".into());
    };
    let dest = p.into_path().map_err(|e| e.to_string())?;
    std::fs::copy(&zip_path, &dest).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&zip_path);
    Ok(dest.to_string_lossy().into_owned())
}

fn main() {
    tauri::Builder::default()
        .manage(Cancel::default())
        .manage(MirrorCancel::default())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_dialog::Builder::default().build())
        .invoke_handler(tauri::generate_handler![scan, cancel_scan, mirror_site, cancel_mirror, save_mirror])
        .run(tauri::generate_context!()).expect("Webbde başlatılamadı");
}
