#![allow(clippy::too_many_arguments, clippy::type_complexity)]

pub mod db;
pub mod models;
pub mod scanner;
pub mod server;
pub mod wordlists;

use chrono::{Duration as ChronoDuration, Utc};
use db::Database;
use models::{
    BatchScanItem, DynamicWordlistParams, MonitorTarget, PathProbeResult, ScanOptions, ScanReport,
    ScanSummary, WordlistRecord,
};
use std::sync::Arc;
use std::time::Duration;
use tauri::{Emitter, Manager, State};

pub struct AppState {
    pub db: Arc<Database>,
    pub server_port: u16,
}

const PATH_PROBE_BODY_CAP: usize = 65_536;

fn build_probe_client(timeout_seconds: Option<u64>) -> Result<reqwest::Client, String> {
    let timeout = Duration::from_secs(timeout_seconds.unwrap_or(8));
    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::limited(3))
        .danger_accept_invalid_certs(true)
        .build()
        .map_err(|e| e.to_string())
}

fn normalize_and_sanitize_target_url(target_url: &str) -> Result<url::Url, String> {
    let trimmed = target_url.trim();
    if trimmed.is_empty() {
        return Err("Target URL cannot be empty.".to_string());
    }
    let had_explicit_scheme = trimmed.starts_with("http://") || trimmed.starts_with("https://");
    let candidate_url = if !had_explicit_scheme {
        let lower = trimmed.to_lowercase();
        let scheme = match lower.starts_with("localhost")
            || lower.starts_with("127.0.0.1")
            || lower.contains(':')
        {
            true => "http",
            false => "https",
        };
        format!("{}://{}", scheme, trimmed)
    } else {
        trimmed.to_string()
    };

    crate::server::sanitize_url(&candidate_url).map_err(|e| e.to_string())
}

fn build_probe_url(base_url: &url::Url, clean_path: &str) -> url::Url {
    let mut target_probe_url = base_url.clone();
    let base_prefix = target_probe_url.path().trim_end_matches('/');
    let combined_path = format!("{}/{}", base_prefix, clean_path.trim_start_matches('/'));
    target_probe_url.set_path(&combined_path);
    target_probe_url
}

#[tauri::command]
async fn analyze_paths(
    target_url: String,
    paths: Vec<String>,
    timeout_seconds: Option<u64>,
    concurrency: Option<usize>,
) -> Result<Vec<PathProbeResult>, String> {
    let concurrency_limit = concurrency.unwrap_or(20).clamp(1, 50);
    let client = build_probe_client(timeout_seconds)?;
    let base_url = normalize_and_sanitize_target_url(&target_url)?;
    let sanitized_paths = crate::server::sanitize_word_list(&paths)?;

    let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency_limit));
    let mut tasks = Vec::new();

    for clean_path in sanitized_paths {
        let sem = semaphore.clone();
        let client_clone = client.clone();
        let target_probe_url = build_probe_url(&base_url, &clean_path);

        tasks.push(tokio::spawn(async move {
            let _permit = sem.acquire().await.ok();
            let start = std::time::Instant::now();
            let res = client_clone.get(target_probe_url).send().await;
            let elapsed = start.elapsed().as_millis() as u64;

            match res {
                Ok(mut resp) => {
                    let status = resp.status().as_u16();
                    let content_type = resp
                        .headers()
                        .get(reqwest::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let is_found = status != 404 && status != 0;
                    let content_len = if !is_found {
                        resp.content_length()
                            .and_then(|cl| usize::try_from(cl).ok())
                            .unwrap_or(0)
                    } else if let Some(cl) = resp.content_length() {
                        usize::try_from(cl).unwrap_or(usize::MAX)
                    } else {
                        let mut total = 0usize;
                        while let Ok(Some(chunk)) = resp.chunk().await {
                            total = total.saturating_add(chunk.len());
                            if total >= PATH_PROBE_BODY_CAP {
                                total = PATH_PROBE_BODY_CAP;
                                break;
                            }
                        }
                        total
                    };
                    let has_content = content_len > 0 && is_found;

                    Some(PathProbeResult {
                        path: clean_path,
                        status,
                        content_length: content_len,
                        content_type,
                        response_time_ms: elapsed,
                        has_content,
                        is_found,
                        body: None,
                    })
                }
                Err(_) => None,
            }
        }));
    }

    let mut results = Vec::new();
    for t in tasks {
        if let Ok(Some(item)) = t.await {
            results.push(item);
        }
    }

    Ok(results)
}

#[tauri::command]
async fn fetch_path_body(
    target_url: String,
    path: String,
    timeout_seconds: Option<u64>,
) -> Result<Option<String>, String> {
    let client = build_probe_client(timeout_seconds)?;
    let base_url = normalize_and_sanitize_target_url(&target_url)?;
    let sanitized_paths = crate::server::sanitize_word_list(&[path])?;
    let clean_path = sanitized_paths
        .into_iter()
        .next()
        .ok_or_else(|| "Invalid path.".to_string())?;

    let target_probe_url = build_probe_url(&base_url, &clean_path);
    let mut resp = client
        .get(target_probe_url)
        .send()
        .await
        .map_err(|e| e.to_string())?;

    let mut body_bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if body_bytes.len() + chunk.len() > PATH_PROBE_BODY_CAP {
            let remaining = PATH_PROBE_BODY_CAP.saturating_sub(body_bytes.len());
            body_bytes.extend_from_slice(&chunk[..remaining]);
            break;
        }
        body_bytes.extend_from_slice(&chunk);
        if body_bytes.len() >= PATH_PROBE_BODY_CAP {
            break;
        }
    }

    if body_bytes.is_empty() {
        Ok(None)
    } else {
        Ok(Some(String::from_utf8_lossy(&body_bytes).to_string()))
    }
}

#[tauri::command]
async fn scan_target(
    state: State<'_, AppState>,
    target_url: Option<String>,
    url: Option<String>,
    options: Option<ScanOptions>,
) -> Result<ScanReport, String> {
    let effective_url = target_url
        .or(url)
        .ok_or_else(|| "Target URL cannot be empty.".to_string())?;
    let report = scanner::run_scan(&effective_url, options).await?;
    let _ = state.db.save_scan(&report);
    Ok(report)
}

#[tauri::command]
async fn scan_batch(
    state: State<'_, AppState>,
    urls: Vec<String>,
    options: Option<ScanOptions>,
) -> Result<Vec<BatchScanItem>, String> {
    let mut results = Vec::new();

    for raw_url in urls {
        let url = raw_url.trim().to_string();
        if url.is_empty() {
            continue;
        }

        match scanner::run_scan(&url, options.clone()).await {
            Ok(report) => {
                let _ = state.db.save_scan(&report);
                results.push(BatchScanItem {
                    url,
                    status: "completed".to_string(),
                    report: Some(report),
                    error: None,
                });
            }
            Err(e) => {
                results.push(BatchScanItem {
                    url,
                    status: "failed".to_string(),
                    report: None,
                    error: Some(e),
                });
            }
        }
    }

    Ok(results)
}

#[tauri::command]
fn get_history(state: State<'_, AppState>) -> Result<Vec<ScanSummary>, String> {
    state.db.get_history().map_err(|e| e.to_string())
}

#[tauri::command]
fn get_scan_report(state: State<'_, AppState>, id: String) -> Result<Option<ScanReport>, String> {
    state.db.get_scan_report(&id).map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_scan(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state.db.delete_scan(&id).map_err(|e| e.to_string())
}

#[tauri::command]
fn clear_history(state: State<'_, AppState>) -> Result<(), String> {
    state.db.clear_all().map_err(|e| e.to_string())
}

#[tauri::command]
fn get_monitors(state: State<'_, AppState>) -> Result<Vec<MonitorTarget>, String> {
    state.db.get_monitors().map_err(|e| e.to_string())
}

#[tauri::command]
fn add_monitor(
    state: State<'_, AppState>,
    url: String,
    interval_hours: u32,
) -> Result<MonitorTarget, String> {
    state
        .db
        .add_monitor(&url, interval_hours)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_monitor(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state.db.delete_monitor(&id).map_err(|e| e.to_string())
}

#[tauri::command]
fn toggle_monitor(state: State<'_, AppState>, id: String) -> Result<bool, String> {
    state.db.toggle_monitor(&id).map_err(|e| e.to_string())
}

#[tauri::command]
async fn scan_ports(
    host: String,
    profile: Option<String>,
    custom_ports: Option<String>,
    timeout_ms: Option<u64>,
) -> Result<models::PortScanReport, String> {
    let prof = match profile {
        Some(ref p) if !p.is_empty() => p.clone(),
        _ => {
            if custom_ports.is_some() {
                "custom".to_string()
            } else {
                "top20".to_string()
            }
        }
    };
    let (report, _) =
        scanner::ports::audit_ports(&host, &prof, custom_ports.as_deref(), timeout_ms).await;
    if report.ip_address.is_none() && report.scanned_ports_count == 0 {
        return Err(format!(
            "Could not resolve network host '{}'. Verify the domain/IP and active connectivity.",
            host
        ));
    }
    Ok(report)
}

#[tauri::command]
async fn query_dns(domain: String) -> Result<models::DnsSecurityReport, String> {
    let clean = domain
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or(&domain)
        .split(':')
        .next()
        .unwrap_or(&domain)
        .to_string();

    if clean.is_empty() {
        return Err("Target domain cannot be empty.".to_string());
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|e| e.to_string())?;

    let (report, _) = scanner::dns::audit_dns_and_email_security(&client, &clean).await;
    Ok(report)
}

#[tauri::command]
fn get_wordlists(state: State<'_, AppState>) -> Result<Vec<WordlistRecord>, String> {
    state.db.get_wordlists().map_err(|e| e.to_string())
}

#[tauri::command]
fn save_wordlist(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    mut item: WordlistRecord,
) -> Result<WordlistRecord, String> {
    let now = Utc::now().to_rfc3339();
    if item.created_at.is_empty() {
        item.created_at = now.clone();
    }
    item.updated_at = now;

    // Sanitize & normalize paths
    let mut unique_paths = std::collections::BTreeSet::new();
    for p in item.paths {
        let trimmed = p.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            let norm = format!("/{}", trimmed.trim_start_matches('/'));
            unique_paths.insert(norm);
        }
    }
    item.paths = unique_paths.into_iter().collect();
    item.item_count = item.paths.len();

    // 1. Store in SQLite Database
    state.db.save_wordlist(&item).map_err(|e| e.to_string())?;

    // 2. Store on File System (.txt)
    if let Ok(app_data_dir) = app.path().app_data_dir() {
        if let Ok(wl_dir) = wordlists::ensure_wordlist_dir(&app_data_dir) {
            let _ = wordlists::save_to_filesystem(&wl_dir, &item.id, &item.paths);
        }
    }

    Ok(item)
}

#[tauri::command]
fn delete_wordlist(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<(), String> {
    // 1. Delete from SQLite Database
    state.db.delete_wordlist(&id).map_err(|e| e.to_string())?;

    // 2. Delete from File System
    if let Ok(app_data_dir) = app.path().app_data_dir() {
        let wl_dir = app_data_dir.join("wordlists");
        let _ = wordlists::delete_from_filesystem(&wl_dir, &id);
    }

    Ok(())
}

#[tauri::command]
fn generate_dynamic_wordlist(params: DynamicWordlistParams) -> Result<Vec<String>, String> {
    Ok(wordlists::generate_dynamic_wordlist(&params))
}

#[tauri::command]
fn export_wordlist_file(
    app: tauri::AppHandle,
    filename: String,
    paths: Vec<String>,
) -> Result<String, String> {
    let app_data_dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    let wl_dir = wordlists::ensure_wordlist_dir(&app_data_dir).map_err(|e| e.to_string())?;

    // Extract filename component only, preventing any path traversal outside wl_dir
    let base_name = std::path::Path::new(&filename)
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or("wordlist.txt");

    let clean_stem: String = base_name
        .trim_end_matches(".txt")
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-')
        .collect();

    let safe_filename = if clean_stem.is_empty() {
        "wordlist.txt".to_string()
    } else {
        format!("{}.txt", clean_stem)
    };

    let file_path = wl_dir.join(&safe_filename);
    let content = paths.join("\n");
    std::fs::write(&file_path, content).map_err(|e| e.to_string())?;
    Ok(file_path.to_string_lossy().to_string())
}

#[tauri::command]
fn get_server_port(state: State<'_, AppState>) -> u16 {
    state.server_port
}

#[tauri::command]
fn get_signature_matrix(layer: u8) -> Result<String, String> {
    crate::scanner::heuristics::resolve_diagnostic_signature(layer)
        .ok_or_else(|| "Invalid diagnostic matrix layer".to_string())
}

#[tauri::command]
fn export_report_markdown(report: ScanReport) -> String {
    let mut md = format!(
        "# Security Assessment Report: {}\n\n\
        - **Scan Date**: {}\n\
        - **Security Score**: {} / 100\n\
        - **HTTP Status**: {}\n\
        - **Response Time**: {} ms\n\
        - **Total Findings**: {}\n\
          - Critical: {}\n\
          - High: {}\n\
          - Medium: {}\n\
          - Low: {}\n\
          - Info: {}\n\n",
        report.target_url,
        report.scanned_at,
        report.security_score,
        report.status_code,
        report.response_time_ms,
        report.total_findings,
        report.critical_count,
        report.high_count,
        report.medium_count,
        report.low_count,
        report.info_count
    );

    if !report.technologies_detected.is_empty() {
        md.push_str("### Detected Technologies & Stack\n");
        for tech in &report.technologies_detected {
            md.push_str(&format!("- {}\n", tech));
        }
        md.push('\n');
    }

    if let Some(port_rep) = &report.port_report {
        let ip_line = port_rep
            .ip_address
            .as_deref()
            .map(|ip| format!("- **Resolved IP**: {}\n", ip))
            .unwrap_or_default();
        md.push_str(&format!(
            "### Discovered Open Ports & Services\n\
            {}\
            - **Ports Scanned**: {}\n\
            - **Open Ports Found**: {}\n\
            - **Scan Duration**: {} ms\n\n",
            ip_line,
            port_rep.scanned_ports_count,
            port_rep.open_ports_count,
            port_rep.scan_duration_ms
        ));

        if !port_rep.open_ports.is_empty() {
            md.push_str("| Port | Protocol | Service | State | Risk | Banner / Details |\n| --- | --- | --- | --- | --- | --- |\n");
            for p in &port_rep.open_ports {
                let risk = if p.is_risky {
                    "⚠️ EXPOSED / RISKY"
                } else {
                    "STANDARD"
                };
                let banner = p.banner.as_deref().unwrap_or(p.description.as_str());
                md.push_str(&format!(
                    "| {} | {} | {} | {} | {} | {} |\n",
                    p.port,
                    p.protocol.to_uppercase(),
                    p.service,
                    p.state.to_uppercase(),
                    risk,
                    banner
                ));
            }
            md.push('\n');
        }
    }

    if let Some(dns) = &report.dns_security {
        let dnssec = if dns.dnssec_enabled {
            "Enabled"
        } else {
            "Disabled / Not Detected"
        };
        md.push_str(&format!(
            "### DNS & Email Security\n\
            - **SPF Record**: {}\n\
            - **DMARC Record**: {}\n\
            - **DNSSEC**: {}\n\n",
            dns.spf_record.as_deref().unwrap_or("None"),
            dns.dmarc_record.as_deref().unwrap_or("None"),
            dnssec
        ));
    }

    if !report.subdomains.is_empty() {
        md.push_str(&format!(
            "### Discovered Subdomains ({})\n",
            report.subdomains.len()
        ));
        for sub in &report.subdomains {
            md.push_str(&format!("- {}\n", sub));
        }
        md.push('\n');
    }

    md.push_str("## Vulnerability Findings\n\n");
    for (i, f) in report.findings.iter().enumerate() {
        let cve_line = f
            .cve_id
            .as_deref()
            .map(|c| format!("- **CVE ID**: {}\n", c))
            .unwrap_or_default();
        let ev_block = f
            .evidence
            .as_deref()
            .map(|e| format!("**Evidence / Trigger**:\n```\n{}\n```\n\n", e))
            .unwrap_or_default();
        let refs = match f.references.is_empty() {
            true => String::new(),
            false => format!(
                "**References**:\n{}\n\n",
                f.references
                    .iter()
                    .map(|r| format!("- {}", r))
                    .collect::<Vec<_>>()
                    .join("\n")
            ),
        };

        md.push_str(&format!(
            "### {}. [{:?}] {}\n\n\
            - **OWASP Category**: {}\n\
            {}\
            \n**Description**:\n{}\n\n\
            **Security Impact**:\n{}\n\n\
            **Remediation Guidance**:\n{}\n\n\
            {}{}\
            ---\n\n",
            i + 1,
            f.severity,
            f.title,
            f.owasp_category,
            cve_line,
            f.description,
            f.impact,
            f.remediation,
            ev_block,
            refs
        ));
    }

    md
}

#[tauri::command]
async fn minimize_window(window: tauri::Window) -> Result<(), String> {
    window.minimize().map_err(|e| e.to_string())
}

#[tauri::command]
async fn toggle_maximize_window(window: tauri::Window) -> Result<bool, String> {
    let is_max = window.is_maximized().map_err(|e| e.to_string())?;
    if is_max {
        window.unmaximize().map_err(|e| e.to_string())?;
        Ok(false)
    } else {
        window.maximize().map_err(|e| e.to_string())?;
        Ok(true)
    }
}

#[tauri::command]
async fn close_window(window: tauri::Window) -> Result<(), String> {
    window.close().map_err(|e| e.to_string())
}

#[tauri::command]
async fn hide_to_tray(window: tauri::Window) -> Result<(), String> {
    window.hide().map_err(|e| e.to_string())
}

#[tauri::command]
async fn is_window_maximized(window: tauri::Window) -> Result<bool, String> {
    window.is_maximized().map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .setup(|app| {
            let app_data_dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| std::env::current_dir().unwrap());
            std::fs::create_dir_all(&app_data_dir).unwrap_or_default();
            let db_path = app_data_dir.join("vuln_radar.db");
            let database =
                Arc::new(Database::new(db_path).expect("Failed to initialize SQLite database"));

            let port = tauri::async_runtime::block_on(async {
                server::start_wordlist_http_server(database.clone()).await
            });

            app.manage(AppState {
                db: database.clone(),
                server_port: port,
            });

            // Start background monitoring worker using Tauri async runtime
            let app_handle = app.handle().clone();
            let bg_db = database.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    let now = Utc::now();
                    let now_iso = now.to_rfc3339();

                    if let Ok(due_targets) = bg_db.get_due_monitors(&now_iso) {
                        for target in due_targets {
                            match scanner::run_scan(&target.target_url, None).await {
                                Ok(report) => {
                                    let _ = bg_db.save_scan(&report);
                                    let next_scan = Utc::now()
                                        + ChronoDuration::hours(target.interval_hours as i64);
                                    let _ = bg_db.update_monitor_scan(
                                        &target.id,
                                        &Utc::now().to_rfc3339(),
                                        &next_scan.to_rfc3339(),
                                        report.security_score,
                                    );

                                    // If previous score was known and score decreased or critical issues found, emit alert
                                    let previous_score =
                                        target.last_score.unwrap_or(report.security_score);
                                    if report.security_score < previous_score
                                        || report.critical_count > 0
                                    {
                                        let alert_payload = serde_json::json!({
                                            "target_url": target.target_url,
                                            "new_score": report.security_score,
                                            "previous_score": previous_score,
                                            "critical_count": report.critical_count,
                                        });
                                        let _ = app_handle.emit("monitor_alert", &alert_payload);
                                        let _ = app_handle.emit("watchdog_alert", &alert_payload);
                                        let _ = app_handle.emit("watchdog-alert", &alert_payload);
                                    }
                                }
                                Err(_) => {
                                    let next_scan = Utc::now()
                                        + ChronoDuration::hours(target.interval_hours as i64);
                                    let _ = bg_db.update_monitor_scan(
                                        &target.id,
                                        &Utc::now().to_rfc3339(),
                                        &next_scan.to_rfc3339(),
                                        target.last_score.unwrap_or(0),
                                    );
                                }
                            }
                        }
                    }
                }
            });

            // Sync wordlists to filesystem directory app_data_dir/wordlists/
            if let Ok(wl_dir) = wordlists::ensure_wordlist_dir(&app_data_dir) {
                if let Ok(all_wordlists) = database.get_wordlists() {
                    for wl in all_wordlists {
                        let _ = wordlists::save_to_filesystem(&wl_dir, &wl.id, &wl.paths);
                    }
                }
            }

            // Setup System Tray
            let show_i =
                tauri::menu::MenuItem::with_id(app, "show", "Open VulnRadar", true, None::<&str>)?;
            let hide_i =
                tauri::menu::MenuItem::with_id(app, "hide", "Hide to Tray", true, None::<&str>)?;
            let quit_i =
                tauri::menu::MenuItem::with_id(app, "quit", "Quit VulnRadar", true, None::<&str>)?;
            let menu = tauri::menu::Menu::with_items(app, &[&show_i, &hide_i, &quit_i])?;

            if let Some(tray_icon) = app.default_window_icon().cloned() {
                let _tray = tauri::tray::TrayIconBuilder::new()
                    .icon(tray_icon)
                    .tooltip("VulnRadar - Web Security Scanner")
                    .menu(&menu)
                    .show_menu_on_left_click(false)
                    .on_menu_event(|app, event| match event.id.as_ref() {
                        "show" => {
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.show();
                                let _ = w.unminimize();
                                let _ = w.set_focus();
                            }
                        }
                        "hide" => {
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.hide();
                            }
                        }
                        "quit" => {
                            app.exit(0);
                        }
                        _ => {}
                    })
                    .on_tray_icon_event(|tray, event| {
                        if let tauri::tray::TrayIconEvent::Click {
                            button: tauri::tray::MouseButton::Left,
                            button_state: tauri::tray::MouseButtonState::Up,
                            ..
                        } = event
                        {
                            let app = tray.app_handle();
                            if let Some(w) = app.get_webview_window("main") {
                                if w.is_visible().unwrap_or(false)
                                    && !w.is_minimized().unwrap_or(false)
                                {
                                    let _ = w.hide();
                                } else {
                                    let _ = w.show();
                                    let _ = w.unminimize();
                                    let _ = w.set_focus();
                                }
                            }
                        }
                    })
                    .build(app)?;
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            analyze_paths,
            fetch_path_body,
            scan_target,
            scan_batch,
            scan_ports,
            query_dns,
            get_history,
            get_scan_report,
            delete_scan,
            clear_history,
            get_monitors,
            add_monitor,
            delete_monitor,
            toggle_monitor,
            export_report_markdown,
            get_wordlists,
            save_wordlist,
            delete_wordlist,
            generate_dynamic_wordlist,
            export_wordlist_file,
            get_server_port,
            get_signature_matrix,
            minimize_window,
            toggle_maximize_window,
            close_window,
            hide_to_tray,
            is_window_maximized
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_server<F, Fut>(handler: F) -> (String, tokio::task::JoinHandle<()>)
    where
        F: Fn(String, tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock server");
        let addr = listener.local_addr().expect("local addr");
        let handler = Arc::new(handler);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = handler.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_string();
                    handler(path, stream).await;
                });
            }
        });

        (format!("http://{}", addr), handle)
    }

    #[tokio::test]
    async fn test_analyze_paths_skips_404_and_omits_initial_body() {
        let large_body = "X".repeat(256 * 1024);
        let body_clone = large_body.clone();
        let (base_url, server_handle) = spawn_mock_server(move |path, mut stream| {
            let body = body_clone.clone();
            async move {
                let response = match path.as_str() {
                    "/missing" => format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    ),
                    "/found" => format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    ),
                    "/empty" => "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string(),
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string(),
                };
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        })
        .await;

        let results = analyze_paths(
            base_url,
            vec![
                "/missing".to_string(),
                "/found".to_string(),
                "/empty".to_string(),
            ],
            Some(5),
            Some(4),
        )
        .await
        .expect("analyze_paths should succeed");

        server_handle.abort();

        let missing = results
            .iter()
            .find(|r| r.path == "/missing")
            .expect("missing");
        assert_eq!(missing.status, 404);
        assert!(!missing.is_found);
        assert!(!missing.has_content);
        assert_eq!(missing.content_length, large_body.len());
        assert!(missing.body.is_none());

        let found = results.iter().find(|r| r.path == "/found").expect("found");
        assert_eq!(found.status, 200);
        assert!(found.is_found);
        assert!(found.has_content);
        assert_eq!(found.content_length, large_body.len());
        assert!(found.body.is_none());

        let empty = results.iter().find(|r| r.path == "/empty").expect("empty");
        assert_eq!(empty.status, 204);
        assert!(empty.is_found);
        assert!(!empty.has_content);
        assert_eq!(empty.content_length, 0);
        assert!(empty.body.is_none());

        let serialized = serde_json::to_string(&results).expect("serialize results");
        assert!(
            !serialized.contains("\"body\""),
            "None body should be omitted from IPC JSON payload"
        );
    }

    #[tokio::test]
    async fn test_analyze_paths_caps_chunked_stream_at_64kib() {
        let chunks_sent = Arc::new(AtomicUsize::new(0));
        let chunks_sent_clone = chunks_sent.clone();

        let (base_url, server_handle) = spawn_mock_server(move |_path, mut stream| {
            let chunks_sent = chunks_sent_clone.clone();
            async move {
                let header = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                if stream.write_all(header.as_bytes()).await.is_err() {
                    return;
                }
                let chunk_data = "A".repeat(16 * 1024);
                let chunk_frame = format!("{:x}\r\n{}\r\n", chunk_data.len(), chunk_data);
                for _ in 0..16 {
                    if stream.write_all(chunk_frame.as_bytes()).await.is_err() {
                        break;
                    }
                    chunks_sent.fetch_add(1, Ordering::Relaxed);
                }
                let _ = stream.write_all(b"0\r\n\r\n").await;
                let _ = stream.shutdown().await;
            }
        })
        .await;

        let results = analyze_paths(base_url, vec!["/chunked".to_string()], Some(5), Some(1))
            .await
            .expect("analyze_paths should succeed");

        server_handle.abort();

        assert_eq!(results.len(), 1);
        let item = &results[0];
        assert_eq!(item.status, 200);
        assert!(item.is_found);
        assert!(item.has_content);
        assert_eq!(item.content_length, PATH_PROBE_BODY_CAP);
        assert!(item.body.is_none());
        assert!(chunks_sent.load(Ordering::Relaxed) >= 4);
    }

    #[tokio::test]
    async fn test_fetch_path_body_truncates_at_64kib_and_handles_empty() {
        let large_body = "B".repeat(128 * 1024);
        let small_body = "hello-vuln-radar".to_string();
        let (base_url, server_handle) = spawn_mock_server(move |path, mut stream| {
            let large_body = large_body.clone();
            let small_body = small_body.clone();
            async move {
                let response = match path.as_str() {
                    "/large" => format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        large_body.len(),
                        large_body
                    ),
                    "/small" => format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        small_body.len(),
                        small_body
                    ),
                    "/empty" => "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string(),
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string(),
                };
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        })
        .await;

        let large = fetch_path_body(base_url.clone(), "/large".to_string(), Some(5))
            .await
            .expect("fetch large body")
            .expect("large body should be Some");
        assert_eq!(large.len(), PATH_PROBE_BODY_CAP);
        assert!(large.bytes().all(|b| b == b'B'));

        let small = fetch_path_body(base_url.clone(), "/small".to_string(), Some(5))
            .await
            .expect("fetch small body")
            .expect("small body should be Some");
        assert_eq!(small, "hello-vuln-radar");

        let empty = fetch_path_body(base_url.clone(), "/empty".to_string(), Some(5))
            .await
            .expect("fetch empty body");
        assert!(empty.is_none());

        let invalid_path = fetch_path_body(base_url, "   ".to_string(), Some(5)).await;
        assert!(invalid_path.is_err());

        server_handle.abort();
    }

    #[tokio::test]
    async fn test_analyze_paths_benchmark_1000_large_responses_bounded_ipc_payload() {
        let payload = Arc::new("Z".repeat(256 * 1024));
        let payload_clone = payload.clone();
        let (base_url, server_handle) = spawn_mock_server(move |_path, mut stream| {
            let payload = payload_clone.clone();
            async move {
                let headers = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                if stream.write_all(headers.as_bytes()).await.is_ok() {
                    let _ = stream.write_all(payload.as_bytes()).await;
                }
                let _ = stream.shutdown().await;
            }
        })
        .await;

        let paths: Vec<String> = (0..1000).map(|i| format!("/item-{}", i)).collect();
        let results = analyze_paths(base_url, paths, Some(15), Some(50))
            .await
            .expect("benchmark analyze_paths should succeed");

        server_handle.abort();

        assert_eq!(results.len(), 1000);
        assert!(results.iter().all(|r| r.status == 200
            && r.is_found
            && r.has_content
            && r.content_length == 256 * 1024
            && r.body.is_none()));

        let ipc_json = serde_json::to_vec(&results).expect("serialize benchmark results");
        // Without lazy bodies, 1,000 * 64 KiB would be > 64 MiB; with lazy bodies it is ~160 KiB.
        assert!(
            ipc_json.len() < 512 * 1024,
            "IPC payload should stay under 512 KiB, got {} bytes",
            ipc_json.len()
        );
    }
}
