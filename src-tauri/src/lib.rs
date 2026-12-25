#![allow(clippy::too_many_arguments, clippy::type_complexity)]

pub mod db;
pub mod diff;
pub mod models;
pub mod sarif;
pub mod scanner;
pub mod server;
pub mod ssrf;
pub mod triage;
pub mod wordlists;

use chrono::{Duration as ChronoDuration, Utc};
use db::Database;
use models::{
    BatchScanItem, BatchScanProgressEvent, DynamicWordlistParams, MonitorTarget,
    PathProbeProgressEvent, PathProbeResult, ScanDiffReport, ScanOptions, ScanReport, ScanSummary,
    TriageRule, TriageStatus, TriageUpdateResult, WordlistRecord,
};
use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{Emitter, Manager, State};
use tokio_util::sync::CancellationToken;

type CancelTokenMap = Arc<Mutex<HashMap<String, (u64, CancellationToken)>>>;

static NEXT_CANCEL_TOKEN_ID: AtomicU64 = AtomicU64::new(1);

const DEFAULT_BATCH_SCAN_CONCURRENCY: usize = 4;
const DEFAULT_WATCHDOG_SCAN_CONCURRENCY: usize = 4;

pub struct AppState {
    pub db: Arc<Database>,
    pub server_port: u16,
    pub cancel_tokens: CancelTokenMap,
}

struct CancellationGuard {
    tokens: CancelTokenMap,
    scope: String,
    id: u64,
}

impl Drop for CancellationGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.tokens.lock() {
            if map.get(&self.scope).is_some_and(|(id, _)| *id == self.id) {
                map.remove(&self.scope);
            }
        }
    }
}

fn register_cancellation_token(
    tokens: &CancelTokenMap,
    scope: &str,
) -> (CancellationToken, CancellationGuard) {
    let id = NEXT_CANCEL_TOKEN_ID.fetch_add(1, Ordering::SeqCst);
    let token = CancellationToken::new();
    if let Ok(mut map) = tokens.lock() {
        if let Some((_, existing)) = map.insert(scope.to_string(), (id, token.clone())) {
            existing.cancel();
        }
    }
    let guard = CancellationGuard {
        tokens: tokens.clone(),
        scope: scope.to_string(),
        id,
    };
    (token, guard)
}

const PATH_PROBE_BODY_CAP: usize = 65_536;

enum ProbeOutcome {
    Result(PathProbeResult),
    TlsError(String),
    OtherError,
}

async fn run_blocking<F, T>(f: F) -> Result<T, String>
where
    F: FnOnce() -> Result<T, String> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn cancel_scan(state: State<'_, AppState>, scope: String) -> Result<bool, String> {
    let scope_key = scope.trim().to_lowercase();
    if let Ok(map) = state.cancel_tokens.lock() {
        if let Some((_, token)) = map.get(&scope_key) {
            token.cancel();
            return Ok(true);
        }
    }
    Ok(false)
}

fn normalize_and_sanitize_target_url(target_url: &str) -> Result<url::Url, String> {
    let trimmed = target_url.trim();
    if trimmed.is_empty() {
        return Err("Target URL cannot be empty.".to_string());
    }
    let lower_trimmed = trimmed.to_ascii_lowercase();
    let had_explicit_scheme =
        lower_trimmed.starts_with("http://") || lower_trimmed.starts_with("https://");
    let candidate_url = if !had_explicit_scheme {
        let scheme = match lower_trimmed.starts_with("localhost")
            || lower_trimmed.starts_with("127.0.0.1")
            || lower_trimmed.contains(':')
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

async fn execute_path_analysis(
    target_url: String,
    paths: Vec<String>,
    timeout_seconds: Option<u64>,
    concurrency: Option<usize>,
    allow_insecure_tls: Option<bool>,
    cancel_token: CancellationToken,
    on_progress: Option<Arc<dyn Fn(PathProbeProgressEvent) + Send + Sync>>,
) -> Result<Vec<PathProbeResult>, String> {
    if cancel_token.is_cancelled() {
        return Err(scanner::SCAN_CANCELLED_ERR.to_string());
    }
    let timeout = Duration::from_secs(timeout_seconds.unwrap_or(8).clamp(1, 60));
    let concurrency_limit = concurrency.unwrap_or(20).clamp(1, 50);
    let insecure_tls = allow_insecure_tls.unwrap_or(false);
    let base_url = normalize_and_sanitize_target_url(&target_url)?;
    let sanitized_paths = crate::server::sanitize_word_list(&paths)?;
    let total = sanitized_paths.len();
    let completed_counter = Arc::new(AtomicUsize::new(0));

    let base_target = crate::ssrf::resolve_and_validate_target(&base_url, false)
        .await
        .map_err(|e| e.to_string())?;
    let base_client =
        crate::ssrf::build_pinned_client(&base_target, timeout, None, None, insecure_tls)
            .map_err(|e| e.to_string())?;

    let request_config = Arc::new(crate::ssrf::SafeRequestConfig {
        timeout,
        user_agent: None,
        custom_headers: reqwest::header::HeaderMap::new(),
        max_redirects: 3,
        danger_accept_invalid_certs: insecure_tls,
    });

    let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency_limit));
    let mut set = tokio::task::JoinSet::new();

    for clean_path in sanitized_paths {
        if cancel_token.is_cancelled() {
            break;
        }

        let sem = semaphore.clone();
        let client_clone = base_client.clone();
        let config_clone = request_config.clone();
        let child_token = cancel_token.child_token();
        let progress_cb = on_progress.clone();
        let completed_ref = completed_counter.clone();
        let target_probe_url = build_probe_url(&base_url, &clean_path);

        let base_url_str = base_url.to_string();
        let mut probe_target = base_target.clone();
        probe_target.url = target_probe_url;
        set.spawn(async move {
            let _permit = tokio::select! {
                _ = child_token.cancelled() => return ProbeOutcome::OtherError,
                permit = sem.acquire() => match permit {
                    Ok(p) => p,
                    Err(_) => return ProbeOutcome::OtherError,
                },
            };

            if child_token.is_cancelled() {
                return ProbeOutcome::OtherError;
            }

            let start = std::time::Instant::now();
            let res = tokio::select! {
                _ = child_token.cancelled() => return ProbeOutcome::OtherError,
                r = crate::ssrf::send_get_with_prevalidated_initial(
                    probe_target,
                    &client_clone,
                    &config_clone,
                ) => r,
            };
            let elapsed = start.elapsed().as_millis() as u64;

            let item = match res {
                Ok(validated) => {
                    let mut resp = validated.response;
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
                        loop {
                            let next = tokio::select! {
                                _ = child_token.cancelled() => return ProbeOutcome::OtherError,
                                c = resp.chunk() => c,
                            };
                            match next {
                                Ok(Some(chunk)) => {
                                    total = total.saturating_add(chunk.len());
                                    if total >= PATH_PROBE_BODY_CAP {
                                        total = PATH_PROBE_BODY_CAP;
                                        break;
                                    }
                                }
                                _ => break,
                            }
                        }
                        total
                    };
                    let has_content = content_len > 0 && is_found;

                    ProbeOutcome::Result(PathProbeResult {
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
                Err(crate::ssrf::SsrfFetchError::Transport(err)) => {
                    if scanner::is_tls_error_message(&err) {
                        ProbeOutcome::TlsError(scanner::format_tls_error_guidance(
                            &base_url_str,
                            &err,
                        ))
                    } else {
                        ProbeOutcome::OtherError
                    }
                }
                Err(crate::ssrf::SsrfFetchError::Policy(_)) => ProbeOutcome::OtherError,
            };

            if !child_token.is_cancelled() {
                let completed = completed_ref.fetch_add(1, Ordering::SeqCst) + 1;
                let probe_res = match &item {
                    ProbeOutcome::Result(r) => Some(r.clone()),
                    _ => None,
                };
                if let Some(cb) = &progress_cb {
                    cb(PathProbeProgressEvent {
                        completed,
                        total,
                        result: probe_res,
                        cancelled: false,
                    });
                }
            }
            item
        });
    }

    let mut results = Vec::new();
    let mut first_tls_error: Option<String> = None;

    while let Some(res) = set.join_next().await {
        if let Ok(outcome) = res {
            match outcome {
                ProbeOutcome::Result(item) => results.push(item),
                ProbeOutcome::TlsError(msg) => {
                    if first_tls_error.is_none() {
                        first_tls_error = Some(msg);
                    }
                }
                ProbeOutcome::OtherError => {}
            }
        }
    }

    if cancel_token.is_cancelled() {
        if let Some(cb) = &on_progress {
            cb(PathProbeProgressEvent {
                completed: completed_counter.load(Ordering::SeqCst),
                total,
                result: None,
                cancelled: true,
            });
        }
        return Err(scanner::SCAN_CANCELLED_ERR.to_string());
    }

    match (results.is_empty(), first_tls_error) {
        (true, Some(tls_err)) => Err(tls_err),
        _ => Ok(results),
    }
}

fn apply_saved_triage(db: &Database, report: &mut ScanReport) {
    if let Ok(rules) = db.get_triage_rules(Some(&report.target_url)) {
        triage::apply_triage_rules(report, &rules);
    } else {
        triage::recalculate_report_metrics(report);
    }
}

fn apply_finding_triage_change(
    db: &Database,
    scan_id: Option<&str>,
    target_url: &str,
    finding_id: &str,
    scope: &str,
    status: TriageStatus,
    note: Option<&str>,
    evidence_match: Option<&str>,
) -> Result<TriageUpdateResult, String> {
    let host_scope = if scope.trim().eq_ignore_ascii_case("global") || scope.trim() == "*" {
        "*".to_string()
    } else {
        triage::normalize_host_scope(target_url)
    };

    if host_scope.is_empty() {
        return Err("Target host could not be determined for triage rule.".to_string());
    }

    let saved_rule = if status == TriageStatus::Open {
        db.delete_triage_rule_by_key(&host_scope, finding_id, evidence_match)
            .map_err(|e| e.to_string())?;

        // If user restored to Open at host scope while a global wildcard rule exists,
        // store a host-level Open override so the finding becomes active on this host.
        if host_scope != "*" && db.has_global_triage_rule(finding_id).unwrap_or(false) {
            Some(
                db.upsert_triage_rule(&host_scope, finding_id, evidence_match, status, note)
                    .map_err(|e| e.to_string())?,
            )
        } else {
            None
        }
    } else {
        Some(
            db.upsert_triage_rule(&host_scope, finding_id, evidence_match, status, note)
                .map_err(|e| e.to_string())?,
        )
    };

    let updated_report = if let Some(sid) = scan_id.filter(|s| !s.trim().is_empty()) {
        if let Some(mut report) = db.get_scan_report(sid).map_err(|e| e.to_string())? {
            apply_saved_triage(db, &mut report);
            db.save_scan(&report).map_err(|e| e.to_string())?;
            Some(report)
        } else {
            None
        }
    } else {
        None
    };

    Ok(TriageUpdateResult {
        rule: saved_rule,
        report: updated_report,
    })
}

fn remove_triage_rule_and_recalculate(
    db: &Database,
    rule_id: &str,
    scan_id: Option<&str>,
) -> Result<Option<ScanReport>, String> {
    db.delete_triage_rule(rule_id).map_err(|e| e.to_string())?;

    if let Some(sid) = scan_id.filter(|s| !s.trim().is_empty()) {
        if let Some(mut report) = db.get_scan_report(sid).map_err(|e| e.to_string())? {
            apply_saved_triage(db, &mut report);
            db.save_scan(&report).map_err(|e| e.to_string())?;
            return Ok(Some(report));
        }
    }

    Ok(None)
}

#[tauri::command]
async fn analyze_paths(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    target_url: String,
    paths: Vec<String>,
    timeout_seconds: Option<u64>,
    concurrency: Option<usize>,
    allow_insecure_tls: Option<bool>,
) -> Result<Vec<PathProbeResult>, String> {
    let (cancel_token, _guard) = register_cancellation_token(&state.cancel_tokens, "paths");
    let app_handle = app.clone();
    let on_progress: Arc<dyn Fn(PathProbeProgressEvent) + Send + Sync> = Arc::new(move |ev| {
        let _ = app_handle.emit("path_probe_progress", &ev);
    });

    execute_path_analysis(
        target_url,
        paths,
        timeout_seconds,
        concurrency,
        allow_insecure_tls,
        cancel_token,
        Some(on_progress),
    )
    .await
}

#[tauri::command]
async fn fetch_path_body(
    target_url: String,
    path: String,
    timeout_seconds: Option<u64>,
    allow_insecure_tls: Option<bool>,
) -> Result<Option<String>, String> {
    let timeout = Duration::from_secs(timeout_seconds.unwrap_or(8).clamp(1, 60));
    let insecure_tls = allow_insecure_tls.unwrap_or(false);
    let base_url = normalize_and_sanitize_target_url(&target_url)?;
    let sanitized_paths = crate::server::sanitize_word_list(&[path])?;
    let clean_path = sanitized_paths
        .into_iter()
        .next()
        .ok_or_else(|| "Invalid path.".to_string())?;

    let target_probe_url = build_probe_url(&base_url, &clean_path);
    let request_config = crate::ssrf::SafeRequestConfig {
        timeout,
        user_agent: None,
        custom_headers: reqwest::header::HeaderMap::new(),
        max_redirects: 3,
        danger_accept_invalid_certs: insecure_tls,
    };
    let validated = crate::ssrf::send_get_with_redirects(&target_probe_url, &request_config)
        .await
        .map_err(|e| match e {
            crate::ssrf::SsrfFetchError::Transport(err) if scanner::is_tls_error_message(&err) => {
                scanner::format_tls_error_guidance(target_probe_url.as_str(), &err)
            }
            other => other.to_string(),
        })?;
    let mut resp = validated.response;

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
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    target_url: Option<String>,
    url: Option<String>,
    options: Option<ScanOptions>,
) -> Result<ScanReport, String> {
    let effective_url = target_url
        .or(url)
        .ok_or_else(|| "Target URL cannot be empty.".to_string())?;
    let (cancel_token, _guard) = register_cancellation_token(&state.cancel_tokens, "single");
    let app_handle = app.clone();
    let on_progress: scanner::ProgressCallback = Arc::new(move |ev| {
        let _ = app_handle.emit("scan_progress", &ev);
    });

    let mut report =
        scanner::run_scan_with_progress(&effective_url, options, cancel_token, Some(on_progress))
            .await?;
    let db = Arc::clone(&state.db);
    let report = tokio::task::spawn_blocking(move || {
        apply_saved_triage(&db, &mut report);
        let _ = db.save_scan(&report);
        report
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok(report)
}

async fn execute_batch_scans<F, Fut>(
    db: Option<Arc<Database>>,
    urls: Vec<String>,
    options: Option<ScanOptions>,
    max_concurrency: usize,
    cancel_token: CancellationToken,
    on_progress: Option<Arc<dyn Fn(BatchScanProgressEvent) + Send + Sync>>,
    scan_fn: F,
) -> Vec<BatchScanItem>
where
    F: Fn(String, Option<ScanOptions>, CancellationToken) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<ScanReport, String>> + Send + 'static,
{
    let targets: Vec<(usize, String)> = urls
        .into_iter()
        .map(|raw_url| raw_url.trim().to_string())
        .filter(|url| !url.is_empty())
        .enumerate()
        .collect();

    if targets.is_empty() {
        return Vec::new();
    }

    let total_targets = targets.len();
    let semaphore = Arc::new(tokio::sync::Semaphore::new(max_concurrency.max(1)));
    let scan_fn = Arc::new(scan_fn);
    let completed_counter = Arc::new(AtomicUsize::new(0));
    let mut join_set = tokio::task::JoinSet::new();

    for (idx, url) in targets {
        let sem = semaphore.clone();
        let db_clone = db.clone();
        let opts_clone = options.clone();
        let scan_fn_clone = scan_fn.clone();
        let cancel_clone = cancel_token.clone();
        let on_progress_clone = on_progress.clone();
        let completed_clone = completed_counter.clone();

        join_set.spawn(async move {
            if cancel_clone.is_cancelled() {
                let item = BatchScanItem {
                    url,
                    status: "cancelled".to_string(),
                    report: None,
                    error: Some(scanner::SCAN_CANCELLED_ERR.to_string()),
                };
                if let Some(cb) = &on_progress_clone {
                    cb(BatchScanProgressEvent {
                        index: idx,
                        total: total_targets,
                        completed: completed_clone.load(Ordering::SeqCst),
                        item: item.clone(),
                        cancelled: true,
                    });
                }
                return (idx, item);
            }

            let permit = tokio::select! {
                biased;
                _ = cancel_clone.cancelled() => {
                    let item = BatchScanItem {
                        url,
                        status: "cancelled".to_string(),
                        report: None,
                        error: Some(scanner::SCAN_CANCELLED_ERR.to_string()),
                    };
                    if let Some(cb) = &on_progress_clone {
                        cb(BatchScanProgressEvent {
                            index: idx,
                            total: total_targets,
                            completed: completed_clone.load(Ordering::SeqCst),
                            item: item.clone(),
                            cancelled: true,
                        });
                    }
                    return (idx, item);
                }
                permit_res = sem.acquire_owned() => {
                    match permit_res {
                        Ok(permit) => permit,
                        Err(e) => {
                            let done = completed_clone.fetch_add(1, Ordering::SeqCst) + 1;
                            let item = BatchScanItem {
                                url,
                                status: "failed".to_string(),
                                report: None,
                                error: Some(format!("Scan concurrency limiter closed: {}", e)),
                            };
                            if let Some(cb) = &on_progress_clone {
                                cb(BatchScanProgressEvent {
                                    index: idx,
                                    total: total_targets,
                                    completed: done,
                                    item: item.clone(),
                                    cancelled: false,
                                });
                            }
                            return (idx, item);
                        }
                    }
                }
            };

            if cancel_clone.is_cancelled() {
                drop(permit);
                let item = BatchScanItem {
                    url,
                    status: "cancelled".to_string(),
                    report: None,
                    error: Some(scanner::SCAN_CANCELLED_ERR.to_string()),
                };
                if let Some(cb) = &on_progress_clone {
                    cb(BatchScanProgressEvent {
                        index: idx,
                        total: total_targets,
                        completed: completed_clone.load(Ordering::SeqCst),
                        item: item.clone(),
                        cancelled: true,
                    });
                }
                return (idx, item);
            }

            if let Some(cb) = &on_progress_clone {
                cb(BatchScanProgressEvent {
                    index: idx,
                    total: total_targets,
                    completed: completed_clone.load(Ordering::SeqCst),
                    item: BatchScanItem {
                        url: url.clone(),
                        status: "scanning".to_string(),
                        report: None,
                        error: None,
                    },
                    cancelled: false,
                });
            }

            let scan_result = scan_fn_clone(url.clone(), opts_clone, cancel_clone.clone()).await;
            drop(permit);

            let item = match scan_result {
                Ok(mut report) => {
                    let report = if let Some(database) = db_clone {
                        match tokio::task::spawn_blocking(move || {
                            if !report.findings.is_empty() {
                                apply_saved_triage(&database, &mut report);
                            }
                            let _ = database.save_scan(&report);
                            report
                        })
                        .await
                        {
                            Ok(report) => report,
                            Err(e) => {
                                let done = completed_clone.fetch_add(1, Ordering::SeqCst) + 1;
                                let item = BatchScanItem {
                                    url,
                                    status: "failed".to_string(),
                                    report: None,
                                    error: Some(e.to_string()),
                                };
                                if let Some(cb) = &on_progress_clone {
                                    cb(BatchScanProgressEvent {
                                        index: idx,
                                        total: total_targets,
                                        completed: done,
                                        item: item.clone(),
                                        cancelled: false,
                                    });
                                }
                                return (idx, item);
                            }
                        }
                    } else {
                        report
                    };
                    let done = completed_clone.fetch_add(1, Ordering::SeqCst) + 1;
                    let item = BatchScanItem {
                        url,
                        status: "completed".to_string(),
                        report: Some(report),
                        error: None,
                    };
                    if let Some(cb) = &on_progress_clone {
                        cb(BatchScanProgressEvent {
                            index: idx,
                            total: total_targets,
                            completed: done,
                            item: item.clone(),
                            cancelled: false,
                        });
                    }
                    item
                }
                Err(e) if cancel_clone.is_cancelled() || e == scanner::SCAN_CANCELLED_ERR => {
                    let item = BatchScanItem {
                        url,
                        status: "cancelled".to_string(),
                        report: None,
                        error: Some(scanner::SCAN_CANCELLED_ERR.to_string()),
                    };
                    if let Some(cb) = &on_progress_clone {
                        cb(BatchScanProgressEvent {
                            index: idx,
                            total: total_targets,
                            completed: completed_clone.load(Ordering::SeqCst),
                            item: item.clone(),
                            cancelled: true,
                        });
                    }
                    item
                }
                Err(e) => {
                    let done = completed_clone.fetch_add(1, Ordering::SeqCst) + 1;
                    let item = BatchScanItem {
                        url,
                        status: "failed".to_string(),
                        report: None,
                        error: Some(e),
                    };
                    if let Some(cb) = &on_progress_clone {
                        cb(BatchScanProgressEvent {
                            index: idx,
                            total: total_targets,
                            completed: done,
                            item: item.clone(),
                            cancelled: false,
                        });
                    }
                    item
                }
            };

            (idx, item)
        });
    }

    let mut indexed_results = Vec::with_capacity(total_targets);
    while let Some(joined) = join_set.join_next().await {
        if let Ok((idx, item)) = joined {
            indexed_results.push((idx, item));
        }
    }

    indexed_results.sort_by_key(|(idx, _)| *idx);
    indexed_results.into_iter().map(|(_, item)| item).collect()
}

async fn run_watchdog_cycle<F, Fut, E>(
    db: Arc<Database>,
    due_targets: Vec<MonitorTarget>,
    max_concurrency: usize,
    scan_fn: F,
    emit_alert: E,
) where
    F: Fn(String) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<ScanReport, String>> + Send + 'static,
    E: Fn(&str, &serde_json::Value) + Send + Sync + 'static,
{
    if due_targets.is_empty() {
        return;
    }

    let semaphore = Arc::new(tokio::sync::Semaphore::new(max_concurrency.max(1)));
    let scan_fn = Arc::new(scan_fn);
    let emit_alert = Arc::new(emit_alert);
    let mut join_set = tokio::task::JoinSet::new();

    for target in due_targets {
        let sem = semaphore.clone();
        let db_clone = db.clone();
        let scan_fn_clone = scan_fn.clone();
        let emit_alert_clone = emit_alert.clone();

        join_set.spawn(async move {
            let scan_result = {
                let _permit = match sem.acquire_owned().await {
                    Ok(permit) => permit,
                    Err(_) => return,
                };
                scan_fn_clone(target.target_url.clone()).await
            };

            match scan_result {
                Ok(mut report) => {
                    let target_url = target.target_url.clone();
                    let target_id = target.id.clone();
                    let interval_hours = target.interval_hours;
                    let last_score = target.last_score;
                    let alert_payload = tokio::task::spawn_blocking(move || {
                        let previous_scan = db_clone
                            .get_latest_scan_for_target(&target_url)
                            .ok()
                            .flatten();

                        if !report.findings.is_empty() {
                            apply_saved_triage(&db_clone, &mut report);
                        }
                        let _ = db_clone.save_scan(&report);
                        let completed_at = Utc::now();
                        let next_scan = completed_at + ChronoDuration::hours(interval_hours as i64);
                        let _ = db_clone.update_monitor_scan(
                            &target_id,
                            &completed_at.to_rfc3339(),
                            &next_scan.to_rfc3339(),
                            report.security_score,
                        );

                        // Emit alert only on unsuppressed critical findings or recalculated score drop
                        if triage::should_emit_watchdog_alert(last_score, &report) {
                            diff::build_watchdog_alert_payload(
                                &target_url,
                                last_score,
                                previous_scan.as_ref(),
                                &report,
                            )
                        } else {
                            None
                        }
                    })
                    .await
                    .ok()
                    .flatten();

                    if let Some(alert_payload) = alert_payload {
                        if let Ok(alert_value) = serde_json::to_value(&alert_payload) {
                            emit_alert_clone("monitor_alert", &alert_value);
                            emit_alert_clone("watchdog_alert", &alert_value);
                            emit_alert_clone("watchdog-alert", &alert_value);
                        }
                    }
                }
                Err(_) => {
                    let target_id = target.id.clone();
                    let interval_hours = target.interval_hours;
                    let last_score = target.last_score.unwrap_or(0);
                    let _ = tokio::task::spawn_blocking(move || {
                        let completed_at = Utc::now();
                        let next_scan = completed_at + ChronoDuration::hours(interval_hours as i64);
                        let _ = db_clone.update_monitor_scan(
                            &target_id,
                            &completed_at.to_rfc3339(),
                            &next_scan.to_rfc3339(),
                            last_score,
                        );
                    })
                    .await;
                }
            }
        });
    }

    while join_set.join_next().await.is_some() {}
}

#[tauri::command]
async fn scan_batch(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    urls: Vec<String>,
    options: Option<ScanOptions>,
) -> Result<Vec<BatchScanItem>, String> {
    let (cancel_token, _guard) = register_cancellation_token(&state.cancel_tokens, "batch");
    let app_handle = app.clone();
    let on_progress: Arc<dyn Fn(BatchScanProgressEvent) + Send + Sync> = Arc::new(move |ev| {
        let _ = app_handle.emit("batch_scan_progress", &ev);
    });

    Ok(
        execute_batch_scans(
            Some(state.db.clone()),
            urls,
            options,
            DEFAULT_BATCH_SCAN_CONCURRENCY,
            cancel_token,
            Some(on_progress),
            |url, opts, token| async move {
                scanner::run_scan_with_progress(&url, opts, token, None).await
            },
        )
        .await,
    )
}

#[tauri::command]
async fn get_triage_rules(
    state: State<'_, AppState>,
    host_scope: Option<String>,
) -> Result<Vec<TriageRule>, String> {
    let db = Arc::clone(&state.db);
    run_blocking(move || {
        db.get_triage_rules(host_scope.as_deref())
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
async fn set_finding_triage(
    state: State<'_, AppState>,
    scan_id: Option<String>,
    target_url: String,
    finding_id: String,
    scope: Option<String>,
    status: TriageStatus,
    note: Option<String>,
    evidence_match: Option<String>,
) -> Result<TriageUpdateResult, String> {
    let db = Arc::clone(&state.db);
    run_blocking(move || {
        apply_finding_triage_change(
            &db,
            scan_id.as_deref(),
            &target_url,
            &finding_id,
            scope.as_deref().unwrap_or("host"),
            status,
            note.as_deref(),
            evidence_match.as_deref(),
        )
    })
    .await
}

#[tauri::command]
async fn delete_triage_rule(
    state: State<'_, AppState>,
    id: String,
    scan_id: Option<String>,
) -> Result<Option<ScanReport>, String> {
    let db = Arc::clone(&state.db);
    run_blocking(move || remove_triage_rule_and_recalculate(&db, &id, scan_id.as_deref())).await
}

#[tauri::command]
async fn get_history(state: State<'_, AppState>) -> Result<Vec<ScanSummary>, String> {
    let db = Arc::clone(&state.db);
    run_blocking(move || db.get_history().map_err(|e| e.to_string())).await
}

#[tauri::command]
async fn get_scan_report(
    state: State<'_, AppState>,
    id: String,
) -> Result<Option<ScanReport>, String> {
    let db = Arc::clone(&state.db);
    run_blocking(move || db.get_scan_report(&id).map_err(|e| e.to_string())).await
}

#[tauri::command]
async fn delete_scan(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let db = Arc::clone(&state.db);
    run_blocking(move || db.delete_scan(&id).map_err(|e| e.to_string())).await
}

#[tauri::command]
async fn clear_history(state: State<'_, AppState>) -> Result<(), String> {
    let db = Arc::clone(&state.db);
    run_blocking(move || db.clear_all().map_err(|e| e.to_string())).await
}

fn compare_scans_in_db(
    db: &Database,
    baseline_id: &str,
    target_id: &str,
) -> Result<ScanDiffReport, String> {
    if baseline_id.trim().is_empty() || target_id.trim().is_empty() {
        return Err("Both baseline and target scan IDs are required.".to_string());
    }
    if baseline_id == target_id {
        return Err(
            "Cannot compare a scan against itself. Select two different snapshots.".to_string(),
        );
    }

    let baseline = db
        .get_scan_report(baseline_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| {
            format!(
                "Baseline scan '{}' was not found. It may have been deleted.",
                baseline_id
            )
        })?;

    let target = db
        .get_scan_report(target_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| {
            format!(
                "Target scan '{}' was not found. It may have been deleted.",
                target_id
            )
        })?;

    Ok(diff::compare_reports(&baseline, &target))
}

#[tauri::command]
async fn compare_scans(
    state: State<'_, AppState>,
    baseline_id: String,
    target_id: String,
) -> Result<ScanDiffReport, String> {
    let db = Arc::clone(&state.db);
    run_blocking(move || compare_scans_in_db(&db, &baseline_id, &target_id)).await
}

#[tauri::command]
fn export_diff_markdown(diff_report: ScanDiffReport) -> String {
    diff::render_diff_markdown(&diff_report)
}

#[tauri::command]
async fn get_monitors(state: State<'_, AppState>) -> Result<Vec<MonitorTarget>, String> {
    let db = Arc::clone(&state.db);
    run_blocking(move || db.get_monitors().map_err(|e| e.to_string())).await
}

#[tauri::command]
async fn add_monitor(
    state: State<'_, AppState>,
    url: String,
    interval_hours: u32,
) -> Result<MonitorTarget, String> {
    let db = Arc::clone(&state.db);
    run_blocking(move || {
        db.add_monitor(&url, interval_hours)
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
async fn delete_monitor(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let db = Arc::clone(&state.db);
    run_blocking(move || db.delete_monitor(&id).map_err(|e| e.to_string())).await
}

#[tauri::command]
async fn toggle_monitor(state: State<'_, AppState>, id: String) -> Result<bool, String> {
    let db = Arc::clone(&state.db);
    run_blocking(move || db.toggle_monitor(&id).map_err(|e| e.to_string())).await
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

    let (report, _) = scanner::dns::audit_dns_and_email_security(&clean).await;
    Ok(report)
}

#[tauri::command]
async fn get_wordlists(state: State<'_, AppState>) -> Result<Vec<WordlistRecord>, String> {
    let db = Arc::clone(&state.db);
    run_blocking(move || db.get_wordlists().map_err(|e| e.to_string())).await
}

#[tauri::command]
async fn save_wordlist(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    mut item: WordlistRecord,
) -> Result<WordlistRecord, String> {
    let db = Arc::clone(&state.db);
    let app_data_dir = app.path().app_data_dir().ok();

    run_blocking(move || {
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
        db.save_wordlist(&item).map_err(|e| e.to_string())?;

        // 2. Store on File System (.txt)
        if let Some(app_data_dir) = app_data_dir {
            if let Ok(wl_dir) = wordlists::ensure_wordlist_dir(&app_data_dir) {
                let _ = wordlists::save_to_filesystem(&wl_dir, &item.id, &item.paths);
            }
        }

        Ok(item)
    })
    .await
}

#[tauri::command]
async fn delete_wordlist(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<(), String> {
    let db = Arc::clone(&state.db);
    let app_data_dir = app.path().app_data_dir().ok();

    run_blocking(move || {
        // 1. Delete from SQLite Database
        db.delete_wordlist(&id).map_err(|e| e.to_string())?;

        // 2. Delete from File System
        if let Some(app_data_dir) = app_data_dir {
            let wl_dir = app_data_dir.join("wordlists");
            let _ = wordlists::delete_from_filesystem(&wl_dir, &id);
        }

        Ok(())
    })
    .await
}

#[tauri::command]
fn generate_dynamic_wordlist(params: DynamicWordlistParams) -> Result<Vec<String>, String> {
    Ok(wordlists::generate_dynamic_wordlist(&params))
}

#[tauri::command]
async fn export_wordlist_file(
    app: tauri::AppHandle,
    filename: String,
    paths: Vec<String>,
) -> Result<String, String> {
    let app_data_dir = app.path().app_data_dir().map_err(|e| e.to_string())?;

    run_blocking(move || {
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
    })
    .await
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
    let suppressed_line = if report.suppressed_count > 0 {
        format!("- **Suppressed Findings**: {}\n", report.suppressed_count)
    } else {
        String::new()
    };

    let mut md = format!(
        "# Security Assessment Report: {}\n\n\
        - **Scan Date**: {}\n\
        - **Security Score**: {} / 100\n\
        - **HTTP Status**: {}\n\
        - **Response Time**: {} ms\n\
        - **Active Findings**: {}\n\
          - Critical: {}\n\
          - High: {}\n\
          - Medium: {}\n\
          - Low: {}\n\
          - Info: {}\n\
        {}\n",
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
        report.info_count,
        suppressed_line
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
        let triage_badge = match f.triage_status {
            TriageStatus::Open => String::new(),
            status => format!(" [{}]", status.display_label().to_uppercase()),
        };
        let triage_line = format!("- **Triage Status**: {}\n", f.triage_status.display_label());
        let note_line = f
            .triage_note
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|n| format!("- **Analyst Note**: {}\n", n))
            .unwrap_or_default();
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
            "### {}. [{:?}] {}{}\n\n\
            - **OWASP Category**: {}\n\
            {}{}{}\
            \n**Description**:\n{}\n\n\
            **Security Impact**:\n{}\n\n\
            **Remediation Guidance**:\n{}\n\n\
            {}{}\
            ---\n\n",
            i + 1,
            f.severity,
            f.title,
            triage_badge,
            f.owasp_category,
            triage_line,
            note_line,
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
fn export_report_sarif(report: ScanReport) -> Result<String, String> {
    sarif::export_report_sarif(&report)
}

#[tauri::command]
fn export_fleet_sarif(reports: Vec<ScanReport>) -> Result<String, String> {
    sarif::export_fleet_sarif(&reports)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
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
                cancel_tokens: Arc::new(Mutex::new(HashMap::new())),
            });

            // Start background monitoring worker using Tauri async runtime
            let app_handle = app.handle().clone();
            let bg_db = database.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    let now = Utc::now();
                    let now_iso = now.to_rfc3339();

                    let db_due = Arc::clone(&bg_db);
                    let due_targets =
                        tokio::task::spawn_blocking(move || db_due.get_due_monitors(&now_iso))
                            .await
                            .ok()
                            .and_then(|res| res.ok());

                    if let Some(due_targets) = due_targets {
                        let handle = app_handle.clone();
                        run_watchdog_cycle(
                            bg_db.clone(),
                            due_targets,
                            DEFAULT_WATCHDOG_SCAN_CONCURRENCY,
                            |url| async move {
                                let monitor_opts = ScanOptions {
                                    allow_insecure_tls: Some(false),
                                    ..Default::default()
                                };
                                scanner::run_scan(&url, Some(monitor_opts)).await
                            },
                            move |event, payload| {
                                let _ = handle.emit(event, payload);
                            },
                        )
                        .await;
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
            cancel_scan,
            scan_ports,
            query_dns,
            get_history,
            get_scan_report,
            delete_scan,
            clear_history,
            compare_scans,
            export_diff_markdown,
            get_monitors,
            add_monitor,
            delete_monitor,
            toggle_monitor,
            get_triage_rules,
            set_finding_triage,
            delete_triage_rule,
            export_report_markdown,
            export_report_sarif,
            export_fleet_sarif,
            get_wordlists,
            save_wordlist,
            delete_wordlist,
            generate_dynamic_wordlist,
            export_wordlist_file,
            get_server_port,
            get_signature_matrix
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod triage_integration_tests {
    use super::*;
    use crate::models::{Category, Finding, Severity};
    use std::path::PathBuf;

    fn temp_db_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "vuln_radar_{}_{}.db",
            name,
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ))
    }

    fn sample_report(id: &str, url: &str) -> ScanReport {
        let mut report = ScanReport {
            id: id.to_string(),
            target_url: url.to_string(),
            scanned_at: Utc::now().to_rfc3339(),
            status_code: 200,
            response_time_ms: 50,
            security_score: 100,
            security_grade: "A+".to_string(),
            severity_deductions: None,
            total_findings: 0,
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            info_count: 0,
            suppressed_count: 0,
            findings: vec![
                Finding::new(
                    "port-telnet-exposed",
                    "Telnet Exposed",
                    Severity::Critical,
                    Category::PortExposure,
                    "Telnet port 23 is open",
                    "Cleartext credentials",
                    "Disable Telnet",
                    "A05:2021",
                )
                .with_evidence("Port 23/tcp open"),
                Finding::new(
                    "missing-csp",
                    "Missing Content-Security-Policy",
                    Severity::High,
                    Category::SecurityHeaders,
                    "No CSP header",
                    "XSS risk",
                    "Configure CSP header",
                    "A05:2021",
                ),
            ],
            server_info: None,
            technologies_detected: Vec::new(),
            response_headers: Vec::new(),
            subdomains: Vec::new(),
            dns_security: None,
            endpoint_report: None,
            port_report: None,
        };
        triage::recalculate_report_metrics(&mut report);
        report
    }

    #[test]
    fn test_sqlite_triage_lifecycle_and_live_recalculation() {
        let path = temp_db_path("lifecycle");
        let db = Database::new(path.clone()).expect("create db");

        let report = sample_report("scan_1", "https://staging.example.com/app");
        assert_eq!(report.security_score, 60);
        assert_eq!(report.critical_count, 1);
        db.save_scan(&report).expect("save scan");

        // 1. Suppress critical finding as False Positive on host
        let res = apply_finding_triage_change(
            &db,
            Some("scan_1"),
            "http://STAGING.EXAMPLE.COM:80/other",
            "port-telnet-exposed",
            "host",
            TriageStatus::FalsePositive,
            Some("Internal lab port"),
            None,
        )
        .expect("suppress finding");

        let updated = res.report.expect("updated report");
        assert_eq!(updated.security_score, 85);
        assert_eq!(updated.critical_count, 0);
        assert_eq!(updated.high_count, 1);
        assert_eq!(updated.total_findings, 1);
        assert_eq!(updated.suppressed_count, 1);

        // Verify scans summary row updated in SQLite without re-scan
        let history = db.get_history().expect("get history");
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].security_score, 85);
        assert_eq!(history[0].critical_count, 0);
        assert_eq!(history[0].suppressed_count, 1);

        // 2. Subsequent scan on same host automatically inherits rule & suppresses Watchdog alert
        let mut repeat_scan = sample_report("scan_2", "https://staging.example.com/");
        apply_saved_triage(&db, &mut repeat_scan);
        assert_eq!(repeat_scan.security_score, 85);
        assert_eq!(repeat_scan.critical_count, 0);
        assert_eq!(repeat_scan.suppressed_count, 1);
        assert_eq!(
            repeat_scan.findings[0].triage_status,
            TriageStatus::FalsePositive
        );
        assert_eq!(
            repeat_scan.findings[0].triage_note.as_deref(),
            Some("Internal lab port")
        );
        assert!(!triage::should_emit_watchdog_alert(Some(85), &repeat_scan));

        // 3. Restoring finding to Open removes suppression and recalculates score
        let restored = apply_finding_triage_change(
            &db,
            Some("scan_1"),
            "https://staging.example.com",
            "port-telnet-exposed",
            "host",
            TriageStatus::Open,
            None,
            None,
        )
        .expect("restore finding")
        .report
        .expect("restored report");

        assert_eq!(restored.security_score, 60);
        assert_eq!(restored.critical_count, 1);
        assert_eq!(restored.suppressed_count, 0);
        assert!(db.get_triage_rules(None).expect("rules").is_empty());

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_delete_rule_recalculates_saved_scan() {
        let path = temp_db_path("delete_rule");
        let db = Database::new(path.clone()).expect("create db");

        let report = sample_report("scan_del", "https://example.com");
        db.save_scan(&report).expect("save scan");

        let res = apply_finding_triage_change(
            &db,
            Some("scan_del"),
            "https://example.com",
            "missing-csp",
            "host",
            TriageStatus::AcceptedRisk,
            Some("Legacy CMS inline scripts"),
            None,
        )
        .expect("accept risk");
        let rule_id = res.rule.expect("saved rule").id;
        assert_eq!(res.report.expect("rep").security_score, 75);

        let after_del = remove_triage_rule_and_recalculate(&db, &rule_id, Some("scan_del"))
            .expect("delete rule")
            .expect("recalculated report");
        assert_eq!(after_del.security_score, 60);
        assert_eq!(after_del.suppressed_count, 0);

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_markdown_export_includes_triage_status_and_notes() {
        let mut report = sample_report("scan_md", "https://example.com");
        report.findings[0].triage_status = TriageStatus::FalsePositive;
        report.findings[0].triage_note = Some("Verified bastion firewall rule".to_string());
        report.findings[1].triage_status = TriageStatus::AcceptedRisk;
        report.findings[1].triage_note = Some("Scheduled for Q3 CSP rollout".to_string());
        triage::recalculate_report_metrics(&mut report);

        let md = export_report_markdown(report);
        assert!(md.contains("- **Security Score**: 100 / 100"));
        assert!(md.contains("- **Active Findings**: 0"));
        assert!(md.contains("- **Suppressed Findings**: 2"));
        assert!(md.contains("[FALSE POSITIVE]"));
        assert!(md.contains("- **Triage Status**: False Positive"));
        assert!(md.contains("- **Analyst Note**: Verified bastion firewall rule"));
        assert!(md.contains("[ACCEPTED RISK]"));
        assert!(md.contains("- **Analyst Note**: Scheduled for Q3 CSP rollout"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Category, Finding, Severity};
    use crate::scanner::http::test_utils::build_high_ratio_gzip;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_cancellation_guard_removes_own_token_and_preserves_newer() {
        let map: CancelTokenMap = Arc::new(Mutex::new(HashMap::new()));
        let (tok1, guard1) = register_cancellation_token(&map, "single");
        assert!(!tok1.is_cancelled());
        assert!(map.lock().unwrap().contains_key("single"));

        // Registering a second token for the same scope cancels the first
        let (tok2, guard2) = register_cancellation_token(&map, "single");
        assert!(tok1.is_cancelled());
        assert!(!tok2.is_cancelled());

        // Dropping the old guard must NOT remove the newer token
        drop(guard1);
        assert!(map.lock().unwrap().contains_key("single"));

        // Dropping the active guard removes the scope cleanly
        drop(guard2);
        assert!(!map.lock().unwrap().contains_key("single"));
    }

    #[tokio::test]
    async fn test_execute_batch_scan_stops_mid_batch_on_cancel() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            for _ in 0..64 {
                if let Ok((mut socket, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        let _ = socket.read(&mut buf).await;
                        let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 19\r\nConnection: close\r\n\r\n<html><body></body>";
                        let _ = socket.write_all(resp.as_bytes()).await;
                    });
                }
            }
        });

        let token = CancellationToken::new();
        let token_for_cb = token.clone();
        let events = Arc::new(Mutex::new(Vec::<BatchScanProgressEvent>::new()));
        let events_clone = events.clone();

        let on_progress: Arc<dyn Fn(BatchScanProgressEvent) + Send + Sync> = Arc::new(move |ev| {
            if ev.index == 0 && ev.item.status == "completed" {
                token_for_cb.cancel();
            }
            events_clone.lock().unwrap().push(ev);
        });

        let target = format!("http://{}", addr);
        let urls = vec![target.clone(), target.clone(), target];
        let results =
            execute_batch_scans(
                None,
                urls,
                Some(ScanOptions {
                    timeout_seconds: Some(5),
                    enable_port_scan: Some(false),
                    include_subdomains: Some(false),
                    ..Default::default()
                }),
                1,
                token,
                Some(on_progress),
                |url, opts, tok| async move {
                    scanner::run_scan_with_progress(&url, opts, tok, None).await
                },
            )
            .await;

        server_task.abort();

        assert_eq!(results.len(), 3);
        assert_eq!(results[0].status, "completed");
        assert_eq!(results[1].status, "cancelled");
        assert_eq!(results[2].status, "cancelled");

        let recorded = events.lock().unwrap();
        assert!(recorded
            .iter()
            .any(|e| e.index == 0 && e.item.status == "completed"));
        assert!(recorded.iter().any(|e| e.index == 1 && e.cancelled));
    }

    #[tokio::test]
    async fn test_execute_path_analysis_aborts_probes_on_cancel() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Accept connections and stall so probes are in-flight when cancelled
        let server_task = tokio::spawn(async move {
            loop {
                if let Ok((socket, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let _keep_alive = socket;
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    });
                }
            }
        });

        let token = CancellationToken::new();
        let token_clone = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            token_clone.cancel();
        });

        let start = std::time::Instant::now();
        let res = execute_path_analysis(
            format!("http://{}", addr),
            vec![
                "/.env".to_string(),
                "/admin".to_string(),
                "/config.json".to_string(),
            ],
            Some(10),
            Some(2),
            None,
            token,
            None,
        )
        .await;

        server_task.abort();
        assert!(res.is_err());
        assert_eq!(res.unwrap_err(), scanner::SCAN_CANCELLED_ERR);
        assert!(start.elapsed() < Duration::from_secs(3));
    }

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

        let results = execute_path_analysis(
            base_url,
            vec![
                "/missing".to_string(),
                "/found".to_string(),
                "/empty".to_string(),
            ],
            Some(5),
            Some(4),
            None,
            CancellationToken::new(),
            None,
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
    async fn test_analyze_paths_caps_50mb_plain_and_high_ratio_gzip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let gzip_payload = Arc::new(build_high_ratio_gzip(
                b"GZIP_PATH_OK:",
                b'Z',
                8 * 1024 * 1024,
            ));

            while let Ok((mut socket, _)) = listener.accept().await {
                let gzip_payload = gzip_payload.clone();
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 2048];
                    let n = socket.read(&mut req_buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");

                    match path {
                        "/plain50m" => {
                            let total: usize = 50 * 1024 * 1024;
                            let header = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                total
                            );
                            if socket.write_all(header.as_bytes()).await.is_err() {
                                return;
                            }
                            let chunk = vec![b'P'; 16 * 1024];
                            let mut sent = 0;
                            while sent < total {
                                let to_send = (total - sent).min(chunk.len());
                                if socket.write_all(&chunk[..to_send]).await.is_err() {
                                    break;
                                }
                                sent += to_send;
                            }
                        }
                        "/chunked50m" => {
                            let header = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                            if socket.write_all(header.as_bytes()).await.is_err() {
                                return;
                            }
                            let chunk_data = vec![b'C'; 16 * 1024];
                            let chunk_hdr = format!("{:x}\r\n", chunk_data.len());
                            let total: usize = 50 * 1024 * 1024;
                            let mut sent = 0;
                            while sent < total {
                                if socket.write_all(chunk_hdr.as_bytes()).await.is_err()
                                    || socket.write_all(&chunk_data).await.is_err()
                                    || socket.write_all(b"\r\n").await.is_err()
                                {
                                    return;
                                }
                                sent += chunk_data.len();
                            }
                            let _ = socket.write_all(b"0\r\n\r\n").await;
                        }
                        "/gzipbomb" => {
                            let header = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                gzip_payload.len()
                            );
                            let _ = socket.write_all(header.as_bytes()).await;
                            let _ = socket.write_all(&gzip_payload).await;
                        }
                        _ => {
                            let _ = socket
                                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });

        let base_url = format!("http://{}", addr);
        let results = execute_path_analysis(
            base_url.clone(),
            vec![
                "/plain50m".to_string(),
                "/chunked50m".to_string(),
                "/gzipbomb".to_string(),
            ],
            Some(5),
            Some(3),
            None,
            CancellationToken::new(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(results.len(), 3);

        let plain = results.iter().find(|r| r.path == "/plain50m").unwrap();
        assert_eq!(plain.status, 200);
        assert!(plain.body.is_none());

        let chunked = results.iter().find(|r| r.path == "/chunked50m").unwrap();
        assert_eq!(chunked.status, 200);
        assert_eq!(chunked.content_length, PATH_PROBE_BODY_CAP);
        assert!(chunked.body.is_none());

        let gzip = results.iter().find(|r| r.path == "/gzipbomb").unwrap();
        assert_eq!(gzip.status, 200);
        assert_eq!(gzip.content_length, PATH_PROBE_BODY_CAP);
        assert!(gzip.body.is_none());

        let plain_body = fetch_path_body(base_url.clone(), "/plain50m".to_string(), Some(5), None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(plain_body.len(), PATH_PROBE_BODY_CAP);

        let chunked_body =
            fetch_path_body(base_url.clone(), "/chunked50m".to_string(), Some(5), None)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(chunked_body.len(), PATH_PROBE_BODY_CAP);

        let gzip_body = fetch_path_body(base_url, "/gzipbomb".to_string(), Some(5), None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(gzip_body.len(), PATH_PROBE_BODY_CAP);
        assert!(gzip_body.starts_with("GZIP_PATH_OK:"));
    }

    #[tokio::test]
    async fn test_analyze_paths_blocks_redirect_to_imds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");

                if first_line.starts_with("GET /imds-redirect ") {
                    let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\nContent-Length: 0\r\n\r\n";
                    let _ = socket.write_all(resp.as_bytes()).await;
                } else if first_line.starts_with("GET /ok ") {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
                    let _ = socket.write_all(resp.as_bytes()).await;
                } else {
                    let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
                    let _ = socket.write_all(resp.as_bytes()).await;
                }
            }
        });

        let base_url = format!("http://127.0.0.1:{}", port);
        let results = execute_path_analysis(
            base_url.clone(),
            vec!["/imds-redirect".to_string(), "/ok".to_string()],
            Some(3),
            Some(4),
            None,
            CancellationToken::new(),
            None,
        )
        .await
        .expect("execute_path_analysis should succeed for explicit loopback target");

        assert!(
            !results.iter().any(|r| r.path == "/imds-redirect"),
            "Blocked redirect to IMDS must not produce a fetched result"
        );
        let ok_res = results
            .iter()
            .find(|r| r.path == "/ok")
            .expect("Legitimate loopback path should still succeed");
        assert_eq!(ok_res.status, 200);
        assert!(ok_res.has_content);
        assert_eq!(ok_res.content_length, 5);
        assert!(ok_res.body.is_none());

        let fetched_ok = fetch_path_body(base_url.clone(), "/ok".to_string(), Some(3), None)
            .await
            .expect("fetch_path_body should succeed for legitimate loopback path");
        assert_eq!(fetched_ok.as_deref(), Some("hello"));

        let fetched_imds =
            fetch_path_body(base_url, "/imds-redirect".to_string(), Some(3), None).await;
        assert!(
            fetched_imds.is_err(),
            "fetch_path_body must block redirect to IMDS"
        );
    }

    #[tokio::test]
    async fn test_analyze_paths_rejects_imds_target_directly() {
        let res = execute_path_analysis(
            "http://[::ffff:169.254.169.254]/".to_string(),
            vec!["/latest/meta-data".to_string()],
            Some(2),
            Some(2),
            None,
            CancellationToken::new(),
            None,
        )
        .await;
        assert!(res.is_err());
    }

    struct TempDb {
        path: PathBuf,
        db: Arc<Database>,
    }

    impl TempDb {
        fn new(label: &str) -> Self {
            static DB_COUNTER: AtomicUsize = AtomicUsize::new(0);
            let seq = DB_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "vuln_radar_{}_{}_{}.db",
                label,
                std::process::id(),
                seq
            ));
            let _ = std::fs::remove_file(&path);
            let db = Arc::new(Database::new(path.clone()).expect("failed to create temp db"));
            Self { path, db }
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
            let _ = std::fs::remove_file(format!("{}-wal", self.path.display()));
            let _ = std::fs::remove_file(format!("{}-shm", self.path.display()));
        }
    }

    fn make_test_report(id: &str, score: u32, findings: Vec<Finding>) -> ScanReport {
        ScanReport {
            id: id.to_string(),
            target_url: "https://example.com".to_string(),
            scanned_at: "2026-12-01T00:00:00Z".to_string(),
            status_code: 200,
            response_time_ms: 80,
            security_score: score,
            security_grade: models::grade_for_score(score).to_string(),
            severity_deductions: None,
            total_findings: findings.len(),
            critical_count: findings
                .iter()
                .filter(|f| f.severity == Severity::Critical)
                .count(),
            high_count: findings
                .iter()
                .filter(|f| f.severity == Severity::High)
                .count(),
            medium_count: findings
                .iter()
                .filter(|f| f.severity == Severity::Medium)
                .count(),
            low_count: findings
                .iter()
                .filter(|f| f.severity == Severity::Low)
                .count(),
            info_count: findings
                .iter()
                .filter(|f| f.severity == Severity::Info)
                .count(),
            suppressed_count: 0,
            findings,
            server_info: None,
            technologies_detected: vec![],
            response_headers: vec![],
            subdomains: vec![],
            dns_security: None,
            endpoint_report: None,
            port_report: None,
        }
    }

    fn mock_report(id: &str, target_url: &str, score: u32, critical_count: usize) -> ScanReport {
        ScanReport {
            id: id.to_string(),
            target_url: target_url.to_string(),
            scanned_at: Utc::now().to_rfc3339(),
            status_code: 200,
            response_time_ms: 25,
            security_score: score,
            security_grade: models::grade_for_score(score).to_string(),
            severity_deductions: None,
            total_findings: critical_count,
            critical_count,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            info_count: 0,
            suppressed_count: 0,
            findings: Vec::new(),
            server_info: None,
            technologies_detected: Vec::new(),
            response_headers: Vec::new(),
            subdomains: Vec::new(),
            dns_security: None,
            endpoint_report: None,
            port_report: None,
        }
    }

    #[test]
    fn test_compare_scans_in_db_guards_and_success() {
        let temp_db = TempDb::new("compare_test");
        let db = &temp_db.db;

        let f1 = Finding::new(
            "hdr-1",
            "Missing CSP",
            Severity::High,
            Category::SecurityHeaders,
            "Desc",
            "Impact",
            "Fix",
            "A05",
        );
        db.save_scan(&make_test_report("scan_a", 75, vec![f1]))
            .unwrap();
        db.save_scan(&make_test_report("scan_b", 100, vec![]))
            .unwrap();

        // Self-comparison rejected
        let self_err = compare_scans_in_db(db, "scan_a", "scan_a").unwrap_err();
        assert!(self_err.contains("Cannot compare a scan against itself"));

        // Missing snapshot rejected
        let missing_err = compare_scans_in_db(db, "scan_missing", "scan_b").unwrap_err();
        assert!(missing_err.contains("Baseline scan 'scan_missing' was not found"));

        // Valid comparison succeeds
        let diff = compare_scans_in_db(db, "scan_a", "scan_b").unwrap();
        assert_eq!(diff.score_delta, 25);
        assert_eq!(diff.resolved_findings.len(), 1);
        assert_eq!(diff.added_findings.len(), 0);
    }

    #[tokio::test]
    async fn test_scan_batch_runs_concurrently_and_bounds_concurrency() {
        let temp_db = TempDb::new("batch_concurrency");
        let active = Arc::new(AtomicUsize::new(0));
        let max_observed = Arc::new(AtomicUsize::new(0));

        // 4 targets each delayed by 200ms should complete close to 200ms (not ~800ms sequential)
        let urls = vec![
            "https://t1.example.test".to_string(),
            "https://t2.example.test".to_string(),
            "https://t3.example.test".to_string(),
            "https://t4.example.test".to_string(),
        ];

        let active_c = active.clone();
        let max_c = max_observed.clone();
        let start = Instant::now();
        let results = execute_batch_scans(
            Some(temp_db.db.clone()),
            urls,
            None,
            DEFAULT_BATCH_SCAN_CONCURRENCY,
            CancellationToken::new(),
            None,
            move |url, _opts, _tok| {
                let active_inner = active_c.clone();
                let max_inner = max_c.clone();
                async move {
                    let current = active_inner.fetch_add(1, Ordering::SeqCst) + 1;
                    max_inner.fetch_max(current, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    active_inner.fetch_sub(1, Ordering::SeqCst);
                    Ok(mock_report(&format!("scan_{}", url), &url, 92, 0))
                }
            },
        )
        .await;
        let elapsed = start.elapsed();

        assert_eq!(results.len(), 4);
        assert!(
            elapsed < Duration::from_millis(550),
            "Expected 4 concurrent 200ms scans to finish well under sequential 800ms, took {:?}",
            elapsed
        );
        assert_eq!(max_observed.load(Ordering::SeqCst), 4);

        // Verify semaphore enforces the concurrency ceiling on 6 targets
        let active_bound = Arc::new(AtomicUsize::new(0));
        let max_bound = Arc::new(AtomicUsize::new(0));
        let six_urls: Vec<String> = (1..=6)
            .map(|i| format!("https://bound-{}.example.test", i))
            .collect();
        let ab = active_bound.clone();
        let mb = max_bound.clone();
        let bound_results = execute_batch_scans(
            Some(temp_db.db.clone()),
            six_urls,
            None,
            DEFAULT_BATCH_SCAN_CONCURRENCY,
            CancellationToken::new(),
            None,
            move |url, _opts, _tok| {
                let active_inner = ab.clone();
                let max_inner = mb.clone();
                async move {
                    let current = active_inner.fetch_add(1, Ordering::SeqCst) + 1;
                    max_inner.fetch_max(current, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    active_inner.fetch_sub(1, Ordering::SeqCst);
                    Ok(mock_report(&format!("scan_{}", url), &url, 88, 0))
                }
            },
        )
        .await;

        assert_eq!(bound_results.len(), 6);
        assert!(
            max_bound.load(Ordering::SeqCst) <= DEFAULT_BATCH_SCAN_CONCURRENCY,
            "Concurrency exceeded cap: {}",
            max_bound.load(Ordering::SeqCst)
        );
        assert!(
            max_bound.load(Ordering::SeqCst) >= 2,
            "Expected concurrent execution, max observed was {}",
            max_bound.load(Ordering::SeqCst)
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

        let results = execute_path_analysis(
            base_url,
            vec!["/chunked".to_string()],
            Some(5),
            Some(1),
            None,
            CancellationToken::new(),
            None,
        )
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

        let large = fetch_path_body(base_url.clone(), "/large".to_string(), Some(5), None)
            .await
            .expect("fetch large body")
            .expect("large body should be Some");
        assert_eq!(large.len(), PATH_PROBE_BODY_CAP);
        assert!(large.bytes().all(|b| b == b'B'));

        let small = fetch_path_body(base_url.clone(), "/small".to_string(), Some(5), None)
            .await
            .expect("fetch small body")
            .expect("small body should be Some");
        assert_eq!(small, "hello-vuln-radar");

        let empty = fetch_path_body(base_url.clone(), "/empty".to_string(), Some(5), None)
            .await
            .expect("fetch empty body");
        assert!(empty.is_none());

        let invalid_path = fetch_path_body(base_url, "   ".to_string(), Some(5), None).await;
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
        let results = execute_path_analysis(
            base_url,
            paths,
            Some(15),
            Some(50),
            None,
            CancellationToken::new(),
            None,
        )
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

    #[tokio::test]
    async fn test_scan_batch_preserves_input_order_and_persists_results() {
        let temp_db = TempDb::new("batch_order");

        // Later targets finish much faster than earlier targets; blank lines are skipped.
        let urls = vec![
            "   ".to_string(),
            "  https://first.example.test  ".to_string(),
            "".to_string(),
            "https://second.example.test".to_string(),
            "https://third-fails.example.test".to_string(),
            "https://fourth.example.test".to_string(),
        ];

        let results = execute_batch_scans(
            Some(temp_db.db.clone()),
            urls,
            None,
            DEFAULT_BATCH_SCAN_CONCURRENCY,
            CancellationToken::new(),
            None,
            |url, _opts, _tok| async move {
                match url.as_str() {
                    "https://first.example.test" => {
                        tokio::time::sleep(Duration::from_millis(240)).await;
                        Ok(mock_report("scan_first", &url, 95, 0))
                    }
                    "https://second.example.test" => {
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        Ok(mock_report("scan_second", &url, 80, 0))
                    }
                    "https://third-fails.example.test" => {
                        tokio::time::sleep(Duration::from_millis(70)).await;
                        Err("connection refused".to_string())
                    }
                    "https://fourth.example.test" => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        Ok(mock_report("scan_fourth", &url, 70, 1))
                    }
                    other => Err(format!("unexpected target: {}", other)),
                }
            },
        )
        .await;

        assert_eq!(results.len(), 4);
        assert_eq!(results[0].url, "https://first.example.test");
        assert_eq!(results[0].status, "completed");
        assert!(results[0].report.is_some());
        assert!(results[0].error.is_none());

        assert_eq!(results[1].url, "https://second.example.test");
        assert_eq!(results[1].status, "completed");
        assert!(results[1].report.is_some());

        assert_eq!(results[2].url, "https://third-fails.example.test");
        assert_eq!(results[2].status, "failed");
        assert!(results[2].report.is_none());
        assert_eq!(results[2].error.as_deref(), Some("connection refused"));

        assert_eq!(results[3].url, "https://fourth.example.test");
        assert_eq!(results[3].status, "completed");
        assert!(results[3].report.is_some());

        let history = temp_db.db.get_history().expect("failed to load history");
        assert_eq!(history.len(), 3);
    }

    #[tokio::test]
    async fn test_watchdog_fast_targets_save_and_alert_before_slow_target_finishes() {
        let temp_db = TempDb::new("watchdog_concurrent");

        // Create 3 monitors with unique timestamp-based IDs and mark all 3 as due.
        let past_due = (Utc::now() - ChronoDuration::minutes(5)).to_rfc3339();
        let last_scanned = (Utc::now() - ChronoDuration::hours(2)).to_rfc3339();

        let slow_mon = temp_db
            .db
            .add_monitor("https://slow.example.test", 1)
            .expect("add slow monitor");
        tokio::time::sleep(Duration::from_millis(5)).await;
        let fast_drop_mon = temp_db
            .db
            .add_monitor("https://fast-drop.example.test", 1)
            .expect("add fast_drop monitor");
        tokio::time::sleep(Duration::from_millis(5)).await;
        let fast_crit_mon = temp_db
            .db
            .add_monitor("https://fast-crit.example.test", 1)
            .expect("add fast_crit monitor");

        temp_db
            .db
            .update_monitor_scan(&slow_mon.id, &last_scanned, &past_due, 85)
            .expect("make slow monitor due");
        temp_db
            .db
            .update_monitor_scan(&fast_drop_mon.id, &last_scanned, &past_due, 95)
            .expect("make fast_drop monitor due");
        temp_db
            .db
            .update_monitor_scan(&fast_crit_mon.id, &last_scanned, &past_due, 80)
            .expect("make fast_crit monitor due");

        let due_targets = temp_db
            .db
            .get_due_monitors(&Utc::now().to_rfc3339())
            .expect("fetch due monitors");
        assert_eq!(due_targets.len(), 3);

        let slow_finished_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let emitted_alerts: Arc<Mutex<Vec<(String, String, Instant, bool)>>> =
            Arc::new(Mutex::new(Vec::new()));

        let slow_fin_clone = slow_finished_at.clone();
        let alerts_clone = emitted_alerts.clone();
        let db_for_alert_check = temp_db.db.clone();

        run_watchdog_cycle(
            temp_db.db.clone(),
            due_targets,
            DEFAULT_WATCHDOG_SCAN_CONCURRENCY,
            move |url| {
                let slow_fin = slow_fin_clone.clone();
                async move {
                    match url.as_str() {
                        "https://slow.example.test" => {
                            tokio::time::sleep(Duration::from_millis(450)).await;
                            *slow_fin.lock().unwrap() = Some(Instant::now());
                            Err("timed out".to_string())
                        }
                        "https://fast-drop.example.test" => {
                            tokio::time::sleep(Duration::from_millis(25)).await;
                            Ok(mock_report("scan_fast_drop", &url, 60, 0))
                        }
                        "https://fast-crit.example.test" => {
                            tokio::time::sleep(Duration::from_millis(40)).await;
                            Ok(mock_report("scan_fast_crit", &url, 80, 2))
                        }
                        other => Err(format!("unexpected monitor url: {}", other)),
                    }
                }
            },
            move |event, payload| {
                let target_url = payload["target_url"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                let saved_already = db_for_alert_check
                    .get_history()
                    .map(|h| h.iter().any(|s| s.target_url == target_url))
                    .unwrap_or(false);
                alerts_clone.lock().unwrap().push((
                    event.to_string(),
                    target_url,
                    Instant::now(),
                    saved_already,
                ));
            },
        )
        .await;

        let slow_done = slow_finished_at
            .lock()
            .unwrap()
            .expect("slow target should have finished");
        let alerts = emitted_alerts.lock().unwrap();

        // Both fast targets should emit all 3 alert channels (6 total events).
        assert_eq!(alerts.len(), 6);
        for target in [
            "https://fast-drop.example.test",
            "https://fast-crit.example.test",
        ] {
            for event_name in ["monitor_alert", "watchdog_alert", "watchdog-alert"] {
                let entry = alerts
                    .iter()
                    .find(|(ev, url, _, _)| ev == event_name && url == target)
                    .unwrap_or_else(|| {
                        panic!("missing alert {} for {}", event_name, target);
                    });
                assert!(
                    entry.3,
                    "report for {} should be saved in SQLite before alert emission",
                    target
                );
                assert!(
                    entry.2 < slow_done,
                    "alert {} for {} was emitted after slow target finished",
                    event_name,
                    target
                );
                assert!(
                    slow_done.duration_since(entry.2) >= Duration::from_millis(150),
                    "expected fast target alert for {} to arrive well before slow timeout",
                    target
                );
            }
        }

        // Verify all 3 monitors were rescheduled and none remain immediately due.
        let remaining_due = temp_db
            .db
            .get_due_monitors(&Utc::now().to_rfc3339())
            .expect("check remaining due monitors");
        assert!(
            remaining_due.is_empty(),
            "expected no due monitors remaining after cycle, found {}",
            remaining_due.len()
        );

        let history = temp_db.db.get_history().expect("load saved scans");
        assert_eq!(history.len(), 2);
    }

    #[tokio::test]
    async fn test_execute_batch_scans_emits_incremental_progress_events() {
        let temp_db = TempDb::new("batch_progress");
        let urls = vec![
            "https://slow.example.test".to_string(),
            "https://fast.example.test".to_string(),
        ];

        let events_store: Arc<Mutex<Vec<BatchScanProgressEvent>>> =
            Arc::new(Mutex::new(Vec::new()));
        let events_clone = events_store.clone();
        let on_progress: Arc<dyn Fn(BatchScanProgressEvent) + Send + Sync> = Arc::new(move |ev| {
            events_clone.lock().unwrap().push(ev);
        });
        let results = execute_batch_scans(
            Some(temp_db.db.clone()),
            urls,
            None,
            DEFAULT_BATCH_SCAN_CONCURRENCY,
            CancellationToken::new(),
            Some(on_progress),
            |url, _opts, _tok| async move {
                if url.contains("slow") {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    Ok(mock_report("scan_slow", &url, 90, 0))
                } else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    Ok(mock_report("scan_fast", &url, 85, 0))
                }
            },
        )
        .await;
        let events: Vec<_> = events_store
            .lock()
            .unwrap()
            .iter()
            .filter(|ev| ev.item.status != "scanning")
            .cloned()
            .collect();

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].url, "https://slow.example.test");
        assert_eq!(results[1].url, "https://fast.example.test");

        assert_eq!(events.len(), 2);
        assert_eq!(events[0].completed, 1);
        assert_eq!(events[0].total, 2);
        assert_eq!(events[0].index, 1);
        assert_eq!(events[0].item.url, "https://fast.example.test");

        assert_eq!(events[1].completed, 2);
        assert_eq!(events[1].total, 2);
        assert_eq!(events[1].index, 0);
        assert_eq!(events[1].item.url, "https://slow.example.test");
    }
}
