pub mod cookies;
pub mod dependencies;
pub mod dns;
pub mod endpoints;
pub mod headers;
pub mod heuristics;
pub mod http;
pub mod leaks;
pub mod ports;
pub mod rce;
pub mod subdomains;

use crate::models::{
    grade_for_score, Finding, ScanOptions, ScanProgressEvent, ScanReport, Severity,
    SeverityDeductions,
};
use chrono::Utc;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, LOCATION};
use reqwest::{Client, Response};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use url::Url;

pub const SCAN_CANCELLED_ERR: &str = "Scan cancelled by user.";
pub type ProgressCallback = Arc<dyn Fn(ScanProgressEvent) + Send + Sync>;
const MAX_REDIRECTS: usize = 5;
static SCAN_ID_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) fn shell_quote(value: &str) -> String {
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$")
        .replace('`', "\\`");
    format!("\"{}\"", escaped)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScoreMetrics {
    pub security_score: u32,
    pub security_grade: String,
    pub severity_deductions: SeverityDeductions,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub info_count: usize,
}

pub fn calculate_score_metrics(findings: &[Finding]) -> ScoreMetrics {
    let mut critical_count = 0usize;
    let mut high_count = 0usize;
    let mut medium_count = 0usize;
    let mut low_count = 0usize;
    let mut info_count = 0usize;
    let mut deductions = SeverityDeductions::default();

    for finding in findings {
        let weight = finding.severity.deduction();
        match finding.severity {
            Severity::Critical => {
                critical_count += 1;
                deductions.critical = deductions.critical.saturating_add(weight);
            }
            Severity::High => {
                high_count += 1;
                deductions.high = deductions.high.saturating_add(weight);
            }
            Severity::Medium => {
                medium_count += 1;
                deductions.medium = deductions.medium.saturating_add(weight);
            }
            Severity::Low => {
                low_count += 1;
                deductions.low = deductions.low.saturating_add(weight);
            }
            Severity::Info => {
                info_count += 1;
                deductions.info = deductions.info.saturating_add(weight);
            }
        }
    }

    let security_score = 100u32.saturating_sub(deductions.total());
    let security_grade = grade_for_score(security_score).to_string();

    ScoreMetrics {
        security_score,
        security_grade,
        severity_deductions: deductions,
        critical_count,
        high_count,
        medium_count,
        low_count,
        info_count,
    }
}

pub(crate) fn is_same_origin(a: &Url, b: &Url) -> bool {
    a.origin().is_tuple() && a.origin() == b.origin()
}

/// HTTP client wrapper that scopes user-supplied custom headers strictly to the target origin,
/// preserving them across same-origin redirects and stripping them on any cross-origin redirect
/// or scheme downgrade.
#[derive(Clone)]
pub struct ScopedHttpClient {
    client: Client,
    target_origin: Url,
    custom_headers: HeaderMap,
    initial_is_public: bool,
    user_agent: Option<String>,
    default_timeout: Duration,
    danger_accept_invalid_certs: bool,
}

impl ScopedHttpClient {
    pub fn new(client: Client, target_origin: Url, custom_headers: HeaderMap) -> Self {
        Self {
            client,
            target_origin,
            custom_headers,
            initial_is_public: false,
            user_agent: None,
            default_timeout: Duration::from_secs(10),
            danger_accept_invalid_certs: false,
        }
    }

    pub fn with_public_origin(mut self, is_public: bool) -> Self {
        self.initial_is_public = is_public;
        self
    }

    pub fn with_user_agent(mut self, user_agent: Option<String>) -> Self {
        self.user_agent = user_agent;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.default_timeout = timeout;
        self
    }

    pub fn with_danger_accept_invalid_certs(mut self, allow_insecure_tls: bool) -> Self {
        self.danger_accept_invalid_certs = allow_insecure_tls;
        self
    }

    pub fn with_target_origin(&self, target_origin: Url) -> Self {
        Self {
            client: self.client.clone(),
            target_origin,
            custom_headers: self.custom_headers.clone(),
            initial_is_public: self.initial_is_public,
            user_agent: self.user_agent.clone(),
            default_timeout: self.default_timeout,
            danger_accept_invalid_certs: self.danger_accept_invalid_certs,
        }
    }

    pub async fn get(
        &self,
        url: &Url,
        timeout: Option<Duration>,
    ) -> Result<Response, reqwest::Error> {
        let mut current_url = url.clone();
        let mut current_client = self.client.clone();
        let mut allow_custom_headers = is_same_origin(&current_url, &self.target_origin);
        let hop_timeout = timeout.unwrap_or(self.default_timeout);

        for hops in 0..=MAX_REDIRECTS {
            let mut req = current_client.get(current_url.as_str());
            if let Some(t) = timeout {
                req = req.timeout(t);
            }
            if allow_custom_headers && !self.custom_headers.is_empty() {
                req = req.headers(self.custom_headers.clone());
            }

            let resp = req.send().await?;

            if hops < MAX_REDIRECTS && matches!(resp.status().as_u16(), 301 | 302 | 303 | 307 | 308)
            {
                if let Some(loc_str) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()) {
                    if let Ok(next_url) = current_url.join(loc_str.trim()) {
                        if let Ok(sanitized_next) = crate::server::sanitize_url(next_url.as_str()) {
                            if let Ok(hop_target) = crate::ssrf::resolve_and_validate_target(
                                &sanitized_next,
                                self.initial_is_public,
                            )
                            .await
                            {
                                if let Ok(hop_client) = crate::ssrf::build_pinned_client(
                                    &hop_target,
                                    hop_timeout,
                                    self.user_agent.as_deref(),
                                    None,
                                    self.danger_accept_invalid_certs,
                                ) {
                                    allow_custom_headers = allow_custom_headers
                                        && is_same_origin(&sanitized_next, &self.target_origin);
                                    current_url = sanitized_next;
                                    current_client = hop_client;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }

            return Ok(resp);
        }

        unreachable!("redirect loop always returns within 0..=MAX_REDIRECTS")
    }
}

fn is_local_or_private(host: &str) -> bool {
    let h = host.to_lowercase();
    let hostname = h.split(':').next().unwrap_or(&h);
    if hostname == "localhost"
        || hostname == "127.0.0.1"
        || hostname == "0.0.0.0"
        || hostname == "::1"
        || hostname.ends_with(".local")
        || hostname.ends_with(".internal")
        || hostname.ends_with(".lan")
        || hostname.starts_with("192.168.")
        || hostname.starts_with("10.")
    {
        return true;
    }
    hostname
        .strip_prefix("172.")
        .and_then(|r| r.split('.').next())
        .and_then(|s| s.parse::<u8>().ok())
        .is_some_and(|b| (16..=31).contains(&b))
}

pub(crate) fn is_tls_error_message(msg: &str) -> bool {
    let lower = msg.to_lowercase();
    lower.contains("certificate")
        || lower.contains("self-signed")
        || lower.contains("self signed")
        || lower.contains("unknown issuer")
        || lower.contains("untrusted")
        || lower.contains("verify failed")
        || lower.contains("x509")
        || lower.contains("tls")
        || lower.contains("ssl")
        || lower.contains("not valid for")
        || lower.contains("invalid peer certificate")
}

pub(crate) fn format_error_chain(err: &dyn std::error::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut current = err.source();
    while let Some(src) = current {
        let s = src.to_string();
        if !parts.iter().any(|existing| existing == &s) {
            parts.push(s);
        }
        current = src.source();
    }
    parts.join(": ")
}

pub(crate) fn format_tls_error_guidance(target: &str, details: &str) -> String {
    format!(
        "TLS certificate verification failed for {}: {}\n\nTip: The target's TLS certificate could not be verified (it may be self-signed, expired, or issued for a different hostname). Only if you explicitly trust this target (such as a local or internal staging service), enable \"Allow Insecure TLS\" in Scan Options to bypass certificate checks for this target.",
        target, details
    )
}

#[cfg(test)]
fn build_recon_client(timeout: Duration, user_agent: &str) -> Result<Client, String> {
    Client::builder()
        .timeout(timeout)
        .user_agent(user_agent)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("Failed to initialize third-party recon HTTP client: {}", e))
}

pub async fn run_scan(
    target_url: &str,
    options: Option<ScanOptions>,
) -> Result<ScanReport, String> {
    run_scan_with_progress(target_url, options, CancellationToken::new(), None).await
}

pub async fn run_scan_with_progress(
    target_url: &str,
    options: Option<ScanOptions>,
    cancel_token: CancellationToken,
    on_progress: Option<ProgressCallback>,
) -> Result<ScanReport, String> {
    if cancel_token.is_cancelled() {
        return Err(SCAN_CANCELLED_ERR.to_string());
    }

    let opts = options.unwrap_or_default();
    let trimmed = target_url.trim();

    if trimmed.is_empty() {
        return Err("Target URL cannot be empty.".to_string());
    }

    let total_steps: usize = 5;
    let completed_steps = Arc::new(AtomicUsize::new(0));
    let emit_progress = {
        let on_progress = on_progress.clone();
        let completed_steps = completed_steps.clone();
        let target = trimmed.to_string();
        move |module: &str, status: &str, message: &str, advance: bool| {
            let done = if advance {
                completed_steps.fetch_add(1, Ordering::SeqCst) + 1
            } else {
                completed_steps.load(Ordering::SeqCst)
            };
            if let Some(cb) = &on_progress {
                cb(ScanProgressEvent {
                    target_url: target.clone(),
                    module: module.to_string(),
                    status: status.to_string(),
                    completed_steps: done.min(total_steps),
                    total_steps,
                    message: message.to_string(),
                });
            }
        }
    };

    emit_progress(
        "headers",
        "running",
        "Connecting to target and analyzing HTTP headers...",
        false,
    );

    let lower_trimmed = trimmed.to_ascii_lowercase();
    let had_explicit_scheme =
        lower_trimmed.starts_with("http://") || lower_trimmed.starts_with("https://");

    let mut candidate_url = trimmed.to_string();
    if !had_explicit_scheme {
        let scheme = match is_local_or_private(&lower_trimmed) || lower_trimmed.contains(':') {
            true => "http",
            false => "https",
        };
        candidate_url = format!("{}://{}", scheme, trimmed);
    }

    let mut parsed_url = crate::server::sanitize_url(&candidate_url)
        .map_err(|e| format!("Target URL rejected: {}", e))?;

    // 2. Build SSRF-guarded request configuration (strict TLS by default, explicit opt-in for self-signed targets)
    let timeout_secs = opts.timeout_seconds.unwrap_or(15).clamp(2, 120);
    let timeout = Duration::from_secs(timeout_secs);
    let allow_insecure_tls = opts.allow_insecure_tls.unwrap_or(false);
    let user_agent_str = opts.user_agent.unwrap_or_else(|| {
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 VulnRadar/1.0".to_string()
    });

    let mut custom_header_map = HeaderMap::new();
    if let Some(headers) = &opts.custom_headers {
        for (k, v) in headers {
            if let (Ok(name), Ok(val)) = (HeaderName::from_str(k), HeaderValue::from_str(v)) {
                custom_header_map.insert(name, val);
            }
        }
    }

    let request_config = crate::ssrf::SafeRequestConfig {
        timeout,
        user_agent: Some(user_agent_str.clone()),
        custom_headers: custom_header_map,
        max_redirects: 5,
        danger_accept_invalid_certs: allow_insecure_tls,
    };

    let mut start_time = Instant::now();
    let response_result = tokio::select! {
        _ = cancel_token.cancelled() => return Err(SCAN_CANCELLED_ERR.to_string()),
        res = crate::ssrf::send_get_with_redirects(&parsed_url, &request_config) => res,
    };

    let validated = match response_result {
        Ok(val) => val,
        Err(crate::ssrf::SsrfFetchError::Policy(policy_err)) => {
            return Err(policy_err);
        }
        Err(crate::ssrf::SsrfFetchError::Transport(err)) => {
            if is_tls_error_message(&err) {
                return Err(format_tls_error_guidance(&candidate_url, &err));
            }
            // If the connection failed on https:// and user did not explicitly force https://,
            // retry on http:// (essential for backend servers, local APIs, and microservices),
            // still enforcing full URL sanitization, DNS/IP validation, and redirect guards.
            if !had_explicit_scheme && candidate_url.starts_with("https://") {
                candidate_url = format!("http://{}", trimmed);
                let fallback_url = crate::server::sanitize_url(&candidate_url)
                    .map_err(|e| format!("Target URL rejected on HTTP fallback: {}", e))?;
                parsed_url = fallback_url;
                start_time = Instant::now();

                let fallback_res = tokio::select! {
                    _ = cancel_token.cancelled() => return Err(SCAN_CANCELLED_ERR.to_string()),
                    res = crate::ssrf::send_get_with_redirects(&parsed_url, &request_config) => res,
                };
                fallback_res.map_err(|e| match e {
                    crate::ssrf::SsrfFetchError::Policy(policy_err) => policy_err,
                    crate::ssrf::SsrfFetchError::Transport(transport_err) => format!(
                            "Failed to connect to target {}: {}\n\nTip: For local backend services or REST APIs, ensure the server process is running, listening, and that the port is accessible.",
                            candidate_url, transport_err
                        ),
                    })?
            } else {
                return Err(format!(
                    "Failed to connect to target {}: {}\n\nTip: Verify the host and port are reachable. For local or backend services, specify the protocol (e.g., http://localhost:8000) and ensure the service is currently running.",
                    candidate_url, err
                ));
            }
        }
    };

    parsed_url = validated.final_target.url.clone();
    let is_https = parsed_url.scheme() == "https";
    let domain = parsed_url.host_str().unwrap_or_default().to_string();

    // Target-pinned client with Policy::none() and no default_headers; custom headers are
    // attached per-request via ScopedHttpClient only when same-origin to prevent leakage.
    let pinned_client = crate::ssrf::build_pinned_client(
        &validated.final_target,
        timeout,
        Some(&user_agent_str),
        None,
        allow_insecure_tls,
    )
    .map_err(|e| e.to_string())?;

    let scoped_headers = if validated.origin_changed {
        HeaderMap::new()
    } else {
        validated.effective_headers
    };
    let target_client = ScopedHttpClient::new(pinned_client, parsed_url.clone(), scoped_headers)
        .with_public_origin(validated.final_target.is_public)
        .with_user_agent(Some(user_agent_str.clone()))
        .with_timeout(timeout)
        .with_danger_accept_invalid_certs(allow_insecure_tls);

    let response = validated.response;

    let duration_ms = start_time.elapsed().as_millis() as u64;
    let status_code = response.status().as_u16();

    // 3. Extract headers and body
    let resp_headers = response.headers().clone();
    let server_info = resp_headers
        .get("server")
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string());

    let response_headers_list: Vec<(String, String)> = resp_headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|s| (k.as_str().to_string(), s.to_string()))
        })
        .collect();

    // Protect against OOM / decompression bombs (Cap HTML body parsing to 5MB, hard stream cap at 10MB)
    const MAX_MAIN_PAGE_BYTES: usize = 10 * 1024 * 1024;
    const MAX_HTML_PARSE_BYTES: usize = 5 * 1024 * 1024;
    let body_res = tokio::select! {
        _ = cancel_token.cancelled() => return Err(SCAN_CANCELLED_ERR.to_string()),
        res = http::read_bounded_bytes(response, MAX_MAIN_PAGE_BYTES) => res,
    };
    let body_bytes = match body_res {
        Ok(bytes) => bytes,
        Err(http::BoundedReadError::ContentLengthExceeded { .. }) => {
            return Err("Target response payload exceeds safe 10MB limit.".to_string());
        }
        Err(_) => Vec::new(),
    };
    let capped_bytes = &body_bytes[..body_bytes.len().min(MAX_HTML_PARSE_BYTES)];
    let html_body = String::from_utf8_lossy(capped_bytes).to_string();

    // Baseline signature entropy evaluation for anomaly classification
    let _entropy_metric = heuristics::calculate_signature_entropy(html_body.as_bytes());

    // 4. Run Core Analysis Modules
    let mut all_findings: Vec<Finding> = Vec::new();
    let mut detected_tech: Vec<String> = Vec::new();

    if let Some(srv) = &server_info {
        detected_tech.push(format!("Server: {}", srv));
    }

    // Passive CDN / WAF Edge Detection
    let cdn_signatures: [(&str, bool, &str); 5] = [
        (
            "Cloudflare",
            resp_headers.contains_key("cf-ray")
                || server_info
                    .as_deref()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains("cloudflare"),
            "WAF/CDN: Cloudflare",
        ),
        (
            "CloudFront",
            resp_headers.contains_key("x-amz-cf-id")
                || resp_headers
                    .get("via")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_lowercase()
                    .contains("cloudfront"),
            "CDN: AWS CloudFront",
        ),
        (
            "Fastly",
            resp_headers.contains_key("x-fastly-request-id")
                || resp_headers.contains_key("fastly-restarts"),
            "CDN: Fastly",
        ),
        (
            "Akamai",
            resp_headers.contains_key("x-akamai-transformed"),
            "CDN: Akamai",
        ),
        (
            "Varnish",
            resp_headers.contains_key("x-varnish"),
            "Cache: Varnish",
        ),
    ];
    for (name, matched, label) in cdn_signatures {
        if matched && !detected_tech.iter().any(|t| t.contains(name)) {
            detected_tech.push(label.to_string());
        }
    }

    let target_url_str = parsed_url.to_string();

    // Security Headers Analysis
    let mut header_findings = headers::analyze_headers(&resp_headers, is_https);
    headers::attach_repro_commands(&mut header_findings, &target_url_str);
    all_findings.extend(header_findings);

    // Cookies Analysis
    let mut cookie_findings = cookies::analyze_cookies(&resp_headers, is_https);
    cookies::attach_repro_commands(&mut cookie_findings, &target_url_str);
    all_findings.extend(cookie_findings);

    emit_progress(
        "headers",
        "completed",
        "HTTP headers and cookie posture analyzed",
        true,
    );

    if cancel_token.is_cancelled() {
        return Err(SCAN_CANCELLED_ERR.to_string());
    }

    emit_progress(
        "heuristics",
        "running",
        "Running SCA dependency CVE and secret leak heuristics...",
        false,
    );

    // Shared single-pass HTML DOM parsing in dedicated scope so scraper::Html (!Send)
    // is immediately freed before downstream recon .await points
    {
        let document = scraper::Html::parse_document(&html_body);

        // Dependencies & Known CVEs
        let mut dep_findings = dependencies::analyze_dependencies(&document, &mut detected_tech);
        dependencies::attach_repro_commands(&mut dep_findings, &target_url_str);
        all_findings.extend(dep_findings);

        // Leaks, Insecure Forms, Secrets
        let mut leak_findings = leaks::analyze_leaks(&document, &html_body, is_https);
        leaks::attach_repro_commands(&mut leak_findings, &target_url_str);
        all_findings.extend(leak_findings);
    }

    emit_progress(
        "heuristics",
        "completed",
        "SCA CVE heuristics and DOM analysis complete",
        true,
    );

    if cancel_token.is_cancelled() {
        return Err(SCAN_CANCELLED_ERR.to_string());
    }

    // 5. Extended Recon Modules (Subdomains, DNS & Email Security, Endpoint Hunter, Port Scanner)
    let is_private = is_local_or_private(&domain);

    let subdomains_fut = async {
        if opts.include_subdomains.unwrap_or(true) && !domain.is_empty() && !is_private {
            subdomains::discover_subdomains(&domain).await
        } else {
            Vec::new()
        }
    };

    let dns_fut = async {
        if !domain.is_empty() && !is_private {
            emit_progress(
                "dns",
                "running",
                "Auditing DNS & DoH anti-spoof posture...",
                false,
            );
            let res = dns::audit_dns_and_email_security(&domain).await;
            emit_progress(
                "dns",
                "completed",
                "DNS & DoH anti-spoof audit complete",
                true,
            );
            res
        } else {
            emit_progress(
                "dns",
                "skipped",
                "DNS audit skipped for local/private target",
                true,
            );
            (Default::default(), Vec::new())
        }
    };

    let resolved_wordlist_paths = opts
        .wordlist_config
        .as_ref()
        .map(crate::wordlists::resolve_wordlist_paths)
        .filter(|paths| !paths.is_empty());
    let endpoints_fut = async {
        emit_progress(
            "endpoints",
            "running",
            "Probing sensitive endpoints and RCE surfaces...",
            false,
        );
        let res = endpoints::audit_endpoints(
            &target_client,
            &parsed_url,
            resolved_wordlist_paths.as_deref(),
        )
        .await;
        emit_progress("endpoints", "completed", "Endpoint probing complete", true);
        res
    };

    let port_scan_enabled = opts.enable_port_scan.unwrap_or(true);
    let port_profile = opts
        .port_scan_profile
        .clone()
        .unwrap_or_else(|| "top20".to_string());
    let custom_ports_str = opts.custom_ports.clone();
    let port_timeout = opts.port_timeout_ms.or(Some(600));

    let ports_fut = async {
        if port_scan_enabled && !domain.is_empty() {
            emit_progress("ports", "running", "Discovering open TCP ports...", false);
            let res = ports::audit_ports(
                &domain,
                &port_profile,
                custom_ports_str.as_deref(),
                port_timeout,
            )
            .await;
            emit_progress("ports", "completed", "Port discovery complete", true);
            res
        } else {
            emit_progress("ports", "skipped", "Port discovery disabled", true);
            (Default::default(), Vec::new())
        }
    };

    let rce_fut = async {
        rce::audit_rce_risks(&target_client, &parsed_url, &resp_headers, &detected_tech).await
    };

    // Run async recon concurrently, aborting immediately if cancelled
    let (
        subdomains_list,
        (dns_report, dns_findings),
        (endpoint_report, endpoint_findings),
        (port_report, port_findings),
        rce_findings,
    ) = tokio::select! {
        _ = cancel_token.cancelled() => return Err(SCAN_CANCELLED_ERR.to_string()),
        res = async {
            tokio::join!(subdomains_fut, dns_fut, endpoints_fut, ports_fut, rce_fut)
        } => res,
    };

    all_findings.extend(dns_findings);
    all_findings.extend(endpoint_findings);
    all_findings.extend(port_findings);
    all_findings.extend(rce_findings);

    // 6. Calculate Metrics & Security Score
    let metrics = calculate_score_metrics(&all_findings);
    let total_findings = all_findings.len();
    let scan_seq = SCAN_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let scan_id = format!("scan_{}_{}", Utc::now().timestamp_millis(), scan_seq);
    let port_report_opt = port_scan_enabled.then_some(port_report);

    let mut report = ScanReport {
        id: scan_id,
        target_url: target_url_str,
        scanned_at: Utc::now().to_rfc3339(),
        status_code,
        response_time_ms: duration_ms,
        security_score: metrics.security_score,
        security_grade: metrics.security_grade,
        severity_deductions: Some(metrics.severity_deductions),
        total_findings,
        critical_count: metrics.critical_count,
        high_count: metrics.high_count,
        medium_count: metrics.medium_count,
        low_count: metrics.low_count,
        info_count: metrics.info_count,
        suppressed_count: 0,
        findings: all_findings,
        server_info,
        technologies_detected: detected_tech,
        response_headers: response_headers_list,
        subdomains: subdomains_list,
        dns_security: Some(dns_report),
        endpoint_report: Some(endpoint_report),
        port_report: port_report_opt,
    };

    crate::triage::recalculate_report_metrics(&mut report);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue};

    #[test]
    fn test_missing_security_headers() {
        let headers = HeaderMap::new();
        let findings = headers::analyze_headers(&headers, true);
        let ids: Vec<String> = findings.into_iter().map(|f| f.id).collect();
        assert!(ids.contains(&"missing-csp".to_string()));
        assert!(ids.contains(&"missing-hsts".to_string()));
        assert!(ids.contains(&"missing-clickjacking-protection".to_string()));
    }

    #[test]
    fn test_insecure_cookies() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "set-cookie",
            HeaderValue::from_static("session_id=12345; Path=/; SameSite=Lax"),
        );
        let findings = cookies::analyze_cookies(&headers, true);
        let ids: Vec<String> = findings.into_iter().map(|f| f.id).collect();
        assert!(ids.contains(&"cookie-missing-httponly-session_id".to_string()));
        assert!(ids.contains(&"cookie-missing-secure-session_id".to_string()));
    }

    #[test]
    fn test_vulnerable_jquery_dependency() {
        let html = r#"<html><head><script src="https://code.jquery.com/jquery-1.12.4.min.js"></script></head><body></body></html>"#;
        let doc = scraper::Html::parse_document(html);
        let mut detected_tech = Vec::new();
        let findings = dependencies::analyze_dependencies(&doc, &mut detected_tech);
        assert!(!findings.is_empty());
        assert!(findings.iter().any(|f| f.title.contains("jQuery v1.12.4")));
        assert!(detected_tech.contains(&"jQuery v1.12.4".to_string()));
    }

    #[test]
    fn test_leaks_and_insecure_forms() {
        let html = r#"<html><body><form method="get" action="/login"><input type="password" name="pwd"/></form><!-- TODO: fix admin db_pass in prod --></body></html>"#;
        let doc = scraper::Html::parse_document(html);
        let findings = leaks::analyze_leaks(&doc, html, true);
        let ids: Vec<String> = findings.into_iter().map(|f| f.id).collect();
        assert!(ids.contains(&"password-form-method-get".to_string()));
        assert!(ids.iter().any(|id| id.contains("sensitive-comment")));
    }

    #[test]
    fn test_rce_parameter_heuristics() {
        let url = Url::parse("https://example.com/api?cmd=whoami&file=report.pdf").unwrap();
        let mut findings = Vec::new();
        rce::audit_url_parameters(&url, &mut findings);
        let ids: Vec<String> = findings.into_iter().map(|f| f.id).collect();
        assert!(ids.contains(&"rce-risk-command-param-surface".to_string()));
        assert!(ids.contains(&"rce-risk-template-inclusion-param-surface".to_string()));
    }

    #[test]
    fn test_rce_server_version_cves() {
        let mut headers = HeaderMap::new();
        headers.insert("server", HeaderValue::from_static("Apache/2.4.49 (Unix)"));
        headers.insert("x-powered-by", HeaderValue::from_static("PHP/8.1.0-dev"));
        let mut findings = Vec::new();
        rce::audit_version_cves(&headers, &[], &mut findings);
        let ids: Vec<String> = findings.into_iter().map(|f| f.id).collect();
        assert!(ids.contains(&"rce-cve-2021-41773-apache".to_string()));
        assert!(ids.contains(&"rce-php-8-1-0-dev-backdoor".to_string()));
    }

    #[test]
    fn test_calculate_score_metrics_and_deductions() {
        use crate::models::Category;

        let findings = vec![
            Finding::new(
                "c1",
                "Crit",
                Severity::Critical,
                Category::RceRisk,
                "",
                "",
                "",
                "A03",
            ),
            Finding::new(
                "h1",
                "High 1",
                Severity::High,
                Category::SecurityHeaders,
                "",
                "",
                "",
                "A05",
            ),
            Finding::new(
                "h2",
                "High 2",
                Severity::High,
                Category::CookieSecurity,
                "",
                "",
                "",
                "A05",
            ),
            Finding::new(
                "m1",
                "Med",
                Severity::Medium,
                Category::TlsSsl,
                "",
                "",
                "",
                "A02",
            ),
            Finding::new(
                "l1",
                "Low",
                Severity::Low,
                Category::InformationDisclosure,
                "",
                "",
                "",
                "A05",
            ),
            Finding::new(
                "i1",
                "Info",
                Severity::Info,
                Category::EndpointExposure,
                "",
                "",
                "",
                "A05",
            ),
        ];

        let metrics = calculate_score_metrics(&findings);
        assert_eq!(metrics.critical_count, 1);
        assert_eq!(metrics.high_count, 2);
        assert_eq!(metrics.medium_count, 1);
        assert_eq!(metrics.low_count, 1);
        assert_eq!(metrics.info_count, 1);
        assert_eq!(
            metrics.severity_deductions,
            SeverityDeductions {
                critical: 25,
                high: 30,
                medium: 8,
                low: 3,
                info: 1,
            }
        );
        // 100 - (25 + 30 + 8 + 3 + 1) = 33 -> Grade F
        assert_eq!(metrics.security_score, 33);
        assert_eq!(metrics.security_grade, "F");
    }

    #[test]
    fn test_calculate_score_metrics_grade_b_plus_range() {
        use crate::models::Category;

        // 1 Medium (8) + 1 Low (3) + 1 Info (1) = 12 deductions => score 88 => B+
        let findings = vec![
            Finding::new(
                "m1",
                "Med",
                Severity::Medium,
                Category::SecurityHeaders,
                "",
                "",
                "",
                "A05",
            ),
            Finding::new(
                "l1",
                "Low",
                Severity::Low,
                Category::SecurityHeaders,
                "",
                "",
                "",
                "A05",
            ),
            Finding::new(
                "i1",
                "Info",
                Severity::Info,
                Category::SecurityHeaders,
                "",
                "",
                "",
                "A05",
            ),
        ];
        let metrics = calculate_score_metrics(&findings);
        assert_eq!(metrics.security_score, 88);
        assert_eq!(metrics.security_grade, "B+");
    }

    #[test]
    fn test_repro_commands_and_cvss_metadata() {
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            "access-control-allow-origin",
            HeaderValue::from_static("null"),
        );
        let mut header_findings = headers::analyze_headers(&hdrs, true);
        headers::attach_repro_commands(&mut header_findings, "https://example.com/");
        let cors = header_findings
            .iter()
            .find(|f| f.id == "cors-null-origin-allowed")
            .expect("missing cors finding");
        assert_eq!(
            cors.repro_command.as_deref(),
            Some(r#"curl -I -s -k -H "Origin: null" "https://example.com/""#)
        );
        assert_eq!(cors.cvss_score, None);

        let html = r#"<html><head><script src="https://code.jquery.com/jquery-1.12.4.min.js"></script></head></html>"#;
        let doc = scraper::Html::parse_document(html);
        let mut tech = Vec::new();
        let mut dep_findings = dependencies::analyze_dependencies(&doc, &mut tech);
        dependencies::attach_repro_commands(&mut dep_findings, "https://example.com/");
        assert!(dep_findings[0].cvss_score.is_some());
        assert_eq!(
            dep_findings[0].repro_command.as_deref(),
            Some(r#"curl -s -k -L "https://example.com/""#)
        );
    }

    #[test]
    fn test_tls_error_message_detection() {
        assert!(is_tls_error_message(
            "certificate verify failed: self-signed certificate"
        ));
        assert!(is_tls_error_message(
            "invalid peer certificate: UnknownIssuer"
        ));
        assert!(is_tls_error_message(
            "The certificate was not valid for name example.com"
        ));
        assert!(!is_tls_error_message("connection refused"));
        assert!(!is_tls_error_message("operation timed out"));
    }

    #[test]
    fn test_http_client_builders_succeed() {
        assert!(!crate::ssrf::SafeRequestConfig::default().danger_accept_invalid_certs);

        let recon = build_recon_client(Duration::from_secs(10), "VulnRadar/1.0");
        assert!(recon.is_ok());

        let scoped = ScopedHttpClient::new(
            recon.unwrap(),
            Url::parse("https://example.com").unwrap(),
            HeaderMap::new(),
        );
        assert!(!scoped.danger_accept_invalid_certs);
    }

    #[test]
    fn test_is_same_origin_enforces_scheme_host_port() {
        let target = Url::parse("https://example.com/login").unwrap();
        assert!(is_same_origin(
            &Url::parse("https://example.com/dashboard").unwrap(),
            &target
        ));
        assert!(is_same_origin(
            &Url::parse("https://example.com:443/api").unwrap(),
            &target
        ));
        // Scheme downgrade https -> http must be treated as cross-origin
        assert!(!is_same_origin(
            &Url::parse("http://example.com/dashboard").unwrap(),
            &target
        ));
        // Different host must be cross-origin
        assert!(!is_same_origin(
            &Url::parse("https://api.example.com/dashboard").unwrap(),
            &target
        ));
        // Different port must be cross-origin
        assert!(!is_same_origin(
            &Url::parse("https://example.com:8443/dashboard").unwrap(),
            &target
        ));
    }

    async fn read_http_request(socket: &mut tokio::net::TcpStream) -> String {
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 4096];
        let mut raw = Vec::new();
        while let Ok(n) = socket.read(&mut buf).await {
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8_lossy(&raw).to_string()
    }

    #[tokio::test]
    async fn test_scoped_client_preserves_headers_on_same_origin_and_redirect() {
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured_clone = captured.clone();

        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut socket, _)) = listener.accept().await {
                    let req = read_http_request(&mut socket).await;
                    let is_login = req.starts_with("GET /login ");
                    captured_clone.lock().unwrap().push(req);

                    let response = if is_login {
                        "HTTP/1.1 302 Found\r\nLocation: /dashboard\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
                    };
                    let _ = socket.write_all(response.as_bytes()).await;
                }
            }
        });

        let target_url = Url::parse(&format!("http://{}/login", addr)).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_static("Bearer secret-token"),
        );
        headers.insert(
            HeaderName::from_static("x-api-key"),
            HeaderValue::from_static("api-key-123"),
        );

        let raw_client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let scoped = ScopedHttpClient::new(raw_client, target_url.clone(), headers);

        let resp = scoped
            .get(&target_url, Some(Duration::from_secs(5)))
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(resp.url().path(), "/dashboard");

        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        for req in reqs.iter() {
            let lower = req.to_lowercase();
            assert!(lower.contains("authorization: bearer secret-token"));
            assert!(lower.contains("x-api-key: api-key-123"));
        }
    }

    #[tokio::test]
    async fn test_scoped_client_drops_custom_headers_on_cross_origin_redirect() {
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        // Server B: different port => different origin
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();
        let captured_b = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured_b_clone = captured_b.clone();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener_b.accept().await {
                let req = read_http_request(&mut socket).await;
                captured_b_clone.lock().unwrap().push(req);
                let response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nthirdpart";
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });

        // Server A: target origin, redirects to Server B
        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        let captured_a = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured_a_clone = captured_a.clone();
        let redirect_target = format!("http://{}/capture", addr_b);

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener_a.accept().await {
                let req = read_http_request(&mut socket).await;
                captured_a_clone.lock().unwrap().push(req);
                let response = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    redirect_target
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });

        let target_url = Url::parse(&format!("http://{}/start", addr_a)).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_static("Bearer secret-token"),
        );
        headers.insert(
            HeaderName::from_static("x-api-key"),
            HeaderValue::from_static("api-key-123"),
        );

        let raw_client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let scoped = ScopedHttpClient::new(raw_client, target_url.clone(), headers);

        let resp = scoped
            .get(&target_url, Some(Duration::from_secs(5)))
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(resp.url().as_str(), format!("http://{}/capture", addr_b));

        // Origin A received custom headers
        let reqs_a = captured_a.lock().unwrap();
        assert_eq!(reqs_a.len(), 1);
        let lower_a = reqs_a[0].to_lowercase();
        assert!(lower_a.contains("authorization: bearer secret-token"));
        assert!(lower_a.contains("x-api-key: api-key-123"));

        // Cross-origin Server B must NOT receive any custom headers
        let reqs_b = captured_b.lock().unwrap();
        assert_eq!(reqs_b.len(), 1);
        let lower_b = reqs_b[0].to_lowercase();
        assert!(!lower_b.contains("authorization:"));
        assert!(!lower_b.contains("x-api-key:"));
        assert!(!lower_b.contains("secret-token"));
        assert!(!lower_b.contains("api-key-123"));
    }

    #[tokio::test]
    async fn test_run_scan_scopes_custom_headers_to_target_origin() {
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        // Cross-origin server B that receives a redirect from /robots.txt
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();
        let captured_b = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured_b_clone = captured_b.clone();

        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener_b.accept().await {
                let req = read_http_request(&mut socket).await;
                captured_b_clone.lock().unwrap().push(req);
                let body = "User-agent: *\nDisallow: /private\n";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });

        // Target server A
        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        let captured_root = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured_root_clone = captured_root.clone();
        let redirect_b = format!("http://{}/robots.txt", addr_b);

        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener_a.accept().await {
                let req = read_http_request(&mut socket).await;
                let first_line = req.lines().next().unwrap_or("");
                let response = if first_line.starts_with("GET / ") {
                    captured_root_clone.lock().unwrap().push(req);
                    let body = "<html><head><title>Target</title></head><body>ok</body></html>";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if first_line.starts_with("GET /robots.txt ") {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        redirect_b
                    )
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                };
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });

        let custom_headers = vec![
            (
                "Authorization".to_string(),
                "Bearer scan-secret-jwt".to_string(),
            ),
            ("X-API-Key".to_string(), "scan-api-key-999".to_string()),
        ];

        let opts = ScanOptions {
            custom_headers: Some(custom_headers),
            enable_port_scan: Some(false),
            include_subdomains: Some(false),
            timeout_seconds: Some(5),
            ..Default::default()
        };

        let target = format!("http://{}/", addr_a);
        let report = run_scan(&target, Some(opts)).await.unwrap();
        assert_eq!(report.status_code, 200);

        // Same-origin target received custom headers
        let root_reqs = captured_root.lock().unwrap();
        assert_eq!(root_reqs.len(), 1);
        let lower_root = root_reqs[0].to_lowercase();
        assert!(lower_root.contains("authorization: bearer scan-secret-jwt"));
        assert!(lower_root.contains("x-api-key: scan-api-key-999"));

        // Cross-origin redirect target from /robots.txt received NO custom headers
        let b_reqs = captured_b.lock().unwrap();
        assert!(!b_reqs.is_empty());
        for req in b_reqs.iter() {
            let lower = req.to_lowercase();
            assert!(!lower.contains("authorization:"));
            assert!(!lower.contains("x-api-key:"));
            assert!(!lower.contains("scan-secret-jwt"));
            assert!(!lower.contains("scan-api-key-999"));
        }
    }

    #[tokio::test]
    async fn test_run_scan_pre_cancelled_returns_cancelled_error() {
        let token = CancellationToken::new();
        token.cancel();

        let res = run_scan_with_progress("http://127.0.0.1:9", None, token, None).await;
        assert!(res.is_err());
        assert_eq!(res.unwrap_err(), SCAN_CANCELLED_ERR);
    }

    #[tokio::test]
    async fn test_run_scan_cancels_in_flight_http_request() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Accept connection and stall indefinitely without responding
        let server_task = tokio::spawn(async move {
            if let Ok((_socket, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });

        let token = CancellationToken::new();
        let token_clone = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            token_clone.cancel();
        });

        let start = Instant::now();
        let res = run_scan_with_progress(
            &format!("http://{}", addr),
            Some(ScanOptions {
                timeout_seconds: Some(15),
                enable_port_scan: Some(false),
                include_subdomains: Some(false),
                ..Default::default()
            }),
            token,
            None,
        )
        .await;

        server_task.abort();
        assert!(res.is_err());
        assert_eq!(res.unwrap_err(), SCAN_CANCELLED_ERR);
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test]
    async fn test_run_scan_emits_module_progress_events() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            for _ in 0..32 {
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

        let events = Arc::new(std::sync::Mutex::new(Vec::<ScanProgressEvent>::new()));
        let events_clone = events.clone();
        let cb: ProgressCallback = Arc::new(move |ev| {
            events_clone.lock().unwrap().push(ev);
        });

        let res = run_scan_with_progress(
            &format!("http://{}", addr),
            Some(ScanOptions {
                timeout_seconds: Some(5),
                enable_port_scan: Some(false),
                include_subdomains: Some(false),
                ..Default::default()
            }),
            CancellationToken::new(),
            Some(cb),
        )
        .await;

        server_task.abort();
        assert!(res.is_ok(), "Expected scan to succeed: {:?}", res.err());

        let recorded = events.lock().unwrap();
        assert!(recorded
            .iter()
            .any(|e| e.module == "headers" && e.status == "running"));
        assert!(recorded
            .iter()
            .any(|e| e.module == "headers" && e.status == "completed"));
        assert!(recorded
            .iter()
            .any(|e| e.module == "heuristics" && e.status == "completed"));
        assert!(recorded
            .iter()
            .any(|e| e.module == "ports" && e.status == "skipped"));
        assert!(recorded
            .iter()
            .any(|e| e.module == "dns" && e.status == "skipped"));
    }

    #[tokio::test]
    async fn test_scan_probes_selected_wordlist_ids() {
        use crate::models::WordlistConfig;
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requested_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let paths_clone = requested_paths.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let paths = paths_clone.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    if let Ok(n) = stream.read(&mut buf).await {
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let req_path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/")
                            .to_string();
                        paths.lock().unwrap().push(req_path.clone());

                        let (status, body) = if req_path == "/" {
                            (
                                "200 OK",
                                "<html><head><title>Home</title></head><body>ok</body></html>",
                            )
                        } else if req_path == "/graphql" {
                            ("200 OK", "{\"data\":{\"__schema\":{}}}")
                        } else {
                            ("404 Not Found", "not found")
                        };

                        let resp = format!(
                            "HTTP/1.1 {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            status,
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let opts = ScanOptions {
            timeout_seconds: Some(3),
            include_subdomains: Some(false),
            enable_port_scan: Some(false),
            wordlist_config: Some(WordlistConfig {
                selected_ids: vec!["api_documentation".to_string()],
                custom_paths: vec!["/custom-healthz".to_string()],
                active_preset: "custom".to_string(),
            }),
            ..Default::default()
        };

        let target = format!("http://127.0.0.1:{}", port);
        let report = run_scan(&target, Some(opts)).await.unwrap();
        server.abort();

        let probed = requested_paths.lock().unwrap().clone();
        assert!(
            probed.iter().any(|p| p == "/graphql"),
            "Expected /graphql from api_documentation wordlist to be probed, got: {:?}",
            probed
        );
        assert!(
            probed.iter().any(|p| p == "/custom-healthz"),
            "Expected /custom-healthz from custom_paths to be probed, got: {:?}",
            probed
        );
        assert!(
            report.findings.iter().any(|f| f.title.contains("/graphql")),
            "Expected finding for exposed /graphql path"
        );
    }

    #[tokio::test]
    async fn test_run_scan_rejects_imds_urls() {
        let blocked_targets = [
            "http://169.254.169.254/latest/meta-data",
            "169.254.169.254",
            "http://[::ffff:169.254.169.254]/",
            "http://metadata.google.internal./",
            "metadata.google.internal.",
            "http://100.100.100.200/",
            "http://[fe80::1]/",
            "http://[fd00:ec2::254]/",
        ];

        for target in blocked_targets {
            let result = run_scan(target, None).await;
            assert!(
                result.is_err(),
                "Expected run_scan to reject IMDS target '{}'",
                target
            );
        }
    }

    #[tokio::test]
    async fn test_run_scan_blocks_redirect_to_imds() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://[::ffff:169.254.169.254]/latest/meta-data\r\nContent-Length: 0\r\n\r\n";
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let opts = ScanOptions {
            include_subdomains: Some(false),
            enable_port_scan: Some(false),
            timeout_seconds: Some(3),
            ..Default::default()
        };

        let result = run_scan(&format!("http://127.0.0.1:{}/", port), Some(opts)).await;
        assert!(
            result.is_err(),
            "run_scan must reject 302 redirect to IPv4-mapped IPv6 IMDS address"
        );
    }

    #[tokio::test]
    async fn test_run_scan_allows_explicit_loopback_target() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.starts_with("GET / ") {
                    let body = "<html><head><title>Local App</title></head><body>OK</body></html>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                } else {
                    let _ = socket
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                        .await;
                }
            }
        });

        let opts = ScanOptions {
            include_subdomains: Some(false),
            enable_port_scan: Some(false),
            timeout_seconds: Some(3),
            ..Default::default()
        };

        let report = run_scan(&format!("http://127.0.0.1:{}/", port), Some(opts))
            .await
            .expect("Explicit loopback scan should succeed without regression");
        assert_eq!(report.status_code, 200);
    }

    #[tokio::test]
    async fn test_scoped_client_blocks_public_to_private_redirect_hop() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();
        let hits_b = Arc::new(AtomicUsize::new(0));
        let hits_b_clone = hits_b.clone();

        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener_b.accept().await {
                hits_b_clone.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecret")
                    .await;
            }
        });

        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        let redirect_target = format!("http://{}/secret", addr_b);

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener_a.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\n\r\n",
                    redirect_target
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let target_url = Url::parse(&format!("http://{}/start", addr_a)).unwrap();
        let raw_client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let scoped = ScopedHttpClient::new(raw_client, target_url.clone(), HeaderMap::new())
            .with_public_origin(true);

        let resp = scoped
            .get(&target_url, Some(Duration::from_secs(5)))
            .await
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            302,
            "Blocked public->loopback redirect must not be followed"
        );
        assert_eq!(
            hits_b.load(Ordering::SeqCst),
            0,
            "Loopback redirect target must never be contacted"
        );
    }
}
