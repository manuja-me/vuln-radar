pub mod cookies;
pub mod dependencies;
pub mod dns;
pub mod endpoints;
pub mod headers;
pub mod heuristics;
pub mod leaks;
pub mod ports;
pub mod rce;
pub mod subdomains;

use crate::models::{
    grade_for_score, Finding, ScanOptions, ScanReport, Severity, SeverityDeductions,
};
use chrono::Utc;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Client;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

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

pub async fn run_scan(
    target_url: &str,
    options: Option<ScanOptions>,
) -> Result<ScanReport, String> {
    let opts = options.unwrap_or_default();
    let trimmed = target_url.trim();

    if trimmed.is_empty() {
        return Err("Target URL cannot be empty.".to_string());
    }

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

    // 2. Build SSRF-guarded request configuration & support self-signed backend certs
    let timeout_secs = opts.timeout_seconds.unwrap_or(15).clamp(2, 120);
    let timeout = Duration::from_secs(timeout_secs);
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
        danger_accept_invalid_certs: true, // Allows auditing backend microservices and self-signed dev/staging servers
    };

    let mut start_time = Instant::now();
    let response_result = crate::ssrf::send_get_with_redirects(&parsed_url, &request_config).await;

    let validated = match response_result {
        Ok(val) => val,
        Err(crate::ssrf::SsrfFetchError::Policy(policy_err)) => {
            return Err(policy_err);
        }
        Err(crate::ssrf::SsrfFetchError::Transport(err)) => {
            // If the connection failed on https:// and user did not explicitly force https://,
            // retry on http:// (essential for backend servers, local APIs, and microservices),
            // still enforcing full URL sanitization, DNS/IP validation, and redirect guards.
            if !had_explicit_scheme && candidate_url.starts_with("https://") {
                candidate_url = format!("http://{}", trimmed);
                let fallback_url = crate::server::sanitize_url(&candidate_url)
                    .map_err(|e| format!("Target URL rejected on HTTP fallback: {}", e))?;
                parsed_url = fallback_url;
                start_time = Instant::now();

                crate::ssrf::send_get_with_redirects(&parsed_url, &request_config)
                    .await
                    .map_err(|e| match e {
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

    // Target-pinned client with Policy::none() for same-origin endpoint/RCE probes.
    // Sensitive headers are already stripped in `effective_headers` if the initial request redirected cross-origin.
    let target_client = crate::ssrf::build_pinned_client(
        &validated.final_target,
        timeout,
        Some(&user_agent_str),
        Some(validated.effective_headers),
        true,
    )
    .map_err(|e| e.to_string())?;

    // Separate recon client without user custom headers (prevents credential leakage to third-party APIs).
    let recon_client = Client::builder()
        .timeout(timeout)
        .user_agent(user_agent_str)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("Failed to initialize recon HTTP client: {}", e))?;

    let mut response = validated.response;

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
    let content_len = response.content_length().unwrap_or(0);
    if content_len > 10 * 1024 * 1024 {
        return Err("Target response payload exceeds safe 10MB limit.".to_string());
    }

    let mut body_bytes = Vec::new();
    let max_bytes = 10 * 1024 * 1024;
    while let Ok(Some(chunk)) = response.chunk().await {
        if body_bytes.len() + chunk.len() > max_bytes {
            let remaining = max_bytes.saturating_sub(body_bytes.len());
            body_bytes.extend_from_slice(&chunk[..remaining]);
            break;
        }
        body_bytes.extend_from_slice(&chunk);
    }
    let capped_bytes = &body_bytes[..body_bytes.len().min(5 * 1024 * 1024)];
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

    // 5. Extended Recon Modules (Subdomains, DNS & Email Security, Endpoint Hunter, Port Scanner)
    let is_private = is_local_or_private(&domain);

    let subdomains_fut = async {
        if opts.include_subdomains.unwrap_or(true) && !domain.is_empty() && !is_private {
            subdomains::discover_subdomains(&recon_client, &domain).await
        } else {
            Vec::new()
        }
    };

    let dns_fut = async {
        if !domain.is_empty() && !is_private {
            dns::audit_dns_and_email_security(&recon_client, &domain).await
        } else {
            (Default::default(), Vec::new())
        }
    };

    let custom_paths_slice = opts
        .wordlist_config
        .as_ref()
        .map(|wc| wc.custom_paths.as_slice());
    let endpoints_fut =
        async { endpoints::audit_endpoints(&target_client, &parsed_url, custom_paths_slice).await };

    let port_scan_enabled = opts.enable_port_scan.unwrap_or(true);
    let port_profile = opts
        .port_scan_profile
        .clone()
        .unwrap_or_else(|| "top20".to_string());
    let custom_ports_str = opts.custom_ports.clone();
    let port_timeout = opts.port_timeout_ms.or(Some(600));

    let ports_fut = async {
        if port_scan_enabled && !domain.is_empty() {
            ports::audit_ports(
                &domain,
                &port_profile,
                custom_ports_str.as_deref(),
                port_timeout,
            )
            .await
        } else {
            (Default::default(), Vec::new())
        }
    };

    let rce_fut = async {
        rce::audit_rce_risks(&target_client, &parsed_url, &resp_headers, &detected_tech).await
    };

    // Run async recon concurrently
    let (
        subdomains_list,
        (dns_report, dns_findings),
        (endpoint_report, endpoint_findings),
        (port_report, port_findings),
        rce_findings,
    ) = tokio::join!(subdomains_fut, dns_fut, endpoints_fut, ports_fut, rce_fut);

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

    Ok(ScanReport {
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
        findings: all_findings,
        server_info,
        technologies_detected: detected_tech,
        response_headers: response_headers_list,
        subdomains: subdomains_list,
        dns_security: Some(dns_report),
        endpoint_report: Some(endpoint_report),
        port_report: port_report_opt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue};
    use url::Url;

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
}
