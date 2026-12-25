use reqwest::header::{HeaderMap, AUTHORIZATION, COOKIE, LOCATION, PROXY_AUTHORIZATION};
use reqwest::{Client, Response, StatusCode};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use url::{Host, Url};

/// Cloud metadata hostnames that must always be blocked regardless of DNS or scheme.
const BLOCKED_METADATA_HOSTS: &[&str] = &["metadata.google.internal", "metadata.goog"];

/// Alibaba Cloud IMDS IPv4 address.
const ALIBABA_IMDS_IP: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);

/// AWS IPv6 IMDS address (`fd00:ec2::254`).
const AWS_IMDS_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// Normalizes a host string by trimming whitespace, lowercasing, removing IPv6 brackets,
/// and stripping trailing FQDN dots.
pub fn normalize_host(host: &str) -> String {
    let trimmed = host.trim().to_ascii_lowercase();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&trimmed);
    unbracketed.trim_end_matches('.').to_string()
}

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into their canonical IPv4 form.
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Returns true if the IP address is a cloud metadata endpoint or link-local address
/// that must always be prohibited (even for explicitly user-requested scans).
pub fn is_blocked_metadata_or_link_local_ip(ip: IpAddr) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => v4.is_link_local() || v4 == ALIBABA_IMDS_IP,
        IpAddr::V6(v6) => {
            let first_segment = v6.segments()[0];
            let is_link_local = (first_segment & 0xffc0) == 0xfe80;
            is_link_local || v6 == AWS_IMDS_V6
        }
    }
}

/// Returns true if the IP address is non-public (loopback, RFC1918 private, link-local,
/// unspecified, CGNAT, multicast, broadcast, ULA, or reserved).
pub fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    if is_blocked_metadata_or_link_local_ip(ip) {
        return true;
    }

    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64; // 100.64.0.0/10
            let is_ietf_protocol = octets[0] == 192 && octets[1] == 0 && octets[2] == 0; // 192.0.0.0/24
            let is_benchmark = octets[0] == 198 && (octets[1] & 0xfe) == 18; // 198.18.0.0/15
            let is_reserved = octets[0] >= 240; // 240.0.0.0/4

            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_cgnat
                || is_ietf_protocol
                || is_benchmark
                || is_reserved
        }
        IpAddr::V6(v6) => {
            let first_segment = v6.segments()[0];
            let is_unique_local = (first_segment & 0xfe00) == 0xfc00; // fc00::/7
            let is_link_local = (first_segment & 0xffc0) == 0xfe80; // fe80::/10
            let is_site_local = (first_segment & 0xffc0) == 0xfec0; // fec0::/10 (deprecated)

            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_unique_local
                || is_link_local
                || is_site_local
        }
    }
}

/// Returns true if a normalized domain name matches a known cloud metadata hostname.
pub fn is_blocked_metadata_host(host: &str) -> bool {
    let normalized = normalize_host(host);
    BLOCKED_METADATA_HOSTS.contains(&normalized.as_str())
}

/// Validates a parsed URL's host statically (without DNS resolution):
/// - Rejects empty/invalid hosts and hosts exceeding 253 characters
/// - Rejects known cloud metadata hostnames (including trailing FQDN dots)
/// - Parses canonical IP literals (unwrapping IPv4-mapped IPv6) and rejects link-local/IMDS ranges
pub fn validate_url_host_static(parsed: &Url) -> Result<(), &'static str> {
    let host_str = match parsed.host_str() {
        Some(h) if !h.trim().is_empty() => h.trim(),
        _ => return Err("URL must include a valid host domain or IP address"),
    };

    if host_str.len() > 253 {
        return Err("Host name exceeds maximum length of 253 characters");
    }

    match parsed.host() {
        Some(Host::Ipv4(v4)) => {
            if is_blocked_metadata_or_link_local_ip(IpAddr::V4(v4)) {
                return Err("Access to cloud metadata services is strictly prohibited");
            }
        }
        Some(Host::Ipv6(v6)) => {
            if is_blocked_metadata_or_link_local_ip(IpAddr::V6(v6)) {
                return Err("Access to cloud metadata services is strictly prohibited");
            }
        }
        Some(Host::Domain(domain)) => {
            let normalized = normalize_host(domain);
            if normalized.is_empty() {
                return Err("URL must include a valid host domain or IP address");
            }
            if is_blocked_metadata_host(&normalized) {
                return Err("Access to cloud metadata services is strictly prohibited");
            }
            if let Ok(ip) = normalized.parse::<IpAddr>() {
                if is_blocked_metadata_or_link_local_ip(ip) {
                    return Err("Access to cloud metadata services is strictly prohibited");
                }
            }
        }
        None => return Err("URL must include a valid host domain or IP address"),
    }

    Ok(())
}

/// Error returned by SSRF-guarded HTTP fetches, distinguishing security policy blocks
/// from network/transport failures.
#[derive(Debug, Clone)]
pub enum SsrfFetchError {
    Policy(String),
    Transport(String),
}

impl std::fmt::Display for SsrfFetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SsrfFetchError::Policy(msg) | SsrfFetchError::Transport(msg) => write!(f, "{}", msg),
        }
    }
}

impl std::error::Error for SsrfFetchError {}

/// A validated target with pinned socket addresses to prevent DNS rebinding.
#[derive(Debug, Clone)]
pub struct ValidatedTarget {
    pub url: Url,
    pub host_for_pinning: Option<String>,
    pub addrs: Vec<SocketAddr>,
    pub is_public: bool,
}

/// Resolves the target URL's host (via `tokio::net::lookup_host` for domain names)
/// and validates every resolved IP against the SSRF policy.
///
/// - Always rejects cloud metadata and link-local IPs.
/// - When `forbid_private_and_loopback` is true, also rejects loopback, RFC1918 private,
///   and other non-public IPs (used to block public-to-private/loopback redirects).
pub async fn resolve_and_validate_target(
    url: &Url,
    forbid_private_and_loopback: bool,
) -> Result<ValidatedTarget, SsrfFetchError> {
    validate_url_host_static(url).map_err(|e| SsrfFetchError::Policy(e.to_string()))?;

    let port = url.port_or_known_default().unwrap_or(80);

    let (host_for_pinning, addrs) = match url.host() {
        Some(Host::Ipv4(v4)) => {
            let ip = IpAddr::V4(v4);
            validate_resolved_ip(ip, forbid_private_and_loopback)?;
            (None, vec![SocketAddr::new(ip, port)])
        }
        Some(Host::Ipv6(v6)) => {
            let ip = IpAddr::V6(v6);
            validate_resolved_ip(ip, forbid_private_and_loopback)?;
            (None, vec![SocketAddr::new(ip, port)])
        }
        Some(Host::Domain(domain)) => {
            let normalized = normalize_host(domain);
            if let Ok(ip) = normalized.parse::<IpAddr>() {
                validate_resolved_ip(ip, forbid_private_and_loopback)?;
                (Some(domain.to_string()), vec![SocketAddr::new(ip, port)])
            } else {
                let resolved: Vec<SocketAddr> = tokio::net::lookup_host((domain, port))
                    .await
                    .map_err(|e| {
                        SsrfFetchError::Transport(format!(
                            "Failed to resolve host '{}': {}",
                            domain, e
                        ))
                    })?
                    .collect();

                if resolved.is_empty() {
                    return Err(SsrfFetchError::Transport(format!(
                        "Host '{}' did not resolve to any IP addresses",
                        domain
                    )));
                }

                for addr in &resolved {
                    validate_resolved_ip(addr.ip(), forbid_private_and_loopback)?;
                }

                (Some(domain.to_string()), resolved)
            }
        }
        None => {
            return Err(SsrfFetchError::Policy(
                "URL must include a valid host domain or IP address".to_string(),
            ));
        }
    };

    let is_public = addrs.iter().all(|a| !is_private_or_loopback_ip(a.ip()));

    Ok(ValidatedTarget {
        url: url.clone(),
        host_for_pinning,
        addrs,
        is_public,
    })
}

fn validate_resolved_ip(
    ip: IpAddr,
    forbid_private_and_loopback: bool,
) -> Result<(), SsrfFetchError> {
    if is_blocked_metadata_or_link_local_ip(ip) {
        return Err(SsrfFetchError::Policy(format!(
            "Blocked SSRF attempt: resolved address {} is in a prohibited cloud metadata or link-local range",
            canonicalize_ip(ip)
        )));
    }
    if forbid_private_and_loopback && is_private_or_loopback_ip(ip) {
        return Err(SsrfFetchError::Policy(format!(
            "Blocked cross-boundary redirect to private or loopback address {}",
            canonicalize_ip(ip)
        )));
    }
    Ok(())
}

/// Strips sensitive authentication/session headers when following a cross-origin redirect.
pub fn strip_sensitive_headers(headers: &mut HeaderMap) {
    headers.remove(AUTHORIZATION);
    headers.remove(COOKIE);
    headers.remove(PROXY_AUTHORIZATION);
}

/// Configuration for SSRF-guarded HTTP GET requests with bounded manual redirects.
#[derive(Debug, Clone)]
pub struct SafeRequestConfig {
    pub timeout: Duration,
    pub user_agent: Option<String>,
    pub custom_headers: HeaderMap,
    pub max_redirects: usize,
    pub danger_accept_invalid_certs: bool,
}

impl Default for SafeRequestConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(15),
            user_agent: None,
            custom_headers: HeaderMap::new(),
            max_redirects: 5,
            danger_accept_invalid_certs: false,
        }
    }
}

/// Result of a validated HTTP GET request after following any allowed redirects.
pub struct ValidatedResponse {
    pub response: Response,
    pub final_target: ValidatedTarget,
    pub origin_changed: bool,
    pub effective_headers: HeaderMap,
}

/// Builds a `reqwest::Client` configured with `Policy::none()`, optional default headers,
/// and DNS pinning to the validated socket addresses to prevent DNS rebinding.
pub fn build_pinned_client(
    target: &ValidatedTarget,
    timeout: Duration,
    user_agent: Option<&str>,
    default_headers: Option<HeaderMap>,
    danger_accept_invalid_certs: bool,
) -> Result<Client, SsrfFetchError> {
    let mut builder = Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none());

    if danger_accept_invalid_certs {
        builder = builder.danger_accept_invalid_certs(true);
    }

    if let Some(ua) = user_agent {
        builder = builder.user_agent(ua);
    }

    if let Some(headers) = default_headers {
        if !headers.is_empty() {
            builder = builder.default_headers(headers);
        }
    }

    if let Some(host) = &target.host_for_pinning {
        builder = builder.resolve_to_addrs(host, &target.addrs);
    }

    builder
        .build()
        .map_err(|e| SsrfFetchError::Transport(format!("Failed to initialize HTTP client: {}", e)))
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

/// Sends an HTTP GET request with `Policy::none()` and a bounded manual redirect loop
/// that validates every hop's URL, resolves and pins DNS, rejects IMDS/link-local and
/// public-to-private/loopback redirects, and strips sensitive headers on cross-origin hops.
pub async fn send_get_with_redirects(
    initial_url: &Url,
    config: &SafeRequestConfig,
) -> Result<ValidatedResponse, SsrfFetchError> {
    let initial_target = resolve_and_validate_target(initial_url, false).await?;
    let initial_client = build_pinned_client(
        &initial_target,
        config.timeout,
        config.user_agent.as_deref(),
        None,
        config.danger_accept_invalid_certs,
    )?;

    send_get_with_prevalidated_initial(initial_target, &initial_client, config).await
}

/// Same as `send_get_with_redirects`, but reuses a pre-validated initial target and pinned
/// `Policy::none()` client for hop 0 (ideal for high-concurrency path probing against one host).
pub async fn send_get_with_prevalidated_initial(
    initial_target: ValidatedTarget,
    initial_client: &Client,
    config: &SafeRequestConfig,
) -> Result<ValidatedResponse, SsrfFetchError> {
    let initial_is_public = initial_target.is_public;
    let initial_origin = initial_target.url.origin();
    let mut current_target = initial_target;
    let mut active_headers = config.custom_headers.clone();
    let mut origin_changed = false;

    for hop in 0..=config.max_redirects {
        let req_builder = if hop == 0 {
            initial_client.get(current_target.url.as_str())
        } else {
            let hop_client = build_pinned_client(
                &current_target,
                config.timeout,
                config.user_agent.as_deref(),
                None,
                config.danger_accept_invalid_certs,
            )?;
            hop_client.get(current_target.url.as_str())
        };

        let resp = req_builder
            .headers(active_headers.clone())
            .send()
            .await
            .map_err(|e| SsrfFetchError::Transport(crate::scanner::format_error_chain(&e)))?;

        if !is_redirect_status(resp.status()) {
            return Ok(ValidatedResponse {
                response: resp,
                final_target: current_target,
                origin_changed,
                effective_headers: active_headers,
            });
        }

        let location = match resp.headers().get(LOCATION) {
            Some(val) => match val.to_str() {
                Ok(s) if !s.trim().is_empty() => s.trim(),
                _ => {
                    return Err(SsrfFetchError::Policy(
                        "Redirect response contained an invalid Location header".to_string(),
                    ));
                }
            },
            None => {
                return Ok(ValidatedResponse {
                    response: resp,
                    final_target: current_target,
                    origin_changed,
                    effective_headers: active_headers,
                });
            }
        };

        if hop >= config.max_redirects {
            return Err(SsrfFetchError::Policy(format!(
                "Too many redirects (exceeded maximum of {} hops)",
                config.max_redirects
            )));
        }

        let next_url = current_target
            .url
            .join(location)
            .map_err(|_| SsrfFetchError::Policy("Malformed redirect Location URL".to_string()))?;

        // Re-validate the redirect URL with full sanitization (scheme, credentials, CRLF, host/IP)
        let sanitized_next = crate::server::sanitize_url(next_url.as_str())
            .map_err(|e| SsrfFetchError::Policy(format!("Redirect blocked: {}", e)))?;

        if sanitized_next.origin() != initial_origin {
            origin_changed = true;
            strip_sensitive_headers(&mut active_headers);
        }

        // Re-resolve and validate DNS/IPs for the redirect hop, blocking public -> private/loopback
        current_target = resolve_and_validate_target(&sanitized_next, initial_is_public).await?;
    }

    Err(SsrfFetchError::Policy(format!(
        "Too many redirects (exceeded maximum of {} hops)",
        config.max_redirects
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderName, HeaderValue};
    use std::str::FromStr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    #[test]
    fn test_canonical_ip_and_imds_classification() {
        // IPv4 IMDS and link-local
        assert!(is_blocked_metadata_or_link_local_ip(
            "169.254.169.254".parse().unwrap()
        ));
        assert!(is_blocked_metadata_or_link_local_ip(
            "169.254.0.1".parse().unwrap()
        ));
        assert!(is_blocked_metadata_or_link_local_ip(
            "100.100.100.200".parse().unwrap()
        ));

        // IPv4-mapped IPv6 IMDS
        assert!(is_blocked_metadata_or_link_local_ip(
            "::ffff:169.254.169.254".parse().unwrap()
        ));
        assert!(is_blocked_metadata_or_link_local_ip(
            "::ffff:a9fe:a9fe".parse().unwrap()
        ));
        assert!(is_blocked_metadata_or_link_local_ip(
            "::ffff:100.100.100.200".parse().unwrap()
        ));

        // IPv6 link-local & AWS IMDS
        assert!(is_blocked_metadata_or_link_local_ip(
            "fe80::1".parse().unwrap()
        ));
        assert!(is_blocked_metadata_or_link_local_ip(
            "febf::1".parse().unwrap()
        ));
        assert!(is_blocked_metadata_or_link_local_ip(
            "fd00:ec2::254".parse().unwrap()
        ));

        // Explicit local & RFC1918 are NOT blocked metadata/link-local
        assert!(!is_blocked_metadata_or_link_local_ip(
            "127.0.0.1".parse().unwrap()
        ));
        assert!(!is_blocked_metadata_or_link_local_ip(
            "::1".parse().unwrap()
        ));
        assert!(!is_blocked_metadata_or_link_local_ip(
            "192.168.1.10".parse().unwrap()
        ));
        assert!(!is_blocked_metadata_or_link_local_ip(
            "10.0.0.5".parse().unwrap()
        ));
        assert!(!is_blocked_metadata_or_link_local_ip(
            "172.16.0.1".parse().unwrap()
        ));
        assert!(!is_blocked_metadata_or_link_local_ip(
            "93.184.216.34".parse().unwrap()
        ));
    }

    #[test]
    fn test_private_and_loopback_classification() {
        assert!(is_private_or_loopback_ip("127.0.0.1".parse().unwrap()));
        assert!(is_private_or_loopback_ip(
            "::ffff:127.0.0.1".parse().unwrap()
        ));
        assert!(is_private_or_loopback_ip("::1".parse().unwrap()));
        assert!(is_private_or_loopback_ip("10.0.0.1".parse().unwrap()));
        assert!(is_private_or_loopback_ip("172.16.5.4".parse().unwrap()));
        assert!(is_private_or_loopback_ip("192.168.1.1".parse().unwrap()));
        assert!(is_private_or_loopback_ip("0.0.0.0".parse().unwrap()));
        assert!(is_private_or_loopback_ip("fc00::1".parse().unwrap()));
        assert!(is_private_or_loopback_ip("fd12:3456::1".parse().unwrap()));
        assert!(is_private_or_loopback_ip("100.64.0.1".parse().unwrap()));

        assert!(!is_private_or_loopback_ip("93.184.216.34".parse().unwrap()));
        assert!(!is_private_or_loopback_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_private_or_loopback_ip(
            "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()
        ));
    }

    #[test]
    fn test_strip_sensitive_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer secret"));
        headers.insert(COOKIE, HeaderValue::from_static("session=abc123"));
        headers.insert(
            PROXY_AUTHORIZATION,
            HeaderValue::from_static("Basic dXNlcjpwYXNz"),
        );
        headers.insert(
            HeaderName::from_str("x-custom-trace").unwrap(),
            HeaderValue::from_static("keep-me"),
        );

        strip_sensitive_headers(&mut headers);

        assert!(!headers.contains_key(AUTHORIZATION));
        assert!(!headers.contains_key(COOKIE));
        assert!(!headers.contains_key(PROXY_AUTHORIZATION));
        assert_eq!(
            headers.get("x-custom-trace").and_then(|v| v.to_str().ok()),
            Some("keep-me")
        );
    }

    #[tokio::test]
    async fn test_public_to_loopback_redirect_is_blocked() {
        // Target loopback server that must NEVER be hit
        let private_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let private_port = private_listener.local_addr().unwrap().port();
        let private_hits = Arc::new(AtomicUsize::new(0));
        let private_hits_clone = private_hits.clone();

        tokio::spawn(async move {
            while let Ok((mut socket, _)) = private_listener.accept().await {
                private_hits_clone.fetch_add(1, Ordering::SeqCst);
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nSECRET")
                    .await;
            }
        });

        // Simulated "public" origin server (running on loopback, but we pass initial_is_public = true
        // via ValidatedTarget to exercise the cross-boundary public -> loopback redirect check).
        let redirect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = redirect_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/admin\r\nContent-Length: 0\r\n\r\n",
                    private_port
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let public_url = Url::parse(&format!(
            "http://public.example.test:{}/",
            redirect_addr.port()
        ))
        .unwrap();
        let initial_target = ValidatedTarget {
            url: public_url,
            host_for_pinning: Some("public.example.test".to_string()),
            addrs: vec![redirect_addr],
            is_public: true,
        };

        let config = SafeRequestConfig {
            max_redirects: 3,
            ..Default::default()
        };
        let initial_client = build_pinned_client(
            &initial_target,
            config.timeout,
            None,
            None,
            config.danger_accept_invalid_certs,
        )
        .unwrap();

        let result =
            send_get_with_prevalidated_initial(initial_target, &initial_client, &config).await;

        assert!(
            matches!(result, Err(SsrfFetchError::Policy(_))),
            "Expected SSRF policy error blocking public -> loopback redirect"
        );
        assert_eq!(
            private_hits.load(Ordering::SeqCst),
            0,
            "Private loopback server must not receive any request"
        );
    }

    #[tokio::test]
    async fn test_cross_origin_redirect_strips_sensitive_headers() {
        // Destination server on a different port (= different origin) captures received headers
        let dest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_port = dest_listener.local_addr().unwrap().port();
        let captured_request = Arc::new(Mutex::new(String::new()));
        let captured_clone = captured_request.clone();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = dest_listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                *captured_clone.lock().await = String::from_utf8_lossy(&buf[..n]).to_string();
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                    .await;
            }
        });

        // Origin server redirects to destination server (cross-origin due to port change)
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = origin_listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/dest\r\nContent-Length: 0\r\n\r\n",
                    dest_port
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let mut custom_headers = HeaderMap::new();
        custom_headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer top-secret"));
        custom_headers.insert(COOKIE, HeaderValue::from_static("sid=secret-cookie"));
        custom_headers.insert(
            PROXY_AUTHORIZATION,
            HeaderValue::from_static("Basic c2VjcmV0"),
        );
        custom_headers.insert(
            HeaderName::from_str("x-scan-id").unwrap(),
            HeaderValue::from_static("scan-42"),
        );

        let config = SafeRequestConfig {
            custom_headers,
            max_redirects: 3,
            ..Default::default()
        };

        let start_url = Url::parse(&format!("http://127.0.0.1:{}/start", origin_port)).unwrap();
        let validated = send_get_with_redirects(&start_url, &config)
            .await
            .expect("Local-to-local cross-origin redirect should succeed with headers stripped");

        assert!(validated.origin_changed);
        assert_eq!(validated.response.status(), StatusCode::OK);
        assert!(!validated.effective_headers.contains_key(AUTHORIZATION));
        assert!(!validated.effective_headers.contains_key(COOKIE));
        assert!(!validated
            .effective_headers
            .contains_key(PROXY_AUTHORIZATION));

        let raw_req = captured_request.lock().await.to_ascii_lowercase();
        assert!(
            !raw_req.contains("authorization:"),
            "Authorization header must be stripped on cross-origin redirect: {}",
            raw_req
        );
        assert!(
            !raw_req.contains("cookie:"),
            "Cookie header must be stripped on cross-origin redirect: {}",
            raw_req
        );
        assert!(
            !raw_req.contains("proxy-authorization:"),
            "Proxy-Authorization header must be stripped on cross-origin redirect: {}",
            raw_req
        );
        assert!(
            raw_req.contains("x-scan-id: scan-42"),
            "Non-sensitive custom header should be preserved: {}",
            raw_req
        );
    }
}
