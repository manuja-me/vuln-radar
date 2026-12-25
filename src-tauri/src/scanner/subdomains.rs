use crate::scanner::http::{read_bounded_json, read_bounded_text};
use reqwest::Client;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::sync::OnceLock;
use std::time::Duration;

const MAX_HACKERTARGET_BYTES: usize = 512 * 1024;
const MAX_CRTSH_BYTES: usize = 2 * 1024 * 1024;

#[derive(Deserialize)]
struct CrtShEntry {
    name_value: Option<String>,
}

static RECON_CLIENT: OnceLock<Client> = OnceLock::new();

fn recon_client() -> &'static Client {
    RECON_CLIENT.get_or_init(|| {
        Client::builder()
            .timeout(Duration::from_secs(6))
            .build()
            .unwrap_or_default()
    })
}

async fn query_hackertarget(
    client: &Client,
    url: &str,
    clean_domain: &str,
    dot_domain: &str,
) -> Vec<String> {
    if let Ok(resp) = client.get(url).timeout(Duration::from_secs(5)).send().await {
        if resp.status().is_success() {
            if let Ok(text) = read_bounded_text(resp, MAX_HACKERTARGET_BYTES).await {
                let mut found = Vec::new();
                for line in text.lines() {
                    if let Some((sub, _)) = line.split_once(',') {
                        let sub_clean = sub.trim().to_lowercase();
                        let is_sub = sub_clean == clean_domain || sub_clean.ends_with(dot_domain);
                        if is_sub && !sub_clean.is_empty() {
                            found.push(sub_clean);
                        }
                    }
                }
                return found;
            }
        }
    }
    Vec::new()
}

async fn query_crt_sh(
    client: &Client,
    url: &str,
    clean_domain: &str,
    dot_domain: &str,
) -> Vec<String> {
    if let Ok(resp) = client.get(url).timeout(Duration::from_secs(4)).send().await {
        if resp.status().is_success() {
            if let Ok(entries) = read_bounded_json::<Vec<CrtShEntry>>(resp, MAX_CRTSH_BYTES).await {
                let mut found = Vec::new();
                for entry in entries {
                    if let Some(names) = entry.name_value {
                        for line in names.lines() {
                            let name = line.trim().trim_start_matches("*.").to_lowercase();
                            let is_sub = name == clean_domain || name.ends_with(dot_domain);
                            if is_sub && !name.is_empty() {
                                found.push(name);
                            }
                        }
                    }
                }
                return found;
            }
        }
    }
    Vec::new()
}

pub async fn discover_subdomains(domain: &str) -> Vec<String> {
    let clean_domain = domain.trim_start_matches("www.").to_lowercase();
    if clean_domain.is_empty()
        || clean_domain == "localhost"
        || clean_domain.parse::<std::net::IpAddr>().is_ok()
    {
        return Vec::new();
    }

    let mut subdomains: BTreeSet<String> = BTreeSet::new();
    let dot_domain = format!(".{}", clean_domain);
    let client = recon_client();

    // 1. Query HackerTarget Hostsearch API (Fast & highly reliable)
    let ht_fut = async {
        let url = format!(
            "https://api.hackertarget.com/hostsearch/?q={}",
            clean_domain
        );
        query_hackertarget(client, &url, &clean_domain, &dot_domain).await
    };

    // 2. Query crt.sh Certificate Transparency with short timeout
    let crt_fut = async {
        let url = format!("https://crt.sh/?q=%.{}&output=json", clean_domain);
        query_crt_sh(client, &url, &clean_domain, &dot_domain).await
    };

    // 3. Fast Bounded Concurrent DNS Active Wordlist Probing
    let dns_probe_fut = async {
        const WORDLIST: &[&str] = &[
            "www",
            "api",
            "app",
            "dev",
            "staging",
            "mail",
            "admin",
            "portal",
            "auth",
            "blog",
            "cdn",
            "status",
            "test",
            "beta",
            "vpn",
            "shop",
            "docs",
            "git",
            "dashboard",
            "m",
            "login",
            "secure",
            "static",
            "support",
            "cloud",
            "ws",
            "backend",
            "demo",
            "stage",
            "preview",
            "v1",
            "v2",
            "grafana",
            "assets",
            "media",
            "internal",
            "hub",
            "campusnest",
        ];

        let mut set = tokio::task::JoinSet::new();
        let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(12));

        for &sub_prefix in WORDLIST {
            let candidate = format!("{}.{}", sub_prefix, clean_domain);
            let sem = semaphore.clone();
            set.spawn(async move {
                let _permit = sem.acquire().await.ok()?;
                let host_port = format!("{}:80", candidate);
                let is_alive = match tokio::net::lookup_host(&host_port).await {
                    Ok(mut addrs) => addrs.next().is_some(),
                    Err(_) => false,
                };
                if is_alive {
                    Some(candidate)
                } else {
                    None
                }
            });
        }

        let mut found = Vec::new();
        while let Some(res) = set.join_next().await {
            if let Ok(Some(sub)) = res {
                found.push(sub);
            }
        }
        found
    };

    // Run all three discovery strategies concurrently
    let (ht_res, crt_res, dns_res) = tokio::join!(ht_fut, crt_fut, dns_probe_fut);

    for s in ht_res {
        subdomains.insert(s);
    }
    for s in crt_res {
        subdomains.insert(s);
    }
    for s in dns_res {
        subdomains.insert(s);
    }

    subdomains.into_iter().take(60).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_recon_server(
        content_type: &'static str,
        body: &'static str,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = captured.clone();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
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
                let req_text = String::from_utf8_lossy(&raw).to_string();
                captured_clone.lock().unwrap().push(req_text);

                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    content_type,
                    body.len(),
                    body
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });

        (format!("http://{}", addr), captured)
    }

    #[test]
    fn test_clean_domain_parsing() {
        let name = "*.sub.example.com";
        let clean = name.trim().trim_start_matches("*.").to_lowercase();
        assert_eq!(clean, "sub.example.com");
    }

    #[test]
    fn test_subdomain_suffix_matching() {
        let domain = "example.com";
        let dot_domain = format!(".{}", domain);
        let check = |s: &str| s == domain || s.ends_with(&dot_domain);

        assert!(check("sub.example.com"));
        assert!(check("api.v2.example.com"));
        assert!(check("example.com"));
        assert!(!check("fakeexample.com"));
        assert!(!check("attacker-example.com"));
    }

    #[tokio::test]
    async fn test_recon_client_hackertarget_omits_custom_headers() {
        let (base_url, captured) = spawn_mock_recon_server(
            "text/plain",
            "api.example.com,93.184.216.34\nother.evil.com,1.2.3.4\n",
        )
        .await;

        let url = format!("{}/hostsearch/?q=example.com", base_url);
        let found = query_hackertarget(recon_client(), &url, "example.com", ".example.com").await;

        assert_eq!(found, vec!["api.example.com".to_string()]);
        let requests = captured.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let req_lower = requests[0].to_lowercase();
        assert!(!req_lower.contains("authorization:"));
        assert!(!req_lower.contains("x-api-key:"));
    }

    #[tokio::test]
    async fn test_recon_client_crt_sh_omits_custom_headers() {
        let (base_url, captured) = spawn_mock_recon_server(
            "application/json",
            r#"[{"name_value":"*.dev.example.com\nadmin.example.com"},{"name_value":"notexample.com"}]"#,
        )
        .await;

        let url = format!("{}/?q=%.example.com&output=json", base_url);
        let found = query_crt_sh(recon_client(), &url, "example.com", ".example.com").await;

        assert_eq!(
            found,
            vec![
                "dev.example.com".to_string(),
                "admin.example.com".to_string()
            ]
        );
        let requests = captured.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let req_lower = requests[0].to_lowercase();
        assert!(!req_lower.contains("authorization:"));
        assert!(!req_lower.contains("x-api-key:"));
    }
}
