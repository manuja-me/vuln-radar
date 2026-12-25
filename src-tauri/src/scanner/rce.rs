use crate::models::{Category, Finding, Severity};
use crate::scanner::http::read_bounded_text;
use crate::scanner::ScopedHttpClient;
use reqwest::header::HeaderMap;
use std::time::Duration;
use url::Url;

const MAX_RCE_PROBE_BODY_BYTES: usize = 256 * 1024;

/// Audits URL query parameters, server/technology headers, and high-risk exposed endpoints for RCE risks.
pub async fn audit_rce_risks(
    client: &ScopedHttpClient,
    parsed_url: &Url,
    headers: &HeaderMap,
    technologies: &[String],
) -> Vec<Finding> {
    let mut findings = Vec::new();

    // 1. URL Query Parameter Attack Surface Heuristics
    audit_url_parameters(parsed_url, &mut findings);

    // 2. Server Banner & Technology Version Known RCE CVE Checks
    let before_version_len = findings.len();
    audit_version_cves(headers, technologies, &mut findings);
    let header_repro = format!(
        "curl -I -s -k {}",
        crate::scanner::shell_quote(parsed_url.as_str())
    );
    for finding in &mut findings[before_version_len..] {
        if finding.repro_command.is_none() {
            finding.repro_command = Some(header_repro.clone());
        }
    }

    // 3. High-Risk Management & Debug Endpoint Probes
    let endpoint_findings = probe_dangerous_rce_endpoints(client, parsed_url).await;
    findings.extend(endpoint_findings);

    findings
}

const COMMAND_PARAMS: &[&str] = &[
    "cmd",
    "exec",
    "command",
    "run",
    "eval",
    "process",
    "cli",
    "shell",
    "system",
    "code",
    "ping",
    "query_exec",
    "func",
    "execute",
];

const TEMPLATE_PARAMS: &[&str] = &[
    "tpl",
    "template",
    "include",
    "require",
    "page",
    "file",
    "filepath",
    "doc",
    "view",
    "render",
    "load",
    "layout",
    "component",
];

/// Evaluates URL query parameters for dangerous command execution, code evaluation, and template/file inclusion patterns.
pub fn audit_url_parameters(parsed_url: &Url, findings: &mut Vec<Finding>) {
    let mut matched_command_params = Vec::new();
    let mut matched_template_params = Vec::new();

    for (k, _) in parsed_url.query_pairs() {
        let lower = k.to_lowercase();
        if COMMAND_PARAMS.contains(&lower.as_str()) {
            matched_command_params.push(k.into_owned());
        } else if TEMPLATE_PARAMS.contains(&lower.as_str()) {
            matched_template_params.push(k.into_owned());
        }
    }

    if !matched_command_params.is_empty() {
        findings.push(
            Finding::new(
                "rce-risk-command-param-surface",
                "Potential Remote Command Execution (RCE) Parameter Surface",
                Severity::High,
                Category::RceRisk,
                format!(
                    "The target URL contains query parameter(s) ('{}') that frequently act as command execution or script evaluation entry points. If user input supplied to these parameters is passed into system shells, process spawners, or dynamic code evaluators (e.g., exec, system, eval) without strict validation, attackers could execute arbitrary OS commands.",
                    matched_command_params.join("', '")
                ),
                "Complete server compromise, unauthorized access to host file system, interactive shell access, and lateral movement across internal networks.",
                "Avoid passing user input directly to system command execution functions or eval(). Use parameterized APIs, strict allowlists of permissible actions, and isolate backend execution within unprivileged sandboxes.",
                "A03:2021-Injection",
            )
            .with_evidence(format!("Identified command-oriented parameter(s): {}", matched_command_params.join(", ")))
            .with_repro_command(format!(
                "curl -i -s -k {}",
                crate::scanner::shell_quote(parsed_url.as_str())
            ))
            .with_refs(&[
                "https://owasp.org/www-community/attacks/Command_Injection",
                "https://cwe.mitre.org/data/definitions/78.html",
            ]),
        );
    }

    if !matched_template_params.is_empty() {
        findings.push(
            Finding::new(
                "rce-risk-template-inclusion-param-surface",
                "Potential Server-Side Template / File Inclusion Parameter Detected",
                Severity::Medium,
                Category::RceRisk,
                format!(
                    "The target URL exposes query parameter(s) ('{}') typically associated with dynamic file loading, template rendering, or view selection. If handled unsafely, these parameters can expose the application to Server-Side Template Injection (SSTI) or Local/Remote File Inclusion (LFI/RFI), which frequently lead to Remote Code Execution.",
                    matched_template_params.join("', '")
                ),
                "Arbitrary file reading, source code leakage, or remote code execution via template sandbox escape.",
                "Never allow client-controlled parameters to directly dictate file system paths or raw template strings. Map input to a hardcoded enum/lookup table on the server.",
                "A03:2021-Injection",
            )
            .with_evidence(format!("Identified file/template parameter(s): {}", matched_template_params.join(", ")))
            .with_repro_command(format!(
                "curl -i -s -k {}",
                crate::scanner::shell_quote(parsed_url.as_str())
            ))
            .with_refs(&[
                "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-Side_Template_Injection",
                "https://cwe.mitre.org/data/definitions/94.html",
            ]),
        );
    }
}

/// Checks server and framework headers against known high-severity RCE CVEs.
pub fn audit_version_cves(
    headers: &HeaderMap,
    technologies: &[String],
    findings: &mut Vec<Finding>,
) {
    let server_banner = headers
        .get("server")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();

    let powered_by = headers
        .get("x-powered-by")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();

    let jenkins_header = headers
        .get("x-jenkins")
        .or_else(|| headers.get("x-hudson"))
        .and_then(|v| v.to_str().ok());

    // 1. Apache 2.4.49 / 2.4.50 Path Traversal & RCE (CVE-2021-41773 / CVE-2021-42013)
    if server_banner.contains("apache/2.4.49") || server_banner.contains("apache/2.4.50") {
        findings.push(
            Finding::new(
                "rce-cve-2021-41773-apache",
                "Critical Apache HTTP Server Path Traversal & RCE (CVE-2021-41773 / CVE-2021-42013)",
                Severity::Critical,
                Category::RceRisk,
                "The server banner indicates Apache HTTP Server version 2.4.49 or 2.4.50. A flaw in path normalization allows unauthenticated attackers to perform path traversal and, if CGI scripts are enabled (e.g., mod_cgi), execute arbitrary commands on the host.",
                "Full unauthenticated remote code execution and arbitrary file read.",
                "Upgrade Apache HTTP Server to version 2.4.51 or higher immediately.",
                "A06:2021-Vulnerable and Outdated Components",
            )
            .with_evidence(format!("Server header: {}", server_banner))
            .with_cve("CVE-2021-41773")
            .with_cvss(7.5)
            .with_refs(&[
                "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
                "https://httpd.apache.org/security/vulnerabilities_24.html",
            ]),
        );
    }

    // 2. PHP 8.1.0-dev Backdoor Signature
    if powered_by.contains("php/8.1.0-dev") || server_banner.contains("php/8.1.0-dev") {
        findings.push(
            Finding::new(
                "rce-php-8-1-0-dev-backdoor",
                "Critical PHP 8.1.0-dev Backdoor Detected (Remote Code Execution)",
                Severity::Critical,
                Category::RceRisk,
                "The server discloses PHP 8.1.0-dev in its headers. This specific development branch contained an intentional backdoor committed to the PHP repository that allows unauthenticated remote code execution via custom User-Agent headers (User-Agentt: zerodiumsystem(...)).",
                "Instant unauthenticated remote root/server takeover.",
                "Immediately replace this compromised PHP binary with an official, cryptographically verified stable release of PHP (8.2+ or 8.3+).",
                "A06:2021-Vulnerable and Outdated Components",
            )
            .with_evidence(format!("X-Powered-By / Server: {} | {}", powered_by, server_banner))
            .with_cve("CVE-2021-23337")
            .with_cvss(9.8)
            .with_refs(&[
                "https://github.com/php/php-src/commit/c730a7388901dae070f4e23d6d972b8324a4bb70",
                "https://news-web.php.net/php.internals/113838",
            ]),
        );
    }

    // 3. Outdated PHP CGI Vulnerable to Argument Injection (CVE-2024-4577)
    if (powered_by.contains("php/5.")
        || powered_by.contains("php/7.")
        || powered_by.contains("php/8.0"))
        && !powered_by.contains("php/8.1.0-dev")
    {
        findings.push(
            Finding::new(
                "rce-php-eol-cgi-exposure",
                "End-of-Life PHP Runtime Detected (High RCE & CGI Injection Risk)",
                Severity::High,
                Category::RceRisk,
                format!(
                    "The server reports an End-of-Life (EOL) version of PHP ('{}'). Legacy PHP installations in CGI/FastCGI environments are susceptible to severe command and argument injection flaws such as CVE-2024-4577 and CVE-2012-1823, enabling arbitrary command execution.",
                    powered_by
                ),
                "Exposure to unpatched remote code execution vulnerabilities, memory corruption bugs, and security bypasses.",
                "Upgrade PHP to a currently supported version (PHP 8.2+ or 8.3+) and ensure PHP is not executed via legacy mod_cgi.",
                "A06:2021-Vulnerable and Outdated Components",
            )
            .with_evidence(format!("X-Powered-By: {}", powered_by))
            .with_cve("CVE-2024-4577")
            .with_cvss(9.8)
            .with_refs(&[
                "https://nvd.nist.gov/vuln/detail/CVE-2024-4577",
                "https://www.php.net/supported-versions.php",
            ]),
        );
    }

    // 4. Jenkins Controller Version Exposure (CVE-2024-23897)
    if let Some(jenkins_ver) = jenkins_header {
        findings.push(
            Finding::new(
                "rce-jenkins-version-exposed",
                "Jenkins Automation Server Exposed (Check for CVE-2024-23897 RCE)",
                Severity::High,
                Category::RceRisk,
                format!(
                    "A Jenkins instance header ('X-Jenkins: {}') was detected. Unauthenticated Jenkins controllers prior to version 2.442 and LTS 2.426.3 contain a critical vulnerability in the args4j command-line parser (CVE-2024-23897) that allows reading arbitrary files and achieving remote code execution.",
                    jenkins_ver
                ),
                "Reading sensitive controller files, SSH keys, credentials, and full controller RCE.",
                "Upgrade Jenkins to version 2.442 / LTS 2.426.3 or higher, or disable the CLI endpoint if not required.",
                "A06:2021-Vulnerable and Outdated Components",
            )
            .with_evidence(format!("X-Jenkins: {}", jenkins_ver))
            .with_cve("CVE-2024-23897")
            .with_cvss(9.8)
            .with_refs(&[
                "https://www.jenkins.io/security/advisory/2024-01-24/",
                "https://nvd.nist.gov/vuln/detail/CVE-2024-23897",
            ]),
        );
    }

    // 5. Webmin MiniServ RCE (CVE-2019-15107)
    if server_banner.contains("miniserv") {
        findings.push(
            Finding::new(
                "rce-webmin-miniserv-detected",
                "Webmin MiniServ Management Console Detected",
                Severity::High,
                Category::RceRisk,
                "The server banner indicates Webmin MiniServ. Historical versions of Webmin (e.g. < 1.930) contain unauthenticated remote code execution vulnerabilities in password reset logic (CVE-2019-15107).",
                "Unauthenticated root command execution on the host operating system.",
                "Ensure Webmin is running the latest release, enforce multi-factor authentication, and restrict access via firewall / VPN.",
                "A05:2021-Security Misconfiguration",
            )
            .with_evidence(format!("Server header: {}", server_banner))
            .with_cve("CVE-2019-15107")
            .with_cvss(9.8)
            .with_refs(&[
                "https://nvd.nist.gov/vuln/detail/CVE-2019-15107",
                "https://www.webmin.com/security.html",
            ]),
        );
    }

    // 6. Technology list inspection (e.g. Spring Boot)
    let has_spring = technologies
        .iter()
        .any(|t| t.to_lowercase().contains("spring"));
    let has_actuator_header = headers.contains_key("x-application-context");
    if has_spring || has_actuator_header {
        findings.push(
            Finding::new(
                "rce-spring-framework-posture",
                "Spring Framework Environment Detected (Spring4Shell & Actuator Risk)",
                Severity::Low,
                Category::RceRisk,
                "The application exhibits Spring Framework signatures. Verify that the Spring Framework version is >= 5.3.18 / 5.2.20 (patched against Spring4Shell CVE-2022-22965) and that all Spring Boot Actuator endpoints are strictly authenticated.",
                "Potential Remote Code Execution via ClassLoader manipulation or exposed actuator beans.",
                "Keep Spring Framework updated, run on Java 17+, and lock down management.endpoints.web.exposure.include settings in application.properties.",
                "A06:2021-Vulnerable and Outdated Components",
            )
            .with_evidence(if has_actuator_header {
                "Disclosed 'X-Application-Context' header"
            } else {
                "Detected Spring runtime signature in response"
            })
            .with_cve("CVE-2022-22965")
            .with_cvss(9.8)
            .with_refs(&[
                "https://spring.io/blog/2022/03/31/spring-framework-rce-early-announcement",
                "https://tanzu.vmware.com/security/cve-2022-22965",
            ]),
        );
    }
}

/// Safely probes high-risk management and debug endpoints commonly abused for RCE.
pub async fn probe_dangerous_rce_endpoints(
    client: &ScopedHttpClient,
    base_url: &Url,
) -> Vec<Finding> {
    let probes = [
        (
            "/actuator/env",
            "Spring Boot Actuator Environment Endpoint Publicly Exposed",
            Severity::Critical,
            "The Spring Boot '/actuator/env' endpoint is publicly accessible without authentication. Attackers can view sensitive credentials and manipulate environment properties to achieve Remote Code Execution (e.g. via Spring Cloud Gateway or H2 database console injection).",
            "Full application compromise, credential leakage, and remote code execution.",
            "Set 'management.endpoints.web.exposure.exclude=env' or restrict access to the actuator endpoints using Spring Security.",
            "CVE-2022-22947 / Misconfiguration",
            "propertySources",
        ),
        (
            "/actuator/gateway/routes",
            "Spring Cloud Gateway Dynamic Routes Exposed (SpEL RCE Risk)",
            Severity::Critical,
            "The '/actuator/gateway/routes' endpoint is exposed without authentication. Attackers can inject malicious SpEL expressions via filter definitions, leading directly to unauthenticated remote code execution (CVE-2022-22947).",
            "Unauthenticated Remote Code Execution on the host server.",
            "Disable or secure the gateway actuator routes endpoint in production configuration.",
            "CVE-2022-22947",
            "predicate",
        ),
        (
            "/script",
            "Jenkins Groovy Script Console Exposed",
            Severity::Critical,
            "The Jenkins Groovy script execution console at '/script' is publicly accessible. Anyone can execute arbitrary Groovy code with controller permissions, providing direct OS command execution.",
            "Immediate root/system execution on the Jenkins host machine.",
            "Enable Jenkins matrix-based security and restrict administrative console access to authenticated administrators.",
            "CWE-94: Code Injection",
            "Groovy script",
        ),
        (
            "/solr/admin/cores?wt=json",
            "Apache Solr Administration API Publicly Exposed",
            Severity::High,
            "The Apache Solr administrative API is accessible without authentication. Publicly accessible Solr instances have historically been targeted by multiple unauthenticated RCE exploits via config manipulation.",
            "Remote command execution and arbitrary index manipulation.",
            "Enable Solr authentication (RuleBasedAuthorizationPlugin) and place Solr behind a firewall or reverse proxy.",
            "CVE-2019-17558 / CVE-2019-0193",
            "responseHeader",
        ),
        (
            "/server-status",
            "Apache Server Status Console Disclosed",
            Severity::Medium,
            "The Apache '/server-status' page is publicly viewable, leaking active HTTP requests, client IP addresses, internal URLs, and application state.",
            "Information disclosure aiding targeted exploitation and session hijacking.",
            "Add 'Require ip <trusted_ip>' or 'Require local' in the Apache server-status configuration block.",
            "CWE-200: Information Exposure",
            "Apache Server Status",
        ),
    ];

    let mut set = tokio::task::JoinSet::new();

    for (path, title, severity, desc, impact, remediation, cve_str, match_str) in probes {
        if let Ok(probe_url) = base_url.join(path) {
            let client = client.clone();
            set.spawn(async move {
                let req = client
                    .get(&probe_url, Some(Duration::from_secs(4)))
                    .await;

                if let Ok(resp) = req {
                    let status = resp.status();
                    if status.is_success() {
                        let status_code = status.as_u16();
                        let content_type = resp
                            .headers()
                            .get("content-type")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_lowercase();

                        if let Ok(body) =
                            read_bounded_text(resp, MAX_RCE_PROBE_BODY_BYTES).await
                        {
                            let is_confirmed = if path.contains("actuator") {
                                body.contains(match_str) && (content_type.contains("json") || body.starts_with('{'))
                            } else if path == "/script" {
                                body.contains(match_str) || body.contains("Jenkins.instance")
                            } else if path.contains("solr") {
                                body.contains(match_str) && body.contains("status")
                            } else {
                                body.contains(match_str)
                            };

                            if is_confirmed {
                                let mut finding = Finding::new(
                                    format!("rce-exposed-endpoint-{}", path.replace('/', "-").trim_matches('-')),
                                    title,
                                    severity,
                                    Category::RceRisk,
                                    desc,
                                    impact,
                                    remediation,
                                    "A05:2021-Security Misconfiguration",
                                )
                                .with_evidence(format!(
                                    "Accessible endpoint: {} (Status: {}, Content-Type: {})",
                                    probe_url, status_code, content_type
                                ))
                                .with_repro_command(format!(
                                    "curl -i -s -k {}",
                                    crate::scanner::shell_quote(probe_url.as_str())
                                ))
                                .with_refs(&[
                                    "https://owasp.org/www-project-top-ten/2017/A5_2017-Broken_Access_Control",
                                    "https://cwe.mitre.org/data/definitions/284.html",
                                ]);

                                if cve_str.starts_with("CVE-") {
                                    let cve_id = cve_str.split(' ').next().unwrap_or(cve_str);
                                    finding = finding.with_cve(cve_id);
                                    let cvss = match cve_id {
                                        "CVE-2022-22947" => Some(10.0),
                                        "CVE-2019-17558" => Some(8.8),
                                        _ => None,
                                    };
                                    if let Some(score) = cvss {
                                        finding = finding.with_cvss(score);
                                    }
                                }

                                return Some(finding);
                            }
                        }
                    }
                }
                None
            });
        }
    }

    let mut findings = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Some(finding)) = res {
            findings.push(finding);
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::http::test_utils::build_high_ratio_gzip;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_probe_dangerous_rce_endpoints_caps_50mb_plain_and_high_ratio_gzip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let gzip_actuator = Arc::new(build_high_ratio_gzip(
                b"{\"propertySources\":[{\"name\":\"env\",\"padding\":\"",
                b'R',
                8 * 1024 * 1024,
            ));

            while let Ok((mut socket, _)) = listener.accept().await {
                let gzip_actuator = gzip_actuator.clone();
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
                        "/actuator/env" => {
                            let header = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                gzip_actuator.len()
                            );
                            let _ = socket.write_all(header.as_bytes()).await;
                            let _ = socket.write_all(&gzip_actuator).await;
                        }
                        "/server-status" => {
                            let total: usize = 50 * 1024 * 1024;
                            let header = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                total
                            );
                            if socket.write_all(header.as_bytes()).await.is_err() {
                                return;
                            }
                            let chunk = vec![b'S'; 16 * 1024];
                            let mut sent = 0;
                            while sent < total {
                                let to_send = (total - sent).min(chunk.len());
                                if socket.write_all(&chunk[..to_send]).await.is_err() {
                                    break;
                                }
                                sent += to_send;
                            }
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

        let raw_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let base_url = Url::parse(&format!("http://{}", addr)).unwrap();
        let client = ScopedHttpClient::new(raw_client, base_url.clone(), HeaderMap::new());

        let findings = probe_dangerous_rce_endpoints(&client, &base_url).await;

        // High-ratio gzip /actuator/env was capped at 256 KiB and still confirmed
        assert!(findings
            .iter()
            .any(|f| f.id == "rce-exposed-endpoint-actuator-env"));
        // Oversized 50 MiB /server-status was aborted cleanly without OOM
        assert!(!findings
            .iter()
            .any(|f| f.id == "rce-exposed-endpoint-server-status"));
    }
}
