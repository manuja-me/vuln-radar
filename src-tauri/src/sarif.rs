use crate::models::{Category, Finding, ScanReport, Severity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

pub const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const SARIF_VERSION: &str = "2.1.0";
pub const TOOL_DRIVER_NAME: &str = "VulnRadar";
pub const TOOL_INFORMATION_URI: &str = "https://github.com/manuja-me/vuln-radar";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifLog {
    #[serde(rename = "$schema")]
    pub schema: String,
    pub version: String,
    pub runs: Vec<SarifRun>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifRun {
    pub tool: SarifTool,
    pub results: Vec<SarifResult>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub invocations: Vec<SarifInvocation>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SarifInvocation {
    pub execution_successful: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_time_utc: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifTool {
    pub driver: SarifToolComponent,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SarifToolComponent {
    pub name: String,
    pub semantic_version: String,
    pub information_uri: String,
    pub rules: Vec<SarifReportingDescriptor>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SarifReportingDescriptor {
    pub id: String,
    pub name: String,
    pub short_description: SarifMultiformatMessageString,
    pub full_description: SarifMultiformatMessageString,
    pub help: SarifMultiformatMessageString,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help_uri: Option<String>,
    pub default_configuration: SarifReportingConfiguration,
    pub properties: SarifRuleProperties,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifMultiformatMessageString {
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub markdown: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifReportingConfiguration {
    pub level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifRuleProperties {
    pub tags: Vec<String>,
    #[serde(rename = "security-severity")]
    pub security_severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SarifResult {
    pub rule_id: String,
    pub rule_index: usize,
    pub level: String,
    pub message: SarifMessage,
    pub locations: Vec<SarifLocation>,
    pub partial_fingerprints: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifMessage {
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SarifLocation {
    pub physical_location: SarifPhysicalLocation,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SarifPhysicalLocation {
    pub artifact_location: SarifArtifactLocation,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifArtifactLocation {
    pub uri: String,
}

/// Maps VulnRadar severity to OASIS SARIF 2.1.0 result/rule level.
pub fn severity_to_sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// Maps VulnRadar severity to GitHub Code Scanning `security-severity` score (0.0 - 10.0).
pub fn severity_to_security_score(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.0",
        Severity::High => "7.5",
        Severity::Medium => "5.0",
        Severity::Low => "3.0",
        Severity::Info => "1.0",
    }
}

/// Normalizes dynamic finding IDs (such as cookie names, port numbers, or probed paths)
/// into stable rule IDs so multiple findings for the same rule deduplicate cleanly.
pub fn normalize_rule_id(finding_id: &str) -> String {
    let trimmed = finding_id.trim();
    if trimmed.is_empty() {
        return "vulnradar-finding".to_string();
    }

    const DYNAMIC_PREFIXES: &[(&str, &str)] = &[
        ("cookie-missing-httponly-", "cookie-missing-httponly"),
        ("cookie-missing-secure-", "cookie-missing-secure"),
        ("cookie-missing-samesite-", "cookie-missing-samesite"),
        (
            "cookie-samesite-none-insecure-",
            "cookie-samesite-none-insecure",
        ),
        ("port-smb-netbios-exposed-", "port-smb-netbios-exposed"),
        ("port-vnc-exposed-", "port-vnc-exposed"),
        ("port-database-exposed-", "port-database-exposed"),
        ("port-docker-exposed-", "port-docker-exposed"),
        ("rce-exposed-endpoint-", "rce-exposed-endpoint"),
        ("custom_path_", "custom-path-exposed"),
    ];

    for (prefix, normalized) in DYNAMIC_PREFIXES {
        if trimmed.starts_with(prefix) {
            return (*normalized).to_string();
        }
    }

    trimmed.to_string()
}

fn normalized_rule_title(rule_id: &str, finding: &Finding) -> String {
    match rule_id {
        "cookie-missing-httponly" => "Cookie Missing 'HttpOnly' Flag".to_string(),
        "cookie-missing-secure" => "Cookie Missing 'Secure' Flag on HTTPS".to_string(),
        "cookie-missing-samesite" => "Cookie Missing 'SameSite' Attribute".to_string(),
        "cookie-samesite-none-insecure" => {
            "Cookie Has SameSite=None Without Secure Flag".to_string()
        }
        "port-smb-netbios-exposed" => "Exposed SMB / NetBIOS Network Service".to_string(),
        "port-vnc-exposed" => "Exposed VNC Remote Desktop Service".to_string(),
        "port-database-exposed" => "Exposed Database Network Service".to_string(),
        "port-docker-exposed" => "Exposed Docker Daemon API".to_string(),
        "rce-exposed-endpoint" => "Exposed Remote Code Execution / Management Endpoint".to_string(),
        "custom-path-exposed" => "Exposed Sensitive Path Discovered".to_string(),
        _ => finding.title.clone(),
    }
}

fn rule_id_to_name(rule_id: &str) -> String {
    let name: String = rule_id
        .split(|c: char| !c.is_alphanumeric())
        .filter(|segment| !segment.is_empty())
        .map(|segment| {
            let mut chars = segment.chars();
            match chars.next() {
                Some(first) => {
                    let mut part = first.to_uppercase().to_string();
                    part.push_str(&chars.as_str().to_lowercase());
                    part
                }
                None => String::new(),
            }
        })
        .collect();

    if name.is_empty() {
        "VulnRadarFinding".to_string()
    } else {
        name
    }
}

fn category_tag(category: Category) -> &'static str {
    match category {
        Category::SecurityHeaders => "security_headers",
        Category::CookieSecurity => "cookie_security",
        Category::VulnerableDependency => "vulnerable_dependency",
        Category::InformationDisclosure => "information_disclosure",
        Category::TlsSsl => "tls_ssl",
        Category::CorsMisconfiguration => "cors_misconfiguration",
        Category::InsecureForm => "insecure_form",
        Category::DomSecurity => "dom_security",
        Category::DnsEmailSecurity => "dns_email_security",
        Category::EndpointExposure => "endpoint_exposure",
        Category::PortExposure => "port_exposure",
        Category::RceRisk => "rce_risk",
    }
}

fn cwe_tags_for_finding(rule_id: &str, category: Category, owasp_category: &str) -> Vec<String> {
    let mut cwes: Vec<&'static str> = Vec::new();

    // Specific rule-level CWE refinements
    match rule_id {
        "cookie-missing-httponly" => cwes.push("external/cwe/cwe-1004"),
        "cookie-missing-secure" | "cookie-samesite-none-insecure" => {
            cwes.push("external/cwe/cwe-614")
        }
        "cookie-missing-samesite" => cwes.push("external/cwe/cwe-1275"),
        _ => {}
    }

    // Category-level CWE mappings
    match category {
        Category::SecurityHeaders => cwes.push("external/cwe/cwe-693"),
        Category::CookieSecurity => {
            if cwes.is_empty() {
                cwes.push("external/cwe/cwe-614");
            }
        }
        Category::VulnerableDependency => cwes.push("external/cwe/cwe-1104"),
        Category::InformationDisclosure => cwes.push("external/cwe/cwe-200"),
        Category::TlsSsl => cwes.push("external/cwe/cwe-319"),
        Category::CorsMisconfiguration => cwes.push("external/cwe/cwe-942"),
        Category::InsecureForm => cwes.push("external/cwe/cwe-319"),
        Category::DomSecurity => cwes.push("external/cwe/cwe-79"),
        Category::DnsEmailSecurity => cwes.push("external/cwe/cwe-290"),
        Category::EndpointExposure => cwes.push("external/cwe/cwe-200"),
        Category::PortExposure => cwes.push("external/cwe/cwe-284"),
        Category::RceRisk => cwes.push("external/cwe/cwe-94"),
    }

    // OWASP Top 10 (2021) fallback/enrichment CWE mappings
    let owasp_upper = owasp_category.to_uppercase();
    if owasp_upper.starts_with("A01:") {
        cwes.push("external/cwe/cwe-284");
    } else if owasp_upper.starts_with("A02:") {
        cwes.push("external/cwe/cwe-311");
    } else if owasp_upper.starts_with("A03:") {
        cwes.push("external/cwe/cwe-74");
    } else if owasp_upper.starts_with("A05:") {
        cwes.push("external/cwe/cwe-16");
    } else if owasp_upper.starts_with("A06:") {
        cwes.push("external/cwe/cwe-1104");
    } else if owasp_upper.starts_with("A07:") {
        cwes.push("external/cwe/cwe-287");
    }

    let mut deduped = Vec::new();
    for cwe in cwes {
        let s = cwe.to_string();
        if !deduped.contains(&s) {
            deduped.push(s);
        }
    }
    deduped
}

fn build_rule_tags(rule_id: &str, finding: &Finding) -> Vec<String> {
    let mut tags = vec![
        "security".to_string(),
        category_tag(finding.category).to_string(),
    ];

    let owasp = finding.owasp_category.trim();
    if !owasp.is_empty() && !tags.iter().any(|t| t == owasp) {
        tags.push(owasp.to_string());
    }

    if let Some(cve) = &finding.cve_id {
        let trimmed = cve.trim();
        if !trimmed.is_empty() && !tags.iter().any(|t| t == trimmed) {
            tags.push(trimmed.to_string());
        }
    }

    for cwe in cwe_tags_for_finding(rule_id, finding.category, &finding.owasp_category) {
        if !tags.contains(&cwe) {
            tags.push(cwe);
        }
    }

    tags
}

fn build_help_content(finding: &Finding) -> SarifMultiformatMessageString {
    let plain_text = format!(
        "Impact: {}\n\nRemediation: {}",
        finding.impact.trim(),
        finding.remediation.trim()
    );

    let mut markdown = format!(
        "### Security Impact\n\n{}\n\n### Remediation\n\n{}",
        finding.impact.trim(),
        finding.remediation.trim()
    );

    let valid_refs: Vec<&str> = finding
        .references
        .iter()
        .map(|r| r.trim())
        .filter(|r| !r.is_empty())
        .collect();
    if !valid_refs.is_empty() {
        markdown.push_str("\n\n### References\n");
        for reference in valid_refs {
            markdown.push_str(&format!("\n- {}", reference));
        }
    }

    SarifMultiformatMessageString {
        text: plain_text,
        markdown: Some(markdown),
    }
}

fn build_result_message(finding: &Finding) -> String {
    let mut msg = format!("{}: {}", finding.title.trim(), finding.description.trim());
    if let Some(evidence) = &finding.evidence {
        let trimmed = evidence.trim();
        if !trimmed.is_empty() {
            msg.push_str(&format!("\n\nEvidence: {}", trimmed));
        }
    }
    msg
}

/// Deterministic 64-bit FNV-1a hash formatted as 16 lowercase hex characters.
/// Provides stable SARIF `partialFingerprints` across runs and platforms without extra crates.
fn stable_fingerprint(target_url: &str, rule_id: &str, finding: &Finding) -> String {
    const FNV_OFFSET_BASIS: u64 = 0xcbf29ce484222325;
    const FNV_PRIME: u64 = 0x100000001b3;

    let mut hash = FNV_OFFSET_BASIS;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
        hash ^= u64::from(b'|');
        hash = hash.wrapping_mul(FNV_PRIME);
    };

    feed(target_url.as_bytes());
    feed(rule_id.as_bytes());
    feed(finding.id.as_bytes());
    feed(finding.evidence.as_deref().unwrap_or("").as_bytes());

    format!("{:016x}", hash)
}

fn build_run(report: &ScanReport) -> SarifRun {
    let mut rules: Vec<SarifReportingDescriptor> = Vec::new();
    let mut rule_indices: HashMap<String, usize> = HashMap::new();
    let mut results: Vec<SarifResult> = Vec::with_capacity(report.findings.len());

    for finding in &report.findings {
        let rule_id = normalize_rule_id(&finding.id);
        let level = severity_to_sarif_level(finding.severity).to_string();

        let rule_index = if let Some(&existing_idx) = rule_indices.get(&rule_id) {
            existing_idx
        } else {
            let idx = rules.len();
            rule_indices.insert(rule_id.clone(), idx);

            let help_uri = finding
                .references
                .iter()
                .map(|r| r.trim())
                .find(|r| r.starts_with("http://") || r.starts_with("https://"))
                .map(ToString::to_string);

            rules.push(SarifReportingDescriptor {
                id: rule_id.clone(),
                name: rule_id_to_name(&rule_id),
                short_description: SarifMultiformatMessageString {
                    text: normalized_rule_title(&rule_id, finding),
                    markdown: None,
                },
                full_description: SarifMultiformatMessageString {
                    text: finding.description.clone(),
                    markdown: None,
                },
                help: build_help_content(finding),
                help_uri,
                default_configuration: SarifReportingConfiguration {
                    level: level.clone(),
                },
                properties: SarifRuleProperties {
                    tags: build_rule_tags(&rule_id, finding),
                    security_severity: severity_to_security_score(finding.severity).to_string(),
                },
            });

            idx
        };

        let mut partial_fingerprints = BTreeMap::new();
        partial_fingerprints.insert(
            "vulnradar/v1".to_string(),
            stable_fingerprint(&report.target_url, &rule_id, finding),
        );

        results.push(SarifResult {
            rule_id,
            rule_index,
            level,
            message: SarifMessage {
                text: build_result_message(finding),
            },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation {
                        uri: report.target_url.clone(),
                    },
                },
            }],
            partial_fingerprints,
        });
    }

    let end_time_utc = chrono::DateTime::parse_from_rfc3339(report.scanned_at.trim())
        .ok()
        .map(|dt| dt.to_rfc3339());

    SarifRun {
        tool: SarifTool {
            driver: SarifToolComponent {
                name: TOOL_DRIVER_NAME.to_string(),
                semantic_version: env!("CARGO_PKG_VERSION").to_string(),
                information_uri: TOOL_INFORMATION_URI.to_string(),
                rules,
            },
        },
        results,
        invocations: vec![SarifInvocation {
            execution_successful: true,
            end_time_utc,
        }],
    }
}

/// Builds an OASIS SARIF 2.1.0 log containing one run per `ScanReport`.
pub fn build_sarif_log(reports: &[ScanReport]) -> SarifLog {
    SarifLog {
        schema: SARIF_SCHEMA_URI.to_string(),
        version: SARIF_VERSION.to_string(),
        runs: reports.iter().map(build_run).collect(),
    }
}

/// Serializes a single `ScanReport` into formatted OASIS SARIF 2.1.0 JSON.
pub fn export_report_sarif(report: &ScanReport) -> Result<String, String> {
    let log = build_sarif_log(std::slice::from_ref(report));
    serde_json::to_string_pretty(&log).map_err(|e| format!("Failed to serialize SARIF: {}", e))
}

/// Serializes multiple `ScanReport` items into one multi-run OASIS SARIF 2.1.0 JSON document.
pub fn export_fleet_sarif(reports: &[ScanReport]) -> Result<String, String> {
    let log = build_sarif_log(reports);
    serde_json::to_string_pretty(&log)
        .map_err(|e| format!("Failed to serialize fleet SARIF: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_report(target_url: &str, findings: Vec<Finding>) -> ScanReport {
        ScanReport {
            id: "scan_test_1".to_string(),
            target_url: target_url.to_string(),
            scanned_at: "2026-12-25T12:00:00Z".to_string(),
            status_code: 200,
            response_time_ms: 120,
            security_score: 75,
            security_grade: "B".to_string(),
            severity_deductions: None,
            total_findings: findings.len(),
            suppressed_count: 0,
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
            findings,
            server_info: Some("nginx".to_string()),
            technologies_detected: vec!["nginx".to_string()],
            response_headers: vec![],
            subdomains: vec![],
            dns_security: None,
            endpoint_report: None,
            port_report: None,
        }
    }

    #[test]
    fn test_sarif_structure_and_tool_metadata() {
        let finding = Finding::new(
            "missing-csp",
            "Missing Content-Security-Policy Header",
            Severity::High,
            Category::SecurityHeaders,
            "No Content-Security-Policy header was detected.",
            "Increases exposure to XSS and script injection.",
            "Add a strict Content-Security-Policy response header.",
            "A05:2021-Security Misconfiguration",
        )
        .with_evidence("Missing header: Content-Security-Policy")
        .with_refs(&["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"]);

        let report = sample_report("https://example.com", vec![finding]);
        let json_str = export_report_sarif(&report).expect("SARIF serialization should succeed");
        let parsed: serde_json::Value =
            serde_json::from_str(&json_str).expect("SARIF output should be valid JSON");

        assert_eq!(parsed["$schema"], SARIF_SCHEMA_URI);
        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(parsed["runs"].as_array().unwrap().len(), 1);

        let driver = &parsed["runs"][0]["tool"]["driver"];
        assert_eq!(driver["name"], "VulnRadar");
        assert_eq!(driver["semanticVersion"], env!("CARGO_PKG_VERSION"));
        assert_eq!(driver["rules"].as_array().unwrap().len(), 1);

        let rule = &driver["rules"][0];
        assert_eq!(rule["id"], "missing-csp");
        assert_eq!(
            rule["shortDescription"]["text"],
            "Missing Content-Security-Policy Header"
        );
        assert_eq!(
            rule["fullDescription"]["text"],
            "No Content-Security-Policy header was detected."
        );
        let help_md = rule["help"]["markdown"].as_str().unwrap();
        assert!(help_md.contains("Increases exposure to XSS"));
        assert!(help_md.contains("Add a strict Content-Security-Policy"));
        assert_eq!(
            rule["helpUri"],
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"
        );

        let result = &parsed["runs"][0]["results"][0];
        assert_eq!(result["ruleId"], "missing-csp");
        assert_eq!(result["level"], "error");
        assert_eq!(
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "https://example.com"
        );
        assert!(result["message"]["text"]
            .as_str()
            .unwrap()
            .contains("Missing header: Content-Security-Policy"));
        assert!(result["partialFingerprints"]["vulnradar/v1"]
            .as_str()
            .is_some_and(|fp| fp.len() == 16));
    }

    #[test]
    fn test_severity_mapping_and_security_severity_scores() {
        let severities = [
            (Severity::Critical, "error", "9.0"),
            (Severity::High, "error", "7.5"),
            (Severity::Medium, "warning", "5.0"),
            (Severity::Low, "note", "3.0"),
            (Severity::Info, "note", "1.0"),
        ];

        let findings: Vec<Finding> = severities
            .iter()
            .enumerate()
            .map(|(i, (sev, _, _))| {
                Finding::new(
                    format!("rule-{}", i),
                    format!("Finding {}", i),
                    *sev,
                    Category::SecurityHeaders,
                    "Description",
                    "Impact",
                    "Remediation",
                    "A05:2021-Security Misconfiguration",
                )
            })
            .collect();

        let report = sample_report("https://severity.example.com", findings);
        let log = build_sarif_log(&[report]);
        let run = &log.runs[0];

        for (i, (_, expected_level, expected_score)) in severities.iter().enumerate() {
            assert_eq!(
                run.tool.driver.rules[i].default_configuration.level,
                *expected_level
            );
            assert_eq!(
                run.tool.driver.rules[i].properties.security_severity,
                *expected_score
            );
            assert_eq!(run.results[i].level, *expected_level);
        }
    }

    #[test]
    fn test_cwe_owasp_and_cve_tags() {
        let finding = Finding::new(
            "vulnerable-lib-jquery-1.12.4",
            "Outdated & Vulnerable Library: jQuery v1.12.4",
            Severity::High,
            Category::VulnerableDependency,
            "jQuery 1.12.4 has known XSS vulnerabilities.",
            "Attackers can execute arbitrary JavaScript.",
            "Upgrade jQuery to 3.7.x or later.",
            "A06:2021-Vulnerable and Outdated Components",
        )
        .with_cve("CVE-2020-11022");

        let report = sample_report("https://deps.example.com", vec![finding]);
        let log = build_sarif_log(&[report]);
        let tags = &log.runs[0].tool.driver.rules[0].properties.tags;

        assert!(tags.contains(&"security".to_string()));
        assert!(tags.contains(&"A06:2021-Vulnerable and Outdated Components".to_string()));
        assert!(tags.contains(&"CVE-2020-11022".to_string()));
        assert!(tags.contains(&"external/cwe/cwe-1104".to_string()));
    }

    #[test]
    fn test_rule_deduplication_with_dynamic_cookie_suffixes() {
        let f1 = Finding::new(
            "cookie-missing-httponly-session_id",
            "Cookie 'session_id' Missing 'HttpOnly' Flag",
            Severity::Medium,
            Category::CookieSecurity,
            "The cookie 'session_id' is set without HttpOnly.",
            "Readable via document.cookie.",
            "Append '; HttpOnly'.",
            "A05:2021-Security Misconfiguration",
        )
        .with_evidence("Set-Cookie: session_id=abc; Path=/");

        let f2 = Finding::new(
            "cookie-missing-httponly-csrf_token",
            "Cookie 'csrf_token' Missing 'HttpOnly' Flag",
            Severity::Medium,
            Category::CookieSecurity,
            "The cookie 'csrf_token' is set without HttpOnly.",
            "Readable via document.cookie.",
            "Append '; HttpOnly'.",
            "A05:2021-Security Misconfiguration",
        )
        .with_evidence("Set-Cookie: csrf_token=xyz; Path=/");

        let report = sample_report("https://cookies.example.com", vec![f1, f2]);
        let log = build_sarif_log(&[report]);
        let run = &log.runs[0];

        assert_eq!(run.tool.driver.rules.len(), 1);
        assert_eq!(run.tool.driver.rules[0].id, "cookie-missing-httponly");
        assert!(run.tool.driver.rules[0]
            .properties
            .tags
            .contains(&"external/cwe/cwe-1004".to_string()));

        assert_eq!(run.results.len(), 2);
        assert_eq!(run.results[0].rule_id, "cookie-missing-httponly");
        assert_eq!(run.results[1].rule_id, "cookie-missing-httponly");
        assert_eq!(run.results[0].rule_index, 0);
        assert_eq!(run.results[1].rule_index, 0);
        assert_ne!(
            run.results[0].partial_fingerprints["vulnradar/v1"],
            run.results[1].partial_fingerprints["vulnradar/v1"]
        );
    }

    #[test]
    fn test_zero_findings_report_produces_valid_sarif() {
        let report = sample_report("https://clean.example.com", vec![]);
        let json_str = export_report_sarif(&report).expect("Empty report should serialize");
        let parsed: serde_json::Value =
            serde_json::from_str(&json_str).expect("Empty SARIF should be valid JSON");

        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(parsed["runs"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["runs"][0]["tool"]["driver"]["name"], "VulnRadar");
        assert!(parsed["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(parsed["runs"][0]["results"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_fleet_sarif_multi_run_output() {
        let r1 = sample_report(
            "https://alpha.example.com",
            vec![Finding::new(
                "missing-hsts",
                "Missing HSTS Header",
                Severity::Medium,
                Category::TlsSsl,
                "HSTS header not found.",
                "Susceptible to downgrade attacks.",
                "Enable Strict-Transport-Security.",
                "A02:2021-Cryptographic Failures",
            )],
        );
        let r2 = sample_report("https://beta.example.com", vec![]);

        let json_str =
            export_fleet_sarif(&[r1, r2]).expect("Fleet SARIF serialization should succeed");
        let parsed: serde_json::Value =
            serde_json::from_str(&json_str).expect("Fleet SARIF should be valid JSON");

        let runs = parsed["runs"].as_array().unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(
            runs[0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "https://alpha.example.com"
        );
        assert!(runs[1]["results"].as_array().unwrap().is_empty());
    }
}
