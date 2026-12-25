use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn deduction(&self) -> u32 {
        match self {
            Severity::Critical => 25,
            Severity::High => 15,
            Severity::Medium => 8,
            Severity::Low => 3,
            Severity::Info => 1,
        }
    }

    pub fn rank(&self) -> u8 {
        match self {
            Severity::Critical => 5,
            Severity::High => 4,
            Severity::Medium => 3,
            Severity::Low => 2,
            Severity::Info => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct SeverityDeductions {
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub info: u32,
}

impl SeverityDeductions {
    pub fn total(&self) -> u32 {
        self.critical
            .saturating_add(self.high)
            .saturating_add(self.medium)
            .saturating_add(self.low)
            .saturating_add(self.info)
    }
}

/// Canonical security posture letter grade scale shared across the dashboard and Executive PDF report.
pub fn grade_for_score(score: u32) -> &'static str {
    match score {
        95..=100 => "A+",
        90..=94 => "A",
        80..=89 => "B+",
        70..=79 => "B",
        60..=69 => "C",
        50..=59 => "D",
        _ => "F",
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    SecurityHeaders,
    CookieSecurity,
    VulnerableDependency,
    InformationDisclosure,
    TlsSsl,
    CorsMisconfiguration,
    InsecureForm,
    DomSecurity,
    DnsEmailSecurity,
    EndpointExposure,
    PortExposure,
    RceRisk,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum TriageStatus {
    #[default]
    Open,
    Confirmed,
    FalsePositive,
    AcceptedRisk,
}

impl TriageStatus {
    pub fn is_suppressed(&self) -> bool {
        matches!(
            self,
            TriageStatus::FalsePositive | TriageStatus::AcceptedRisk
        )
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            TriageStatus::Open => "open",
            TriageStatus::Confirmed => "confirmed",
            TriageStatus::FalsePositive => "false_positive",
            TriageStatus::AcceptedRisk => "accepted_risk",
        }
    }

    pub fn display_label(&self) -> &'static str {
        match self {
            TriageStatus::Open => "Open",
            TriageStatus::Confirmed => "Confirmed",
            TriageStatus::FalsePositive => "False Positive",
            TriageStatus::AcceptedRisk => "Accepted Risk",
        }
    }

    pub fn from_str_lossy(value: &str) -> Self {
        match value.trim().to_lowercase().as_str() {
            "confirmed" => TriageStatus::Confirmed,
            "false_positive" | "false-positive" => TriageStatus::FalsePositive,
            "accepted_risk" | "accepted-risk" => TriageStatus::AcceptedRisk,
            _ => TriageStatus::Open,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageRule {
    pub id: String,
    pub host_scope: String,
    pub finding_id: String,
    #[serde(default)]
    pub evidence_match: Option<String>,
    pub status: TriageStatus,
    #[serde(default)]
    pub note: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageUpdateResult {
    pub rule: Option<TriageRule>,
    pub report: Option<ScanReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub category: Category,
    pub description: String,
    pub impact: String,
    pub remediation: String,
    pub evidence: Option<String>,
    pub owasp_category: String,
    pub cve_id: Option<String>,
    #[serde(default)]
    pub cvss_score: Option<f32>,
    #[serde(default)]
    pub repro_command: Option<String>,
    pub references: Vec<String>,
    #[serde(default)]
    pub triage_status: TriageStatus,
    #[serde(default)]
    pub triage_note: Option<String>,
    #[serde(default)]
    pub triage_rule_id: Option<String>,
}

impl Finding {
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        severity: Severity,
        category: Category,
        description: impl Into<String>,
        impact: impl Into<String>,
        remediation: impl Into<String>,
        owasp_category: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            severity,
            category,
            description: description.into(),
            impact: impact.into(),
            remediation: remediation.into(),
            evidence: None,
            owasp_category: owasp_category.into(),
            cve_id: None,
            cvss_score: None,
            repro_command: None,
            references: Vec::new(),
            triage_status: TriageStatus::Open,
            triage_note: None,
            triage_rule_id: None,
        }
    }

    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence = Some(evidence.into());
        self
    }

    pub fn with_cve(mut self, cve: impl Into<String>) -> Self {
        self.cve_id = Some(cve.into());
        self
    }

    pub fn with_cvss(mut self, cvss_score: f32) -> Self {
        self.cvss_score = Some(cvss_score);
        self
    }

    pub fn with_repro_command(mut self, repro_command: impl Into<String>) -> Self {
        self.repro_command = Some(repro_command.into());
        self
    }

    pub fn with_refs(mut self, refs: &[&str]) -> Self {
        self.references = refs.iter().map(|s| s.to_string()).collect();
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub id: String,
    pub target_url: String,
    pub scanned_at: String,
    pub status_code: u16,
    pub security_score: u32,
    pub total_findings: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub info_count: usize,
    #[serde(default)]
    pub suppressed_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WordlistConfig {
    #[serde(default, alias = "selectedIds", alias = "selected_ids")]
    pub selected_ids: Vec<String>,
    #[serde(default, alias = "customPaths", alias = "custom_paths")]
    pub custom_paths: Vec<String>,
    #[serde(default, alias = "activePreset", alias = "active_preset")]
    pub active_preset: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScanOptions {
    #[serde(default, alias = "customHeaders", alias = "custom_headers")]
    pub custom_headers: Option<Vec<(String, String)>>,
    #[serde(default, alias = "userAgent", alias = "user_agent")]
    pub user_agent: Option<String>,
    #[serde(default, alias = "timeoutSeconds", alias = "timeout_seconds")]
    pub timeout_seconds: Option<u64>,
    #[serde(default, alias = "includeSubdomains", alias = "include_subdomains")]
    pub include_subdomains: Option<bool>,
    #[serde(default, alias = "enablePortScan", alias = "enable_port_scan")]
    pub enable_port_scan: Option<bool>,
    #[serde(default, alias = "portScanProfile", alias = "port_scan_profile")]
    pub port_scan_profile: Option<String>,
    #[serde(default, alias = "customPorts", alias = "custom_ports")]
    pub custom_ports: Option<String>,
    #[serde(default, alias = "portTimeoutMs", alias = "port_timeout_ms")]
    pub port_timeout_ms: Option<u64>,
    #[serde(default, alias = "wordlistConfig", alias = "wordlist_config")]
    pub wordlist_config: Option<WordlistConfig>,
    #[serde(default, alias = "allowInsecureTls", alias = "allow_insecure_tls")]
    pub allow_insecure_tls: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecord {
    pub name: String,
    pub ttl: u32,
    pub class: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub data: String,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenPort {
    pub port: u16,
    pub protocol: String,
    pub service: String,
    pub state: String,
    pub banner: Option<String>,
    pub is_risky: bool,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PortScanReport {
    pub host: String,
    pub ip_address: Option<String>,
    pub scanned_ports_count: usize,
    pub open_ports_count: usize,
    pub open_ports: Vec<OpenPort>,
    pub scan_duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsSecurityReport {
    pub domain: String,
    pub spf_record: Option<String>,
    pub spf_valid: bool,
    pub dmarc_record: Option<String>,
    pub dmarc_valid: bool,
    pub dmarc_policy: Option<String>,
    pub dnssec_enabled: bool,
    #[serde(default)]
    pub nameservers: Vec<String>,
    #[serde(default)]
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub records: Vec<DnsRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EndpointReport {
    pub robots_txt_found: bool,
    pub disallowed_paths: Vec<String>,
    pub sensitive_disallowed_paths: Vec<String>,
    pub security_txt_found: bool,
    pub security_txt_content: Option<String>,
    #[serde(default)]
    pub exposed_paths_count: usize,
    #[serde(default)]
    pub scanned_paths_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub id: String,
    pub target_url: String,
    pub scanned_at: String,
    pub status_code: u16,
    pub response_time_ms: u64,
    pub security_score: u32,
    #[serde(default)]
    pub security_grade: String,
    #[serde(default)]
    pub severity_deductions: Option<SeverityDeductions>,
    pub total_findings: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub info_count: usize,
    #[serde(default)]
    pub suppressed_count: usize,
    pub findings: Vec<Finding>,
    pub server_info: Option<String>,
    pub technologies_detected: Vec<String>,
    pub response_headers: Vec<(String, String)>,
    #[serde(default)]
    pub subdomains: Vec<String>,
    #[serde(default)]
    pub dns_security: Option<DnsSecurityReport>,
    #[serde(default)]
    pub endpoint_report: Option<EndpointReport>,
    #[serde(default)]
    pub port_report: Option<PortScanReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorTarget {
    pub id: String,
    pub target_url: String,
    pub interval_hours: u32,
    pub last_scanned_at: Option<String>,
    pub next_scan_at: String,
    pub last_score: Option<u32>,
    pub is_active: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchScanItem {
    pub url: String,
    pub status: String,
    pub report: Option<ScanReport>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathAnalysisProgressEvent {
    pub completed: usize,
    pub total: usize,
    pub batch: Vec<PathProbeResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WordlistRecord {
    pub id: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub paths: Vec<String>,
    #[serde(default, alias = "itemCount", alias = "item_count")]
    pub item_count: usize,
    #[serde(default, alias = "isCustom", alias = "is_custom")]
    pub is_custom: bool,
    #[serde(default, alias = "createdAt", alias = "created_at")]
    pub created_at: String,
    #[serde(default, alias = "updatedAt", alias = "updated_at")]
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DynamicWordlistParams {
    #[serde(default, alias = "baseWords", alias = "base_words")]
    pub base_words: Vec<String>,
    #[serde(default)]
    pub directories: Vec<String>,
    #[serde(default)]
    pub extensions: Vec<String>,
    #[serde(default)]
    pub prefixes: Vec<String>,
    #[serde(default, alias = "includeDotfiles", alias = "include_dotfiles")]
    pub include_dotfiles: bool,
    #[serde(default, alias = "includeBackups", alias = "include_backups")]
    pub include_backups: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathProbeResult {
    pub path: String,
    pub status: u16,
    pub content_length: usize,
    pub content_type: String,
    pub response_time_ms: u64,
    pub has_content: bool,
    pub is_found: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgressEvent {
    pub target_url: String,
    pub module: String,
    pub status: String,
    pub completed_steps: usize,
    pub total_steps: usize,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchScanProgressEvent {
    pub index: usize,
    pub total: usize,
    pub completed: usize,
    pub item: BatchScanItem,
    pub cancelled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathProbeProgressEvent {
    pub completed: usize,
    pub total: usize,
    pub result: Option<PathProbeResult>,
    pub cancelled: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DiffStatus {
    Added,
    Resolved,
    Changed,
    Unchanged,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeverityDelta {
    pub total: i64,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub info: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingDiff {
    pub status: DiffStatus,
    pub finding: Finding,
    #[serde(default)]
    pub previous_severity: Option<Severity>,
    #[serde(default)]
    pub previous_evidence: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortDiff {
    pub added_ports: Vec<OpenPort>,
    pub removed_ports: Vec<OpenPort>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanDiffReport {
    pub baseline_scan_id: String,
    pub target_scan_id: String,
    pub baseline_target_url: String,
    pub target_target_url: String,
    pub different_targets: bool,
    pub baseline_scanned_at: String,
    pub target_scanned_at: String,
    pub baseline_score: u32,
    pub target_score: u32,
    pub score_delta: i64,
    pub severity_delta: SeverityDelta,
    pub added_findings: Vec<FindingDiff>,
    pub resolved_findings: Vec<FindingDiff>,
    pub changed_findings: Vec<FindingDiff>,
    pub unchanged_findings: Vec<FindingDiff>,
    pub technologies_added: Vec<String>,
    pub technologies_removed: Vec<String>,
    #[serde(default)]
    pub port_diff: Option<PortDiff>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WatchdogAlertPayload {
    pub target_url: String,
    pub new_score: u32,
    pub previous_score: u32,
    pub critical_count: usize,
    pub baseline_scan_id: Option<String>,
    pub current_scan_id: String,
    pub added_count: usize,
    pub resolved_count: usize,
    pub top_added_findings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wordlist_record_camel_case_deserialization() {
        let json = r#"{
            "id": "wl_123",
            "name": "Custom Admin",
            "category": "custom",
            "description": "Admin test paths",
            "paths": ["/admin", "/login"],
            "itemCount": 2,
            "isCustom": true,
            "createdAt": "2026-09-27T00:00:00Z",
            "updatedAt": "2026-09-27T00:00:00Z"
        }"#;

        let rec: WordlistRecord =
            serde_json::from_str(json).expect("Failed to deserialize WordlistRecord");
        assert_eq!(rec.id, "wl_123");
        assert_eq!(rec.item_count, 2);
        assert!(rec.is_custom);
        assert_eq!(rec.created_at, "2026-09-27T00:00:00Z");
    }

    #[test]
    fn test_dynamic_wordlist_params_camel_case() {
        let json = r#"{
            "baseWords": ["admin", "api"],
            "directories": ["v1"],
            "extensions": ["json"],
            "includeDotfiles": true,
            "includeBackups": true
        }"#;

        let params: DynamicWordlistParams =
            serde_json::from_str(json).expect("Failed to deserialize DynamicWordlistParams");
        assert_eq!(params.base_words, vec!["admin", "api"]);
        assert!(params.include_dotfiles);
        assert!(params.include_backups);
    }

    #[test]
    fn test_grade_for_score_thresholds() {
        assert_eq!(grade_for_score(100), "A+");
        assert_eq!(grade_for_score(95), "A+");
        assert_eq!(grade_for_score(94), "A");
        assert_eq!(grade_for_score(90), "A");
        assert_eq!(grade_for_score(89), "B+");
        assert_eq!(grade_for_score(85), "B+");
        assert_eq!(grade_for_score(80), "B+");
        assert_eq!(grade_for_score(79), "B");
        assert_eq!(grade_for_score(70), "B");
        assert_eq!(grade_for_score(69), "C");
        assert_eq!(grade_for_score(60), "C");
        assert_eq!(grade_for_score(59), "D");
        assert_eq!(grade_for_score(50), "D");
        assert_eq!(grade_for_score(49), "F");
        assert_eq!(grade_for_score(0), "F");
    }

    #[test]
    fn test_legacy_scan_report_deserialization() {
        let legacy_json = r#"{
            "id": "scan_1700000000000",
            "target_url": "https://example.com/",
            "scanned_at": "2025-01-01T00:00:00Z",
            "status_code": 200,
            "response_time_ms": 120,
            "security_score": 85,
            "total_findings": 1,
            "critical_count": 0,
            "high_count": 1,
            "medium_count": 0,
            "low_count": 0,
            "info_count": 0,
            "findings": [
                {
                    "id": "missing-csp",
                    "title": "Missing Content-Security-Policy (CSP) Header",
                    "severity": "high",
                    "category": "security_headers",
                    "description": "No CSP header",
                    "impact": "XSS risk",
                    "remediation": "Add CSP",
                    "evidence": null,
                    "owasp_category": "A05:2021-Security Misconfiguration",
                    "cve_id": null,
                    "references": ["https://owasp.org/www-project-secure-headers/"]
                }
            ],
            "server_info": "nginx",
            "technologies_detected": ["Server: nginx"],
            "response_headers": [["server", "nginx"]]
        }"#;

        let report: ScanReport =
            serde_json::from_str(legacy_json).expect("Failed to deserialize legacy ScanReport");
        assert_eq!(report.id, "scan_1700000000000");
        assert_eq!(report.security_score, 85);
        assert_eq!(report.security_grade, "");
        assert_eq!(report.severity_deductions, None);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].cvss_score, None);
        assert_eq!(report.findings[0].repro_command, None);
    }

    #[test]
    fn test_scan_options_allow_insecure_tls_defaults_strict() {
        let default_opts = ScanOptions::default();
        assert_eq!(default_opts.allow_insecure_tls, None);
        assert!(!default_opts.allow_insecure_tls.unwrap_or(false));

        let empty_json: ScanOptions =
            serde_json::from_str("{}").expect("Failed to deserialize empty ScanOptions");
        assert_eq!(empty_json.allow_insecure_tls, None);

        let snake_json: ScanOptions = serde_json::from_str(r#"{"allow_insecure_tls": true}"#)
            .expect("Failed to deserialize snake_case allow_insecure_tls");
        assert_eq!(snake_json.allow_insecure_tls, Some(true));

        let camel_json: ScanOptions = serde_json::from_str(r#"{"allowInsecureTls": true}"#)
            .expect("Failed to deserialize camelCase allowInsecureTls");
        assert_eq!(camel_json.allow_insecure_tls, Some(true));
    }
}
