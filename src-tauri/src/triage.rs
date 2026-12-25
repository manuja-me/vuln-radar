use crate::models::{ScanReport, Severity, TriageRule, TriageStatus};
use url::Url;

/// Normalizes a target URL or host string into a consistent host scope key.
///
/// - Preserves `"*"` for explicit global wildcard rules.
/// - Matches `http` and `https` targets consistently by lowercase hostname.
/// - Includes the port only when non-default (not 80 or 443).
pub fn normalize_host_scope(target: &str) -> String {
    let trimmed = target.trim();
    if trimmed == "*" {
        return "*".to_string();
    }
    if trimmed.is_empty() {
        return String::new();
    }

    let candidate = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("https://{}", trimmed)
    };

    if let Ok(parsed) = Url::parse(&candidate) {
        if let Some(host) = parsed.host_str() {
            let lower_host = host.to_lowercase();
            let port_opt = parsed.port().filter(|&p| p != 80 && p != 443);
            return match port_opt {
                Some(port) => format!("{}:{}", lower_host, port),
                None => lower_host,
            };
        }
    }

    trimmed
        .to_lowercase()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .to_string()
}

/// Applies active triage rules to all findings in a scan report and recalculates metrics.
///
/// Matching precedence when multiple rules match a finding:
/// 1. Exact normalized host rule over global `"*"` wildcard rule.
/// 2. Rule with a non-empty `evidence_match` substring over a generic rule.
/// 3. Most recently updated rule (`updated_at` descending).
pub fn apply_triage_rules(report: &mut ScanReport, rules: &[TriageRule]) {
    let target_host = normalize_host_scope(&report.target_url);

    for finding in &mut report.findings {
        finding.triage_status = TriageStatus::Open;
        finding.triage_note = None;
        finding.triage_rule_id = None;

        let mut best_rule: Option<(&TriageRule, u8)> = None;

        for rule in rules {
            if rule.finding_id != finding.id {
                continue;
            }

            let rule_scope = normalize_host_scope(&rule.host_scope);
            let is_exact_host = !target_host.is_empty() && rule_scope == target_host;
            let is_global = rule_scope == "*";
            if !is_exact_host && !is_global {
                continue;
            }

            let evidence_needle = rule
                .evidence_match
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            if let Some(needle) = evidence_needle {
                let matched_evidence = finding
                    .evidence
                    .as_deref()
                    .map(|ev| ev.to_lowercase().contains(&needle.to_lowercase()))
                    .unwrap_or(false);
                if !matched_evidence {
                    continue;
                }
            }

            // Specificity rank: host match (2) + evidence match (1)
            let rank = (if is_exact_host { 2 } else { 0 })
                + (if evidence_needle.is_some() { 1 } else { 0 });

            let is_better = match best_rule {
                None => true,
                Some((current, current_rank)) => {
                    rank > current_rank
                        || (rank == current_rank && rule.updated_at > current.updated_at)
                }
            };

            if is_better {
                best_rule = Some((rule, rank));
            }
        }

        if let Some((rule, _)) = best_rule {
            finding.triage_status = rule.status;
            finding.triage_note = rule.note.clone();
            finding.triage_rule_id = Some(rule.id.clone());
        }
    }

    recalculate_report_metrics(report);
}

/// Recalculates active severity counts, suppressed count, total active findings,
/// and `security_score` excluding suppressed findings (`false_positive`, `accepted_risk`).
pub fn recalculate_report_metrics(report: &mut ScanReport) {
    let mut critical_count = 0usize;
    let mut high_count = 0usize;
    let mut medium_count = 0usize;
    let mut low_count = 0usize;
    let mut info_count = 0usize;
    let mut suppressed_count = 0usize;
    let mut deductions = crate::models::SeverityDeductions::default();

    for finding in &report.findings {
        if finding.triage_status.is_suppressed() {
            suppressed_count += 1;
            continue;
        }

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
    report.critical_count = critical_count;
    report.high_count = high_count;
    report.medium_count = medium_count;
    report.low_count = low_count;
    report.info_count = info_count;
    report.suppressed_count = suppressed_count;
    report.total_findings = critical_count + high_count + medium_count + low_count + info_count;
    report.security_score = security_score;
    report.security_grade = crate::models::grade_for_score(security_score).to_string();
    report.severity_deductions = Some(deductions);
}

/// Determines whether Watchdog should emit an alert for a completed scan report.
/// Alerts fire only on unsuppressed critical findings or drops in the recalculated security score.
pub fn should_emit_watchdog_alert(previous_score: Option<u32>, report: &ScanReport) -> bool {
    let prev = previous_score.unwrap_or(report.security_score);
    report.security_score < prev || report.critical_count > 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Category, Finding};

    fn make_report(target_url: &str, findings: Vec<Finding>) -> ScanReport {
        let mut report = ScanReport {
            id: "scan_test".to_string(),
            target_url: target_url.to_string(),
            scanned_at: "2026-10-01T00:00:00Z".to_string(),
            status_code: 200,
            response_time_ms: 42,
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
            findings,
            server_info: None,
            technologies_detected: Vec::new(),
            response_headers: Vec::new(),
            subdomains: Vec::new(),
            dns_security: None,
            endpoint_report: None,
            port_report: None,
        };
        recalculate_report_metrics(&mut report);
        report
    }

    fn make_rule(
        id: &str,
        host_scope: &str,
        finding_id: &str,
        evidence_match: Option<&str>,
        status: TriageStatus,
        note: Option<&str>,
    ) -> TriageRule {
        TriageRule {
            id: id.to_string(),
            host_scope: host_scope.to_string(),
            finding_id: finding_id.to_string(),
            evidence_match: evidence_match.map(|s| s.to_string()),
            status,
            note: note.map(|s| s.to_string()),
            created_at: "2026-10-01T00:00:00Z".to_string(),
            updated_at: "2026-10-01T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn test_normalize_host_scope_consistency() {
        assert_eq!(
            normalize_host_scope("https://Example.COM/path?a=1"),
            "example.com"
        );
        assert_eq!(
            normalize_host_scope("http://example.com:80/login"),
            "example.com"
        );
        assert_eq!(
            normalize_host_scope("https://example.com:443"),
            "example.com"
        );
        assert_eq!(
            normalize_host_scope("http://localhost:8000/api"),
            "localhost:8000"
        );
        assert_eq!(
            normalize_host_scope("https://staging.example.com:8443"),
            "staging.example.com:8443"
        );
        assert_eq!(normalize_host_scope("example.com"), "example.com");
        assert_eq!(normalize_host_scope("*"), "*");
    }

    #[test]
    fn test_apply_triage_rules_and_score_recalculation() {
        let f1 = Finding::new(
            "port-telnet-exposed",
            "Telnet Exposed",
            Severity::Critical,
            Category::PortExposure,
            "desc",
            "impact",
            "rem",
            "A05",
        )
        .with_evidence("Port 23 open");
        let f2 = Finding::new(
            "missing-csp",
            "Missing CSP",
            Severity::High,
            Category::SecurityHeaders,
            "desc",
            "impact",
            "rem",
            "A05",
        );

        let mut report = make_report("https://staging.example.com/app", vec![f1, f2]);
        assert_eq!(report.security_score, 60); // 100 - 25 - 15
        assert_eq!(report.critical_count, 1);
        assert_eq!(report.high_count, 1);
        assert_eq!(report.suppressed_count, 0);

        let rules = vec![make_rule(
            "tr_1",
            "http://STAGING.example.com",
            "port-telnet-exposed",
            None,
            TriageStatus::FalsePositive,
            Some("Internal bastion only"),
        )];

        apply_triage_rules(&mut report, &rules);
        assert_eq!(report.security_score, 85); // 100 - 15
        assert_eq!(report.critical_count, 0);
        assert_eq!(report.high_count, 1);
        assert_eq!(report.total_findings, 1);
        assert_eq!(report.suppressed_count, 1);
        assert_eq!(
            report.findings[0].triage_status,
            TriageStatus::FalsePositive
        );
        assert_eq!(
            report.findings[0].triage_note.as_deref(),
            Some("Internal bastion only")
        );
        assert_eq!(report.findings[0].triage_rule_id.as_deref(), Some("tr_1"));
        assert!(!should_emit_watchdog_alert(Some(85), &report));
    }

    #[test]
    fn test_host_rule_overrides_global_rule_and_evidence_matching() {
        let f1 = Finding::new(
            "missing-csp",
            "Missing CSP",
            Severity::High,
            Category::SecurityHeaders,
            "desc",
            "impact",
            "rem",
            "A05",
        )
        .with_evidence("Header missing on /api/v1");

        let mut report = make_report("https://example.com/api/v1", vec![f1]);
        let rules = vec![
            make_rule(
                "tr_global",
                "*",
                "missing-csp",
                None,
                TriageStatus::AcceptedRisk,
                Some("Global exception"),
            ),
            make_rule(
                "tr_host",
                "example.com",
                "missing-csp",
                Some("/api/v1"),
                TriageStatus::Confirmed,
                Some("Must fix on API"),
            ),
        ];

        apply_triage_rules(&mut report, &rules);
        assert_eq!(report.findings[0].triage_status, TriageStatus::Confirmed);
        assert_eq!(
            report.findings[0].triage_rule_id.as_deref(),
            Some("tr_host")
        );
        assert_eq!(report.suppressed_count, 0);
        assert_eq!(report.security_score, 85);
    }

    #[test]
    fn test_historical_finding_json_defaults_to_open() {
        let legacy_json = r#"{
            "id": "missing-csp",
            "title": "Missing CSP",
            "severity": "high",
            "category": "security_headers",
            "description": "No CSP header",
            "impact": "XSS risk",
            "remediation": "Add CSP",
            "evidence": null,
            "owasp_category": "A05:2021",
            "cve_id": null,
            "references": []
        }"#;
        let parsed: Finding =
            serde_json::from_str(legacy_json).expect("legacy finding should deserialize");
        assert_eq!(parsed.triage_status, TriageStatus::Open);
        assert_eq!(parsed.triage_note, None);
        assert_eq!(parsed.triage_rule_id, None);
    }
}
