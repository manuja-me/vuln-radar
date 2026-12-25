use crate::models::{
    Category, DiffStatus, Finding, FindingDiff, OpenPort, PortDiff, ScanDiffReport, ScanReport,
    SeverityDelta, WatchdogAlertPayload,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

fn normalized_fallback_key(finding: &Finding) -> (Category, String) {
    (finding.category, finding.title.trim().to_lowercase())
}

fn sort_finding_diffs(items: &mut [FindingDiff]) {
    items.sort_by(|a, b| {
        b.finding
            .severity
            .rank()
            .cmp(&a.finding.severity.rank())
            .then_with(|| a.finding.title.cmp(&b.finding.title))
            .then_with(|| a.finding.id.cmp(&b.finding.id))
    });
}

fn classify_matched_pair(baseline: &Finding, target: &Finding) -> FindingDiff {
    let severity_changed = baseline.severity != target.severity;
    let evidence_changed = baseline.evidence != target.evidence;

    if severity_changed || evidence_changed {
        FindingDiff {
            status: DiffStatus::Changed,
            finding: target.clone(),
            previous_severity: if severity_changed {
                Some(baseline.severity)
            } else {
                None
            },
            previous_evidence: if evidence_changed {
                baseline.evidence.clone()
            } else {
                None
            },
        }
    } else {
        FindingDiff {
            status: DiffStatus::Unchanged,
            finding: target.clone(),
            previous_severity: None,
            previous_evidence: None,
        }
    }
}

/// Deterministically compares two `ScanReport` snapshots (`baseline` -> `target`).
///
/// Findings are matched first by non-empty `Finding.id`, and any remaining unmatched findings
/// fall back to matching by `(category, title)` so older snapshots remain compatible.
pub fn compare_reports(baseline: &ScanReport, target: &ScanReport) -> ScanDiffReport {
    let mut baseline_by_id: HashMap<String, VecDeque<usize>> = HashMap::new();
    for (idx, f) in baseline.findings.iter().enumerate() {
        let trimmed_id = f.id.trim();
        if !trimmed_id.is_empty() {
            baseline_by_id
                .entry(trimmed_id.to_string())
                .or_default()
                .push_back(idx);
        }
    }

    let mut matched_baseline = vec![false; baseline.findings.len()];
    let mut matched_target = vec![false; target.findings.len()];

    let mut added_findings = Vec::new();
    let mut resolved_findings = Vec::new();
    let mut changed_findings = Vec::new();
    let mut unchanged_findings = Vec::new();

    // Pass 1: Match deterministically by non-empty Finding.id
    for (t_idx, t_finding) in target.findings.iter().enumerate() {
        let trimmed_id = t_finding.id.trim();
        if trimmed_id.is_empty() {
            continue;
        }
        if let Some(queue) = baseline_by_id.get_mut(trimmed_id) {
            if let Some(b_idx) = queue.pop_front() {
                matched_baseline[b_idx] = true;
                matched_target[t_idx] = true;
                let diff_item = classify_matched_pair(&baseline.findings[b_idx], t_finding);
                match diff_item.status {
                    DiffStatus::Changed => changed_findings.push(diff_item),
                    DiffStatus::Unchanged => unchanged_findings.push(diff_item),
                    _ => {}
                }
            }
        }
    }

    // Pass 2: Fallback match remaining unmatched findings by (category, normalized title)
    let mut baseline_by_fallback: HashMap<(Category, String), VecDeque<usize>> = HashMap::new();
    for (b_idx, b_finding) in baseline.findings.iter().enumerate() {
        if !matched_baseline[b_idx] {
            baseline_by_fallback
                .entry(normalized_fallback_key(b_finding))
                .or_default()
                .push_back(b_idx);
        }
    }

    for (t_idx, t_finding) in target.findings.iter().enumerate() {
        if matched_target[t_idx] {
            continue;
        }
        let key = normalized_fallback_key(t_finding);
        if let Some(queue) = baseline_by_fallback.get_mut(&key) {
            if let Some(b_idx) = queue.pop_front() {
                matched_baseline[b_idx] = true;
                matched_target[t_idx] = true;
                let diff_item = classify_matched_pair(&baseline.findings[b_idx], t_finding);
                match diff_item.status {
                    DiffStatus::Changed => changed_findings.push(diff_item),
                    DiffStatus::Unchanged => unchanged_findings.push(diff_item),
                    _ => {}
                }
            }
        }
    }

    // Unmatched target findings -> Added
    for (t_idx, t_finding) in target.findings.iter().enumerate() {
        if !matched_target[t_idx] {
            added_findings.push(FindingDiff {
                status: DiffStatus::Added,
                finding: t_finding.clone(),
                previous_severity: None,
                previous_evidence: None,
            });
        }
    }

    // Unmatched baseline findings -> Resolved
    for (b_idx, b_finding) in baseline.findings.iter().enumerate() {
        if !matched_baseline[b_idx] {
            resolved_findings.push(FindingDiff {
                status: DiffStatus::Resolved,
                finding: b_finding.clone(),
                previous_severity: None,
                previous_evidence: None,
            });
        }
    }

    sort_finding_diffs(&mut added_findings);
    sort_finding_diffs(&mut resolved_findings);
    sort_finding_diffs(&mut changed_findings);
    sort_finding_diffs(&mut unchanged_findings);

    let score_delta = target.security_score as i64 - baseline.security_score as i64;
    let severity_delta = SeverityDelta {
        total: target.total_findings as i64 - baseline.total_findings as i64,
        critical: target.critical_count as i64 - baseline.critical_count as i64,
        high: target.high_count as i64 - baseline.high_count as i64,
        medium: target.medium_count as i64 - baseline.medium_count as i64,
        low: target.low_count as i64 - baseline.low_count as i64,
        info: target.info_count as i64 - baseline.info_count as i64,
    };

    // Technology deltas (sorted deterministically via BTreeSet)
    let base_techs: BTreeSet<String> = baseline
        .technologies_detected
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let target_techs: BTreeSet<String> = target
        .technologies_detected
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let technologies_added: Vec<String> = target_techs.difference(&base_techs).cloned().collect();
    let technologies_removed: Vec<String> = base_techs.difference(&target_techs).cloned().collect();

    // Open port deltas when both snapshots include port_report
    let port_diff = match (&baseline.port_report, &target.port_report) {
        (Some(base_ports), Some(target_ports)) => {
            let base_map: BTreeMap<(u16, String), &OpenPort> = base_ports
                .open_ports
                .iter()
                .map(|p| ((p.port, p.protocol.to_lowercase()), p))
                .collect();
            let target_map: BTreeMap<(u16, String), &OpenPort> = target_ports
                .open_ports
                .iter()
                .map(|p| ((p.port, p.protocol.to_lowercase()), p))
                .collect();

            let added_ports: Vec<OpenPort> = target_map
                .iter()
                .filter(|(k, _)| !base_map.contains_key(*k))
                .map(|(_, v)| (*v).clone())
                .collect();
            let removed_ports: Vec<OpenPort> = base_map
                .iter()
                .filter(|(k, _)| !target_map.contains_key(*k))
                .map(|(_, v)| (*v).clone())
                .collect();

            Some(PortDiff {
                added_ports,
                removed_ports,
            })
        }
        _ => None,
    };

    let different_targets = baseline.target_url.trim().trim_end_matches('/')
        != target.target_url.trim().trim_end_matches('/');

    ScanDiffReport {
        baseline_scan_id: baseline.id.clone(),
        target_scan_id: target.id.clone(),
        baseline_target_url: baseline.target_url.clone(),
        target_target_url: target.target_url.clone(),
        different_targets,
        baseline_scanned_at: baseline.scanned_at.clone(),
        target_scanned_at: target.scanned_at.clone(),
        baseline_score: baseline.security_score,
        target_score: target.security_score,
        score_delta,
        severity_delta,
        added_findings,
        resolved_findings,
        changed_findings,
        unchanged_findings,
        technologies_added,
        technologies_removed,
        port_diff,
    }
}

/// Builds a `WatchdogAlertPayload` if the scan regressed or detected critical findings.
pub fn build_watchdog_alert_payload(
    target_url: &str,
    monitor_last_score: Option<u32>,
    previous_scan: Option<&ScanReport>,
    current_report: &ScanReport,
) -> Option<WatchdogAlertPayload> {
    let previous_score = monitor_last_score
        .or_else(|| previous_scan.map(|s| s.security_score))
        .unwrap_or(current_report.security_score);

    if current_report.security_score >= previous_score && current_report.critical_count == 0 {
        return None;
    }

    let (baseline_scan_id, added_count, resolved_count, top_added_findings) =
        if let Some(prev) = previous_scan {
            let diff = compare_reports(prev, current_report);
            let top_titles = diff
                .added_findings
                .iter()
                .take(3)
                .map(|item| item.finding.title.clone())
                .collect();
            (
                Some(prev.id.clone()),
                diff.added_findings.len(),
                diff.resolved_findings.len(),
                top_titles,
            )
        } else {
            (None, 0, 0, Vec::new())
        };

    Some(WatchdogAlertPayload {
        target_url: target_url.to_string(),
        new_score: current_report.security_score,
        previous_score,
        critical_count: current_report.critical_count,
        baseline_scan_id,
        current_scan_id: current_report.id.clone(),
        added_count,
        resolved_count,
        top_added_findings,
    })
}

fn format_signed(val: i64) -> String {
    if val > 0 {
        format!("+{}", val)
    } else {
        val.to_string()
    }
}

/// Renders a `ScanDiffReport` into a structured Markdown summary.
pub fn render_diff_markdown(diff: &ScanDiffReport) -> String {
    let mut md = format!(
        "# Scan Comparison Report: {}\n\n",
        if diff.different_targets {
            format!("{} vs {}", diff.baseline_target_url, diff.target_target_url)
        } else {
            diff.target_target_url.clone()
        }
    );

    if diff.different_targets {
        md.push_str(&format!(
            "> **Note**: Comparing snapshots from two different target URLs (`{}` vs `{}`).\n\n",
            diff.baseline_target_url, diff.target_target_url
        ));
    }

    md.push_str(&format!(
        "- **Baseline Scan**: `{}` ({})\n\
         - **Target Scan**: `{}` ({})\n\
         - **Security Score**: {} → {} ({})\n\
         - **Findings Summary**: +{} Added, -{} Resolved, {} Changed, {} Unchanged\n\n",
        diff.baseline_scan_id,
        diff.baseline_scanned_at,
        diff.target_scan_id,
        diff.target_scanned_at,
        diff.baseline_score,
        diff.target_score,
        format_signed(diff.score_delta),
        diff.added_findings.len(),
        diff.resolved_findings.len(),
        diff.changed_findings.len(),
        diff.unchanged_findings.len()
    ));

    md.push_str(
        "## Severity Deltas\n\n\
         | Severity | Delta |\n\
         | --- | --- |\n",
    );
    md.push_str(&format!(
        "| Critical | {} |\n\
         | High | {} |\n\
         | Medium | {} |\n\
         | Low | {} |\n\
         | Info | {} |\n\
         | **Total** | **{}** |\n\n",
        format_signed(diff.severity_delta.critical),
        format_signed(diff.severity_delta.high),
        format_signed(diff.severity_delta.medium),
        format_signed(diff.severity_delta.low),
        format_signed(diff.severity_delta.info),
        format_signed(diff.severity_delta.total),
    ));

    if !diff.technologies_added.is_empty() || !diff.technologies_removed.is_empty() {
        md.push_str("## Technology Changes\n\n");
        for tech in &diff.technologies_added {
            md.push_str(&format!("- `+` {}\n", tech));
        }
        for tech in &diff.technologies_removed {
            md.push_str(&format!("- `-` {}\n", tech));
        }
        md.push('\n');
    }

    if let Some(ports) = &diff.port_diff {
        if !ports.added_ports.is_empty() || !ports.removed_ports.is_empty() {
            md.push_str("## Open Port Changes\n\n");
            for p in &ports.added_ports {
                md.push_str(&format!(
                    "- `+` {}/{} ({}) — {}\n",
                    p.port,
                    p.protocol.to_uppercase(),
                    p.service,
                    if p.is_risky { "RISKY" } else { "STANDARD" }
                ));
            }
            for p in &ports.removed_ports {
                md.push_str(&format!(
                    "- `-` {}/{} ({}) — {}\n",
                    p.port,
                    p.protocol.to_uppercase(),
                    p.service,
                    if p.is_risky { "RISKY" } else { "STANDARD" }
                ));
            }
            md.push('\n');
        }
    }

    md.push_str(&format!(
        "## Added Findings ({})\n\n",
        diff.added_findings.len()
    ));
    if diff.added_findings.is_empty() {
        md.push_str("_None._\n\n");
    } else {
        for item in &diff.added_findings {
            let f = &item.finding;
            md.push_str(&format!(
                "- **[{:?}] {}** (`{}`)\n  - {}\n",
                f.severity, f.title, f.owasp_category, f.description
            ));
            if let Some(ev) = &f.evidence {
                md.push_str(&format!("  - Evidence: `{}`\n", ev));
            }
        }
        md.push('\n');
    }

    md.push_str(&format!(
        "## Resolved Findings ({})\n\n",
        diff.resolved_findings.len()
    ));
    if diff.resolved_findings.is_empty() {
        md.push_str("_None._\n\n");
    } else {
        for item in &diff.resolved_findings {
            let f = &item.finding;
            md.push_str(&format!(
                "- **[{:?}] {}** (`{}`)\n",
                f.severity, f.title, f.owasp_category
            ));
        }
        md.push('\n');
    }

    md.push_str(&format!(
        "## Changed Findings ({})\n\n",
        diff.changed_findings.len()
    ));
    if diff.changed_findings.is_empty() {
        md.push_str("_None._\n\n");
    } else {
        for item in &diff.changed_findings {
            let f = &item.finding;
            md.push_str(&format!("- **[{:?}] {}**\n", f.severity, f.title));
            if let Some(prev_sev) = item.previous_severity {
                md.push_str(&format!(
                    "  - Severity changed: `{:?}` → `{:?}`\n",
                    prev_sev, f.severity
                ));
            }
            if item.previous_evidence.is_some() || f.evidence.is_some() {
                let before = item.previous_evidence.as_deref().unwrap_or("None");
                let after = f.evidence.as_deref().unwrap_or("None");
                if before != after {
                    md.push_str(&format!(
                        "  - Evidence changed: `{}` → `{}`\n",
                        before, after
                    ));
                }
            }
        }
        md.push('\n');
    }

    md.push_str(&format!(
        "## Unchanged Findings ({})\n\n",
        diff.unchanged_findings.len()
    ));
    if diff.unchanged_findings.is_empty() {
        md.push_str("_None._\n");
    } else {
        for item in &diff.unchanged_findings {
            let f = &item.finding;
            md.push_str(&format!("- [{:?}] {}\n", f.severity, f.title));
        }
    }

    md
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{PortScanReport, Severity};

    fn make_finding(
        id: &str,
        title: &str,
        severity: Severity,
        category: Category,
        evidence: Option<&str>,
    ) -> Finding {
        let mut f = Finding::new(
            id,
            title,
            severity,
            category,
            "Description",
            "Impact",
            "Remediation",
            "A05:2021",
        );
        if let Some(ev) = evidence {
            f = f.with_evidence(ev);
        }
        f
    }

    fn make_report(
        id: &str,
        target_url: &str,
        scanned_at: &str,
        score: u32,
        findings: Vec<Finding>,
        techs: Vec<&str>,
        ports: Option<Vec<OpenPort>>,
    ) -> ScanReport {
        let critical_count = findings
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .count();
        let high_count = findings
            .iter()
            .filter(|f| f.severity == Severity::High)
            .count();
        let medium_count = findings
            .iter()
            .filter(|f| f.severity == Severity::Medium)
            .count();
        let low_count = findings
            .iter()
            .filter(|f| f.severity == Severity::Low)
            .count();
        let info_count = findings
            .iter()
            .filter(|f| f.severity == Severity::Info)
            .count();

        ScanReport {
            id: id.to_string(),
            target_url: target_url.to_string(),
            scanned_at: scanned_at.to_string(),
            status_code: 200,
            response_time_ms: 120,
            security_score: score,
            security_grade: crate::models::grade_for_score(score).to_string(),
            severity_deductions: None,
            total_findings: findings.len(),
            critical_count,
            high_count,
            medium_count,
            low_count,
            info_count,
            suppressed_count: 0,
            findings,
            server_info: Some("nginx".to_string()),
            technologies_detected: techs.into_iter().map(String::from).collect(),
            response_headers: vec![],
            subdomains: vec![],
            dns_security: None,
            endpoint_report: None,
            port_report: ports.map(|open_ports| PortScanReport {
                host: "example.com".to_string(),
                ip_address: Some("93.184.216.34".to_string()),
                scanned_ports_count: 20,
                open_ports_count: open_ports.len(),
                open_ports,
                scan_duration_ms: 300,
            }),
        }
    }

    fn make_port(port: u16, service: &str, is_risky: bool) -> OpenPort {
        OpenPort {
            port,
            protocol: "tcp".to_string(),
            service: service.to_string(),
            state: "open".to_string(),
            banner: None,
            is_risky,
            description: format!("{} service", service),
        }
    }

    #[test]
    fn test_compare_reports_classifies_all_statuses_and_deltas() {
        let baseline = make_report(
            "scan_1",
            "https://example.com",
            "2026-12-01T10:00:00Z",
            72,
            vec![
                make_finding(
                    "hdr-csp",
                    "Missing CSP",
                    Severity::High,
                    Category::SecurityHeaders,
                    Some("No Content-Security-Policy header"),
                ),
                make_finding(
                    "hdr-hsts",
                    "Missing HSTS",
                    Severity::Medium,
                    Category::SecurityHeaders,
                    Some("No HSTS"),
                ),
                make_finding(
                    "cookie-sec",
                    "Insecure Cookie",
                    Severity::Low,
                    Category::CookieSecurity,
                    Some("Set-Cookie: sid=1"),
                ),
                make_finding(
                    "old-id-1",
                    "Legacy Fallback Finding",
                    Severity::Medium,
                    Category::InformationDisclosure,
                    Some("Server: nginx/1.18"),
                ),
            ],
            vec!["nginx", "jQuery 3.5"],
            Some(vec![
                make_port(80, "http", false),
                make_port(6379, "redis", true),
            ]),
        );

        let target = make_report(
            "scan_2",
            "https://example.com",
            "2026-12-02T10:00:00Z",
            65,
            vec![
                // Unchanged (matched by ID)
                make_finding(
                    "hdr-hsts",
                    "Missing HSTS",
                    Severity::Medium,
                    Category::SecurityHeaders,
                    Some("No HSTS"),
                ),
                // Changed severity & evidence (matched by ID)
                make_finding(
                    "cookie-sec",
                    "Insecure Cookie",
                    Severity::High,
                    Category::CookieSecurity,
                    Some("Set-Cookie: sid=2; SameSite=None"),
                ),
                // Changed evidence (matched by fallback category + title despite different ID)
                make_finding(
                    "new-id-99",
                    "Legacy Fallback Finding",
                    Severity::Medium,
                    Category::InformationDisclosure,
                    Some("Server: nginx/1.24"),
                ),
                // Added
                make_finding(
                    "cors-wild",
                    "Wildcard CORS",
                    Severity::Critical,
                    Category::CorsMisconfiguration,
                    Some("Access-Control-Allow-Origin: *"),
                ),
            ],
            vec!["nginx", "Cloudflare"],
            Some(vec![
                make_port(80, "http", false),
                make_port(443, "https", false),
            ]),
        );

        let diff = compare_reports(&baseline, &target);

        assert!(!diff.different_targets);
        assert_eq!(diff.score_delta, -7);
        assert_eq!(diff.severity_delta.critical, 1);
        assert_eq!(diff.severity_delta.high, 0);
        assert_eq!(diff.severity_delta.medium, 0);
        assert_eq!(diff.severity_delta.low, -1);
        assert_eq!(diff.severity_delta.total, 0);

        assert_eq!(diff.added_findings.len(), 1);
        assert_eq!(diff.added_findings[0].finding.id, "cors-wild");
        assert_eq!(diff.added_findings[0].status, DiffStatus::Added);

        assert_eq!(diff.resolved_findings.len(), 1);
        assert_eq!(diff.resolved_findings[0].finding.id, "hdr-csp");
        assert_eq!(diff.resolved_findings[0].status, DiffStatus::Resolved);

        assert_eq!(diff.changed_findings.len(), 2);
        // Sorted by severity descending: High ("Insecure Cookie") before Medium ("Legacy Fallback Finding")
        assert_eq!(diff.changed_findings[0].finding.id, "cookie-sec");
        assert_eq!(
            diff.changed_findings[0].previous_severity,
            Some(Severity::Low)
        );
        assert_eq!(
            diff.changed_findings[0].previous_evidence.as_deref(),
            Some("Set-Cookie: sid=1")
        );
        assert_eq!(diff.changed_findings[1].finding.id, "new-id-99");
        assert_eq!(diff.changed_findings[1].previous_severity, None);
        assert_eq!(
            diff.changed_findings[1].previous_evidence.as_deref(),
            Some("Server: nginx/1.18")
        );

        assert_eq!(diff.unchanged_findings.len(), 1);
        assert_eq!(diff.unchanged_findings[0].finding.id, "hdr-hsts");

        assert_eq!(diff.technologies_added, vec!["Cloudflare"]);
        assert_eq!(diff.technologies_removed, vec!["jQuery 3.5"]);

        let port_diff = diff.port_diff.expect("port_diff should be present");
        assert_eq!(port_diff.added_ports.len(), 1);
        assert_eq!(port_diff.added_ports[0].port, 443);
        assert_eq!(port_diff.removed_ports.len(), 1);
        assert_eq!(port_diff.removed_ports[0].port, 6379);
    }

    #[test]
    fn test_compare_reports_different_targets_and_missing_ports() {
        let a = make_report(
            "a",
            "https://alpha.example.com",
            "2026-12-01T00:00:00Z",
            90,
            vec![],
            vec![],
            Some(vec![make_port(443, "https", false)]),
        );
        let b = make_report(
            "b",
            "https://beta.example.com",
            "2026-12-02T00:00:00Z",
            95,
            vec![],
            vec![],
            None,
        );

        let diff = compare_reports(&a, &b);
        assert!(diff.different_targets);
        assert!(diff.port_diff.is_none());
        assert_eq!(diff.score_delta, 5);
    }

    #[test]
    fn test_render_diff_markdown_contains_key_sections() {
        let baseline = make_report(
            "scan_base",
            "https://example.com",
            "2026-12-01T08:00:00Z",
            85,
            vec![make_finding(
                "f1",
                "Missing HSTS",
                Severity::Medium,
                Category::SecurityHeaders,
                None,
            )],
            vec!["nginx"],
            None,
        );
        let target = make_report(
            "scan_new",
            "https://example.com",
            "2026-12-02T08:00:00Z",
            60,
            vec![make_finding(
                "f2",
                "Exposed .env file",
                Severity::Critical,
                Category::EndpointExposure,
                Some("HTTP 200 /.env"),
            )],
            vec!["nginx", "PHP"],
            None,
        );

        let diff = compare_reports(&baseline, &target);
        let md = render_diff_markdown(&diff);

        assert!(md.contains("2026-12-01T08:00:00Z"));
        assert!(md.contains("2026-12-02T08:00:00Z"));
        assert!(md.contains("85 → 60 (-25)"));
        assert!(md.contains("## Added Findings (1)"));
        assert!(md.contains("Exposed .env file"));
        assert!(md.contains("## Resolved Findings (1)"));
        assert!(md.contains("Missing HSTS"));
    }

    #[test]
    fn test_build_watchdog_alert_payload_populates_deltas_and_top_3() {
        let prev = make_report(
            "scan_prev",
            "https://example.com",
            "2026-12-01T08:00:00Z",
            90,
            vec![make_finding(
                "old-1",
                "Old Low Issue",
                Severity::Low,
                Category::SecurityHeaders,
                None,
            )],
            vec![],
            None,
        );

        let curr = make_report(
            "scan_curr",
            "https://example.com",
            "2026-12-02T08:00:00Z",
            45,
            vec![
                make_finding(
                    "a1",
                    "Low Added",
                    Severity::Low,
                    Category::DomSecurity,
                    None,
                ),
                make_finding(
                    "a2",
                    "Critical RCE",
                    Severity::Critical,
                    Category::RceRisk,
                    None,
                ),
                make_finding(
                    "a3",
                    "High CORS",
                    Severity::High,
                    Category::CorsMisconfiguration,
                    None,
                ),
                make_finding(
                    "a4",
                    "Medium CSP",
                    Severity::Medium,
                    Category::SecurityHeaders,
                    None,
                ),
            ],
            vec![],
            None,
        );

        let payload =
            build_watchdog_alert_payload("https://example.com", Some(90), Some(&prev), &curr)
                .expect("Expected regression alert payload");

        assert_eq!(payload.baseline_scan_id.as_deref(), Some("scan_prev"));
        assert_eq!(payload.current_scan_id, "scan_curr");
        assert_eq!(payload.added_count, 4);
        assert_eq!(payload.resolved_count, 1);
        assert_eq!(
            payload.top_added_findings,
            vec!["Critical RCE", "High CORS", "Medium CSP"]
        );
    }

    #[test]
    fn test_build_watchdog_alert_payload_returns_none_when_improved_and_no_critical() {
        let prev = make_report(
            "scan_prev",
            "https://example.com",
            "2026-12-01T08:00:00Z",
            80,
            vec![],
            vec![],
            None,
        );
        let curr = make_report(
            "scan_curr",
            "https://example.com",
            "2026-12-02T08:00:00Z",
            95,
            vec![],
            vec![],
            None,
        );

        let payload =
            build_watchdog_alert_payload("https://example.com", Some(80), Some(&prev), &curr);
        assert!(payload.is_none());
    }
}
