export type Severity = "critical" | "high" | "medium" | "low" | "info";

export const SEVERITY_DEDUCTIONS: Record<Severity, number> = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 3,
  info: 1,
};

export interface SeverityDeductions {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

/**
 * Canonical letter grade fallback matching `grade_for_score` in `src-tauri/src/models.rs`.
 */
export function gradeForScore(score: number): string {
  if (score >= 95) return "A+";
  if (score >= 90) return "A";
  if (score >= 80) return "B+";
  if (score >= 70) return "B";
  if (score >= 60) return "C";
  if (score >= 50) return "D";
  return "F";
}

export function getSeverityDeductions(report: ScanReport | null): SeverityDeductions {
  if (!report) {
    return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  }
  if (report.severity_deductions) {
    return report.severity_deductions;
  }
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const finding of report.findings) {
    if (isSuppressedStatus(finding.triage_status)) continue;
    counts[finding.severity] += 1;
  }
  return {
    critical: counts.critical * SEVERITY_DEDUCTIONS.critical,
    high: counts.high * SEVERITY_DEDUCTIONS.high,
    medium: counts.medium * SEVERITY_DEDUCTIONS.medium,
    low: counts.low * SEVERITY_DEDUCTIONS.low,
    info: counts.info * SEVERITY_DEDUCTIONS.info,
  };
}

export type Category =
  | "security_headers"
  | "cookie_security"
  | "vulnerable_dependency"
  | "information_disclosure"
  | "tls_ssl"
  | "cors_misconfiguration"
  | "insecure_form"
  | "dom_security"
  | "dns_email_security"
  | "endpoint_exposure"
  | "port_exposure"
  | "rce_risk";

export const CATEGORY_LABELS: Record<Category, string> = {
  security_headers: "Security Headers",
  cookie_security: "Cookie Security",
  vulnerable_dependency: "Vulnerable Dependencies",
  information_disclosure: "Information Disclosure",
  tls_ssl: "TLS / SSL",
  cors_misconfiguration: "CORS Misconfiguration",
  insecure_form: "Insecure Forms",
  dom_security: "DOM Security",
  dns_email_security: "DNS & Email Security",
  endpoint_exposure: "Endpoint Exposure",
  port_exposure: "Port Exposure",
  rce_risk: "RCE Risk",
};

export const CATEGORY_OPTIONS: { value: Category; label: string }[] = (
  Object.entries(CATEGORY_LABELS) as [Category, string][]
).map(([value, label]) => ({ value, label }));

export type TriageStatus = "open" | "confirmed" | "false_positive" | "accepted_risk";

export const TRIAGE_STATUS_LABELS: Record<TriageStatus, string> = {
  open: "Open",
  confirmed: "Confirmed",
  false_positive: "False Positive",
  accepted_risk: "Accepted Risk",
};

export function isSuppressedStatus(status?: TriageStatus | null): boolean {
  return status === "false_positive" || status === "accepted_risk";
}

export interface TriageRule {
  id: string;
  host_scope: string;
  finding_id: string;
  evidence_match?: string | null;
  status: TriageStatus;
  note?: string | null;
  created_at: string;
  updated_at: string;
}

export interface TriageUpdateResult {
  rule?: TriageRule | null;
  report?: ScanReport | null;
}

export interface TriageChangePayload {
  findingId: string;
  status: TriageStatus;
  scope: "host" | "global";
  note: string;
  evidenceMatch?: string;
}

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  category: Category;
  description: string;
  impact: string;
  remediation: string;
  evidence?: string | null;
  owasp_category: string;
  cve_id?: string | null;
  cvss_score?: number | null;
  repro_command?: string | null;
  references: string[];
  triage_status?: TriageStatus;
  triage_note?: string | null;
  triage_rule_id?: string | null;
}

export interface ScanSummary {
  id: string;
  target_url: string;
  scanned_at: string;
  status_code: number;
  security_score: number;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  info_count: number;
  suppressed_count?: number;
}

export type WordlistCategory =
  "all" | "paths" | "directories" | "files" | "api" | "backups" | "debug" | "custom";

export interface WordlistItem {
  id: string;
  name: string;
  category: "paths" | "directories" | "files" | "api" | "backups" | "debug" | "custom";
  description: string;
  paths: string[];
  tags?: string[];
  isCustom?: boolean;
}

export interface WordlistRecord {
  id: string;
  name: string;
  category: string;
  description: string;
  paths: string[];
  item_count: number;
  is_custom: boolean;
  created_at: string;
  updated_at: string;
}

export interface DynamicWordlistParams {
  base_words?: string[];
  directories?: string[];
  extensions?: string[];
  prefixes?: string[];
  include_dotfiles?: boolean;
  include_backups?: boolean;
}

export interface PathProbeResult {
  path: string;
  status: number;
  content_length: number;
  content_type: string;
  response_time_ms: number;
  has_content: boolean;
  is_found: boolean;
  body?: string | null;
}

export interface WordlistConfig {
  selectedIds: string[];
  customPaths: string[];
  activePreset: string;
}

export interface ScanOptions {
  custom_headers?: [string, string][];
  user_agent?: string;
  timeout_seconds?: number;
  include_subdomains?: boolean;
  enable_port_scan?: boolean;
  port_scan_profile?: "top20" | "top100" | "databases" | "custom" | string;
  custom_ports?: string;
  port_timeout_ms?: number;
  wordlist_config?: WordlistConfig;
  allow_insecure_tls?: boolean;
}

export interface OpenPort {
  port: number;
  protocol: string;
  service: string;
  state: string;
  banner?: string | null;
  is_risky: boolean;
  description: string;
}

export interface PortScanReport {
  host: string;
  ip_address?: string | null;
  scanned_ports_count: number;
  open_ports_count: number;
  open_ports: OpenPort[];
  scan_duration_ms: number;
}

export interface DnsRecord {
  name: string;
  ttl: number;
  class: string;
  type: string;
  data: string;
  note?: string | null;
}

export interface DnsSecurityReport {
  domain: string;
  spf_record?: string | null;
  spf_valid: boolean;
  dmarc_record?: string | null;
  dmarc_valid: boolean;
  dmarc_policy?: string | null;
  dnssec_enabled: boolean;
  nameservers?: string[];
  latency_ms?: number | null;
  records?: DnsRecord[];
}

export interface EndpointReport {
  robots_txt_found: boolean;
  disallowed_paths: string[];
  sensitive_disallowed_paths: string[];
  security_txt_found: boolean;
  security_txt_content?: string | null;
  exposed_paths_count?: number;
  scanned_paths_count?: number;
}

export interface ScanReport {
  id: string;
  target_url: string;
  scanned_at: string;
  status_code: number;
  response_time_ms: number;
  security_score: number;
  security_grade?: string | null;
  severity_deductions?: SeverityDeductions | null;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  info_count: number;
  suppressed_count?: number;
  findings: Finding[];
  server_info?: string | null;
  technologies_detected: string[];
  response_headers: [string, string][];
  subdomains?: string[];
  dns_security?: DnsSecurityReport | null;
  endpoint_report?: EndpointReport | null;
  port_report?: PortScanReport | null;
}

export interface MonitorTarget {
  id: string;
  target_url: string;
  interval_hours: number;
  last_scanned_at?: string | null;
  next_scan_at: string;
  last_score?: number | null;
  is_active: boolean;
  created_at: string;
}

export interface BatchScanItem {
  url: string;
  status: "pending" | "scanning" | "completed" | "failed" | "cancelled";
  report?: ScanReport | null;
  error?: string | null;
}

export interface ScanProgressEvent {
  target_url: string;
  module: string;
  status: "pending" | "running" | "completed" | "skipped" | "cancelled";
  completed_steps: number;
  total_steps: number;
  message: string;
}

export interface BatchScanProgressEvent {
  index: number;
  total: number;
  completed: number;
  item: BatchScanItem;
  cancelled: boolean;
}

export interface PathProbeProgressEvent {
  completed: number;
  total: number;
  result?: PathProbeResult | null;
  cancelled: boolean;
}

export interface PathAnalysisProgressEvent {
  completed: number;
  total: number;
  batch: PathProbeResult[];
}

export type SwissTheme = "swiss-dark" | "swiss-light";

export interface ThemeState {
  current: SwissTheme;
}

export type DiffStatus = "added" | "resolved" | "changed" | "unchanged";

export interface SeverityDelta {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface FindingDiff {
  status: DiffStatus;
  finding: Finding;
  previous_severity?: Severity | null;
  previous_evidence?: string | null;
}

export interface PortDiff {
  added_ports: OpenPort[];
  removed_ports: OpenPort[];
}

export interface ScanDiffReport {
  baseline_scan_id: string;
  target_scan_id: string;
  baseline_target_url: string;
  target_target_url: string;
  different_targets: boolean;
  baseline_scanned_at: string;
  target_scanned_at: string;
  baseline_score: number;
  target_score: number;
  score_delta: number;
  severity_delta: SeverityDelta;
  added_findings: FindingDiff[];
  resolved_findings: FindingDiff[];
  changed_findings: FindingDiff[];
  unchanged_findings: FindingDiff[];
  technologies_added: string[];
  technologies_removed: string[];
  port_diff?: PortDiff | null;
}

export interface WatchdogAlert {
  target_url: string;
  new_score: number;
  previous_score: number;
  critical_count: number;
  baseline_scan_id?: string | null;
  current_scan_id?: string | null;
  added_count?: number;
  resolved_count?: number;
  top_added_findings?: string[];
}
