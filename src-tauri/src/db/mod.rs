use crate::models::{
    MonitorTarget, ScanReport, ScanSummary, TriageRule, TriageStatus, WordlistRecord,
};
use crate::triage::normalize_host_scope;
use chrono::{Duration as ChronoDuration, Utc};
use rusqlite::{params, Connection, Result};
use std::path::PathBuf;
use std::sync::Mutex;

pub struct Database {
    conn: Mutex<Connection>,
}

impl Database {
    pub fn new(db_path: PathBuf) -> Result<Self> {
        let conn = Connection::open(db_path)?;

        // High-performance, low-memory SQLite tuning: WAL mode, 2MB cache, incremental vacuum
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -2000;
             PRAGMA busy_timeout = 5000;
             PRAGMA auto_vacuum = INCREMENTAL;",
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                target_url TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                security_score INTEGER NOT NULL,
                total_findings INTEGER NOT NULL,
                critical_count INTEGER NOT NULL,
                high_count INTEGER NOT NULL,
                medium_count INTEGER NOT NULL,
                low_count INTEGER NOT NULL,
                info_count INTEGER NOT NULL,
                suppressed_count INTEGER NOT NULL DEFAULT 0,
                report_json TEXT NOT NULL
            )",
            [],
        )?;

        // Backward-compatible migration for existing databases created before triage support
        let _ = conn.execute(
            "ALTER TABLE scans ADD COLUMN suppressed_count INTEGER NOT NULL DEFAULT 0",
            [],
        );

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_scanned_at ON scans (scanned_at DESC)",
            [],
        )?;

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_target_scanned_at ON scans (target_url, scanned_at DESC)",
            [],
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS monitors (
                id TEXT PRIMARY KEY,
                target_url TEXT NOT NULL,
                interval_hours INTEGER NOT NULL,
                last_scanned_at TEXT,
                next_scan_at TEXT NOT NULL,
                last_score INTEGER,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            )",
            [],
        )?;

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_monitors_due ON monitors (is_active, next_scan_at)",
            [],
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS wordlists (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                description TEXT NOT NULL,
                paths_json TEXT NOT NULL,
                item_count INTEGER NOT NULL,
                is_custom INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )",
            [],
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS triage_rules (
                id TEXT PRIMARY KEY,
                host_scope TEXT NOT NULL,
                finding_id TEXT NOT NULL,
                evidence_match TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL,
                note TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(host_scope, finding_id, evidence_match)
            )",
            [],
        )?;

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_triage_rules_scope ON triage_rules (host_scope, finding_id)",
            [],
        )?;

        // Seed predefined wordlists if table is empty
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM wordlists", [], |r| r.get(0))
            .unwrap_or(0);
        if count == 0 {
            let defaults = crate::wordlists::get_predefined_records();
            for rec in defaults {
                let paths_json =
                    serde_json::to_string(&rec.paths).unwrap_or_else(|_| "[]".to_string());
                let _ = conn.execute(
                    "INSERT INTO wordlists (id, name, category, description, paths_json, item_count, is_custom, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        rec.id,
                        rec.name,
                        rec.category,
                        rec.description,
                        paths_json,
                        rec.item_count as i64,
                        if rec.is_custom { 1 } else { 0 },
                        rec.created_at,
                        rec.updated_at
                    ],
                );
            }
        }

        Ok(Database {
            conn: Mutex::new(conn),
        })
    }

    pub fn save_scan(&self, report: &ScanReport) -> Result<()> {
        let report_json = serde_json::to_string(report).unwrap_or_default();
        let conn = self.conn.lock().unwrap();

        conn.execute(
            "INSERT OR REPLACE INTO scans (
                id, target_url, scanned_at, status_code, security_score,
                total_findings, critical_count, high_count, medium_count, low_count, info_count,
                suppressed_count, report_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                report.id,
                report.target_url,
                report.scanned_at,
                report.status_code,
                report.security_score,
                report.total_findings,
                report.critical_count,
                report.high_count,
                report.medium_count,
                report.low_count,
                report.info_count,
                report.suppressed_count,
                report_json
            ],
        )?;

        Ok(())
    }

    pub fn get_history(&self) -> Result<Vec<ScanSummary>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, target_url, scanned_at, status_code, security_score,
                    total_findings, critical_count, high_count, medium_count, low_count, info_count,
                    suppressed_count
             FROM scans ORDER BY scanned_at DESC LIMIT 50",
        )?;

        let history: Vec<ScanSummary> = stmt
            .query_map([], |row| {
                Ok(ScanSummary {
                    id: row.get(0)?,
                    target_url: row.get(1)?,
                    scanned_at: row.get(2)?,
                    status_code: row.get(3)?,
                    security_score: row.get(4)?,
                    total_findings: row.get(5)?,
                    critical_count: row.get(6)?,
                    high_count: row.get(7)?,
                    medium_count: row.get(8)?,
                    low_count: row.get(9)?,
                    info_count: row.get(10)?,
                    suppressed_count: row.get(11)?,
                })
            })?
            .flatten()
            .collect();
        Ok(history)
    }

    pub fn get_scan_report(&self, scan_id: &str) -> Result<Option<ScanReport>> {
        let json_str: Option<String> = {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn.prepare("SELECT report_json FROM scans WHERE id = ?1")?;
            stmt.query_row(params![scan_id], |r| r.get(0)).ok()
        };
        Ok(json_str.and_then(|s| serde_json::from_str(&s).ok()))
    }

    pub fn get_latest_scan_for_target(&self, target_url: &str) -> Result<Option<ScanReport>> {
        let json_str: Option<String> = {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn.prepare(
                "SELECT report_json FROM scans WHERE target_url = ?1 ORDER BY scanned_at DESC LIMIT 1",
            )?;
            stmt.query_row(params![target_url], |r| r.get(0)).ok()
        };
        Ok(json_str.and_then(|s| serde_json::from_str(&s).ok()))
    }

    pub fn delete_scan(&self, scan_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM scans WHERE id = ?1", params![scan_id])?;
        Ok(())
    }

    pub fn clear_all(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM scans", [])?;
        Ok(())
    }

    // Monitoring Operations
    pub fn add_monitor(&self, target_url: &str, interval_hours: u32) -> Result<MonitorTarget> {
        let conn = self.conn.lock().unwrap();
        let id = format!("mon_{}", Utc::now().timestamp_millis());
        let now = Utc::now();
        let next_scan = now + ChronoDuration::hours(interval_hours as i64);
        let created_at = now.to_rfc3339();
        let next_scan_at = next_scan.to_rfc3339();

        conn.execute(
            "INSERT INTO monitors (id, target_url, interval_hours, last_scanned_at, next_scan_at, last_score, is_active, created_at)
             VALUES (?1, ?2, ?3, NULL, ?4, NULL, 1, ?5)",
            params![id, target_url, interval_hours, next_scan_at, created_at],
        )?;

        Ok(MonitorTarget {
            id,
            target_url: target_url.to_string(),
            interval_hours,
            last_scanned_at: None,
            next_scan_at,
            last_score: None,
            is_active: true,
            created_at,
        })
    }

    pub fn get_monitors(&self) -> Result<Vec<MonitorTarget>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, target_url, interval_hours, last_scanned_at, next_scan_at, last_score, is_active, created_at
             FROM monitors ORDER BY created_at DESC",
        )?;
        let monitors: Vec<MonitorTarget> = stmt.query_map([], map_monitor_row)?.flatten().collect();
        Ok(monitors)
    }

    pub fn delete_monitor(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM monitors WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn toggle_monitor(&self, id: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE monitors SET is_active = CASE WHEN is_active = 1 THEN 0 ELSE 1 END WHERE id = ?1",
            params![id],
        )?;
        let active_int: i32 = conn
            .query_row(
                "SELECT is_active FROM monitors WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        Ok(active_int == 1)
    }

    pub fn update_monitor_scan(
        &self,
        id: &str,
        last_scanned_at: &str,
        next_scan_at: &str,
        last_score: u32,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE monitors SET last_scanned_at = ?1, next_scan_at = ?2, last_score = ?3 WHERE id = ?4",
            params![last_scanned_at, next_scan_at, last_score, id],
        )?;
        Ok(())
    }

    pub fn get_due_monitors(&self, now_iso: &str) -> Result<Vec<MonitorTarget>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, target_url, interval_hours, last_scanned_at, next_scan_at, last_score, is_active, created_at
             FROM monitors WHERE is_active = 1 AND next_scan_at <= ?1",
        )?;
        let monitors: Vec<MonitorTarget> = stmt
            .query_map(params![now_iso], map_monitor_row)?
            .flatten()
            .collect();
        Ok(monitors)
    }

    pub fn save_wordlist(&self, record: &WordlistRecord) -> Result<()> {
        let paths_json = serde_json::to_string(&record.paths).unwrap_or_else(|_| "[]".to_string());
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO wordlists (
                id, name, category, description, paths_json, item_count, is_custom, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                record.id,
                record.name,
                record.category,
                record.description,
                paths_json,
                record.item_count as i64,
                if record.is_custom { 1 } else { 0 },
                record.created_at,
                record.updated_at
            ],
        )?;
        Ok(())
    }

    pub fn get_wordlists(&self) -> Result<Vec<WordlistRecord>> {
        let raw_rows: Vec<RawWordlistRow> = {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn.prepare(
                "SELECT id, name, category, description, paths_json, item_count, is_custom, created_at, updated_at
                 FROM wordlists ORDER BY is_custom ASC, id ASC",
            )?;
            let rows = stmt
                .query_map([], map_raw_wordlist_row)?
                .flatten()
                .collect();
            rows
        };
        Ok(raw_rows
            .into_iter()
            .map(RawWordlistRow::into_record)
            .collect())
    }

    pub fn get_wordlist_by_id(&self, id: &str) -> Result<Option<WordlistRecord>> {
        let raw_row: Option<RawWordlistRow> = {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn.prepare(
                "SELECT id, name, category, description, paths_json, item_count, is_custom, created_at, updated_at
                 FROM wordlists WHERE id = ?1",
            )?;
            let mut rows = stmt.query_map(params![id], map_raw_wordlist_row)?;
            if let Some(res) = rows.next() {
                Some(res?)
            } else {
                None
            }
        };
        Ok(raw_row.map(RawWordlistRow::into_record))
    }

    pub fn delete_wordlist(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM wordlists WHERE id = ?1", params![id])?;
        Ok(())
    }

    // Triage & Suppression Rule Operations
    pub fn upsert_triage_rule(
        &self,
        host_scope: &str,
        finding_id: &str,
        evidence_match: Option<&str>,
        status: TriageStatus,
        note: Option<&str>,
    ) -> Result<TriageRule> {
        let conn = self.conn.lock().unwrap();
        let normalized_scope = normalize_host_scope(host_scope);
        let clean_finding_id = finding_id.trim().to_string();
        let evidence_db = evidence_match
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("")
            .to_string();
        let clean_note = note
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let now = Utc::now().to_rfc3339();

        let existing: Option<(String, String)> = conn
            .query_row(
                "SELECT id, created_at FROM triage_rules
                 WHERE host_scope = ?1 AND finding_id = ?2 AND evidence_match = ?3",
                params![normalized_scope, clean_finding_id, evidence_db],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();

        let (id, created_at) = match existing {
            Some((existing_id, existing_created)) => {
                conn.execute(
                    "UPDATE triage_rules SET status = ?1, note = ?2, updated_at = ?3 WHERE id = ?4",
                    params![status.as_str(), clean_note, now, existing_id],
                )?;
                (existing_id, existing_created)
            }
            None => {
                let new_id = format!("tr_{}", Utc::now().timestamp_micros());
                conn.execute(
                    "INSERT INTO triage_rules (id, host_scope, finding_id, evidence_match, status, note, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        new_id,
                        normalized_scope,
                        clean_finding_id,
                        evidence_db,
                        status.as_str(),
                        clean_note,
                        now,
                        now
                    ],
                )?;
                (new_id, now.clone())
            }
        };

        Ok(TriageRule {
            id,
            host_scope: normalized_scope,
            finding_id: clean_finding_id,
            evidence_match: (!evidence_db.is_empty()).then_some(evidence_db),
            status,
            note: clean_note,
            created_at,
            updated_at: now,
        })
    }

    pub fn get_triage_rules(&self, host_scope: Option<&str>) -> Result<Vec<TriageRule>> {
        let conn = self.conn.lock().unwrap();
        if let Some(raw_scope) = host_scope {
            let normalized = normalize_host_scope(raw_scope);
            let mut stmt = conn.prepare(
                "SELECT id, host_scope, finding_id, evidence_match, status, note, created_at, updated_at
                 FROM triage_rules
                 WHERE host_scope = ?1 OR host_scope = '*'
                 ORDER BY updated_at DESC",
            )?;
            let rules: Vec<TriageRule> = stmt
                .query_map(params![normalized], map_triage_rule_row)?
                .flatten()
                .collect();
            Ok(rules)
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, host_scope, finding_id, evidence_match, status, note, created_at, updated_at
                 FROM triage_rules
                 ORDER BY updated_at DESC",
            )?;
            let rules: Vec<TriageRule> =
                stmt.query_map([], map_triage_rule_row)?.flatten().collect();
            Ok(rules)
        }
    }

    pub fn delete_triage_rule(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM triage_rules WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn delete_triage_rule_by_key(
        &self,
        host_scope: &str,
        finding_id: &str,
        evidence_match: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let normalized_scope = normalize_host_scope(host_scope);
        let clean_finding_id = finding_id.trim();
        let evidence_db = evidence_match
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("");
        conn.execute(
            "DELETE FROM triage_rules
             WHERE host_scope = ?1 AND finding_id = ?2 AND evidence_match = ?3",
            params![normalized_scope, clean_finding_id, evidence_db],
        )?;
        Ok(())
    }

    pub fn has_global_triage_rule(&self, finding_id: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM triage_rules WHERE host_scope = '*' AND finding_id = ?1",
            params![finding_id.trim()],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }
}

fn map_monitor_row(row: &rusqlite::Row) -> rusqlite::Result<MonitorTarget> {
    let active_int: i32 = row.get(6)?;
    Ok(MonitorTarget {
        id: row.get(0)?,
        target_url: row.get(1)?,
        interval_hours: row.get(2)?,
        last_scanned_at: row.get(3)?,
        next_scan_at: row.get(4)?,
        last_score: row.get(5)?,
        is_active: active_int == 1,
        created_at: row.get(7)?,
    })
}

struct RawWordlistRow {
    id: String,
    name: String,
    category: String,
    description: String,
    paths_json: String,
    item_count: usize,
    is_custom: bool,
    created_at: String,
    updated_at: String,
}

impl RawWordlistRow {
    fn into_record(self) -> WordlistRecord {
        let paths: Vec<String> = serde_json::from_str(&self.paths_json).unwrap_or_default();
        WordlistRecord {
            id: self.id,
            name: self.name,
            category: self.category,
            description: self.description,
            paths,
            item_count: self.item_count,
            is_custom: self.is_custom,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

fn map_raw_wordlist_row(row: &rusqlite::Row) -> rusqlite::Result<RawWordlistRow> {
    let is_custom_int: i32 = row.get(6)?;

    Ok(RawWordlistRow {
        id: row.get(0)?,
        name: row.get(1)?,
        category: row.get(2)?,
        description: row.get(3)?,
        paths_json: row.get(4)?,
        item_count: row.get::<_, i64>(5)? as usize,
        is_custom: is_custom_int == 1,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    })
}

fn map_triage_rule_row(row: &rusqlite::Row) -> rusqlite::Result<TriageRule> {
    let evidence_raw: String = row.get(3)?;
    let status_raw: String = row.get(4)?;
    Ok(TriageRule {
        id: row.get(0)?,
        host_scope: row.get(1)?,
        finding_id: row.get(2)?,
        evidence_match: (!evidence_raw.is_empty()).then_some(evidence_raw),
        status: TriageStatus::from_str_lossy(&status_raw),
        note: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Category, Finding, Severity};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_db_path(label: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "vuln_radar_db_test_{}_{}_{}.db",
            label,
            std::process::id(),
            n
        ))
    }

    fn cleanup_db_files(path: &PathBuf) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }

    fn sample_report(id: &str, url: &str, scanned_at: &str, score: u32) -> ScanReport {
        ScanReport {
            id: id.to_string(),
            target_url: url.to_string(),
            scanned_at: scanned_at.to_string(),
            status_code: 200,
            response_time_ms: 100,
            security_score: score,
            security_grade: crate::models::grade_for_score(score).to_string(),
            severity_deductions: None,
            total_findings: 0,
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            info_count: 0,
            suppressed_count: 0,
            findings: vec![],
            server_info: None,
            technologies_detected: vec![],
            response_headers: vec![],
            subdomains: vec![],
            dns_security: None,
            endpoint_report: None,
            port_report: None,
        }
    }

    fn sample_large_report(id: &str) -> ScanReport {
        let findings: Vec<Finding> = (0..200)
            .map(|i| {
                Finding::new(
                    format!("finding-{i}"),
                    format!("Security Finding #{i}"),
                    Severity::Medium,
                    Category::SecurityHeaders,
                    "Detailed vulnerability description ".repeat(6),
                    "Detailed security impact analysis ".repeat(4),
                    "Detailed remediation steps ".repeat(4),
                    "A05:2021 - Security Misconfiguration",
                )
            })
            .collect();

        ScanReport {
            id: id.to_string(),
            target_url: "https://example.com".to_string(),
            scanned_at: "2026-12-25T00:00:00Z".to_string(),
            status_code: 200,
            response_time_ms: 42,
            security_score: 72,
            security_grade: "B".to_string(),
            severity_deductions: None,
            total_findings: findings.len(),
            suppressed_count: 0,
            critical_count: 0,
            high_count: 0,
            medium_count: findings.len(),
            low_count: 0,
            info_count: 0,
            findings,
            server_info: Some("nginx/1.18.0".to_string()),
            technologies_detected: vec!["nginx".to_string()],
            response_headers: vec![("server".to_string(), "nginx/1.18.0".to_string())],
            subdomains: vec!["api.example.com".to_string()],
            dns_security: None,
            endpoint_report: None,
            port_report: None,
        }
    }

    #[test]
    fn test_get_latest_scan_for_target_returns_most_recent() {
        let db_path = temp_db_path("latest_target");
        cleanup_db_files(&db_path);
        let db = Database::new(db_path.clone()).expect("Failed to create test DB");

        db.save_scan(&sample_report(
            "s1",
            "https://example.com",
            "2026-12-01T10:00:00Z",
            80,
        ))
        .unwrap();
        db.save_scan(&sample_report(
            "s2",
            "https://example.com",
            "2026-12-02T10:00:00Z",
            70,
        ))
        .unwrap();
        db.save_scan(&sample_report(
            "s3",
            "https://other.example.com",
            "2026-12-03T10:00:00Z",
            95,
        ))
        .unwrap();

        let latest = db
            .get_latest_scan_for_target("https://example.com")
            .unwrap()
            .expect("Expected latest scan");
        assert_eq!(latest.id, "s2");
        assert_eq!(latest.security_score, 70);

        let missing = db
            .get_latest_scan_for_target("https://unknown.example.com")
            .unwrap();
        assert!(missing.is_none());

        drop(db);
        cleanup_db_files(&db_path);
    }

    fn sample_10k_wordlist(id: &str) -> WordlistRecord {
        let paths: Vec<String> = (0..10_000)
            .map(|i| format!("/api/v1/resource/segment_{i:05}/endpoint"))
            .collect();
        let item_count = paths.len();
        WordlistRecord {
            id: id.to_string(),
            name: "10k Custom Wordlist".to_string(),
            category: "custom".to_string(),
            description: "10,000-path test wordlist".to_string(),
            paths,
            item_count,
            is_custom: true,
            created_at: "2026-12-25T00:00:00Z".to_string(),
            updated_at: "2026-12-25T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn test_database_roundtrip_scan_and_10k_wordlist() {
        let db_path = temp_db_path("roundtrip");
        cleanup_db_files(&db_path);

        let db = Database::new(db_path.clone()).expect("Database::new should succeed");
        let report = sample_large_report("scan_roundtrip_1");
        db.save_scan(&report).expect("save_scan should succeed");

        let loaded_report = db
            .get_scan_report("scan_roundtrip_1")
            .expect("get_scan_report should succeed")
            .expect("saved scan report should exist");
        assert_eq!(loaded_report.id, report.id);
        assert_eq!(loaded_report.findings.len(), 200);

        let wl = sample_10k_wordlist("custom_10k");
        db.save_wordlist(&wl).expect("save_wordlist should succeed");

        let loaded_wl = db
            .get_wordlist_by_id("custom_10k")
            .expect("get_wordlist_by_id should succeed")
            .expect("saved wordlist should exist");
        assert_eq!(loaded_wl.paths.len(), 10_000);
        assert_eq!(
            loaded_wl.paths[0],
            "/api/v1/resource/segment_00000/endpoint"
        );
        assert_eq!(
            loaded_wl.paths[9_999],
            "/api/v1/resource/segment_09999/endpoint"
        );

        let all_wordlists = db.get_wordlists().expect("get_wordlists should succeed");
        assert!(all_wordlists
            .iter()
            .any(|w| w.id == "custom_10k" && w.paths.len() == 10_000));

        drop(db);
        cleanup_db_files(&db_path);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_concurrent_spawn_blocking_db_does_not_stall_tokio_timer() {
        let db_path = temp_db_path("concurrency");
        cleanup_db_files(&db_path);

        let db = Arc::new(Database::new(db_path.clone()).expect("Database::new should succeed"));
        let wl = sample_10k_wordlist("wl_10k_concurrent");
        db.save_wordlist(&wl)
            .expect("seed 10k wordlist should succeed");
        let seed_report = sample_large_report("scan_seed");
        db.save_scan(&seed_report)
            .expect("seed scan should succeed");

        let done = Arc::new(AtomicBool::new(false));
        let done_timer = Arc::clone(&done);
        let timer_handle = tokio::spawn(async move {
            let interval = Duration::from_millis(5);
            let mut max_overshoot = Duration::ZERO;
            let mut ticks = 0usize;
            while !done_timer.load(Ordering::Relaxed) {
                let started = Instant::now();
                tokio::time::sleep(interval).await;
                let overshoot = started.elapsed().saturating_sub(interval);
                if overshoot > max_overshoot {
                    max_overshoot = overshoot;
                }
                ticks += 1;
            }
            (ticks, max_overshoot)
        });

        let mut handles = Vec::new();
        for worker in 0..4 {
            let db_worker = Arc::clone(&db);
            let report = sample_large_report(&format!("scan_worker_{worker}"));
            handles.push(tokio::spawn(async move {
                for iter in 0..10 {
                    let db_call = Arc::clone(&db_worker);
                    match (worker + iter) % 3 {
                        0 => {
                            let rep = report.clone();
                            tokio::task::spawn_blocking(move || db_call.save_scan(&rep))
                                .await
                                .expect("spawn_blocking save_scan should not panic")
                                .expect("save_scan should succeed");
                        }
                        1 => {
                            let fetched = tokio::task::spawn_blocking(move || {
                                db_call.get_scan_report("scan_seed")
                            })
                            .await
                            .expect("spawn_blocking get_scan_report should not panic")
                            .expect("get_scan_report should succeed")
                            .expect("seed scan should exist");
                            assert_eq!(fetched.findings.len(), 200);
                        }
                        _ => {
                            let fetched = tokio::task::spawn_blocking(move || {
                                db_call.get_wordlist_by_id("wl_10k_concurrent")
                            })
                            .await
                            .expect("spawn_blocking get_wordlist_by_id should not panic")
                            .expect("get_wordlist_by_id should succeed")
                            .expect("10k wordlist should exist");
                            assert_eq!(fetched.paths.len(), 10_000);
                        }
                    }
                }
            }));
        }

        for h in handles {
            h.await.expect("worker task should succeed");
        }
        done.store(true, Ordering::Relaxed);
        let (ticks, max_overshoot) = timer_handle.await.expect("timer task should succeed");

        assert!(ticks > 0, "timer task should have executed ticks");
        assert!(
            max_overshoot < Duration::from_millis(80),
            "Tokio timer task was stalled (max overshoot: {:?})",
            max_overshoot
        );

        drop(db);
        cleanup_db_files(&db_path);
    }
}
