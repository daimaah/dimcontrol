//! SQLite storage for DimControl: minute-aggregated metric history and alert events.

use dc_core::{
    AlertEvent, AlertKind, FirewallRule, MinuteRow, Point, PriorityClass, PriorityRule, Severity,
    WhitelistEntry,
};
use rusqlite::{params, Connection};
use std::path::Path;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS samples (
    ts     INTEGER NOT NULL,
    metric TEXT NOT NULL,
    min    REAL NOT NULL,
    avg    REAL NOT NULL,
    max    REAL NOT NULL,
    PRIMARY KEY (ts, metric)
);
CREATE INDEX IF NOT EXISTS idx_samples_metric_ts ON samples(metric, ts);
CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        INTEGER NOT NULL,
    kind      TEXT NOT NULL,
    severity  TEXT NOT NULL,
    title     TEXT NOT NULL,
    message   TEXT NOT NULL,
    ack       INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS firewall_rules (
    app_path  TEXT PRIMARY KEY,
    blocked   INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS priority_rules (
    app_path  TEXT PRIMARY KEY,
    priority  TEXT NOT NULL,
    updated_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS startup_whitelist (
    app_path  TEXT PRIMARY KEY,
    added_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS seen_apps (
    app_path      TEXT PRIMARY KEY,
    first_seen_ms INTEGER NOT NULL
);
";

pub struct Store {
    conn: Connection,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn kind_to_str(kind: AlertKind) -> String {
    serde_json::to_string(&kind)
        .unwrap_or_else(|_| "\"resource\"".into())
        .trim_matches('"')
        .to_string()
}

fn kind_from_str(s: &str) -> AlertKind {
    serde_json::from_str(&format!("\"{s}\"")).unwrap_or(AlertKind::Resource)
}

fn sev_to_str(sev: Severity) -> String {
    serde_json::to_string(&sev)
        .unwrap_or_else(|_| "\"info\"".into())
        .trim_matches('"')
        .to_string()
}

fn sev_from_str(s: &str) -> Severity {
    serde_json::from_str(&format!("\"{s}\"")).unwrap_or(Severity::Info)
}

impl Store {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        Self::init(Connection::open(path))
    }

    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::init(Connection::open_in_memory())
    }

    fn init(conn: rusqlite::Result<Connection>) -> rusqlite::Result<Self> {
        let conn = conn?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "busy_timeout", 2000)?;
        conn.execute_batch(SCHEMA)?;
        // Migration for databases created before the app_path column existed.
        // Errors are ignored: a duplicate-column error simply means it is done.
        let _ = conn.execute_batch("ALTER TABLE events ADD COLUMN app_path TEXT;");
        Ok(Self { conn })
    }

    /// Insert a flush of minute aggregates. Rows are keyed by (minute, metric)
    /// so re-flushing the same minute is idempotent. The whole flush commits
    /// as ONE transaction — one WAL commit per minute instead of one per row.
    pub fn insert_minutes(&self, rows: &[MinuteRow]) -> rusqlite::Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO samples (ts, metric, min, avg, max) VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for r in rows {
                stmt.execute(params![r.ts_minute, r.metric, r.min, r.avg, r.max])?;
            }
        }
        tx.commit()
    }

    /// Query a metric series between two epoch-ms bounds, bucketed to
    /// `step_secs`. AVG of the stored minute averages.
    pub fn series(
        &self,
        metric: &str,
        from_ms: i64,
        to_ms: i64,
        step_secs: i64,
    ) -> rusqlite::Result<Vec<Point>> {
        let bucket = step_secs.max(1) * 1000;
        let mut stmt = self.conn.prepare_cached(
            "SELECT (ts / ?1) * ?1 AS b, AVG(avg), MIN(min), MAX(max)
             FROM samples WHERE metric = ?2 AND ts BETWEEN ?3 AND ?4
             GROUP BY b ORDER BY b",
        )?;
        let rows = stmt.query_map(params![bucket, metric, from_ms, to_ms], |row| {
            Ok(Point {
                t_ms: row.get::<_, i64>(0)?,
                value: row.get::<_, f64>(1)?,
            })
        })?;
        rows.collect()
    }

    pub fn prune(&self, days: u32) -> rusqlite::Result<usize> {
        let cutoff = now_ms() - i64::from(days) * 86_400_000;
        self.conn
            .execute("DELETE FROM samples WHERE ts < ?1", params![cutoff])
    }

    pub fn insert_event(&self, ev: &AlertEvent) -> rusqlite::Result<u64> {
        self.conn.execute(
            "INSERT INTO events (ts, kind, severity, title, message, ack, app_path)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
            params![
                ev.timestamp_ms,
                kind_to_str(ev.kind),
                sev_to_str(ev.severity),
                ev.title,
                ev.message,
                ev.app_path
            ],
        )?;
        Ok(self.conn.last_insert_rowid() as u64)
    }

    pub fn events(&self, unacked_only: bool, limit: u32) -> rusqlite::Result<Vec<AlertEvent>> {
        let sql = if unacked_only {
            "SELECT id, ts, kind, severity, title, message, ack, app_path FROM events WHERE ack = 0 ORDER BY id DESC LIMIT ?1"
        } else {
            "SELECT id, ts, kind, severity, title, message, ack, app_path FROM events ORDER BY id DESC LIMIT ?1"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map(params![limit.max(1)], |row| {
            Ok(AlertEvent {
                id: row.get::<_, i64>(0)? as u64,
                timestamp_ms: row.get(1)?,
                kind: kind_from_str(&row.get::<_, String>(2)?),
                severity: sev_from_str(&row.get::<_, String>(3)?),
                title: row.get(4)?,
                message: row.get(5)?,
                acknowledged: row.get::<_, i64>(6)? != 0,
                app_path: row.get(7)?,
            })
        })?;
        rows.collect()
    }

    pub fn ack_event(&self, id: u64) -> rusqlite::Result<usize> {
        self.conn
            .execute("UPDATE events SET ack = 1 WHERE id = ?1", params![id])
    }

    pub fn ack_all(&self) -> rusqlite::Result<usize> {
        self.conn
            .execute("UPDATE events SET ack = 1 WHERE ack = 0", [])
    }

    /// Insert or update a firewall rule for one executable.
    pub fn set_firewall_rule(
        &self,
        app_path: &str,
        blocked: bool,
        updated_ms: i64,
    ) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO firewall_rules (app_path, blocked, updated_ms) VALUES (?1, ?2, ?3)
             ON CONFLICT(app_path) DO UPDATE SET blocked = excluded.blocked, updated_ms = excluded.updated_ms",
            params![app_path, blocked as i64, updated_ms],
        )?;
        Ok(())
    }

    pub fn remove_firewall_rule(&self, app_path: &str) -> rusqlite::Result<usize> {
        self.conn.execute(
            "DELETE FROM firewall_rules WHERE app_path = ?1",
            params![app_path],
        )
    }

    /// All rules, most recently changed first.
    pub fn firewall_rules(&self) -> rusqlite::Result<Vec<FirewallRule>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT app_path, blocked, updated_ms FROM firewall_rules ORDER BY updated_ms DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(FirewallRule {
                app_path: row.get(0)?,
                blocked: row.get::<_, i64>(1)? != 0,
                updated_ms: row.get(2)?,
            })
        })?;
        rows.collect()
    }

    /// Just the currently blocked executables — the helper's desired state.
    pub fn firewall_blocked_paths(&self) -> rusqlite::Result<Vec<String>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT app_path FROM firewall_rules WHERE blocked = 1 ORDER BY app_path",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect()
    }

    /// Insert or update the pinning rule for one executable.
    pub fn set_priority_rule(
        &self,
        app_path: &str,
        priority: PriorityClass,
        updated_ms: i64,
    ) -> rusqlite::Result<()> {
        let priority_str = serde_json::to_string(&priority)
            .unwrap_or_else(|_| "\"normal\"".into())
            .trim_matches('"')
            .to_string();
        self.conn.execute(
            "INSERT INTO priority_rules (app_path, priority, updated_ms) VALUES (?1, ?2, ?3)
             ON CONFLICT(app_path) DO UPDATE SET priority = excluded.priority, updated_ms = excluded.updated_ms",
            params![app_path, priority_str, updated_ms],
        )?;
        Ok(())
    }

    pub fn remove_priority_rule(&self, app_path: &str) -> rusqlite::Result<usize> {
        self.conn.execute(
            "DELETE FROM priority_rules WHERE app_path = ?1",
            params![app_path],
        )
    }

    /// All pinning rules, most recently changed first.
    pub fn priority_rules(&self) -> rusqlite::Result<Vec<PriorityRule>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT app_path, priority, updated_ms FROM priority_rules ORDER BY updated_ms DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let priority_str: String = row.get(1)?;
            Ok(PriorityRule {
                app_path: row.get(0)?,
                priority: serde_json::from_str(&format!("\"{priority_str}\""))
                    .unwrap_or(PriorityClass::Normal),
                updated_ms: row.get(2)?,
            })
        })?;
        rows.collect()
    }

    /// Whitelist one startup executable (idempotent).
    pub fn whitelist_add(&self, app_path: &str, added_ms: i64) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO startup_whitelist (app_path, added_ms) VALUES (?1, ?2)",
            params![app_path.to_lowercase(), added_ms],
        )?;
        Ok(())
    }
    pub fn whitelist_remove(&self, app_path: &str) -> rusqlite::Result<usize> {
        self.conn.execute(
            "DELETE FROM startup_whitelist WHERE app_path = ?1",
            params![app_path.to_lowercase()],
        )
    }

    /// Whitelisted startup executables (lowercased), oldest first.
    pub fn whitelist_list(&self) -> rusqlite::Result<Vec<WhitelistEntry>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT app_path, added_ms FROM startup_whitelist ORDER BY added_ms")?;
        let rows = stmt.query_map([], |row| {
            Ok(WhitelistEntry {
                app_path: row.get(0)?,
                added_ms: row.get(1)?,
            })
        })?;
        rows.collect()
    }

    pub fn whitelist_contains(&self, app_path: &str) -> rusqlite::Result<bool> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT 1 FROM startup_whitelist WHERE app_path = ?1 LIMIT 1")?;
        stmt.exists(params![app_path.to_lowercase()])
    }

    /// Record an executable as seen (idempotent) for the first-run baseline.
    pub fn seen_apps_insert(&self, app_path: &str, first_seen_ms: i64) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO seen_apps (app_path, first_seen_ms) VALUES (?1, ?2)",
            params![app_path.to_lowercase(), first_seen_ms],
        )?;
        Ok(())
    }

    /// All known executables (lowercased) for seeding the in-memory baseline.
    pub fn seen_apps_all(&self) -> rusqlite::Result<Vec<String>> {
        let mut stmt = self.conn.prepare_cached("SELECT app_path FROM seen_apps")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Store {
        Store::open_in_memory().unwrap()
    }

    #[test]
    fn seen_apps_idempotent_and_listed() {
        let s = store();
        s.seen_apps_insert("C:\\Tools\\App.exe", 1).unwrap();
        s.seen_apps_insert("c:\\tools\\app.exe", 2).unwrap(); // same lowercase key
        assert_eq!(s.seen_apps_all().unwrap(), vec!["c:\\tools\\app.exe"]);
    }

    #[test]
    fn minutes_roundtrip_and_bucket() {
        let s = store();
        let base = 1_700_000_040_000; // not minute-aligned
        let rows = vec![
            MinuteRow {
                ts_minute: base,
                metric: "cpu.usage".into(),
                min: 1.0,
                avg: 2.0,
                max: 3.0,
            },
            MinuteRow {
                ts_minute: base + 60_000,
                metric: "cpu.usage".into(),
                min: 4.0,
                avg: 5.0,
                max: 6.0,
            },
        ];
        s.insert_minutes(&rows).unwrap();
        s.insert_minutes(&rows).unwrap(); // idempotent

        let pts = s
            .series("cpu.usage", base - 1, base + 120_000, 120)
            .unwrap();
        assert_eq!(pts.len(), 1); // both minutes fall into one 120s bucket
        assert!((pts[0].value - 3.5).abs() < 1e-9);

        let pts = s.series("cpu.usage", base - 1, base + 120_000, 60).unwrap();
        assert_eq!(pts.len(), 2);
    }

    #[test]
    fn events_roundtrip() {
        let s = store();
        let ev = AlertEvent {
            id: 0,
            timestamp_ms: 123,
            kind: AlertKind::NewConnection,
            severity: Severity::Warning,
            title: "New network connection".into(),
            message: "chrome.exe connected to 1.2.3.4".into(),
            acknowledged: false,
            app_path: Some(r"C:\apps\chrome.exe".into()),
        };
        let id = s.insert_event(&ev).unwrap();
        assert_eq!(id, 1);
        let list = s.events(false, 10).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].kind, AlertKind::NewConnection);
        assert_eq!(list[0].severity, Severity::Warning);
        assert_eq!(list[0].app_path.as_deref(), Some(r"C:\apps\chrome.exe"));

        s.ack_event(1).unwrap();
        assert!(s.events(true, 10).unwrap().is_empty());
        s.insert_event(&ev).unwrap();
        assert_eq!(s.ack_all().unwrap(), 1);
        assert!(s.events(true, 10).unwrap().is_empty());
    }

    #[test]
    fn firewall_rules_upsert_and_list() {
        let s = store();
        s.set_firewall_rule(r"C:\a\evil.exe", true, 100).unwrap();
        s.set_firewall_rule(r"C:\b\bad.exe", true, 200).unwrap();
        // unblock via upsert
        s.set_firewall_rule(r"C:\a\evil.exe", false, 300).unwrap();

        let rules = s.firewall_rules().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].app_path, r"C:\a\evil.exe"); // newest first
        assert!(!rules[0].blocked);

        let blocked = s.firewall_blocked_paths().unwrap();
        assert_eq!(blocked, vec![r"C:\b\bad.exe".to_string()]);

        assert_eq!(s.remove_firewall_rule(r"C:\b\bad.exe").unwrap(), 1);
        assert!(s.firewall_blocked_paths().unwrap().is_empty());
    }

    #[test]
    fn priority_rules_upsert_and_list() {
        let s = store();
        s.set_priority_rule(r"C:\g\game.exe", PriorityClass::High, 100)
            .unwrap();
        s.set_priority_rule(r"C:\b\bench.exe", PriorityClass::Idle, 200)
            .unwrap();
        // change via upsert
        s.set_priority_rule(r"C:\g\game.exe", PriorityClass::AboveNormal, 300)
            .unwrap();

        let rules = s.priority_rules().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].app_path, r"C:\g\game.exe");
        assert_eq!(rules[0].priority, PriorityClass::AboveNormal);
        assert_eq!(rules[1].priority, PriorityClass::Idle);

        assert_eq!(s.remove_priority_rule(r"C:\g\game.exe").unwrap(), 1);
        let rules = s.priority_rules().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].priority, PriorityClass::Idle);
    }

    #[test]
    fn prune_removes_old_samples() {
        let s = store();
        let old = now_ms() - 90 * 86_400_000;
        s.insert_minutes(&[MinuteRow {
            ts_minute: old,
            metric: "cpu.usage".into(),
            min: 0.0,
            avg: 0.0,
            max: 0.0,
        }])
        .unwrap();
        assert_eq!(s.prune(30).unwrap(), 1);
        assert!(s
            .series("cpu.usage", 0, now_ms() + 1, 60)
            .unwrap()
            .is_empty());
    }
}
