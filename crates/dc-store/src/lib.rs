//! SQLite storage for DimControl: minute-aggregated metric history and alert events.

use dc_core::{
    AlertEvent, AlertKind, AppTrafficRow, FirewallRule, LanDevice, MinuteRow, Point, PriorityClass,
    PriorityRule, Severity, TrafficScope, WhitelistEntry,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

/// SQL `IN (...)` list over the scope column; an empty slice matches nothing
/// (callers pass at least one scope).
fn scope_in_sql(scopes: &[TrafficScope]) -> String {
    scopes
        .iter()
        .map(|s| format!("'{}'", s.as_str()))
        .collect::<Vec<_>>()
        .join(", ")
}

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
CREATE TABLE IF NOT EXISTS vt_verdicts (
    sha256      TEXT PRIMARY KEY,
    app_path    TEXT NOT NULL,
    verdict     TEXT NOT NULL,
    positives   INTEGER NOT NULL,
    total       INTEGER NOT NULL,
    checked_ms  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vt_verdicts_path ON vt_verdicts(app_path, checked_ms);
CREATE TABLE IF NOT EXISTS priority_rules (
    app_path  TEXT PRIMARY KEY,
    priority  TEXT NOT NULL,
    updated_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS startup_whitelist (
    app_path  TEXT PRIMARY KEY,
    added_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ask_allowed (
    app_path  TEXT PRIMARY KEY,
    added_ms  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS seen_apps (
    app_path      TEXT PRIMARY KEY,
    first_seen_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS lan_devices (
    mac           TEXT PRIMARY KEY,
    ips           TEXT NOT NULL,
    hostname      TEXT,
    vendor        TEXT,
    fingerprint   TEXT,
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms  INTEGER NOT NULL,
    is_local      INTEGER NOT NULL DEFAULT 0,
    is_gateway    INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS app_traffic (
    minute INTEGER NOT NULL,
    app    TEXT NOT NULL,
    scope  TEXT NOT NULL DEFAULT 'total',
    bytes  INTEGER NOT NULL,
    PRIMARY KEY (minute, app, scope)
);
CREATE INDEX IF NOT EXISTS idx_app_traffic_app ON app_traffic(app, minute);
CREATE TABLE IF NOT EXISTS app_versions (
    app_path   TEXT PRIMARY KEY,
    version    TEXT NOT NULL,
    updated_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS firewall_profiles (
    profile    TEXT NOT NULL,
    app_path   TEXT NOT NULL,
    updated_ms INTEGER NOT NULL,
    PRIMARY KEY (profile, app_path)
);
CREATE TABLE IF NOT EXISTS firewall_profile_names (
    profile   TEXT PRIMARY KEY,
    saved_ms  INTEGER NOT NULL
);
";

pub struct Store {
    conn: Connection,
}

/// One cached VirusTotal verdict: (sha256, verdict, positives, total, checked_ms).
pub type VtVerdictRow = (String, String, u32, u32, i64);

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
        // Additive column migrations (duplicate-column errors simply mean
        // the migration already ran).
        let _ = conn.execute_batch("ALTER TABLE lan_devices ADD COLUMN fingerprint TEXT;");
        let _ = conn.execute_batch(
            "ALTER TABLE firewall_rules ADD COLUMN last_active_ms INTEGER NOT NULL DEFAULT 0;",
        );
        Self::migrate_app_traffic_scope(&conn)?;
        Ok(Self { conn })
    }

    /// Rebuild an `app_traffic` table created before the `scope` column
    /// existed (PK was `(minute, app)`): copy existing rows through as
    /// `total` rows and recreate the index. Fresh databases already have the
    /// new shape and skip all of this.
    fn migrate_app_traffic_scope(conn: &Connection) -> rusqlite::Result<()> {
        let has_scope = conn
            .prepare("SELECT 1 FROM pragma_table_info('app_traffic') WHERE name = 'scope'")?
            .exists([])?;
        if has_scope {
            return Ok(());
        }
        conn.execute_batch(
            "
            BEGIN;
            ALTER TABLE app_traffic RENAME TO app_traffic_old;
            DROP INDEX IF EXISTS idx_app_traffic_app;
            COMMIT;
            ",
        )?;
        conn.execute_batch(SCHEMA)?;
        conn.execute_batch(
            "
            BEGIN;
            INSERT OR REPLACE INTO app_traffic (minute, app, scope, bytes)
                SELECT minute, app, 'total', bytes FROM app_traffic_old;
            DROP TABLE app_traffic_old;
            COMMIT;
            ",
        )?;
        Ok(())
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
        let samples = self
            .conn
            .execute("DELETE FROM samples WHERE ts < ?1", params![cutoff])?;
        // Per-app traffic minutes share the retention window. The stored
        // unit is epoch MINUTES — cutoff is ms, so convert properly. (The
        // ms-vs-minutes slip here once wiped every traffic row on every
        // prune — regression-tested below with RECENT rows that must
        // survive.)
        let traffic_cutoff = cutoff / 60_000;
        let _ = self.conn.execute(
            "DELETE FROM app_traffic WHERE minute < ?1",
            params![traffic_cutoff],
        );
        Ok(samples)
    }

    /// Flush one minute's worth of per-app traffic rows as a single
    /// transaction (same write-path discipline as insert_minutes).
    pub fn insert_app_traffic(&self, rows: &[AppTrafficRow]) -> rusqlite::Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO app_traffic (minute, app, scope, bytes) VALUES (?1, ?2, ?3, ?4)",
            )?;
            for r in rows {
                stmt.execute(params![
                    r.ts_minute,
                    r.app,
                    r.scope.as_str(),
                    r.bytes as i64
                ])?;
            }
        }
        tx.commit()
    }

    /// Per-app traffic summed into buckets of `step_minutes`, optionally
    /// filtered to one app and one scope set. Returns
    /// (minute_boundary_ms, bytes).
    pub fn traffic_series(
        &self,
        app: Option<&str>,
        scopes: &[TrafficScope],
        from_ms: i64,
        to_ms: i64,
        step_minutes: i64,
    ) -> rusqlite::Result<Vec<(i64, i64)>> {
        let step = step_minutes.max(1);
        let from_minute = from_ms / 60_000;
        let to_minute = to_ms / 60_000;
        let scope_sql = scope_in_sql(scopes);
        let sql = format!(
            "SELECT (minute / ?1) * ?1 AS b, SUM(bytes)
             FROM app_traffic WHERE minute BETWEEN ?2 AND ?3
             AND (?4 IS NULL OR app = ?4)
             AND scope IN ({scope_sql})
             GROUP BY b ORDER BY b"
        );
        let mut stmt = self.conn.prepare_cached(&sql)?;
        let rows = stmt.query_map(params![step, from_minute, to_minute, app], |row| {
            let b: i64 = row.get(0)?;
            let bytes: i64 = row.get(1)?;
            Ok((b * 60_000, bytes))
        })?;
        rows.collect()
    }

    /// Top apps by estimated bytes in the range, restricted to `scopes`.
    pub fn traffic_apps(
        &self,
        scopes: &[TrafficScope],
        from_ms: i64,
        to_ms: i64,
        limit: u32,
    ) -> rusqlite::Result<Vec<(String, i64)>> {
        let scope_sql = scope_in_sql(scopes);
        let sql = format!(
            "SELECT app, SUM(bytes) AS total FROM app_traffic
             WHERE minute BETWEEN ?1 AND ?2
             AND scope IN ({scope_sql})
             GROUP BY app ORDER BY total DESC LIMIT ?3"
        );
        let mut stmt = self.conn.prepare_cached(&sql)?;
        let rows = stmt.query_map(
            params![from_ms / 60_000, to_ms / 60_000, limit.max(1)],
            |row| {
                let app: String = row.get(0)?;
                let total: i64 = row.get(1)?;
                Ok((app, total))
            },
        )?;
        rows.collect()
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
            "SELECT app_path, blocked, updated_ms, last_active_ms FROM firewall_rules ORDER BY updated_ms DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(FirewallRule {
                app_path: row.get(0)?,
                blocked: row.get::<_, i64>(1)? != 0,
                updated_ms: row.get(2)?,
                last_active_ms: row.get(3)?,
            })
        })?;
        rows.collect()
    }

    /// Stamp `last_active_ms` on every rule whose executable is in `paths`
    /// (the running set). One transaction for the whole batch — the toucher
    /// runs every few minutes. NOCASE: rules keep their original path case.
    pub fn firewall_touch_active(&self, paths: &[String], now_ms: i64) -> rusqlite::Result<usize> {
        if paths.is_empty() {
            return Ok(0);
        }
        let tx = self.conn.unchecked_transaction()?;
        let mut touched = 0;
        {
            let mut stmt = tx.prepare_cached(
                "UPDATE firewall_rules SET last_active_ms = ?1
                 WHERE app_path = ?2 COLLATE NOCASE AND last_active_ms < ?1",
            )?;
            for path in paths {
                touched += stmt.execute(params![now_ms, path])?;
            }
        }
        tx.commit()?;
        Ok(touched)
    }

    /// Just the currently blocked executables — the helper's desired state.
    pub fn firewall_blocked_paths(&self) -> rusqlite::Result<Vec<String>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT app_path FROM firewall_rules WHERE blocked = 1 ORDER BY app_path",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect()
    }

    /// Snapshot the current blocked-set into a named profile (replaces any
    /// previous snapshot with that name; an empty snapshot is legitimate —
    /// applying it clears all rules).
    pub fn firewall_profile_save(
        &self,
        name: &str,
        blocked_paths: &[String],
        now_ms: i64,
    ) -> rusqlite::Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM firewall_profiles WHERE profile = ?1",
            params![name],
        )?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO firewall_profiles (profile, app_path, updated_ms)
                 VALUES (?1, ?2, ?3)",
            )?;
            for path in blocked_paths {
                stmt.execute(params![name, path, now_ms])?;
            }
        }
        tx.execute(
            "INSERT OR REPLACE INTO firewall_profile_names (profile, saved_ms) VALUES (?1, ?2)",
            params![name, now_ms],
        )?;
        tx.commit()
    }

    /// Named profiles: (name, rule count, last saved).
    pub fn firewall_profiles(&self) -> rusqlite::Result<Vec<(String, u32, i64)>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT n.profile, (SELECT COUNT(*) FROM firewall_profiles r WHERE r.profile = n.profile), n.saved_ms
             FROM firewall_profile_names n ORDER BY n.saved_ms DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)? as u32,
                row.get::<_, i64>(2)?,
            ))
        })?;
        rows.collect()
    }

    /// One profile's blocked paths (the desired set when applied).
    pub fn firewall_profile_get(&self, name: &str) -> rusqlite::Result<Vec<String>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT app_path FROM firewall_profiles WHERE profile = ?1 ORDER BY app_path",
        )?;
        let rows = stmt.query_map(params![name], |row| row.get::<_, String>(0))?;
        rows.collect()
    }

    pub fn firewall_profile_delete(&self, name: &str) -> rusqlite::Result<usize> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM firewall_profiles WHERE profile = ?1",
            params![name],
        )?;
        let names = tx.execute(
            "DELETE FROM firewall_profile_names WHERE profile = ?1",
            params![name],
        )?;
        tx.commit()?;
        Ok(names)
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

    /// Bulk-persist running executables as seen — the durable startup
    /// baseline. One transaction; rows already present are left untouched
    /// (their original first_seen stays).
    pub fn seen_apps_insert_many(
        &self,
        app_paths: &[String],
        first_seen_ms: i64,
    ) -> rusqlite::Result<usize> {
        if app_paths.is_empty() {
            return Ok(0);
        }
        let tx = self.conn.unchecked_transaction()?;
        let mut inserted = 0;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO seen_apps (app_path, first_seen_ms) VALUES (?1, ?2)",
            )?;
            for path in app_paths {
                inserted += stmt.execute(params![path.to_lowercase(), first_seen_ms])?;
            }
        }
        tx.commit()?;
        Ok(inserted)
    }

    /// All known executables (lowercased) for seeding the in-memory baseline.
    pub fn seen_apps_all(&self) -> rusqlite::Result<Vec<String>> {
        let mut stmt = self.conn.prepare_cached("SELECT app_path FROM seen_apps")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect()
    }

    /// Allow-list an executable from a firewall ask prompt ("Allow" = this
    /// app never asks again; blocking goes through the normal firewall rule).
    pub fn ask_allow(&self, app_path: &str, added_ms: i64) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO ask_allowed (app_path, added_ms) VALUES (?1, ?2)",
            params![app_path.to_lowercase(), added_ms],
        )?;
        Ok(())
    }

    /// Ask-allowed executables (lowercased) for seeding the engine set.
    pub fn ask_allowed_all(&self) -> rusqlite::Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT app_path FROM ask_allowed")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect()
    }

    pub fn ask_allow_remove(&self, app_path: &str) -> rusqlite::Result<usize> {
        self.conn.execute(
            "DELETE FROM ask_allowed WHERE app_path = ?1",
            params![app_path.to_lowercase()],
        )
    }

    /// Record the last file version seen for an executable (idempotent
    /// upsert) — the version-change monitor's cross-restart baseline.
    pub fn app_version_set(
        &self,
        app_path: &str,
        version: &str,
        updated_ms: i64,
    ) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO app_versions (app_path, version, updated_ms) VALUES (?1, ?2, ?3)
             ON CONFLICT(app_path) DO UPDATE SET version = excluded.version, updated_ms = excluded.updated_ms",
            params![app_path.to_lowercase(), version, updated_ms],
        )?;
        Ok(())
    }

    /// Every tracked executable's last seen version.
    pub fn app_versions_all(&self) -> rusqlite::Result<Vec<(String, String)>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT app_path, version FROM app_versions")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        rows.collect()
    }

    /// Persist one VirusTotal verdict (keyed by hash — the same file always
    /// has the same verdict shape).
    pub fn vt_upsert(
        &self,
        sha256: &str,
        app_path: &str,
        verdict: &str,
        positives: u32,
        total: u32,
        checked_ms: i64,
    ) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO vt_verdicts (sha256, app_path, verdict, positives, total, checked_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(sha256) DO UPDATE SET app_path = excluded.app_path, verdict = excluded.verdict,
                 positives = excluded.positives, total = excluded.total, checked_ms = excluded.checked_ms",
            params![sha256, app_path.to_lowercase(), verdict, positives as i64, total as i64, checked_ms],
        )?;
        Ok(())
    }

    /// Latest cached verdict for one executable path, if any.
    pub fn vt_get_by_path(&self, app_path: &str) -> rusqlite::Result<Option<VtVerdictRow>> {
        // sha256, verdict, positives, total, checked_ms
        self.conn
            .query_row(
                "SELECT sha256, verdict, positives, total, checked_ms FROM vt_verdicts
                 WHERE app_path = ?1 ORDER BY checked_ms DESC LIMIT 1",
                params![app_path.to_lowercase()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)? as u32,
                        row.get::<_, i64>(3)? as u32,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()
    }

    /// Cached verdict for an exact hash, if any.
    pub fn vt_get_by_hash(&self, sha256: &str) -> rusqlite::Result<Option<VtVerdictRow>> {
        // sha256, verdict, positives, total, checked_ms
        self.conn
            .query_row(
                "SELECT sha256, verdict, positives, total, checked_ms FROM vt_verdicts
                 WHERE sha256 = ?1",
                params![sha256],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)? as u32,
                        row.get::<_, i64>(3)? as u32,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()
    }

    /// Hashes we already have verdicts for (re-check freshness against this).
    pub fn vt_all_hashes(&self) -> rusqlite::Result<Vec<String>> {
        let mut stmt = self.conn.prepare_cached("SELECT sha256 FROM vt_verdicts")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect()
    }

    /// Count of cached verdicts (status card).
    pub fn vt_count(&self) -> rusqlite::Result<u64> {
        self.conn
            .query_row("SELECT COUNT(*) FROM vt_verdicts", [], |row| {
                row.get::<_, i64>(0).map(|v| v as u64)
            })
    }

    /// Small key/value store (the "events viewed" marker and future flags).
    pub fn meta_set(&self, key: &str, value: &str) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn meta_get(&self, key: &str) -> rusqlite::Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![key],
                |row| row.get::<_, String>(0),
            )
            .optional()
    }

    /// Per-kind event counts since an epoch-ms cutoff — the
    /// while-you-were-away digest.
    pub fn events_digest_since(&self, since_ms: i64) -> rusqlite::Result<Vec<(AlertKind, u64)>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT kind, COUNT(*) FROM events WHERE ts > ?1 GROUP BY kind")?;
        let rows = stmt.query_map(params![since_ms], |row| {
            let kind = kind_from_str(&row.get::<_, String>(0)?);
            let count = row.get::<_, i64>(1)? as u64;
            Ok((kind, count))
        })?;
        rows.collect()
    }

    /// Events inside an epoch-ms range, oldest first — the history graph's
    /// alert shields. Capped so a huge range can't flood the IPC channel.
    pub fn events_range(
        &self,
        from_ms: i64,
        to_ms: i64,
        limit: u32,
    ) -> rusqlite::Result<Vec<AlertEvent>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT id, ts, kind, severity, title, message, ack, app_path FROM events
             WHERE ts BETWEEN ?1 AND ?2 ORDER BY ts ASC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![from_ms, to_ms, limit.clamp(1, 2000)], |row| {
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

    /// Upsert a LAN device from a scan. Returns true when this is the first
    /// time the MAC has been seen (the caller alerts on that). Updates keep
    /// the original first_seen and only overwrite vendor when fresh data has
    /// one.
    pub fn lan_upsert(&self, d: &LanDevice) -> rusqlite::Result<bool> {
        // get as Option<String>: hostname is usually NULL and a String get
        // would error, conflating "exists" with "missing". `.optional()`
        // turns QueryReturnedNoRows into None (the genuinely-new case) while
        // real errors propagate.
        let existing: Option<Option<String>> = self
            .conn
            .query_row(
                "SELECT hostname FROM lan_devices WHERE mac = ?1",
                params![d.mac],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?;
        let is_new = existing.is_none();
        if is_new {
            self.conn.execute(
                "INSERT INTO lan_devices (mac, ips, hostname, vendor, fingerprint, first_seen_ms, last_seen_ms, is_local, is_gateway)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    d.mac,
                    serde_json::to_string(&d.ips).unwrap_or_else(|_| "[]".into()),
                    d.hostname,
                    d.vendor,
                    d.fingerprint,
                    d.first_seen_ms,
                    d.last_seen_ms,
                    d.is_local as i64,
                    d.is_gateway as i64,
                ],
            )?;
        } else {
            self.conn.execute(
                "UPDATE lan_devices SET ips = ?2, hostname = COALESCE(?3, hostname),
                        vendor = COALESCE(?4, vendor), fingerprint = COALESCE(?5, fingerprint),
                        last_seen_ms = ?6,
                        is_local = ?7, is_gateway = ?8
                 WHERE mac = ?1",
                params![
                    d.mac,
                    serde_json::to_string(&d.ips).unwrap_or_else(|_| "[]".into()),
                    d.hostname,
                    d.vendor,
                    d.fingerprint,
                    d.last_seen_ms,
                    d.is_local as i64,
                    d.is_gateway as i64,
                ],
            )?;
        }
        Ok(is_new)
    }

    /// All known LAN devices, most recently seen first.
    pub fn lan_all(&self) -> rusqlite::Result<Vec<LanDevice>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT mac, ips, hostname, vendor, fingerprint, first_seen_ms, last_seen_ms, is_local, is_gateway
             FROM lan_devices ORDER BY last_seen_ms DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let ips: String = row.get(1)?;
            Ok(LanDevice {
                mac: row.get(0)?,
                ips: serde_json::from_str(&ips).unwrap_or_default(),
                hostname: row.get(2)?,
                vendor: row.get(3)?,
                fingerprint: row.get(4)?,
                first_seen_ms: row.get(5)?,
                last_seen_ms: row.get(6)?,
                is_local: row.get::<_, i64>(7)? != 0,
                is_gateway: row.get::<_, i64>(8)? != 0,
            })
        })?;
        rows.collect()
    }

    /// MAC addresses the store already knows (lowercased keys not needed here
    /// — MACs are stored lowercase by the scanner).
    pub fn lan_macs(&self) -> rusqlite::Result<Vec<String>> {
        let mut stmt = self.conn.prepare_cached("SELECT mac FROM lan_devices")?;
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
    fn firewall_touch_active_stamps_last_seen() {
        let s = store();
        s.set_firewall_rule(r"C:\a\app.exe", true, 100).unwrap();
        s.set_firewall_rule(r"C:\b\other.exe", true, 100).unwrap();
        assert_eq!(s.firewall_rules().unwrap()[0].last_active_ms, 0);

        // Only the running path gets stamped; repeats never go backwards.
        s.firewall_touch_active(&[r"C:\A\APP.EXE".to_string()], 5_000)
            .unwrap();
        let rules = s.firewall_rules().unwrap();
        let app = rules
            .iter()
            .find(|r| r.app_path == r"C:\a\app.exe")
            .unwrap();
        let other = rules
            .iter()
            .find(|r| r.app_path == r"C:\b\other.exe")
            .unwrap();
        assert_eq!(app.last_active_ms, 5_000);
        assert_eq!(other.last_active_ms, 0);

        s.firewall_touch_active(&[r"c:\a\app.exe".to_string()], 4_000)
            .unwrap();
        let app = s
            .firewall_rules()
            .unwrap()
            .into_iter()
            .find(|r| r.app_path == r"C:\a\app.exe")
            .unwrap();
        assert_eq!(app.last_active_ms, 5_000, "an older stamp never regresses");
    }

    #[test]
    fn vt_verdicts_roundtrip_and_lookup() {
        let s = store();
        s.vt_upsert("abc123", r"C:\Apps\chrome.exe", "clean", 0, 70, 1_000)
            .unwrap();
        s.vt_upsert("dead99", r"c:\apps\chrome.exe", "malicious", 42, 71, 2_000)
            .unwrap();
        assert_eq!(s.vt_count().unwrap(), 2);

        let hit = s.vt_get_by_path(r"C:\Apps\chrome.exe").unwrap().unwrap();
        // Latest check wins.
        assert_eq!(hit.0, "dead99");
        assert_eq!(hit.1, "malicious");
        assert_eq!(hit.2, 42);
        assert_eq!(hit.4, 2_000);

        assert!(s.vt_get_by_path(r"C:\Apps\missing.exe").unwrap().is_none());
        assert!(s.vt_all_hashes().unwrap().contains(&"abc123".to_string()));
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
    fn lan_devices_upsert_and_list() {
        let s = store();
        let dev = LanDevice {
            mac: "aa:bb:cc:dd:ee:ff".into(),
            ips: vec!["192.168.1.50".into()],
            hostname: Some("desk".into()),
            vendor: None,
            fingerprint: None,
            first_seen_ms: 100,
            last_seen_ms: 100,
            is_local: false,
            is_gateway: false,
        };
        assert!(s.lan_upsert(&dev).unwrap(), "first insert is new");
        assert!(!s.lan_upsert(&dev).unwrap(), "repeat insert is not new");

        // A later scan with no hostname must not erase the stored one.
        let mut rescan = dev.clone();
        rescan.hostname = None;
        rescan.vendor = Some("Raspberry Pi Trading".into());
        rescan.last_seen_ms = 200;
        assert!(!s.lan_upsert(&rescan).unwrap());
        let list = s.lan_all().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].hostname.as_deref(), Some("desk"));
        assert_eq!(list[0].vendor.as_deref(), Some("Raspberry Pi Trading"));
        assert_eq!(list[0].first_seen_ms, 100, "first seen is preserved");
        assert_eq!(list[0].last_seen_ms, 200);

        assert_eq!(s.lan_macs().unwrap(), vec!["aa:bb:cc:dd:ee:ff"]);
    }

    /// The real store is file-backed and WAL — mirror that, since the live
    /// app showed upserts silently failing on exactly this setup.
    #[test]
    fn lan_devices_file_backed_upsert_roundtrip() {
        let dir = std::env::temp_dir().join("dc-store-test-lan-file");
        let _ = std::fs::remove_dir_all(&dir);
        let s = Store::open(&dir.join("history.db")).unwrap();
        let dev = LanDevice {
            mac: "aa:bb:cc:dd:ee:ff".into(),
            ips: vec!["192.168.1.50".into()],
            hostname: None,
            vendor: None,
            fingerprint: None,
            first_seen_ms: 100,
            last_seen_ms: 100,
            is_local: false,
            is_gateway: false,
        };
        assert!(s.lan_upsert(&dev).unwrap(), "insert is new");
        // The rescan has hostname = None like most real devices — this is the
        // exact shape that used to break the NULL-hostname read.
        let mut rescan = dev.clone();
        rescan.last_seen_ms = 500;
        assert!(!s.lan_upsert(&rescan).unwrap(), "update is not new");
        let rows = s.lan_all().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].last_seen_ms, 500);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn app_traffic_series_apps_and_prune() {
        let s = store();
        let base = 1_700_000_040_000; // not minute-aligned
        let minute0 = base / 60_000; // 28333334 — the stored unit
        let total = TrafficScope::Total;
        let rows = vec![
            AppTrafficRow {
                ts_minute: minute0,
                app: "chrome.exe".into(),
                bytes: 1000,
                scope: total,
            },
            AppTrafficRow {
                ts_minute: minute0,
                app: "steam.exe".into(),
                bytes: 500,
                scope: total,
            },
            AppTrafficRow {
                ts_minute: minute0 + 1,
                app: "chrome.exe".into(),
                bytes: 2500,
                scope: total,
            },
        ];
        s.insert_app_traffic(&rows).unwrap();
        s.insert_app_traffic(&rows).unwrap(); // idempotent

        // Two 1-minute rows bucketed to one 120 s step: 4000 total.
        let pts = s
            .traffic_series(None, &[total], base, base + 120_000, 2)
            .unwrap();
        assert_eq!(pts.len(), 1);
        assert_eq!(pts[0], (minute0 * 60_000, 4000));

        // Filtered to one app.
        let pts = s
            .traffic_series(Some("chrome.exe"), &[total], base, base + 120_000, 1)
            .unwrap();
        assert_eq!(pts.len(), 2);
        assert_eq!(pts[1].1, 2500);

        let apps = s.traffic_apps(&[total], base, base + 120_000, 10).unwrap();
        assert_eq!(apps[0], ("chrome.exe".into(), 3500));
        assert_eq!(apps[1], ("steam.exe".into(), 500));

        // Old rows fall out of the retention window; RECENT rows must
        // survive. (The ms-vs-minutes slip in prune's traffic cutoff once
        // deleted every traffic row on every prune — this assertion is the
        // regression guard.)
        let recent_minute = now_ms() / 60_000 - 5;
        let old_minute = (now_ms() - 90 * 86_400_000) / 60_000;
        s.insert_app_traffic(&[
            AppTrafficRow {
                ts_minute: recent_minute,
                app: "keeper.exe".into(),
                bytes: 999,
                scope: total,
            },
            AppTrafficRow {
                ts_minute: old_minute,
                app: "old.exe".into(),
                bytes: 1,
                scope: total,
            },
        ])
        .unwrap();
        s.prune(30).unwrap();
        let apps = s.traffic_apps(&[total], 0, now_ms(), 10).unwrap();
        assert_eq!(
            apps.first().map(|(a, _)| a.as_str()),
            Some("keeper.exe"),
            "prune must keep recent traffic rows"
        );
        assert!(apps.iter().all(|(a, _)| a != "old.exe"));
    }

    #[test]
    fn traffic_scopes_stay_separate() {
        let s = store();
        let minute = (now_ms() / 60_000) - 10;
        let mk = |app: &str, scope: TrafficScope, bytes: u64| AppTrafficRow {
            ts_minute: minute,
            app: app.into(),
            bytes,
            scope,
        };
        s.insert_app_traffic(&[
            mk("chrome.exe", TrafficScope::Total, 10_000),
            mk("chrome.exe", TrafficScope::Lan, 2_000),
            mk("chrome.exe", TrafficScope::Wan, 8_000),
        ])
        .unwrap();

        // The estimate view only sees total rows.
        let pts = s
            .traffic_series(None, &[TrafficScope::Total], minute * 60_000, now_ms(), 60)
            .unwrap();
        assert_eq!(pts.len(), 1);
        assert_eq!(pts[0].1, 10_000);

        // The exact view sees lan + wan but not the estimate.
        let pts = s
            .traffic_series(
                None,
                &[TrafficScope::Lan, TrafficScope::Wan],
                minute * 60_000,
                now_ms(),
                60,
            )
            .unwrap();
        assert_eq!(pts.len(), 1);
        assert_eq!(pts[0].1, 10_000);

        let apps = s
            .traffic_apps(&[TrafficScope::Lan], minute * 60_000, now_ms(), 10)
            .unwrap();
        assert_eq!(apps, vec![("chrome.exe".into(), 2_000)]);
    }

    /// The on-disk shape this migration upgrades: app_traffic without the
    /// scope column, holding real rows.
    #[test]
    fn app_traffic_scope_migration_preserves_rows() {
        let dir = std::env::temp_dir().join("dc-store-test-scope-migration");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("history.db");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "
                CREATE TABLE app_traffic (
                    minute INTEGER NOT NULL,
                    app    TEXT NOT NULL,
                    bytes  INTEGER NOT NULL,
                    PRIMARY KEY (minute, app)
                );
                CREATE INDEX idx_app_traffic_app ON app_traffic(app, minute);
                INSERT INTO app_traffic (minute, app, bytes) VALUES (12345, 'old.exe', 777);
                ",
            )
            .unwrap();
        }
        let s = Store::open(&db).unwrap();
        // The old row came through as a total-scope row...
        let pts = s
            .traffic_series(Some("old.exe"), &[TrafficScope::Total], 0, now_ms(), 1)
            .unwrap();
        assert_eq!(pts, vec![(12345 * 60_000, 777)]);
        // ...and new scope rows can now coexist with it.
        s.insert_app_traffic(&[AppTrafficRow {
            ts_minute: 12345,
            app: "old.exe".into(),
            bytes: 3,
            scope: TrafficScope::Lan,
        }])
        .unwrap();
        let pts = s
            .traffic_series(Some("old.exe"), &[TrafficScope::Lan], 0, now_ms(), 1)
            .unwrap();
        assert_eq!(pts, vec![(12345 * 60_000, 3)]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn app_versions_upsert_and_meta_roundtrip() {
        let s = store();
        s.app_version_set(r"C:\Apps\chrome.exe", "120.0", 100)
            .unwrap();
        s.app_version_set(r"c:\apps\chrome.exe", "121.0", 200)
            .unwrap(); // same lowercase key
        s.app_version_set(r"C:\Apps\steam.exe", "3.0", 300).unwrap();
        let all = s.app_versions_all().unwrap();
        assert_eq!(all.len(), 2);

        assert!(s.meta_get("missing").unwrap().is_none());
        s.meta_set("events_viewed_ms", "1000").unwrap();
        s.meta_set("events_viewed_ms", "2000").unwrap();
        assert_eq!(
            s.meta_get("events_viewed_ms").unwrap().as_deref(),
            Some("2000")
        );
    }

    #[test]
    fn events_digest_counts_by_kind() {
        let s = store();
        let mk = |kind: AlertKind, ts: i64| AlertEvent {
            id: 0,
            timestamp_ms: ts,
            kind,
            severity: Severity::Info,
            title: "t".into(),
            message: "m".into(),
            acknowledged: false,
            app_path: None,
        };
        s.insert_event(&mk(AlertKind::Firewall, 500)).unwrap();
        s.insert_event(&mk(AlertKind::Firewall, 600)).unwrap();
        s.insert_event(&mk(AlertKind::NewDevice, 700)).unwrap();
        s.insert_event(&mk(AlertKind::NewDevice, 900)).unwrap();
        s.insert_event(&mk(AlertKind::NewDevice, 1500)).unwrap();

        let digest = s.events_digest_since(1000).unwrap();
        assert_eq!(digest, vec![(AlertKind::NewDevice, 1)]);
        let digest = s.events_digest_since(0).unwrap();
        assert_eq!(digest.len(), 2);
        assert!(digest.contains(&(AlertKind::Firewall, 2)));
        assert!(digest.contains(&(AlertKind::NewDevice, 3)));

        // Range query (history shields): inclusive bounds, oldest first.
        let ranged = s.events_range(500, 900, 100).unwrap();
        assert_eq!(ranged.len(), 4);
        assert!(ranged
            .windows(2)
            .all(|w| w[0].timestamp_ms <= w[1].timestamp_ms));
        assert_eq!(
            s.events_range(600, 700, 100).unwrap().len(),
            2,
            "bounds are inclusive"
        );
        // The cap applies.
        assert_eq!(s.events_range(0, 9999, 2).unwrap().len(), 2);
    }

    #[test]
    fn firewall_profiles_save_list_apply_delete() {
        let s = store();
        s.set_firewall_rule(r"C:\a\one.exe", true, 100).unwrap();
        s.set_firewall_rule(r"C:\b\two.exe", true, 100).unwrap();
        s.set_firewall_rule(r"C:\c\three.exe", true, 100).unwrap();

        s.firewall_profile_save("strict", &s.firewall_blocked_paths().unwrap(), 500)
            .unwrap();
        // Re-saving replaces the snapshot, not appends.
        s.firewall_profile_save("strict", &[r"C:\a\one.exe".to_string()], 600)
            .unwrap();
        let profiles = s.firewall_profiles().unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].0, "strict");
        assert_eq!(profiles[0].1, 1, "re-save replaces the snapshot");
        assert_eq!(profiles[0].2, 600);

        assert_eq!(
            s.firewall_profile_get("strict").unwrap(),
            vec![r"C:\a\one.exe".to_string()]
        );
        s.firewall_profile_save("empty", &[], 700).unwrap();
        assert_eq!(s.firewall_profiles().unwrap().len(), 2);
        assert!(s.firewall_profile_get("empty").unwrap().is_empty());

        assert_eq!(s.firewall_profile_delete("strict").unwrap(), 1);
        assert_eq!(s.firewall_profiles().unwrap().len(), 1);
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
