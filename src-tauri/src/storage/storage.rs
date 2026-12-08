use rusqlite::{Connection, params};
use std::sync::{Arc, Mutex};
use tracing::{info, error};
use chrono::{DateTime, Utc};
use crate::models::*;
use crate::storage::migrations::get_all_migrations;

/// SQLite-backed persistence layer. The single connection is guarded with a
/// `std::sync::Mutex` so the synchronous capture thread can write to it.
pub struct Storage {
    conn: Arc<Mutex<Connection>>,
}

impl Storage {
    pub fn new(db_path: &str) -> Result<Self, rusqlite::Error> {
        let conn = Connection::open(db_path)?;
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;")?;
        let storage = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        storage.run_migrations()?;
        restrict_db_permissions(db_path);
        Ok(storage)
    }

    pub fn in_memory() -> Result<Self, rusqlite::Error> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        let storage = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        storage.run_migrations()?;
        Ok(storage)
    }

    fn run_migrations(&self) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        // Track applied migrations so future schema changes (e.g. ALTER TABLE)
        // can be appended without being re-run on every launch.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                id INTEGER PRIMARY KEY,
                applied_at INTEGER NOT NULL
            );",
        )?;
        let applied: i64 = conn.query_row(
            "SELECT COALESCE(MAX(id), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )?;
        for (index, migration) in get_all_migrations().iter().enumerate() {
            let id = index as i64 + 1;
            if id <= applied {
                continue;
            }
            conn.execute_batch(migration).map_err(|e| {
                error!("Migration {} failed: {}", id, e);
                e
            })?;
            conn.execute(
                "INSERT INTO schema_migrations (id, applied_at) VALUES (?1, ?2)",
                params![id, Utc::now().timestamp()],
            )?;
        }
        info!("Database migrations completed successfully");
        Ok(())
    }

    // ---------- Sessions ----------

    pub fn save_session(&self, session: &CaptureSession) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            // Must be an UPDATE on conflict, not INSERT OR REPLACE: replacing
            // the row fires ON DELETE CASCADE and wipes the session's packets.
            "INSERT INTO sessions (id, name, description, interface_id, interface_name, filter, start_time, end_time, packet_count, byte_count, duration, status, tags, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               description = excluded.description,
               interface_id = excluded.interface_id,
               interface_name = excluded.interface_name,
               filter = excluded.filter,
               start_time = excluded.start_time,
               end_time = excluded.end_time,
               packet_count = excluded.packet_count,
               byte_count = excluded.byte_count,
               duration = excluded.duration,
               status = excluded.status,
               tags = excluded.tags,
               created_at = excluded.created_at,
               updated_at = excluded.updated_at",
            params![
                session.id, session.name, session.description,
                session.interface_id, session.interface_name, session.filter,
                session.start_time.timestamp(), session.end_time.map(|t| t.timestamp()),
                session.packet_count as i64, session.byte_count as i64,
                session.duration, format!("{:?}", session.status),
                serde_json::to_string(&session.tags).unwrap_or_default(),
                session.created_at.timestamp(), session.updated_at.timestamp(),
            ],
        )?;
        Ok(())
    }

    pub fn get_sessions(&self) -> Vec<CaptureSession> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = match conn.prepare(
            "SELECT id, name, description, interface_id, interface_name, filter, start_time, end_time, packet_count, byte_count, duration, status, tags, created_at, updated_at
             FROM sessions ORDER BY start_time DESC",
        ) {
            Ok(s) => s,
            Err(e) => { error!("get_sessions prepare failed: {}", e); return Vec::new(); }
        };
        let result = stmt.query_map([], session_from_row);
        match result {
            Ok(rows) => {
                let sessions: Vec<CaptureSession> = rows.filter_map(Result::ok).collect();
                sessions
            }
            Err(e) => { error!("get_sessions query failed: {}", e); Vec::new() }
        }
    }

    pub fn get_session(&self, session_id: &str) -> Option<CaptureSession> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = match conn.prepare(
            "SELECT id, name, description, interface_id, interface_name, filter, start_time, end_time, packet_count, byte_count, duration, status, tags, created_at, updated_at
             FROM sessions WHERE id = ?1",
        ) {
            Ok(s) => s,
            Err(e) => { error!("get_session prepare failed: {}", e); return None; }
        };
        stmt.query_row(params![session_id], session_from_row).ok()
    }

    pub fn delete_session(&self, session_id: &str) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM packets WHERE session_id = ?1", params![session_id])?;
        conn.execute("DELETE FROM alerts WHERE session_id = ?1", params![session_id])?;
        conn.execute("DELETE FROM bookmarks WHERE session_id = ?1", params![session_id])?;
        conn.execute("DELETE FROM notes WHERE session_id = ?1", params![session_id])?;
        conn.execute("DELETE FROM sessions WHERE id = ?1", params![session_id])?;
        Ok(())
    }

    pub fn clear_session_data(&self, session_id: &str) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM packets WHERE session_id = ?1", params![session_id])?;
        conn.execute("DELETE FROM alerts WHERE session_id = ?1", params![session_id])?;
        conn.execute("DELETE FROM bookmarks WHERE session_id = ?1", params![session_id])?;
        conn.execute("DELETE FROM notes WHERE session_id = ?1", params![session_id])?;
        conn.execute(
            "UPDATE sessions SET packet_count = 0, byte_count = 0, duration = 0, updated_at = ?2 WHERE id = ?1",
            params![session_id, Utc::now().timestamp()],
        )?;
        Ok(())
    }

    // ---------- Packets ----------

    pub fn save_packet(&self, packet: &Packet) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        Self::insert_packet(&conn, packet)?;
        Ok(())
    }

    /// Persists a batch of packets inside a single transaction (much faster
    /// than one autocommit per packet at capture rates).
    pub fn save_packets_batch(&self, packets: &[Packet]) -> Result<(), rusqlite::Error> {
        if packets.is_empty() { return Ok(()); }
        let conn = self.conn.lock().unwrap();
        let tx = conn.unchecked_transaction()?;
        for packet in packets {
            Self::insert_packet(&tx, packet)?;
        }
        tx.commit()?;
        Ok(())
    }

    fn insert_packet(conn: &Connection, packet: &Packet) -> Result<(), rusqlite::Error> {
        let source_ip = packet.ipv4.as_ref().map(|v| v.source_ip.as_str());
        let destination_ip = packet.ipv4.as_ref().map(|v| v.destination_ip.as_str());
        let source_port = packet.tcp.as_ref().map(|t| t.source_port)
            .or_else(|| packet.udp.as_ref().map(|u| u.source_port));
        let destination_port = packet.tcp.as_ref().map(|t| t.destination_port)
            .or_else(|| packet.udp.as_ref().map(|u| u.destination_port));
        conn.execute(
            "INSERT OR REPLACE INTO packets (id, session_id, number, timestamp, length, protocol, source_ip, destination_ip, source_port, destination_port, severity, info, raw_data, is_bookmarked, notes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                packet.id, packet.session_id, packet.number as i64, packet.timestamp,
                packet.length as i64, packet.get_protocol(),
                source_ip, destination_ip, source_port, destination_port,
                format!("{:?}", packet.severity),
                packet.get_info(),
                packet.raw_data,
                packet.is_bookmarked as i64, packet.notes,
            ],
        )?;
        Ok(())
    }

    /// Reads persisted packets for a saved session, rebuilding the decoded
    /// layers from the stored raw bytes so the inspector works after restart.
    pub fn get_packets(&self, session_id: &str, offset: usize, limit: usize) -> Vec<Packet> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = match conn.prepare(
            "SELECT p.id, p.session_id, p.number, p.timestamp, p.length, p.severity,
                    p.raw_data, p.is_bookmarked, p.notes, s.interface_name
             FROM packets p LEFT JOIN sessions s ON s.id = p.session_id
             WHERE p.session_id = ?1 ORDER BY p.number ASC LIMIT ?2 OFFSET ?3",
        ) {
            Ok(s) => s,
            Err(e) => { error!("get_packets prepare failed: {}", e); return Vec::new(); }
        };
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let offset = i64::try_from(offset).unwrap_or(i64::MAX);
        let result = stmt.query_map(params![session_id, limit, offset], packet_from_row);
        let packets: Vec<Packet> = match result {
            Ok(rows) => rows.filter_map(Result::ok).collect(),
            Err(e) => { error!("get_packets query failed: {}", e); Vec::new() }
        };
        packets
    }

    pub fn get_packet(&self, packet_id: &str) -> Option<Packet> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT p.id, p.session_id, p.number, p.timestamp, p.length, p.severity,
                    p.raw_data, p.is_bookmarked, p.notes, s.interface_name
             FROM packets p LEFT JOIN sessions s ON s.id = p.session_id
             WHERE p.id = ?1",
        ).ok()?;
        stmt.query_row(params![packet_id], packet_from_row).ok()
    }

    // ---------- Alerts ----------

    pub fn save_alert(&self, alert: &Alert) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO alerts (id, session_id, packet_id, rule_id, rule_name, severity, title, description, explanation, source_ip, destination_ip, source_port, destination_port, protocol, timestamp, suggested_action, is_read, is_dismissed, metadata)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
            params![
                alert.id, alert.session_id, alert.packet_id,
                alert.rule_id, alert.rule_name, format!("{:?}", alert.severity),
                alert.title, alert.description, alert.explanation,
                alert.source_ip, alert.destination_ip,
                alert.source_port, alert.destination_port, alert.protocol,
                alert.timestamp.timestamp(),
                alert.suggested_action,
                alert.is_read as i64, alert.is_dismissed as i64,
                serde_json::to_string(&alert.metadata).unwrap_or_default(),
            ],
        )?;
        Ok(())
    }

    pub fn get_alerts(&self, session_id: &str) -> Vec<Alert> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = match conn.prepare(
            "SELECT id, session_id, packet_id, rule_id, rule_name, severity, title,
                    description, explanation, source_ip, destination_ip, source_port,
                    destination_port, protocol, timestamp, suggested_action, is_read,
                    is_dismissed, metadata
             FROM alerts WHERE session_id = ?1 AND is_dismissed = 0 ORDER BY timestamp ASC",
        ) {
            Ok(s) => s,
            Err(e) => { error!("get_alerts prepare failed: {}", e); return Vec::new(); }
        };
        let result = stmt.query_map(params![session_id], |row| {
            Ok(Alert {
                id: row.get("id")?,
                session_id: row.get("session_id")?,
                packet_id: row.get("packet_id")?,
                rule_id: row.get("rule_id")?,
                rule_name: row.get("rule_name")?,
                severity: parse_alert_severity(&row.get::<_, String>("severity")?),
                title: row.get("title")?,
                description: row.get("description")?,
                explanation: row.get("explanation")?,
                source_ip: row.get("source_ip")?,
                destination_ip: row.get("destination_ip")?,
                source_port: row.get::<_, Option<i64>>("source_port")?.map(|v| v as u16),
                destination_port: row.get::<_, Option<i64>>("destination_port")?.map(|v| v as u16),
                protocol: row.get("protocol")?,
                timestamp: DateTime::from_timestamp(row.get("timestamp")?, 0)
                    .unwrap_or_else(Utc::now),
                suggested_action: row.get("suggested_action")?,
                is_read: row.get::<_, i64>("is_read")? != 0,
                is_dismissed: row.get::<_, i64>("is_dismissed")? != 0,
                metadata: serde_json::from_str(&row.get::<_, String>("metadata")?)
                    .unwrap_or_default(),
            })
        });
        match result {
            Ok(rows) => rows.filter_map(Result::ok).collect(),
            Err(e) => { error!("get_alerts query failed: {}", e); Vec::new() }
        }
    }

    pub fn set_alert_read(&self, alert_id: &str, is_read: bool) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE alerts SET is_read = ?2 WHERE id = ?1",
            params![alert_id, is_read as i64],
        )?;
        Ok(())
    }

    pub fn set_alert_dismissed(&self, alert_id: &str, is_dismissed: bool) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE alerts SET is_dismissed = ?2 WHERE id = ?1",
            params![alert_id, is_dismissed as i64],
        )?;
        Ok(())
    }

    // ---------- Bookmarks ----------

    pub fn save_bookmark(&self, bookmark: &Bookmark) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO bookmarks (id, session_id, packet_id, title, description, color, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                bookmark.id, bookmark.session_id, bookmark.packet_id,
                bookmark.title, bookmark.description, bookmark.color,
                bookmark.created_at.timestamp(),
            ],
        )?;
        Ok(())
    }

    pub fn get_bookmarks(&self, session_id: &str) -> Vec<Bookmark> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = match conn.prepare(
            "SELECT id, session_id, packet_id, title, description, color, created_at
             FROM bookmarks WHERE session_id = ?1 ORDER BY created_at DESC",
        ) {
            Ok(s) => s,
            Err(e) => { error!("get_bookmarks prepare failed: {}", e); return Vec::new(); }
        };
        let result = stmt.query_map(params![session_id], |row| {
            Ok(Bookmark {
                id: row.get("id")?,
                session_id: row.get("session_id")?,
                packet_id: row.get("packet_id")?,
                title: row.get("title")?,
                description: row.get("description")?,
                color: row.get("color")?,
                created_at: DateTime::from_timestamp(row.get("created_at")?, 0)
                    .unwrap_or_else(Utc::now),
            })
        });
        match result {
            Ok(rows) => {
                let bookmarks: Vec<Bookmark> = rows.filter_map(Result::ok).collect();
                bookmarks
            }
            Err(e) => { error!("get_bookmarks query failed: {}", e); Vec::new() }
        }
    }

    pub fn remove_bookmark(&self, bookmark_id: &str) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM bookmarks WHERE id = ?1", params![bookmark_id])?;
        Ok(())
    }

    // ---------- Notes ----------

    pub fn save_note(&self, note: &AnalystNote) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO notes (id, session_id, packet_id, content, tags, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                note.id, note.session_id, note.packet_id,
                note.content, serde_json::to_string(&note.tags).unwrap_or_default(),
                note.created_at.timestamp(), note.updated_at.timestamp(),
            ],
        )?;
        Ok(())
    }

    pub fn get_notes(&self, session_id: &str) -> Vec<AnalystNote> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = match conn.prepare(
            "SELECT id, session_id, packet_id, content, tags, created_at, updated_at
             FROM notes WHERE session_id = ?1 ORDER BY updated_at DESC",
        ) {
            Ok(s) => s,
            Err(e) => { error!("get_notes prepare failed: {}", e); return Vec::new(); }
        };
        let result = stmt.query_map(params![session_id], |row| {
            Ok(AnalystNote {
                id: row.get("id")?,
                session_id: row.get("session_id")?,
                packet_id: row.get("packet_id")?,
                content: row.get("content")?,
                tags: serde_json::from_str(&row.get::<_, String>("tags")?).unwrap_or_default(),
                created_at: DateTime::from_timestamp(row.get("created_at")?, 0)
                    .unwrap_or_else(Utc::now),
                updated_at: DateTime::from_timestamp(row.get("updated_at")?, 0)
                    .unwrap_or_else(Utc::now),
            })
        });
        match result {
            Ok(rows) => {
                let notes: Vec<AnalystNote> = rows.filter_map(Result::ok).collect();
                notes
            }
            Err(e) => { error!("get_notes query failed: {}", e); Vec::new() }
        }
    }

    pub fn update_note(&self, note_id: &str, content: &str, tags: &[String]) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE notes SET content = ?1, tags = ?2, updated_at = ?3 WHERE id = ?4",
            params![
                content,
                serde_json::to_string(tags).unwrap_or_default(),
                Utc::now().timestamp(),
                note_id,
            ],
        )?;
        Ok(())
    }

    pub fn remove_note(&self, note_id: &str) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM notes WHERE id = ?1", params![note_id])?;
        Ok(())
    }

    // ---------- Settings ----------

    /// Key/value store used for small persisted preferences such as alert rules.
    pub fn get_setting(&self, key: &str) -> Option<String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT value FROM settings WHERE key = ?1",
            params![key],
            |row| row.get(0),
        ).ok()
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn get_settings(&self) -> AppSettings {
        let conn = self.conn.lock().unwrap();
        let mut stmt = match conn.prepare("SELECT * FROM app_settings WHERE id = 1") {
            Ok(s) => s,
            Err(e) => { error!("get_settings prepare failed: {}", e); return AppSettings::default(); }
        };
        stmt.query_row(params![], |row| {
            Ok(AppSettings {
                theme: row.get("theme")?,
                reduced_motion: row.get::<_, i64>("reduced_motion")? != 0,
                data_retention_days: row.get::<_, i64>("data_retention_days")? as u32,
                alert_thresholds: AlertThresholds::default(),
                export_directory: row.get("export_directory")?,
                redact_by_default: row.get::<_, i64>("redact_by_default")? != 0,
                auto_start_capture: row.get::<_, i64>("auto_start_capture")? != 0,
                show_packet_numbers: row.get::<_, i64>("show_packet_numbers")? != 0,
                show_timestamp_format: row.get("show_timestamp_format")?,
                max_packets_in_memory: row.get::<_, i64>("max_packets_in_memory")? as u32,
                capture_buffer_size: row.get::<_, i64>("capture_buffer_size")? as u32,
            })
        }).ok().or_else(|| {
            // Seed defaults on first run.
            let defaults = AppSettings::default();
            drop(stmt);
            let _ = Self::insert_default_settings(&conn, &defaults);
            Some(defaults)
        }).unwrap_or_else(AppSettings::default)
    }

    fn insert_default_settings(conn: &Connection, s: &AppSettings) -> Result<(), rusqlite::Error> {
        conn.execute(
            "INSERT OR IGNORE INTO app_settings (id, theme, reduced_motion, data_retention_days, export_directory, redact_by_default, auto_start_capture, show_packet_numbers, show_timestamp_format, max_packets_in_memory, capture_buffer_size)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                s.theme, s.reduced_motion as i64, s.data_retention_days as i64,
                s.export_directory, s.redact_by_default as i64,
                s.auto_start_capture as i64, s.show_packet_numbers as i64,
                s.show_timestamp_format, s.max_packets_in_memory as i64,
                s.capture_buffer_size as i64,
            ],
        )?;
        Ok(())
    }

    pub fn update_settings(&self, settings: &AppSettings) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE app_settings SET theme = ?1, reduced_motion = ?2, data_retention_days = ?3, export_directory = ?4, redact_by_default = ?5, auto_start_capture = ?6, show_packet_numbers = ?7, show_timestamp_format = ?8, max_packets_in_memory = ?9, capture_buffer_size = ?10 WHERE id = 1",
            params![
                settings.theme, settings.reduced_motion as i64, settings.data_retention_days as i64,
                settings.export_directory, settings.redact_by_default as i64,
                settings.auto_start_capture as i64, settings.show_packet_numbers as i64,
                settings.show_timestamp_format, settings.max_packets_in_memory as i64,
                settings.capture_buffer_size as i64,
            ],
        )?;
        Ok(())
    }

    pub fn cleanup_old_data(&self, retention_days: u32) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let cutoff = Utc::now().timestamp() - (retention_days as i64 * 86400);
        conn.execute("DELETE FROM packets WHERE timestamp < ?1", params![cutoff])?;
        conn.execute("DELETE FROM alerts WHERE timestamp < ?1", params![cutoff])?;
        conn.execute("DELETE FROM sessions WHERE end_time < ?1 AND end_time IS NOT NULL", params![cutoff])?;
        info!("Cleaned up data older than {} days", retention_days);
        Ok(())
    }
}

/// Captured traffic can contain credentials and payloads. SQLite creates the
/// database (and its WAL sidecars) with the default umask, which is
/// world-readable on many Linux setups, so tighten them to owner-only.
#[cfg(unix)]
fn restrict_db_permissions(db_path: &str) {
    use std::os::unix::fs::PermissionsExt;

    for suffix in ["", "-wal", "-shm"] {
        let path = format!("{}{}", db_path, suffix);
        if let Ok(metadata) = std::fs::metadata(&path) {
            let mut permissions = metadata.permissions();
            permissions.set_mode(0o600);
            let _ = std::fs::set_permissions(&path, permissions);
        }
    }
}

#[cfg(not(unix))]
fn restrict_db_permissions(_db_path: &str) {}

fn session_from_row(row: &rusqlite::Row) -> rusqlite::Result<CaptureSession> {
    Ok(CaptureSession {
        id: row.get("id")?,
        name: row.get("name")?,
        description: row.get("description")?,
        interface_id: row.get("interface_id")?,
        interface_name: row.get("interface_name")?,
        interface_addresses: Vec::new(),
        filter: row.get("filter")?,
        start_time: DateTime::from_timestamp(row.get::<_, i64>("start_time")?, 0)
            .unwrap_or_else(Utc::now),
        end_time: row.get::<_, Option<i64>>("end_time")?
            .and_then(|ts| DateTime::from_timestamp(ts, 0)),
        packet_count: row.get::<_, i64>("packet_count")? as u64,
        byte_count: row.get::<_, i64>("byte_count")? as u64,
        duration: row.get("duration")?,
        status: parse_session_status(&row.get::<_, String>("status")?),
        tags: serde_json::from_str(&row.get::<_, String>("tags")?).unwrap_or_default(),
        created_at: DateTime::from_timestamp(row.get::<_, i64>("created_at")?, 0)
            .unwrap_or_else(Utc::now),
        updated_at: DateTime::from_timestamp(row.get::<_, i64>("updated_at")?, 0)
            .unwrap_or_else(Utc::now),
    })
}

fn parse_session_status(s: &str) -> SessionStatus {
    match s {
        "Paused" => SessionStatus::Paused,
        "Stopped" => SessionStatus::Stopped,
        "Completed" => SessionStatus::Completed,
        "Error" => SessionStatus::Error,
        _ => SessionStatus::Active,
    }
}

fn packet_from_row(row: &rusqlite::Row) -> rusqlite::Result<Packet> {
    let raw_data: Vec<u8> = row.get::<_, Option<Vec<u8>>>("raw_data")?.unwrap_or_default();
    let session_id: String = row.get("session_id")?;
    let number: i64 = row.get("number")?;
    let interface_name: String = row.get::<_, Option<String>>("interface_name")?.unwrap_or_default();
    let mut packet = Packet::new(session_id, number as u64, raw_data, interface_name);
    packet.id = row.get("id")?;
    packet.timestamp = row.get("timestamp")?;
    packet.timestamp_microseconds = packet.timestamp * 1000;
    packet.length = row.get::<_, i64>("length")? as usize;
    packet.captured_length = packet.raw_data.len();
    packet.severity = parse_packet_severity(&row.get::<_, String>("severity")?);
    packet.is_bookmarked = row.get::<_, i64>("is_bookmarked")? != 0;
    packet.notes = row.get::<_, Option<String>>("notes")?.unwrap_or_default();

    let (ethernet, ipv4, ipv6, tcp, udp, icmp, dns, http) = crate::parsers::parse_packet(&packet.raw_data);
    packet.ethernet = ethernet;
    packet.ipv4 = ipv4;
    packet.ipv6 = ipv6;
    packet.tcp = tcp;
    packet.udp = udp;
    packet.icmp = icmp;
    packet.dns = dns;
    packet.http = http;
    Ok(packet)
}

fn parse_packet_severity(s: &str) -> PacketSeverity {
    match s {
        "Low" => PacketSeverity::Low,
        "Medium" => PacketSeverity::Medium,
        "High" => PacketSeverity::High,
        "Critical" => PacketSeverity::Critical,
        _ => PacketSeverity::Info,
    }
}

fn parse_alert_severity(s: &str) -> AlertSeverity {
    match s {
        "Low" => AlertSeverity::Low,
        "Medium" => AlertSeverity::Medium,
        "High" => AlertSeverity::High,
        "Critical" => AlertSeverity::Critical,
        _ => AlertSeverity::Info,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_are_recorded_once() {
        let path = std::env::temp_dir().join(format!(
            "aegiscapture-migrations-{}.db",
            uuid::Uuid::new_v4()
        ));
        let db = path.to_str().unwrap();
        let expected = get_all_migrations().len() as i64;

        let storage = Storage::new(db).unwrap();
        let applied: i64 = storage
            .conn
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM schema_migrations", [], |row| row.get(0))
            .unwrap();
        assert_eq!(applied, expected);
        drop(storage);

        // Reopening must skip applied migrations instead of re-running them.
        let reopened = Storage::new(db).unwrap();
        let still_applied: i64 = reopened
            .conn
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM schema_migrations", [], |row| row.get(0))
            .unwrap();
        assert_eq!(still_applied, expected);
        drop(reopened);

        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{}", db, suffix));
        }
    }

    #[test]
    fn resaving_a_session_does_not_delete_its_packets() {
        let storage = Storage::in_memory().unwrap();
        let session = CaptureSession::new("mock".into(), "Simulated Traffic".into(), String::new());
        storage.save_session(&session).unwrap();

        let packet = Packet::new(session.id.clone(), 1, vec![0u8; 60], "mock".into());
        storage.save_packets_batch(&[packet]).unwrap();

        // Stopping a capture re-saves the session with final counters.
        // Replacing the row would cascade-delete every packet.
        storage.save_session(&session).unwrap();

        assert_eq!(storage.get_packets(&session.id, 0, 10).len(), 1);
    }
}
