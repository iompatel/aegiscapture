use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use tauri::{AppHandle, Emitter};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use chrono::{DateTime, Utc};
use crate::capture::{CaptureManager, MockGenerator};
use crate::alerts::AlertEngine;
use crate::models::*;
use crate::parsers::parse_packet;
use crate::storage::Storage;

/// Batching thresholds for the SQLite writer.
const BATCH_SIZE: usize = 256;
const BATCH_INTERVAL_MS: u64 = 1000;
/// A capture file is read fully into memory (and each packet is base64-encoded
/// for storage), so cap it well below available RAM. Larger files belong in a
/// streaming tool; accepting them here would just exhaust memory.
const MAX_IMPORT_BYTES: u64 = 256 * 1024 * 1024;

/// Key/value key under which the alert rules are persisted.
const ALERT_RULES_KEY: &str = "alert_rules";

/// Central service coordinating live pcap capture, alerting, statistics and
/// persistence. The capture pipeline runs on a dedicated `std::thread`
/// (pcap is a blocking API); shared state is guarded with `std::sync`
/// primitives so the thread and the async command handlers can both use it.
pub struct CaptureService {
    pub capture_manager: Arc<CaptureManager>,
    pub alert_engine: Arc<AlertEngine>,
    pub storage: Arc<Storage>,
    pub packets: Arc<Mutex<Vec<Packet>>>,
    pub paused: Arc<AtomicBool>,
    pub capture_thread: Arc<Mutex<Option<JoinHandle<()>>>>,
    /// True while a simulated (mock) session is running instead of a live
    /// pcap session. Surfaced so the UI can label traffic as simulated.
    pub mock_active: Arc<AtomicBool>,
    pub settings: Arc<Mutex<AppSettings>>,
    /// Completed/loaded sessions, newest first.
    pub sessions: Arc<Mutex<Vec<CaptureSession>>>,
}

impl CaptureService {
    pub fn new(db_path: &str) -> Result<Self, String> {
        let storage = Storage::new(db_path)
            .map_err(|e| format!("Failed to open database at {}: {}", db_path, e))?;
        // Sanitize on load too: a database written by an older build can hold
        // values that would otherwise reach the capture loop unclamped.
        let settings = Arc::new(Mutex::new(storage.get_settings().sanitized()));
        let sessions = Arc::new(Mutex::new(storage.get_sessions()));
        let alert_engine = Arc::new(AlertEngine::new());

        // Restore the user's rule toggles/thresholds. Runtime counters and
        // cooldowns are intentionally not restored.
        if let Some(json) = storage.get_setting(ALERT_RULES_KEY) {
            if let Ok(stored) = serde_json::from_str::<Vec<AlertRule>>(&json) {
                let mut rules = alert_engine.rules.lock().unwrap();
                for rule in rules.iter_mut() {
                    if let Some(saved) = stored.iter().find(|r| r.id == rule.id) {
                        rule.enabled = saved.enabled;
                        rule.condition = saved.condition.clone();
                    }
                }
            }
        }

        Ok(Self {
            capture_manager: Arc::new(CaptureManager::new()),
            alert_engine,
            storage: Arc::new(storage),
            packets: Arc::new(Mutex::new(Vec::new())),
            paused: Arc::new(AtomicBool::new(false)),
            capture_thread: Arc::new(Mutex::new(None)),
            mock_active: Arc::new(AtomicBool::new(false)),
            settings,
            sessions,
        })
    }

    // ---------- Capture lifecycle ----------

    pub fn start_capture(
        &self,
        app: AppHandle,
        interface_id: String,
        interface_name: String,
        filter: String,
    ) -> Result<CaptureSession, String> {
        if self.capture_manager.is_active() {
            return Err("A capture session is already active. Stop it before starting a new one.".into());
        }

        let session = self
            .capture_manager
            .start_session(interface_id.clone(), interface_name.clone(), filter.clone());
        let stop = self
            .capture_manager
            .stop_token
            .lock()
            .unwrap()
            .as_ref()
            .cloned()
            .ok_or("Capture manager has no stop token")?;

        self.paused.store(false, Ordering::SeqCst);
        self.mock_active.store(false, Ordering::SeqCst);

        // Start each session with a clean slate: drop packets/alerts from any
        // previous session so the frontend never mixes sessions together.
        self.packets.lock().unwrap().clear();
        self.alert_engine.clear();

        let mut cap = match open_device(&interface_id, &filter) {
            Ok(c) => c,
            Err(e) => {
                self.capture_manager.stop_session();
                return Err(e);
            }
        };

        // `packets.session_id` is a foreign key, so the session row must exist
        // before the capture thread flushes its first batch.
        if let Err(e) = self.storage.save_session(&session) {
            self.capture_manager.stop_session();
            return Err(format!("Failed to persist capture session: {}", e));
        }

        let app_for_thread = app.clone();
        let session_id = session.id.clone();
        let session_interface = interface_name.clone();
        let packets = self.packets.clone();
        let capture_mgr = self.capture_manager.clone();
        let alert_eng = self.alert_engine.clone();
        let storage = self.storage.clone();
        let paused = self.paused.clone();
        let settings = self.settings.clone();

        let handle = std::thread::spawn(move || {
            capture_loop(
                &mut cap,
                session_id,
                session_interface,
                stop,
                paused,
                packets,
                capture_mgr,
                alert_eng,
                storage,
                settings,
                app_for_thread,
            );
        });
        *self.capture_thread.lock().unwrap() = Some(handle);

        let _ = app.emit("capture-started", &session);
        info!("Capture started on {}: {}", interface_name, session.id);
        Ok(session)
    }

    pub fn stop_capture(&self, app: AppHandle) -> Result<CaptureSession, String> {
        let session = self.capture_manager.stop_session()
            .ok_or("No active capture session")?;

        if let Some(handle) = self.capture_thread.lock().unwrap().take() {
            let _ = handle.join();
        }
        self.paused.store(false, Ordering::SeqCst);
        self.mock_active.store(false, Ordering::SeqCst);

        let _ = self.storage.save_session(&session);
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|s| s.id != session.id);
        sessions.insert(0, session.clone());

        let _ = app.emit("capture-stopped", &session);
        info!("Capture stopped: {}", session.id);
        // Drop anything now outside the configured retention window.
        self.enforce_retention();
        Ok(session)
    }

    pub fn pause_capture(&self) -> Result<(), String> {
        if !self.capture_manager.is_active() {
            return Err("No active capture session".into());
        }
        self.paused.store(true, Ordering::SeqCst);
        self.capture_manager.pause_session();
        Ok(())
    }

    pub fn resume_capture(&self) -> Result<(), String> {
        if !self.capture_manager.is_active() {
            return Err("No active capture session".into());
        }
        self.paused.store(false, Ordering::SeqCst);
        self.capture_manager.resume_session();
        Ok(())
    }

    // ---------- Simulated (mock) capture ----------

    /// Starts a simulated capture that feeds synthetic traffic through the
    /// same alert/persist/emit pipeline as a live capture, so the app is fully
    /// demonstrable without root capture privileges. Sessions are labelled
    /// with the `mock` interface id so the UI never mistakes them for real.
    pub fn start_mock_capture(&self, app: AppHandle, packets_per_second: u64) -> Result<CaptureSession, String> {
        if self.capture_manager.is_active() {
            return Err("A capture session is already active. Stop it before starting a new one.".into());
        }

        let rate = packets_per_second.clamp(5, 1000);
        let session = self
            .capture_manager
            .start_session("mock".into(), "Simulated Traffic".into(), String::new());
        let stop = self
            .capture_manager
            .stop_token
            .lock()
            .unwrap()
            .as_ref()
            .cloned()
            .ok_or("Capture manager has no stop token")?;

        self.paused.store(false, Ordering::SeqCst);
        self.mock_active.store(true, Ordering::SeqCst);
        self.packets.lock().unwrap().clear();
        self.alert_engine.clear();

        // Same foreign-key ordering requirement as `start_capture`.
        if let Err(e) = self.storage.save_session(&session) {
            self.capture_manager.stop_session();
            self.mock_active.store(false, Ordering::SeqCst);
            return Err(format!("Failed to persist capture session: {}", e));
        }

        let app_for_thread = app.clone();
        let session_id = session.id.clone();
        let packets = self.packets.clone();
        let capture_mgr = self.capture_manager.clone();
        let alert_eng = self.alert_engine.clone();
        let storage = self.storage.clone();
        let paused = self.paused.clone();
        let settings = self.settings.clone();

        let handle = std::thread::spawn(move || {
            mock_loop(
                session_id,
                stop,
                paused,
                packets,
                capture_mgr,
                alert_eng,
                storage,
                settings,
                app_for_thread,
                rate,
            );
        });
        *self.capture_thread.lock().unwrap() = Some(handle);

        let _ = app.emit("capture-started", &session);
        info!("Mock capture started at {} pps: {}", rate, session.id);
        Ok(session)
    }

    /// Stops the active session regardless of whether it is live or simulated.
    /// Reuses `stop_capture` so the frontend's single Stop path stays correct.
    pub fn stop_mock_capture(&self, app: AppHandle) -> Result<CaptureSession, String> {
        self.mock_active.store(false, Ordering::SeqCst);
        self.stop_capture(app)
    }

    /// Whether the currently active session is simulated (mock) traffic.
    pub fn is_mock_active(&self) -> bool {
        self.mock_active.load(Ordering::SeqCst)
    }

    // ---------- Packet / alert access ----------

    /// Returns packets belonging to `session_id`. Live packets are kept in
    /// memory; saved sessions are decoded from SQLite on demand so history can
    /// be reopened after a restart.
    pub fn get_packets(&self, session_id: &str, offset: usize, limit: usize) -> Vec<Packet> {
        let packets = self.packets.lock().unwrap();
        if packets.iter().any(|p| p.session_id == session_id) {
            return packets
                .iter()
                .filter(|p| p.session_id == session_id)
                .skip(offset)
                .take(limit)
                .cloned()
                .collect();
        }
        drop(packets);
        self.storage.get_packets(session_id, offset, limit)
    }

    pub fn get_packet(&self, packet_id: &str) -> Result<Packet, String> {
        let packets = self.packets.lock().unwrap();
        if let Some(packet) = packets.iter().find(|p| p.id == packet_id).cloned() {
            return Ok(packet);
        }
        drop(packets);
        self.storage.get_packet(packet_id)
            .ok_or_else(|| format!("Packet not found: {}", packet_id))
    }

    pub fn get_alerts(&self, session_id: &str) -> Vec<Alert> {
        let alerts: Vec<Alert> = self.alert_engine
            .get_alerts()
            .into_iter()
            .filter(|a| a.session_id == session_id && !a.is_dismissed)
            .collect();
        if alerts.is_empty() {
            self.storage.get_alerts(session_id)
        } else {
            alerts
        }
    }

    // ---------- Alert rules ----------

    pub fn get_alert_rules(&self) -> Vec<AlertRuleView> {
        self.alert_engine.rules.lock().unwrap().iter().map(|r| r.to_view()).collect()
    }

    /// Applies a rule change and persists the full rule set.
    pub fn update_alert_rule(
        &self,
        rule_id: &str,
        enabled: Option<bool>,
        threshold: Option<u32>,
    ) -> Result<Vec<AlertRuleView>, String> {
        let mut rules = self.alert_engine.rules.lock().unwrap();
        let previous = rules.clone();
        let rule = rules.iter_mut().find(|r| r.id == rule_id)
            .ok_or_else(|| format!("Unknown alert rule: {}", rule_id))?;
        if let Some(enabled) = enabled {
            rule.enabled = enabled;
        }
        if let Some(threshold) = threshold {
            rule.set_threshold(threshold);
        }
        let persisted = serde_json::to_string(&*rules)
            .map_err(|e| e.to_string())
            .and_then(|json| self.storage.set_setting(ALERT_RULES_KEY, &json).map_err(|e| e.to_string()));
        if let Err(e) = persisted {
            // Keep memory and disk consistent if persistence failed.
            *rules = previous;
            return Err(e);
        }
        Ok(rules.iter().map(|r| r.to_view()).collect())
    }

    pub fn dismiss_alert(&self, alert_id: &str) -> Result<(), String> {
        self.storage.set_alert_dismissed(alert_id, true).map_err(|e| e.to_string())?;
        self.alert_engine.dismiss_alert(alert_id);
        Ok(())
    }

    pub fn mark_alert_read(&self, alert_id: &str) -> Result<(), String> {
        self.storage.set_alert_read(alert_id, true).map_err(|e| e.to_string())?;
        self.alert_engine.mark_read(alert_id);
        Ok(())
    }

    // ---------- Statistics ----------

    pub fn get_statistics(&self) -> Statistics {
        build_statistics(&self.capture_manager, &self.packets, &self.alert_engine)
    }

    // ---------- Sessions ----------

    pub fn get_sessions(&self) -> Vec<CaptureSession> {
        self.sessions.lock().unwrap().clone()
    }

    pub fn get_session(&self, session_id: &str) -> Result<CaptureSession, String> {
        self.sessions.lock().unwrap().iter().find(|s| s.id == session_id).cloned()
            .or_else(|| self.storage.get_session(session_id))
            .ok_or_else(|| format!("Session not found: {}", session_id))
    }

    /// Imports a classic PCAP file as a completed session, decoding every
    /// record through the normal parser so the session behaves exactly like a
    /// captured one (flows, alerts-ready packets, exports).
    pub fn import_pcap(&self, file_path: &str) -> Result<CaptureSession, String> {
        // Reject directories, FIFOs and oversized files before reading.
        let metadata = std::fs::metadata(file_path)
            .map_err(|e| format!("Failed to read {}: {}", file_path, e))?;
        if !metadata.is_file() {
            return Err(format!("{} is not a regular file", file_path));
        }
        if metadata.len() > MAX_IMPORT_BYTES {
            return Err(format!(
                "Capture file is too large ({} MB). The limit is {} MB.",
                metadata.len() / (1024 * 1024),
                MAX_IMPORT_BYTES / (1024 * 1024)
            ));
        }
        let data = std::fs::read(file_path)
            .map_err(|e| format!("Failed to read {}: {}", file_path, e))?;
        let file_stem = std::path::Path::new(file_path)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("imported")
            .to_string();

        let mut session = CaptureSession::new("import".into(), "Imported (PCAP)".into(), String::new());
        session.name = format!("Imported: {}", file_stem);
        session.description = format!("Imported from {}", file_path);

        let imported = crate::exporters::import_pcap(&data, &session.id, "import")?;
        if imported.packets.is_empty() {
            return Err("PCAP file contains no packets".into());
        }
        if let (Some(first), Some(last)) = (imported.packets.first(), imported.packets.last()) {
            let to_datetime = |ms: i64| {
                DateTime::from_timestamp(ms.div_euclid(1000), (ms.rem_euclid(1000) * 1_000_000) as u32)
                    .unwrap_or_else(Utc::now)
            };
            session.start_time = to_datetime(first.timestamp);
            session.end_time = Some(to_datetime(last.timestamp));
            session.duration = ((last.timestamp - first.timestamp) / 1000).max(0);
        }
        session.status = SessionStatus::Completed;
        session.packet_count = imported.packets.len() as u64;
        session.byte_count = imported.packets.iter().map(|p| p.length as u64).sum();

        self.storage.save_session(&session).map_err(|e| e.to_string())?;
        if let Err(e) = self.storage.save_packets_batch(&imported.packets) {
            // Don't leave a half-imported, packet-less session behind.
            let _ = self.storage.delete_session(&session.id);
            return Err(e.to_string());
        }
        info!("Imported PCAP {} as session {}", file_path, session.id);
        self.sessions.lock().unwrap().insert(0, session.clone());
        Ok(session)
    }

    pub fn delete_session(&self, session_id: &str) -> Result<(), String> {
        self.storage.delete_session(session_id).map_err(|e| e.to_string())?;
        self.sessions.lock().unwrap().retain(|s| s.id != session_id);
        self.packets.lock().unwrap().retain(|p| p.session_id != session_id);
        self.alert_engine.remove_session(session_id);
        Ok(())
    }

    pub fn clear_session_data(&self, session_id: &str) -> Result<(), String> {
        self.storage.clear_session_data(session_id).map_err(|e| e.to_string())?;
        self.packets.lock().unwrap().retain(|p| p.session_id != session_id);
        self.alert_engine.remove_session(session_id);
        Ok(())
    }

    // ---------- Bookmarks ----------

    pub fn add_bookmark(
        &self,
        session_id: String,
        packet_id: String,
        title: String,
        description: String,
    ) -> Result<Bookmark, String> {
        if title.trim().is_empty() {
            return Err("Bookmark title cannot be empty".into());
        }
        let bookmark = Bookmark::new(session_id, packet_id, title, description);
        self.storage.save_bookmark(&bookmark).map_err(|e| e.to_string())?;
        info!("Bookmark added: {}", bookmark.id);
        Ok(bookmark)
    }

    pub fn remove_bookmark(&self, bookmark_id: &str) -> Result<(), String> {
        self.storage.remove_bookmark(bookmark_id).map_err(|e| e.to_string())
    }

    pub fn get_bookmarks(&self, session_id: &str) -> Vec<Bookmark> {
        self.storage.get_bookmarks(session_id)
    }

    // ---------- Notes ----------

    pub fn add_note(
        &self,
        session_id: String,
        packet_id: Option<String>,
        content: String,
        tags: Vec<String>,
    ) -> Result<AnalystNote, String> {
        if content.trim().is_empty() {
            return Err("Note content cannot be empty".into());
        }
        if content.len() > 5000 {
            return Err("Note content exceeds maximum length (5000 characters)".into());
        }
        let note = AnalystNote::new(session_id, packet_id, content, tags);
        self.storage.save_note(&note).map_err(|e| e.to_string())?;
        info!("Note added: {}", note.id);
        Ok(note)
    }

    pub fn update_note(&self, note_id: &str, content: &str, tags: &[String]) -> Result<(), String> {
        if content.trim().is_empty() {
            return Err("Note content cannot be empty".into());
        }
        if content.len() > 5000 {
            return Err("Note content exceeds maximum length (5000 characters)".into());
        }
        self.storage.update_note(note_id, content, tags).map_err(|e| e.to_string())
    }

    pub fn remove_note(&self, note_id: &str) -> Result<(), String> {
        self.storage.remove_note(note_id).map_err(|e| e.to_string())
    }

    pub fn get_notes(&self, session_id: &str) -> Vec<AnalystNote> {
        self.storage.get_notes(session_id)
    }

    // ---------- Settings ----------

    pub fn get_settings(&self) -> AppSettings {
        self.settings.lock().unwrap().clone()
    }

    pub fn update_settings(&self, settings: &AppSettings) -> Result<(), String> {
        let settings = settings.clone().sanitized();
        *self.settings.lock().unwrap() = settings.clone();
        self.storage.update_settings(&settings).map_err(|e| e.to_string())
    }

    /// Runs data retention cleanup using the configured retention window.
    pub fn enforce_retention(&self) {
        let days = self.settings.lock().unwrap().data_retention_days;
        if days == 0 { return; }
        if let Err(e) = self.storage.cleanup_old_data(days) {
            warn!("Data retention cleanup failed: {}", e);
        }
    }
}

/// The synchronous capture loop. Runs on its own thread and reads packets
/// from the open pcap device, parsing, persisting, alerting and emitting
/// them to the frontend. Stops when `stop` is cancelled.
#[allow(clippy::too_many_arguments)]
fn capture_loop(
    cap: &mut pcap::Capture<pcap::Active>,
    session_id: String,
    interface_name: String,
    stop: CancellationToken,
    paused: Arc<AtomicBool>,
    packets: Arc<Mutex<Vec<Packet>>>,
    capture_mgr: Arc<CaptureManager>,
    alert_eng: Arc<AlertEngine>,
    storage: Arc<Storage>,
    settings: Arc<Mutex<AppSettings>>,
    app: AppHandle,
) {
    let mut packet_number: u64 = 1;
    let mut last_stats = std::time::Instant::now();
    let mut last_flush = std::time::Instant::now();
    let mut batch: Vec<Packet> = Vec::new();

    while !stop.is_cancelled() {
        if paused.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(50));
            continue;
        }

        match cap.next_packet() {
            Ok(pkt) => {
                let raw = pkt.data.to_vec();
                let mut packet = Packet::new(session_id.clone(), packet_number, raw, interface_name.clone());
                let (eth, ipv4, ipv6, tcp, udp, icmp, dns, http) = parse_packet(&packet.raw_data);
                packet.ethernet = eth;
                packet.ipv4 = ipv4;
                packet.ipv6 = ipv6;
                packet.tcp = tcp;
                packet.udp = udp;
                packet.icmp = icmp;
                packet.dns = dns;
                packet.http = http;

                capture_mgr.record_packet(packet.length);

                {
                    let mut pkts = packets.lock().unwrap();
                    let max = settings.lock().unwrap().max_packets_in_memory as usize;
                    if max > 0 && pkts.len() >= max {
                        pkts.remove(0);
                    }
                    pkts.push(packet.clone());
                }

                let alerts = alert_eng.process_packet(&packet);
                for alert in &alerts {
                    let _ = storage.save_alert(alert);
                    let _ = app.emit("alert-triggered", alert);
                }

                batch.push(packet.clone());
                if batch.len() >= BATCH_SIZE
                    || last_flush.elapsed().as_millis() as u64 >= BATCH_INTERVAL_MS
                {
                    if let Err(e) = storage.save_packets_batch(&batch) {
                        warn!("Failed to persist packet batch: {}", e);
                    }
                    batch.clear();
                    last_flush = std::time::Instant::now();
                }

                let _ = app.emit("packet-captured", &packet);
                packet_number += 1;
            }
            Err(pcap::Error::NoMorePackets) | Err(pcap::Error::TimeoutExpired) => {}
            Err(e) => {
                capture_mgr.record_dropped(1);
                warn!("pcap read error: {}", e);
            }
        }

        if last_stats.elapsed() >= std::time::Duration::from_secs(1) {
            last_stats = std::time::Instant::now();
            let stats = build_statistics(&capture_mgr, &packets, &alert_eng);
            let _ = app.emit("capture-status", &stats);
        }
    }

    if !batch.is_empty() {
        if let Err(e) = storage.save_packets_batch(&batch) {
            warn!("Failed to persist final packet batch: {}", e);
        }
    }
    info!("Capture loop ended for session: {}", session_id);
}

/// Simulated capture loop: generates synthetic packets at a fixed rate and
/// runs each through the exact same parse-independent path as a live packet
/// (record counters, alert engine, batched persistence, IPC events).
#[allow(clippy::too_many_arguments)]
fn mock_loop(
    session_id: String,
    stop: CancellationToken,
    paused: Arc<AtomicBool>,
    packets: Arc<Mutex<Vec<Packet>>>,
    capture_mgr: Arc<CaptureManager>,
    alert_eng: Arc<AlertEngine>,
    storage: Arc<Storage>,
    settings: Arc<Mutex<AppSettings>>,
    app: AppHandle,
    rate: u64,
) {
    let mut gen = MockGenerator::new();
    let mut batch: Vec<Packet> = Vec::new();
    let mut last_flush = std::time::Instant::now();
    let mut last_stats = std::time::Instant::now();
    let interval = std::time::Duration::from_micros(1_000_000u64 / rate.max(1));

    while !stop.is_cancelled() {
        if paused.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(50));
            continue;
        }

        let packet = gen.next_packet(&session_id);
        capture_mgr.record_packet(packet.length);

        {
            let mut pkts = packets.lock().unwrap();
            let max = settings.lock().unwrap().max_packets_in_memory as usize;
            if max > 0 && pkts.len() >= max {
                pkts.remove(0);
            }
            pkts.push(packet.clone());
        }

        let alerts = alert_eng.process_packet(&packet);
        for alert in &alerts {
            let _ = storage.save_alert(alert);
            let _ = app.emit("alert-triggered", alert);
        }

        batch.push(packet.clone());
        if batch.len() >= BATCH_SIZE
            || last_flush.elapsed().as_millis() as u64 >= BATCH_INTERVAL_MS
        {
            if let Err(e) = storage.save_packets_batch(&batch) {
                warn!("Failed to persist mock packet batch: {}", e);
            }
            batch.clear();
            last_flush = std::time::Instant::now();
        }

        let _ = app.emit("packet-captured", &packet);

        if last_stats.elapsed() >= std::time::Duration::from_secs(1) {
            last_stats = std::time::Instant::now();
            let stats = build_statistics(&capture_mgr, &packets, &alert_eng);
            let _ = app.emit("capture-status", &stats);
        }

        std::thread::sleep(interval);
    }

    if !batch.is_empty() {
        if let Err(e) = storage.save_packets_batch(&batch) {
            warn!("Failed to persist final mock packet batch: {}", e);
        }
    }
    info!("Mock capture loop ended for session: {}", session_id);
}

/// Opens a pcap device with a sane snapshot length, promiscuous mode and a
/// short read timeout so the capture loop stays responsive to cancellation.
fn open_device(interface_id: &str, filter: &str) -> Result<pcap::Capture<pcap::Active>, String> {
    let mut cap = pcap::Capture::from_device(interface_id)
        .map_err(|e| format!("Failed to open device '{}': {}", interface_id, e))?
        .promisc(true)
        .snaplen(262144)
        .immediate_mode(true)
        .timeout(100)
        .open()
        .map_err(|e| {
            format!(
                "Failed to open device '{}': {}. Live capture requires administrator (root) privileges.",
                interface_id, e
            )
        })?;

    if !filter.trim().is_empty() {
        cap.filter(filter, true)
            .map_err(|e| format!("Invalid capture filter '{}': {}", filter, e))?;
    }
    Ok(cap)
}

/// Computes live statistics from the current session, in-memory packets and
/// the alert engine.
fn build_statistics(
    capture_mgr: &CaptureManager,
    packets: &Mutex<Vec<Packet>>,
    alert_eng: &AlertEngine,
) -> Statistics {
    let (total_packets, total_bytes) = capture_mgr.get_stats();
    let session = capture_mgr.get_session();
    let duration = session
        .as_ref()
        .map(|s| (chrono::Utc::now() - s.start_time).num_seconds().max(0))
        .unwrap_or(0);
    let alerts = alert_eng.get_stats();

    let packets_lock = packets.lock().unwrap();

    let mut proto: HashMap<String, (u64, u64)> = HashMap::new();
    let mut talkers: HashMap<String, (u64, u64, u32)> = HashMap::new();
    let mut conns: HashSet<(String, String)> = HashSet::new();
    let mut dns_queries: u32 = 0;

    for p in packets_lock.iter() {
        let protocol = p.get_protocol();
        let e = proto.entry(protocol).or_insert((0, 0));
        e.0 += 1;
        e.1 += p.length as u64;

        if p.dns.as_ref().map(|d| !d.flags.qr).unwrap_or(false) {
            dns_queries += 1;
        }

        if let Some(ip) = &p.ipv4 {
            let src = ip.source_ip.clone();
            let dst = ip.destination_ip.clone();
            conns.insert((src.clone(), dst.clone()));
            let st = talkers.entry(src.clone()).or_insert((0, 0, 0));
            st.0 += 1;
            st.1 += p.length as u64;
            st.2 += 1;
            let dt = talkers.entry(dst.clone()).or_insert((0, 0, 0));
            dt.0 += 1;
            dt.1 += p.length as u64;
            dt.2 += 1;
        }
    }

    let total = total_packets.max(1) as f64;
    let mut protocol_distribution: Vec<ProtocolStats> = proto
        .into_iter()
        .map(|(protocol, (count, bytes))| ProtocolStats {
            protocol,
            count,
            bytes,
            percentage: (count as f64 / total) * 100.0,
        })
        .collect();
    protocol_distribution.sort_by_key(|b| std::cmp::Reverse(b.count));

    let mut top_talkers: Vec<TalkerStats> = talkers
        .into_iter()
        .map(|(ip, (pkts, bytes, conns))| TalkerStats {
            ip,
            hostname: None,
            packets_sent: pkts,
            packets_received: 0,
            bytes_sent: bytes,
            bytes_received: 0,
            connections: conns,
        })
        .collect();
    top_talkers.sort_by_key(|b| std::cmp::Reverse(b.packets_sent));
    top_talkers.truncate(10);

    Statistics {
        total_packets,
        total_bytes,
        packets_per_second: if duration > 0 { total_packets as f64 / duration as f64 } else { 0.0 },
        bytes_per_second: if duration > 0 { total_bytes as f64 / duration as f64 } else { 0.0 },
        protocol_distribution,
        top_talkers,
        active_connections: conns.len() as u32,
        dns_queries,
        alerts,
        capture_duration: duration,
        dropped_packets: capture_mgr.dropped_count.load(Ordering::SeqCst),
    }
}
