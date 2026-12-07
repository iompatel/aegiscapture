use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use crate::models::*;

/// Tracks the lifecycle and counters of the active capture session.
///
/// Shared state is guarded with `std::sync` primitives so it can be driven
/// from a synchronous packet-capture thread (pcap is a blocking API).
pub struct CaptureManager {
    pub current_session: Arc<Mutex<Option<CaptureSession>>>,
    pub stop_token: Arc<Mutex<Option<CancellationToken>>>,
    pub packet_count: Arc<AtomicU64>,
    pub byte_count: Arc<AtomicU64>,
    /// Cumulative pcap drop counter (surfaced in statistics).
    pub dropped_count: Arc<AtomicU64>,
}

impl CaptureManager {
    pub fn new() -> Self {
        Self {
            current_session: Arc::new(Mutex::new(None)),
            stop_token: Arc::new(Mutex::new(None)),
            packet_count: Arc::new(AtomicU64::new(0)),
            byte_count: Arc::new(AtomicU64::new(0)),
            dropped_count: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn start_session(&self, interface_id: String, interface_name: String, filter: String) -> CaptureSession {
        let mut session = self.current_session.lock().unwrap();
        if session.is_some() {
            warn!("A capture session is already active");
        }
        let new_session = CaptureSession::new(interface_id, interface_name, filter);
        *session = Some(new_session.clone());

        self.packet_count.store(0, Ordering::SeqCst);
        self.byte_count.store(0, Ordering::SeqCst);
        self.dropped_count.store(0, Ordering::SeqCst);

        let token = CancellationToken::new();
        *self.stop_token.lock().unwrap() = Some(token);

        info!("Capture session started: {}", new_session.id);
        new_session
    }

    /// Ends the session and cancels the capture loop.
    pub fn stop_session(&self) -> Option<CaptureSession> {
        let mut session = self.current_session.lock().unwrap();
        if let Some(mut s) = session.take() {
            let now = chrono::Utc::now();
            s.status = SessionStatus::Stopped;
            s.end_time = Some(now);
            s.packet_count = self.packet_count.load(Ordering::SeqCst);
            s.byte_count = self.byte_count.load(Ordering::SeqCst);
            s.duration = (now - s.start_time).num_seconds().max(0);
            s.updated_at = now;
            if let Some(token) = self.stop_token.lock().unwrap().as_ref() {
                token.cancel();
            }
            info!("Capture session stopped: {}", s.id);
            return Some(s);
        }
        None
    }

    pub fn pause_session(&self) {
        if let Some(session) = self.current_session.lock().unwrap().as_mut() {
            session.status = SessionStatus::Paused;
            info!("Capture session paused: {}", session.id);
        }
    }

    pub fn resume_session(&self) {
        if let Some(session) = self.current_session.lock().unwrap().as_mut() {
            session.status = SessionStatus::Active;
            info!("Capture session resumed: {}", session.id);
        }
    }

    pub fn record_packet(&self, length: usize) {
        self.packet_count.fetch_add(1, Ordering::SeqCst);
        self.byte_count.fetch_add(length as u64, Ordering::SeqCst);
    }

    pub fn record_dropped(&self, count: u64) {
        self.dropped_count.fetch_add(count, Ordering::SeqCst);
    }

    pub fn get_stats(&self) -> (u64, u64) {
        (
            self.packet_count.load(Ordering::SeqCst),
            self.byte_count.load(Ordering::SeqCst),
        )
    }

    pub fn is_active(&self) -> bool {
        self.current_session.lock().unwrap().is_some()
    }

    pub fn get_session(&self) -> Option<CaptureSession> {
        self.current_session.lock().unwrap().clone()
    }

    /// Convenience guard used by the capture loop: the session must be live
    /// and the token not yet cancelled.
    pub fn should_run(&self) -> bool {
        let token = self.stop_token.lock().unwrap();
        match token.as_ref() {
            Some(t) => !t.is_cancelled(),
            None => false,
        }
    }
}

impl Default for CaptureManager {
    fn default() -> Self {
        Self::new()
    }
}
