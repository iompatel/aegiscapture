use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tracing::info;
use crate::models::*;
use crate::alerts::rules::{evaluate_rule, WindowMap};

/// Runs the alert rules over each captured packet, enforcing per-rule
/// cooldowns and sliding-window rate thresholds. All state is guarded with
/// `std::sync` primitives so it can be driven from the synchronous
/// packet-capture thread.
pub struct AlertEngine {
    pub alerts: Arc<Mutex<Vec<Alert>>>,
    /// Live rule state (enabled flags, last-triggered timestamps, counts).
    pub rules: Arc<Mutex<Vec<AlertRule>>>,
    /// Sliding-window counters used by rate-based rules.
    pub windows: Arc<Mutex<WindowMap>>,
}

impl AlertEngine {
    pub fn new() -> Self {
        Self {
            alerts: Arc::new(Mutex::new(Vec::new())),
            rules: Arc::new(Mutex::new(AlertRule::all())),
            windows: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Evaluates all enabled rules against `packet`, honoring each rule's
    /// `cooldown_seconds`. Returns the alerts that actually fired.
    pub fn process_packet(&self, packet: &Packet) -> Vec<Alert> {
        let now = chrono::Utc::now();
        let mut fired = Vec::new();
        {
            let mut rules = self.rules.lock().unwrap();
            let mut windows = self.windows.lock().unwrap();
            for rule in rules.iter_mut() {
                if !rule.enabled { continue; }
                if let Some(last) = rule.last_triggered {
                    if (now - last).num_seconds() < rule.cooldown_seconds as i64 {
                        continue;
                    }
                }
                if let Some(mut alert) = evaluate_rule(rule, packet, &mut windows, now) {
                    alert.packet_id = Some(packet.id.clone());
                    rule.trigger_count += 1;
                    rule.last_triggered = Some(now);
                    let mut store = self.alerts.lock().unwrap();
                    store.push(alert.clone());
                    drop(store);
                    fired.push(alert);
                }
            }
        }
        if !fired.is_empty() {
            info!("Alert engine triggered {} alerts", fired.len());
        }
        fired
    }

    pub fn get_alerts(&self) -> Vec<Alert> {
        self.alerts.lock().unwrap().clone()
    }

    pub fn dismiss_alert(&self, alert_id: &str) {
        let mut alerts = self.alerts.lock().unwrap();
        if let Some(alert) = alerts.iter_mut().find(|a| a.id == alert_id) {
            alert.is_dismissed = true;
        }
    }

    pub fn mark_read(&self, alert_id: &str) {
        let mut alerts = self.alerts.lock().unwrap();
        if let Some(alert) = alerts.iter_mut().find(|a| a.id == alert_id) {
            alert.is_read = true;
        }
    }

    pub fn remove_session(&self, session_id: &str) {
        self.alerts.lock().unwrap().retain(|a| a.session_id != session_id);
    }

    pub fn clear(&self) {
        self.alerts.lock().unwrap().clear();
        self.windows.lock().unwrap().clear();
        let mut rules = self.rules.lock().unwrap();
        for rule in rules.iter_mut() {
            rule.last_triggered = None;
            rule.trigger_count = 0;
        }
    }

    pub fn get_stats(&self) -> AlertStats {
        let alerts = self.alerts.lock().unwrap();
        let mut stats = AlertStats::default();
        for alert in alerts.iter() {
            stats.total += 1;
            match alert.severity {
                AlertSeverity::Critical => stats.critical += 1,
                AlertSeverity::High => stats.high += 1,
                AlertSeverity::Medium => stats.medium += 1,
                AlertSeverity::Low => stats.low += 1,
                AlertSeverity::Info => stats.info += 1,
            }
        }
        stats
    }
}

impl Default for AlertEngine {
    fn default() -> Self {
        Self::new()
    }
}
