pub mod packet;
pub mod session;
pub mod alert;

pub use packet::*;
pub use session::*;
pub use alert::*;

use serde::{Deserialize, Serialize};
use chrono::{DateTime, Utc};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Bookmark {
    pub id: String,
    pub session_id: String,
    pub packet_id: String,
    pub title: String,
    pub description: String,
    pub color: String,
    pub created_at: DateTime<Utc>,
}

impl Bookmark {
    pub fn new(session_id: String, packet_id: String, title: String, description: String) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            session_id,
            packet_id,
            title,
            description,
            color: "#0A84FF".into(),
            created_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalystNote {
    pub id: String,
    pub session_id: String,
    pub packet_id: Option<String>,
    pub content: String,
    pub tags: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl AnalystNote {
    pub fn new(session_id: String, packet_id: Option<String>, content: String, tags: Vec<String>) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4().to_string(),
            session_id,
            packet_id,
            content,
            tags,
            created_at: now,
            updated_at: now,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    pub theme: String,
    pub reduced_motion: bool,
    pub data_retention_days: u32,
    pub alert_thresholds: AlertThresholds,
    pub export_directory: String,
    pub redact_by_default: bool,
    pub auto_start_capture: bool,
    pub show_packet_numbers: bool,
    pub show_timestamp_format: String,
    pub max_packets_in_memory: u32,
    pub capture_buffer_size: u32,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: "dark".into(),
            reduced_motion: false,
            data_retention_days: 30,
            alert_thresholds: AlertThresholds::default(),
            export_directory: "~/Documents/AegisCapture".into(),
            redact_by_default: true,
            auto_start_capture: false,
            show_packet_numbers: true,
            show_timestamp_format: "absolute".into(),
            max_packets_in_memory: 10000,
            capture_buffer_size: 262144,
        }
    }
}

impl AppSettings {
    /// Clamp values that reach the capture loop or the retention job. A zero
    /// packet cap made `Vec::remove(0)` panic on an empty buffer, and a zero
    /// retention window is meaningless to the user.
    pub fn sanitized(mut self) -> Self {
        self.data_retention_days = self.data_retention_days.clamp(1, 3650);
        self.max_packets_in_memory = self.max_packets_in_memory.clamp(100, 1_000_000);
        self.capture_buffer_size = self.capture_buffer_size.clamp(65_536, 16 * 1024 * 1024);
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertThresholds {
    pub dns_queries_per_second: u32,
    pub failed_connections_per_minute: u32,
    pub outbound_data_mb_per_minute: u32,
    pub connections_to_same_destination: u32,
    pub unusual_port_threshold: u16,
}

impl Default for AlertThresholds {
    fn default() -> Self {
        Self {
            dns_queries_per_second: 50,
            failed_connections_per_minute: 20,
            outbound_data_mb_per_minute: 100,
            connections_to_same_destination: 100,
            unusual_port_threshold: 32768,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportOptions {
    pub format: String,
    pub include_raw_data: bool,
    pub redact_sensitive: bool,
    pub packet_ids: Option<Vec<String>>,
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Statistics {
    pub total_packets: u64,
    pub total_bytes: u64,
    pub packets_per_second: f64,
    pub bytes_per_second: f64,
    pub protocol_distribution: Vec<ProtocolStats>,
    pub top_talkers: Vec<TalkerStats>,
    pub active_connections: u32,
    pub dns_queries: u32,
    pub alerts: AlertStats,
    pub capture_duration: i64,
    pub dropped_packets: u64,
}

impl Default for Statistics {
    fn default() -> Self {
        Self {
            total_packets: 0,
            total_bytes: 0,
            packets_per_second: 0.0,
            bytes_per_second: 0.0,
            protocol_distribution: Vec::new(),
            top_talkers: Vec::new(),
            active_connections: 0,
            dns_queries: 0,
            alerts: AlertStats::default(),
            capture_duration: 0,
            dropped_packets: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolStats {
    pub protocol: String,
    pub count: u64,
    pub bytes: u64,
    pub percentage: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TalkerStats {
    pub ip: String,
    pub hostname: Option<String>,
    pub packets_sent: u64,
    pub packets_received: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub connections: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AlertStats {
    pub total: u32,
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub info: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_clamped_to_safe_ranges() {
        let low = AppSettings {
            data_retention_days: 0,
            max_packets_in_memory: 0,
            capture_buffer_size: 0,
            ..Default::default()
        }
        .sanitized();
        assert_eq!(low.data_retention_days, 1);
        assert_eq!(low.max_packets_in_memory, 100);
        assert_eq!(low.capture_buffer_size, 65_536);

        let high = AppSettings {
            data_retention_days: u32::MAX,
            max_packets_in_memory: u32::MAX,
            capture_buffer_size: u32::MAX,
            ..Default::default()
        }
        .sanitized();
        assert_eq!(high.data_retention_days, 3650);
        assert_eq!(high.max_packets_in_memory, 1_000_000);
        assert_eq!(high.capture_buffer_size, 16 * 1024 * 1024);
    }
}
