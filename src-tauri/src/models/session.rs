use serde::{Deserialize, Serialize};
use chrono::{DateTime, Local, Utc};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureSession {
    pub id: String,
    pub name: String,
    pub description: String,
    pub interface_id: String,
    pub interface_name: String,
    pub interface_addresses: Vec<InterfaceAddress>,
    pub filter: String,
    pub start_time: DateTime<Utc>,
    pub end_time: Option<DateTime<Utc>>,
    pub packet_count: u64,
    pub byte_count: u64,
    pub duration: i64,
    pub status: SessionStatus,
    pub tags: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl CaptureSession {
    pub fn new(interface_id: String, interface_name: String, filter: String) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4().to_string(),
            // Display label only; the UI renders `start_time` in local time,
            // so naming it in UTC would show two clocks for one session.
            name: format!("Session {}", Local::now().format("%Y-%m-%d %H:%M")),
            description: String::new(),
            interface_id,
            interface_name,
            interface_addresses: Vec::new(),
            filter,
            start_time: now,
            end_time: None,
            packet_count: 0,
            byte_count: 0,
            duration: 0,
            status: SessionStatus::Active,
            tags: Vec::new(),
            created_at: now,
            updated_at: now,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum SessionStatus {
    Active,
    Paused,
    Stopped,
    Completed,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceAddress {
    pub ip: String,
    pub netmask: String,
    pub family: String,
    pub broadcast: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkInterface {
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub addresses: Vec<InterfaceAddress>,
    pub is_up: bool,
    pub is_loopback: bool,
    pub is_running: bool,
    pub mac_address: Option<String>,
    pub mtu: u32,
    pub speed: u64,
}

impl Default for NetworkInterface {
    fn default() -> Self {
        Self {
            name: String::new(),
            display_name: String::new(),
            description: String::new(),
            addresses: Vec::new(),
            is_up: false,
            is_loopback: false,
            is_running: false,
            mac_address: None,
            mtu: 1500,
            speed: 0,
        }
    }
}
