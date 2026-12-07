use serde::{Deserialize, Serialize};
use chrono::{DateTime, Utc};
use uuid::Uuid;
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Alert {
    pub id: String,
    pub session_id: String,
    pub packet_id: Option<String>,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: AlertSeverity,
    pub title: String,
    pub description: String,
    pub explanation: String,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub protocol: Option<String>,
    pub timestamp: DateTime<Utc>,
    pub suggested_action: String,
    pub is_read: bool,
    pub is_dismissed: bool,
    pub metadata: HashMap<String, serde_json::Value>,
}

impl Alert {
    pub fn new(session_id: String, rule_id: String, rule_name: String, severity: AlertSeverity) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            session_id,
            packet_id: None,
            rule_id,
            rule_name,
            severity,
            title: String::new(),
            description: String::new(),
            explanation: String::new(),
            source_ip: None,
            destination_ip: None,
            source_port: None,
            destination_port: None,
            protocol: None,
            timestamp: Utc::now(),
            suggested_action: String::new(),
            is_read: false,
            is_dismissed: false,
            metadata: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, PartialOrd)]
#[serde(rename_all = "lowercase")]
pub enum AlertSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for AlertSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AlertSeverity::Info => write!(f, "info"),
            AlertSeverity::Low => write!(f, "low"),
            AlertSeverity::Medium => write!(f, "medium"),
            AlertSeverity::High => write!(f, "high"),
            AlertSeverity::Critical => write!(f, "critical"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertRule {
    pub id: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub severity: AlertSeverity,
    pub condition: AlertCondition,
    pub cooldown_seconds: u64,
    pub last_triggered: Option<DateTime<Utc>>,
    pub trigger_count: u64,
}

/// Flattened rule shape sent to the UI: the condition is reduced to the one
/// numeric threshold a user can tune, independent of the internal enum shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertRuleView {
    pub id: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub severity: AlertSeverity,
    pub cooldown_seconds: u64,
    pub trigger_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threshold: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum AlertCondition {
    PlaintextProtocol { protocols: Vec<String> },
    UnusualPort { threshold: u16 },
    FailedConnections { max_per_minute: u32 },
    HighDnsFrequency { max_per_second: u32 },
    LargeOutbound { max_mb_per_minute: u32 },
    ExcessiveConnections { max_to_one_destination: u32 },
    ProtocolPortMismatch,
}

impl AlertRule {
    pub fn plaintext_protocol() -> Self {
        Self {
            id: "plaintext-protocol".into(),
            name: "Plaintext Protocol Detection".into(),
            description: "Detects use of unencrypted protocols like HTTP, FTP, and Telnet".into(),
            enabled: true,
            severity: AlertSeverity::Medium,
            condition: AlertCondition::PlaintextProtocol {
                protocols: vec!["HTTP".into(), "FTP".into(), "Telnet".into()],
            },
            cooldown_seconds: 60,
            last_triggered: None,
            trigger_count: 0,
        }
    }

    pub fn unusual_port() -> Self {
        Self {
            id: "unusual-port".into(),
            name: "Unusual Destination Port".into(),
            description: "Flags connections to non-standard or suspicious ports".into(),
            enabled: true,
            severity: AlertSeverity::Low,
            condition: AlertCondition::UnusualPort { threshold: 32768 },
            cooldown_seconds: 30,
            last_triggered: None,
            trigger_count: 0,
        }
    }

    pub fn failed_connections() -> Self {
        Self {
            id: "failed-connections".into(),
            name: "Repeated Failed Connections".into(),
            description: "Detects multiple failed connection attempts".into(),
            enabled: true,
            severity: AlertSeverity::Medium,
            condition: AlertCondition::FailedConnections { max_per_minute: 20 },
            cooldown_seconds: 60,
            last_triggered: None,
            trigger_count: 0,
        }
    }

    pub fn high_dns_frequency() -> Self {
        Self {
            id: "high-dns-freq".into(),
            name: "High DNS Request Frequency".into(),
            description: "Flags unusually high DNS query rates".into(),
            enabled: true,
            severity: AlertSeverity::Low,
            condition: AlertCondition::HighDnsFrequency { max_per_second: 50 },
            cooldown_seconds: 30,
            last_triggered: None,
            trigger_count: 0,
        }
    }

    pub fn large_outbound() -> Self {
        Self {
            id: "large-outbound".into(),
            name: "Large Outbound Data Transfer".into(),
            description: "Detects abnormally large outbound data transfers".into(),
            enabled: true,
            severity: AlertSeverity::High,
            condition: AlertCondition::LargeOutbound { max_mb_per_minute: 100 },
            cooldown_seconds: 60,
            last_triggered: None,
            trigger_count: 0,
        }
    }

    pub fn excessive_connections() -> Self {
        Self {
            id: "excessive-connections".into(),
            name: "Excessive Connections to One Destination".into(),
            description: "Flags too many connections to a single destination IP".into(),
            enabled: true,
            severity: AlertSeverity::Medium,
            condition: AlertCondition::ExcessiveConnections { max_to_one_destination: 100 },
            cooldown_seconds: 60,
            last_triggered: None,
            trigger_count: 0,
        }
    }

    pub fn protocol_port_mismatch() -> Self {
        Self {
            id: "protocol-mismatch".into(),
            name: "Suspicious Protocol/Port Mismatch".into(),
            description: "Detects when a protocol runs on an unexpected port".into(),
            enabled: true,
            severity: AlertSeverity::High,
            condition: AlertCondition::ProtocolPortMismatch,
            cooldown_seconds: 30,
            last_triggered: None,
            trigger_count: 0,
        }
    }

    pub fn all() -> Vec<Self> {
        vec![
            Self::plaintext_protocol(),
            Self::unusual_port(),
            Self::failed_connections(),
            Self::high_dns_frequency(),
            Self::large_outbound(),
            Self::excessive_connections(),
            Self::protocol_port_mismatch(),
        ]
    }

    /// The numeric threshold the UI may tune, if the rule has one.
    pub fn threshold(&self) -> Option<u32> {
        match &self.condition {
            AlertCondition::UnusualPort { threshold } => Some(*threshold as u32),
            AlertCondition::FailedConnections { max_per_minute } => Some(*max_per_minute),
            AlertCondition::HighDnsFrequency { max_per_second } => Some(*max_per_second),
            AlertCondition::LargeOutbound { max_mb_per_minute } => Some(*max_mb_per_minute),
            AlertCondition::ExcessiveConnections { max_to_one_destination } => Some(*max_to_one_destination),
            _ => None,
        }
    }

    pub fn set_threshold(&mut self, value: u32) {
        match &mut self.condition {
            AlertCondition::UnusualPort { threshold } => *threshold = value.min(u16::MAX as u32) as u16,
            AlertCondition::FailedConnections { max_per_minute } => *max_per_minute = value,
            AlertCondition::HighDnsFrequency { max_per_second } => *max_per_second = value,
            AlertCondition::LargeOutbound { max_mb_per_minute } => *max_mb_per_minute = value,
            AlertCondition::ExcessiveConnections { max_to_one_destination } => *max_to_one_destination = value,
            _ => {}
        }
    }

    pub fn to_view(&self) -> AlertRuleView {
        AlertRuleView {
            id: self.id.clone(),
            name: self.name.clone(),
            description: self.description.clone(),
            enabled: self.enabled,
            severity: self.severity.clone(),
            cooldown_seconds: self.cooldown_seconds,
            trigger_count: self.trigger_count,
            threshold: self.threshold(),
        }
    }
}
