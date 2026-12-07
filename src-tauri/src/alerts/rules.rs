use std::collections::{HashMap, VecDeque};
use chrono::{DateTime, Utc};
use crate::models::*;

/// Sliding window length used by all rate-based rules.
pub const WINDOW_SECONDS: i64 = 60;

/// In-memory sliding-window counters keyed by a composite key such as
/// `failed-connections:<source_ip>` or `excessive-connections:<src>:<dst>`.
pub type WindowMap = HashMap<String, VecDeque<(i64, u64)>>;

/// Evaluates a single rule against a packet. Rate rules read/write `windows`.
/// `rule.last_triggered` / `trigger_count` are updated by the caller.
pub fn evaluate_rule(
    rule: &AlertRule,
    packet: &Packet,
    windows: &mut WindowMap,
    now: DateTime<Utc>,
) -> Option<Alert> {
    let now_ms = now.timestamp_millis();
    let window_ms = WINDOW_SECONDS * 1000;

    match &rule.condition {
        AlertCondition::PlaintextProtocol { protocols } => {
            let protocol = packet.get_protocol();
            let app_protocol = packet.ipv4.as_ref().map(|v| v.protocol_name.as_str()).unwrap_or("");
            let matched = protocols.iter().find(|p| p.as_str() == protocol || p.as_str() == app_protocol)?;
            let mut alert = Alert::new(packet.session_id.clone(), rule.id.clone(), rule.name.clone(), rule.severity.clone());
            alert.title = format!("Plaintext Protocol: {}", matched);
            alert.description = format!("Detected use of unencrypted protocol: {}", matched);
            alert.explanation = format!("The {} protocol transmits data in plaintext, which means sensitive information could be intercepted. This traffic was detected on the network.", matched);
            alert.source_ip = packet.ipv4.as_ref().map(|v| v.source_ip.clone());
            alert.destination_ip = packet.ipv4.as_ref().map(|v| v.destination_ip.clone());
            alert.protocol = Some(matched.clone());
            alert.timestamp = now;
            alert.suggested_action = "Verify the use of encrypted protocols (HTTPS) for sensitive traffic. Consider blocking plaintext protocols on sensitive network segments.".into();
            Some(alert)
        }
        AlertCondition::UnusualPort { threshold } => {
            let tcp = packet.tcp.as_ref()?;
            if tcp.destination_port <= *threshold { return None; }
            let mut alert = Alert::new(packet.session_id.clone(), rule.id.clone(), rule.name.clone(), rule.severity.clone());
            alert.title = format!("Unusual Port: {}", tcp.destination_port);
            alert.description = format!("Connection to unusual port: {}", tcp.destination_port);
            alert.explanation = format!("A connection was made to port {} which is outside the normal range of well-known ports (0-{}). This may indicate non-standard or suspicious service usage.", tcp.destination_port, threshold);
            alert.destination_port = Some(tcp.destination_port);
            alert.source_ip = packet.ipv4.as_ref().map(|v| v.source_ip.clone());
            alert.destination_ip = packet.ipv4.as_ref().map(|v| v.destination_ip.clone());
            alert.protocol = Some("TCP".into());
            alert.timestamp = now;
            alert.suggested_action = "Investigate the destination port and verify if the service is expected. Check firewall rules if unexpected.".into();
            Some(alert)
        }
        AlertCondition::ProtocolPortMismatch => {
            let http = packet.http.as_ref()?;
            let tcp = packet.tcp.as_ref()?;
            if tcp.destination_port == 80 || !http.is_request { return None; }
            let mut alert = Alert::new(packet.session_id.clone(), rule.id.clone(), rule.name.clone(), rule.severity.clone());
            alert.title = "Protocol/Port Mismatch".into();
            alert.description = format!("HTTP traffic detected on non-standard port {}", tcp.destination_port);
            alert.explanation = format!("HTTP traffic was detected on port {} instead of the standard port 80. This may indicate a misconfigured service, evasion attempt, or non-standard application deployment.", tcp.destination_port);
            alert.source_ip = packet.ipv4.as_ref().map(|v| v.source_ip.clone());
            alert.destination_ip = packet.ipv4.as_ref().map(|v| v.destination_ip.clone());
            alert.destination_port = Some(tcp.destination_port);
            alert.protocol = Some("HTTP".into());
            alert.timestamp = now;
            alert.suggested_action = "Verify the protocol running on the specified port matches expectations. Investigate the destination service for misconfiguration or evasion.".into();
            Some(alert)
        }
        AlertCondition::FailedConnections { max_per_minute } => {
            let tcp = packet.tcp.as_ref()?;
            if !tcp.flags.rst { return None; }
            let src = packet.ipv4.as_ref().map(|v| v.source_ip.as_str()).unwrap_or("?");
            let key = format!("failed-connections:{}", src);
            push_window(windows, &key, now_ms, 1);
            if window_sum(windows, &key, now_ms, window_ms) < *max_per_minute as u64 { return None; }
            let mut alert = Alert::new(packet.session_id.clone(), rule.id.clone(), rule.name.clone(), rule.severity.clone());
            alert.title = "Failed Connection (RST)".into();
            alert.description = format!("{} RST packets from {} within {}s", max_per_minute, src, WINDOW_SECONDS);
            alert.explanation = format!("{} failed connection attempts (RST) were observed from {} within {} seconds, exceeding the configured threshold of {}/min. This may indicate scanning or service enumeration.", window_sum(windows, &key, now_ms, window_ms), src, WINDOW_SECONDS, max_per_minute);
            alert.source_ip = packet.ipv4.as_ref().map(|v| v.source_ip.clone());
            alert.destination_ip = packet.ipv4.as_ref().map(|v| v.destination_ip.clone());
            alert.source_port = Some(tcp.source_port);
            alert.destination_port = Some(tcp.destination_port);
            alert.protocol = Some("TCP".into());
            alert.timestamp = now;
            alert.suggested_action = "Check firewall rules and review authentication logs for failed attempts. Monitor repeated RST packets from the same source.".into();
            Some(alert)
        }
        AlertCondition::HighDnsFrequency { max_per_second } => {
            let dns = packet.dns.as_ref()?;
            if dns.flags.qr { return None; }
            let src = packet.ipv4.as_ref().map(|v| v.source_ip.as_str()).unwrap_or("?");
            let key = format!("high-dns-freq:{}", src);
            push_window(windows, &key, now_ms, 1);
            let per_sec_window_ms = 2000;
            let count = window_sum(windows, &key, now_ms, per_sec_window_ms);
            if count < (*max_per_second as u64).saturating_mul(per_sec_window_ms as u64 / 1000) { return None; }
            let mut alert = Alert::new(packet.session_id.clone(), rule.id.clone(), rule.name.clone(), rule.severity.clone());
            alert.title = "High DNS Query Frequency".into();
            alert.description = format!("Unusually high DNS query rate from {}", src);
            alert.explanation = format!("DNS query frequency has exceeded the threshold ({} queries/second). This may indicate DNS tunneling, command-and-control communication, or an application making excessive DNS requests.", max_per_second);
            alert.protocol = Some("DNS".into());
            alert.source_ip = packet.ipv4.as_ref().map(|v| v.source_ip.clone());
            alert.timestamp = now;
            alert.suggested_action = "Monitor DNS traffic patterns and consider DNS filtering if needed. Investigate the source IP and query patterns.".into();
            Some(alert)
        }
        AlertCondition::LargeOutbound { max_mb_per_minute } => {
            let tcp = packet.tcp.as_ref()?;
            if packet.length <= 1400 { return None; }
            if tcp.destination_port == 80 || tcp.destination_port == 443 { return None; }
            let src = packet.ipv4.as_ref().map(|v| v.source_ip.as_str()).unwrap_or("?");
            let key = format!("large-outbound:{}", src);
            push_window(windows, &key, now_ms, packet.length as u64);
            let bytes = window_sum(windows, &key, now_ms, window_ms);
            if bytes < (*max_mb_per_minute as u64).saturating_mul(1024 * 1024) { return None; }
            let mut alert = Alert::new(packet.session_id.clone(), rule.id.clone(), rule.name.clone(), rule.severity.clone());
            alert.title = "Potential Large Outbound Transfer".into();
            alert.description = format!("Large outbound transfer ({} MB) from {}", bytes / (1024 * 1024), src);
            alert.explanation = format!("Large data transfers exceeding the threshold ({} MB/min) on non-standard ports may indicate data exfiltration.", max_mb_per_minute);
            alert.source_ip = packet.ipv4.as_ref().map(|v| v.source_ip.clone());
            alert.destination_ip = packet.ipv4.as_ref().map(|v| v.destination_ip.clone());
            alert.destination_port = Some(tcp.destination_port);
            alert.protocol = Some("TCP".into());
            alert.timestamp = now;
            alert.suggested_action = "Investigate the source of large data transfers and confirm authorization. Monitor the destination IP for additional suspicious activity.".into();
            Some(alert)
        }
        AlertCondition::ExcessiveConnections { max_to_one_destination } => {
            let tcp = packet.tcp.as_ref()?;
            if !(tcp.flags.syn && !tcp.flags.ack) { return None; }
            let src = packet.ipv4.as_ref().map(|v| v.source_ip.as_str()).unwrap_or("?");
            let dst = packet.ipv4.as_ref().map(|v| v.destination_ip.as_str()).unwrap_or("?");
            let key = format!("excessive-connections:{}:{}", src, dst);
            push_window(windows, &key, now_ms, 1);
            if window_sum(windows, &key, now_ms, window_ms) < *max_to_one_destination as u64 { return None; }
            let mut alert = Alert::new(packet.session_id.clone(), rule.id.clone(), rule.name.clone(), rule.severity.clone());
            alert.title = "Multiple Connections to Single Destination".into();
            alert.description = format!("{} SYN packets from {} to {} within {}s", max_to_one_destination, src, dst, WINDOW_SECONDS);
            alert.explanation = format!("Multiple connection attempts to a single destination were detected. The threshold is {} connections. This may indicate port scanning, C2 communication, or atypical application behavior.", max_to_one_destination);
            alert.source_ip = packet.ipv4.as_ref().map(|v| v.source_ip.clone());
            alert.destination_ip = packet.ipv4.as_ref().map(|v| v.destination_ip.clone());
            alert.destination_port = Some(tcp.destination_port);
            alert.protocol = Some("TCP".into());
            alert.timestamp = now;
            alert.suggested_action = "Review the destination traffic patterns for potential C2 communications or port scanning activity.".into();
            Some(alert)
        }
    }
}

fn push_window(windows: &mut WindowMap, key: &str, now_ms: i64, weight: u64) {
    windows.entry(key.to_string()).or_default().push_back((now_ms, weight));
}

/// Sums the weight of events within the last `window_ms` milliseconds,
/// pruning expired entries in the process.
fn window_sum(windows: &mut WindowMap, key: &str, now_ms: i64, window_ms: i64) -> u64 {
    let cutoff = now_ms - window_ms;
    let mut total = 0u64;
    let mut expired = 0usize;
    if let Some(q) = windows.get_mut(key) {
        while q.front().map(|(t, _)| *t < cutoff).unwrap_or(false) {
            q.pop_front();
            expired += 1;
        }
        for (_, w) in q.iter() { total += w; }
    }
    if expired > 0
        && windows.get(key).map(|q| q.is_empty()).unwrap_or(false) {
            windows.remove(key);
        }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::AlertEngine;
    use std::collections::HashMap;

    fn create_test_packet(protocol: &str) -> Packet {
        let mut packet = Packet::new("test-session".into(), 1, vec![0u8; 100], "test".into());
        packet.ipv4 = Some(Ipv4Layer {
            version: 4, header_length: 20, dscp: 0, ecn: 0, total_length: 100,
            identification: 0, flags: 0, fragment_offset: 0, ttl: 64,
            protocol: 6, protocol_name: protocol.into(), header_checksum: 0,
            source_ip: "192.168.1.10".into(), destination_ip: "192.168.1.20".into(),
        });
        match protocol {
            "HTTP" => {
                packet.http = Some(HttpLayer {
                    method: Some("GET".into()),
                    url: Some("/".into()),
                    version: Some("HTTP/1.1".into()),
                    status_code: None,
                    status_text: None,
                    headers: HashMap::new(),
                    is_request: true,
                });
                packet.tcp = Some(TcpLayer {
                    source_port: 54321, destination_port: 80,
                    sequence_number: 0, acknowledgment_number: 0,
                    data_offset: 5, flags: TcpFlags {
                        fin: false, syn: false, rst: false, psh: true, ack: true,
                        urg: false, ece: false, cwr: false, ns: false,
                    },
                    window_size: 65535, checksum: 0, urgent_pointer: 0,
                });
            }
            _ => {
                packet.tcp = Some(TcpLayer {
                    source_port: 54321, destination_port: 443,
                    sequence_number: 0, acknowledgment_number: 0,
                    data_offset: 5, flags: TcpFlags {
                        fin: false, syn: false, rst: false, psh: false, ack: true,
                        urg: false, ece: false, cwr: false, ns: false,
                    },
                    window_size: 65535, checksum: 0, urgent_pointer: 0,
                });
            }
        }
        packet
    }

    #[test]
    fn test_plaintext_http_detection() {
        let engine = AlertEngine::new();
        let packet = create_test_packet("HTTP");
        let alerts = engine.process_packet(&packet);
        assert!(!alerts.is_empty());
        assert!(alerts.iter().any(|a| a.rule_id == "plaintext-protocol"));
    }

    #[test]
    fn test_no_alerts_for_https() {
        let engine = AlertEngine::new();
        let packet = create_test_packet("TCP");
        let alerts = engine.process_packet(&packet);
        assert!(alerts.iter().all(|a| a.rule_id != "plaintext-protocol"));
        assert!(alerts.iter().all(|a| a.rule_id != "unusual-port"));
    }

    #[test]
    fn test_unusual_port_detection() {
        let engine = AlertEngine::new();
        let mut packet = create_test_packet("TCP");
        packet.tcp.as_mut().unwrap().destination_port = 40000;
        let alerts = engine.process_packet(&packet);
        assert!(alerts.iter().any(|a| a.rule_id == "unusual-port"));
    }

    #[test]
    fn test_failed_connection_threshold() {
        let engine = AlertEngine::new();
        let mut packet = create_test_packet("TCP");
        packet.tcp.as_mut().unwrap().flags = TcpFlags {
            fin: false, syn: false, rst: true, psh: false, ack: false,
            urg: false, ece: false, cwr: false, ns: false,
        };
        // Below threshold: no alert.
        for _ in 0..5 {
            engine.process_packet(&packet);
        }
        assert!(engine.get_alerts().iter().all(|a| a.rule_id != "failed-connections"));
        // Exceed threshold (20/min): alert fires.
        for _ in 0..20 {
            engine.process_packet(&packet);
        }
        assert!(engine.get_alerts().iter().any(|a| a.rule_id == "failed-connections"));
    }

    #[test]
    fn test_rule_cooldown_suppresses_repeats() {
        let engine = AlertEngine::new();
        let mut packet = create_test_packet("TCP");
        packet.tcp.as_mut().unwrap().destination_port = 40000;
        // First fire creates the alert.
        let first = engine.process_packet(&packet);
        assert_eq!(first.len(), 1);
        // Immediate re-evaluation is suppressed by the per-rule cooldown.
        let second = engine.process_packet(&packet);
        assert!(second.is_empty());
        assert_eq!(engine.get_alerts().len(), 1);
    }

    #[test]
    fn test_alert_has_all_fields() {
        let engine = AlertEngine::new();
        let packet = create_test_packet("HTTP");
        let alerts = engine.process_packet(&packet);
        let alert = alerts.iter().find(|a| a.rule_id == "plaintext-protocol").unwrap();
        assert!(!alert.id.is_empty());
        assert!(!alert.session_id.is_empty());
        assert!(!alert.rule_id.is_empty());
        assert!(!alert.title.is_empty());
        assert!(!alert.description.is_empty());
        assert!(!alert.explanation.is_empty());
        assert!(!alert.suggested_action.is_empty());
        assert_eq!(alert.session_id, "test-session");
        assert_eq!(alert.packet_id.as_deref(), Some(packet.id.as_str()));
    }
}
