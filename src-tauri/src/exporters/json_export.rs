use serde_json::json;
use crate::models::*;
use crate::exporters::redaction::redact_sensitive_data;
use tracing::info;

pub fn export_to_json(
    packets: &[Packet],
    redact: bool,
    include_raw_data: bool,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let serialized: Vec<serde_json::Value> = packets.iter().map(|packet| {
        let mut packet_json = json!({
            "id": packet.id,
            "number": packet.number,
            "timestamp": packet.timestamp,
            "length": packet.length,
            "protocol": packet.get_protocol(),
            "info": if redact { redact_sensitive_data(&packet.get_info()) } else { packet.get_info() },
            "severity": format!("{:?}", packet.severity),
            "interface": packet.interface_name,
        });

        if include_raw_data {
            packet_json["raw_data"] = json!(base64_encode(&packet.raw_data));
        }

        if let Some(ipv4) = &packet.ipv4 {
            let source_ip = if redact { redact_sensitive_data(&ipv4.source_ip) } else { ipv4.source_ip.clone() };
            let dest_ip = if redact { redact_sensitive_data(&ipv4.destination_ip) } else { ipv4.destination_ip.clone() };
            packet_json["source_ip"] = json!(source_ip);
            packet_json["destination_ip"] = json!(dest_ip);
        }

        if let Some(tcp) = &packet.tcp {
            packet_json["source_port"] = json!(tcp.source_port);
            packet_json["destination_port"] = json!(tcp.destination_port);
        }

        if let Some(udp) = &packet.udp {
            packet_json["source_port"] = json!(udp.source_port);
            packet_json["destination_port"] = json!(udp.destination_port);
        }

        packet_json
    }).collect();

    let output = json!({
        "export_time": chrono::Utc::now().to_rfc3339(),
        "packet_count": packets.len(),
        "packets": serialized
    });

    info!("Exported {} packets to JSON", packets.len());
    serde_json::to_vec_pretty(&output).map_err(Into::into)
}

/// Base64-encodes raw packet bytes so they can be embedded in JSON without
/// corruption or NUL-byte truncation.
fn base64_encode(data: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    STANDARD.encode(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_packet() -> Packet {
        let mut packet = Packet::new("session-1".into(), 1, vec![0u8; 100], "en0".into());
        packet.ipv4 = Some(Ipv4Layer {
            version: 4, header_length: 20, dscp: 0, ecn: 0, total_length: 100,
            identification: 0, flags: 0, fragment_offset: 0, ttl: 64,
            protocol: 6, protocol_name: "TCP".into(), header_checksum: 0,
            source_ip: "192.168.1.10".into(), destination_ip: "8.8.8.8".into(),
        });
        packet.tcp = Some(TcpLayer {
            source_port: 54321, destination_port: 443,
            sequence_number: 0, acknowledgment_number: 0,
            data_offset: 5, flags: TcpFlags {
                fin: false, syn: true, rst: false, psh: false, ack: false,
                urg: false, ece: false, cwr: false, ns: false,
            },
            window_size: 65535, checksum: 0, urgent_pointer: 0,
        });
        packet
    }

    #[test]
    fn test_json_export() {
        let packets = vec![create_test_packet()];
        let result = export_to_json(&packets, false, false).unwrap();
        let json_str = String::from_utf8(result).unwrap();
        assert!(json_str.contains("192.168.1.10"));
        assert!(json_str.contains("8.8.8.8"));
    }

    #[test]
    fn test_json_export_redacted() {
        let packets = vec![create_test_packet()];
        let result = export_to_json(&packets, true, false).unwrap();
        let json_str = String::from_utf8(result).unwrap();
        assert!(json_str.contains("[IP-REDACTED]"));
        assert!(!json_str.contains("192.168.1.10"));
    }

    #[test]
    fn test_json_export_raw_data() {
        let packets = vec![create_test_packet()];
        let result = export_to_json(&packets, false, true).unwrap();
        let json_str = String::from_utf8(result).unwrap();
        assert!(json_str.contains("\"raw_data\""));
    }
}