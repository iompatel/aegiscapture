use csv::Writer;
use crate::models::*;
use crate::exporters::redaction::redact_sensitive_data;
use crate::exporters::neutralize_csv_formula;
use tracing::info;

pub fn export_to_csv(packets: &[Packet], redact: bool) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut buffer = Vec::new();
    {
        let mut wtr = Writer::from_writer(&mut buffer);
        wtr.write_record([
            "number", "timestamp", "source_ip", "destination_ip",
            "protocol", "length", "source_port", "destination_port",
            "info", "severity",
        ])?;

        for packet in packets {
            let source_ip = packet.ipv4.as_ref().map(|v| v.source_ip.as_str()).unwrap_or("");
            let destination_ip = packet.ipv4.as_ref().map(|v| v.destination_ip.as_str()).unwrap_or("");
            let source_port = packet.tcp.as_ref().map(|t| t.source_port.to_string())
                .or_else(|| packet.udp.as_ref().map(|u| u.source_port.to_string()))
                .unwrap_or_default();
            let destination_port = packet.tcp.as_ref().map(|t| t.destination_port.to_string())
                .or_else(|| packet.udp.as_ref().map(|u| u.destination_port.to_string()))
                .unwrap_or_default();

            let info = packet.get_info();
            let info = if redact { redact_sensitive_data(&info) } else { info };

            let source_ip = if redact { redact_sensitive_data(source_ip) } else { source_ip.to_string() };
            let destination_ip = if redact { redact_sensitive_data(destination_ip) } else { destination_ip.to_string() };

            wtr.write_record(&[
                packet.number.to_string(),
                packet.timestamp.to_string(),
                neutralize_csv_formula(&source_ip),
                neutralize_csv_formula(&destination_ip),
                packet.get_protocol(),
                packet.length.to_string(),
                source_port,
                destination_port,
                neutralize_csv_formula(&info),
                format!("{:?}", packet.severity),
            ])?;
        }
        wtr.flush()?;
    }
    info!("Exported {} packets to CSV", packets.len());
    Ok(buffer)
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
    fn test_csv_export() {
        let packets = vec![create_test_packet()];
        let result = export_to_csv(&packets, false).unwrap();
        let csv = String::from_utf8(result).unwrap();
        assert!(csv.contains("192.168.1.10"));
        assert!(csv.contains("8.8.8.8"));
        assert!(csv.contains("TCP"));
    }

    #[test]
    fn test_csv_export_redacted() {
        let packets = vec![create_test_packet()];
        let result = export_to_csv(&packets, true).unwrap();
        let csv = String::from_utf8(result).unwrap();
        assert!(csv.contains("[IP-REDACTED]"));
        assert!(!csv.contains("192.168.1.10"));
    }
}