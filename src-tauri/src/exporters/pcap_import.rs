use crate::models::*;
use tracing::info;

/// Sanity bound for a single record: this app never writes more than a full
/// Ethernet frame, and a bogus length means the file is corrupt.
const MAX_RECORD_LEN: u32 = 262_144;
const LINKTYPE_ETHERNET: u32 = 1;
const GLOBAL_HEADER_LEN: usize = 24;
const RECORD_HEADER_LEN: usize = 16;

pub struct ImportedCapture {
    pub link_type: u32,
    pub packets: Vec<Packet>,
}

/// Reads a classic libpcap file — the same format `export_to_pcap` writes —
/// and decodes every record into a fully parsed `Packet`. Supports both byte
/// orders and microsecond/nanosecond timestamps; only Ethernet link types are
/// accepted (matching the exporter's documented assumption).
pub fn import_pcap(
    data: &[u8],
    session_id: &str,
    interface_name: &str,
) -> Result<ImportedCapture, String> {
    if data.len() < GLOBAL_HEADER_LEN {
        return Err("File is too small to be a PCAP".into());
    }
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let (swap, nanosecond) = match magic {
        0xa1b2_c3d4 => (false, false),
        0xd4c3_b2a1 => (true, false),
        0xa1b2_3c4d => (false, true),
        0x4d3c_b2a1 => (true, true),
        _ => return Err("Not a classic PCAP file (unrecognized magic bytes)".into()),
    };
    let read_u32 = |offset: usize| -> u32 {
        let bytes = [data[offset], data[offset + 1], data[offset + 2], data[offset + 3]];
        if swap {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        }
    };

    let link_type = read_u32(20);
    if link_type != LINKTYPE_ETHERNET {
        return Err(format!(
            "Unsupported PCAP link type {} (only Ethernet captures are supported)",
            link_type
        ));
    }

    let mut packets = Vec::new();
    let mut offset = GLOBAL_HEADER_LEN;
    let mut number = 0u64;
    while offset + RECORD_HEADER_LEN <= data.len() {
        let ts_sec = read_u32(offset);
        let ts_frac = read_u32(offset + 4);
        let incl_len = read_u32(offset + 8);
        let orig_len = read_u32(offset + 12);
        offset += RECORD_HEADER_LEN;

        let incl_len = incl_len as usize;
        if incl_len > MAX_RECORD_LEN as usize || offset + incl_len > data.len() {
            return Err(format!("Corrupt PCAP record near byte {}", offset - RECORD_HEADER_LEN));
        }
        let raw = data[offset..offset + incl_len].to_vec();
        offset += incl_len;

        number += 1;
        let mut packet = Packet::new(session_id.to_string(), number, raw, interface_name.to_string());
        let frac_ms = if nanosecond { ts_frac as i64 / 1_000_000 } else { ts_frac as i64 / 1_000 };
        packet.timestamp = ts_sec as i64 * 1000 + frac_ms;
        packet.timestamp_microseconds =
            ts_sec as i64 * 1_000_000 + if nanosecond { ts_frac as i64 / 1_000 } else { ts_frac as i64 };
        packet.length = (orig_len as usize).max(packet.raw_data.len());
        packet.captured_length = packet.raw_data.len();

        let (ethernet, ipv4, ipv6, tcp, udp, icmp, dns, http) =
            crate::parsers::parse_packet(&packet.raw_data);
        packet.ethernet = ethernet;
        packet.ipv4 = ipv4;
        packet.ipv6 = ipv6;
        packet.tcp = tcp;
        packet.udp = udp;
        packet.icmp = icmp;
        packet.dns = dns;
        packet.http = http;
        packets.push(packet);
    }
    if offset < data.len() {
        return Err("PCAP file is truncated (incomplete record header)".into());
    }

    info!("Imported {} packets from PCAP", packets.len());
    Ok(ImportedCapture { link_type, packets })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exporters::export_to_pcap;

    fn sample_packet() -> Packet {
        let mut packet = Packet::new("session-1".into(), 1, vec![0u8; 60], "en0".into());
        packet.timestamp = 1_700_000_000_123;
        // Mark the payload so we can prove bytes survive the round trip.
        packet.raw_data[42] = 0xAB;
        packet
    }

    #[test]
    fn test_round_trip_through_our_own_exporter() {
        let exported = export_to_pcap(&[sample_packet()]).unwrap();
        let imported = import_pcap(&exported, "s2", "import").unwrap();

        assert_eq!(imported.packets.len(), 1);
        let packet = &imported.packets[0];
        assert_eq!(packet.session_id, "s2");
        assert_eq!(packet.number, 1);
        assert_eq!(packet.timestamp, 1_700_000_000_123);
        assert_eq!(packet.raw_data[42], 0xAB);
        assert_eq!(packet.captured_length, 60);
        assert_eq!(packet.length, 60);
    }

    #[test]
    fn test_big_endian_file_is_accepted() {
        let mut data = export_to_pcap(&[sample_packet()]).unwrap();
        // A big-endian file is the same fields with every u32 byte-reversed:
        // six in the global header, four in the single record header.
        for offset in [0, 4, 8, 12, 16, 20] {
            data[offset..offset + 4].reverse();
        }
        for offset in [24, 28, 32, 36] {
            data[offset..offset + 4].reverse();
        }

        let imported = import_pcap(&data, "s2", "import").unwrap();
        assert_eq!(imported.packets.len(), 1);
        assert_eq!(imported.packets[0].timestamp, 1_700_000_000_123);
        assert_eq!(imported.packets[0].raw_data[42], 0xAB);
    }

    #[test]
    fn test_mixed_endian_file_is_rejected() {
        let mut exported = export_to_pcap(&[sample_packet()]).unwrap();
        // Swap only the global header, leaving the record little-endian, so
        // the record length reads as garbage. This must be rejected, not
        // imported as a silent zero-packet session.
        for offset in [0, 4, 8, 12, 16, 20] {
            exported[offset..offset + 4].reverse();
        }
        assert!(import_pcap(&exported, "s2", "import").is_err());
    }

    #[test]
    fn test_rejects_non_pcap_and_truncated_files() {
        assert!(import_pcap(b"not a pcap file at all........", "s2", "import").is_err());
        assert!(import_pcap(&[0u8; 10], "s2", "import").is_err());
        let mut exported = export_to_pcap(&[sample_packet()]).unwrap();
        exported.truncate(30); // header + half a record header
        assert!(import_pcap(&exported, "s2", "import").is_err());
    }
}
