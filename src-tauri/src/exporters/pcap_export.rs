use crate::models::Packet;
use tracing::info;

/// libpcap "microsecond" magic, written little-endian (0xa1b2c3d4).
const PCAP_MAGIC: u32 = 0xa1b2_c3d4;
const PCAP_VERSION_MAJOR: u16 = 2;
const PCAP_VERSION_MINOR: u16 = 4;
const LINKTYPE_ETHERNET: u32 = 1;
const SNAPLEN: u32 = 65_535;

/// Writes packets as a classic libpcap stream (Ethernet link type) that
/// Wireshark and tcpdump can open directly. Packets without raw bytes are
/// skipped because a header-only record would be misleading.
///
/// Both capture paths store full Ethernet frames: live capture excludes
/// loopback interfaces (see `list_interfaces`) and the simulator emits
/// Ethernet frames, so a single link type is correct for every record.
pub fn export_to_pcap(packets: &[Packet]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut out = Vec::with_capacity(24 + packets.len() * 64);
    out.extend_from_slice(&PCAP_MAGIC.to_le_bytes());
    out.extend_from_slice(&PCAP_VERSION_MAJOR.to_le_bytes());
    out.extend_from_slice(&PCAP_VERSION_MINOR.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes()); // thiszone
    out.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    out.extend_from_slice(&SNAPLEN.to_le_bytes());
    out.extend_from_slice(&LINKTYPE_ETHERNET.to_le_bytes());

    let mut written = 0usize;
    for packet in packets {
        if packet.raw_data.is_empty() {
            continue;
        }
        let ts_sec = packet.timestamp.div_euclid(1000);
        let ts_usec = packet.timestamp.rem_euclid(1000) * 1000;
        let captured = packet.raw_data.len() as u32;
        let original = packet.length.max(packet.raw_data.len()) as u32;
        out.extend_from_slice(&(ts_sec as u32).to_le_bytes());
        out.extend_from_slice(&(ts_usec as u32).to_le_bytes());
        out.extend_from_slice(&captured.to_le_bytes());
        out.extend_from_slice(&original.to_le_bytes());
        out.extend_from_slice(&packet.raw_data);
        written += 1;
    }

    info!("Exported {} packets to PCAP", written);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pcap_header_and_record() {
        let mut packet = Packet::new("session-1".into(), 1, vec![0xde, 0xad, 0xbe, 0xef], "en0".into());
        packet.timestamp = 1_700_000_000_123;
        packet.length = 4;

        let data = export_to_pcap(&[packet]).unwrap();
        assert_eq!(&data[0..4], &0xa1b2c3d4u32.to_le_bytes());
        assert_eq!(data.len(), 24 + 16 + 4);
        assert_eq!(&data[24..28], &1_700_000_000u32.to_le_bytes());
        assert_eq!(&data[28..32], &123_000u32.to_le_bytes());
        assert_eq!(&data[32..36], &4u32.to_le_bytes());
        assert_eq!(&data[40..44], &[0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn test_pcap_skips_empty_packets() {
        let packet = Packet::new("session-1".into(), 1, Vec::new(), "en0".into());
        let data = export_to_pcap(&[packet]).unwrap();
        assert_eq!(data.len(), 24);
    }
}
