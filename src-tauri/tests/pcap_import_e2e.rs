//! End-to-end check of the untrusted-input path: a real classic PCAP is read
//! from disk, decoded through the production parser, and persisted to SQLite
//! by `CaptureService`, then read back from a fresh service instance.

use aegiscapture_lib::services::CaptureService;

const LINKTYPE_ETHERNET: u32 = 1;

fn temp_db(tag: &str) -> (std::path::PathBuf, String) {
    let dir = std::env::temp_dir().join(format!(
        "aegiscapture-e2e-{}-{}",
        tag,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("aegiscapture.db");
    (dir, db.to_string_lossy().into_owned())
}

fn ethernet_ipv4(protocol: u8, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut ip = vec![0x45, 0x00];
    ip.extend(((20 + payload.len()) as u16).to_be_bytes());
    ip.extend(0u16.to_be_bytes()); // identification
    ip.extend(0u16.to_be_bytes()); // flags + fragment offset
    ip.push(64); // TTL
    ip.push(protocol);
    ip.extend(0u16.to_be_bytes()); // header checksum (not validated)
    ip.extend(src);
    ip.extend(dst);
    ip.extend_from_slice(payload);

    let mut frame = Vec::new();
    frame.extend([0x02, 0, 0, 0, 0, 0x01]); // destination MAC
    frame.extend([0x02, 0, 0, 0, 0, 0x02]); // source MAC
    frame.extend(0x0800u16.to_be_bytes());
    frame.extend(ip);
    frame
}

fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut udp = Vec::new();
    udp.extend(sport.to_be_bytes());
    udp.extend(dport.to_be_bytes());
    udp.extend(((8 + payload.len()) as u16).to_be_bytes());
    udp.extend(0u16.to_be_bytes());
    udp.extend_from_slice(payload);
    udp
}

fn dns_query(name: &str) -> Vec<u8> {
    let mut dns = Vec::new();
    dns.extend(0x1234u16.to_be_bytes()); // transaction id
    dns.extend(0x0100u16.to_be_bytes()); // standard query, recursion desired
    dns.extend(1u16.to_be_bytes()); // questions
    dns.extend([0, 0, 0, 0, 0, 0]); // answers, authorities, additionals
    for label in name.split('.') {
        dns.push(label.len() as u8);
        dns.extend(label.as_bytes());
    }
    dns.push(0);
    dns.extend(1u16.to_be_bytes()); // type A
    dns.extend(1u16.to_be_bytes()); // class IN
    dns
}

fn tcp_syn() -> Vec<u8> {
    let mut tcp = Vec::new();
    tcp.extend(50000u16.to_be_bytes());
    tcp.extend(443u16.to_be_bytes());
    tcp.extend(1u32.to_be_bytes()); // sequence
    tcp.extend(0u32.to_be_bytes()); // acknowledgment
    tcp.push(0x50); // data offset 5
    tcp.push(0x02); // SYN
    tcp.extend(65535u16.to_be_bytes());
    tcp.extend(0u16.to_be_bytes()); // checksum
    tcp.extend(0u16.to_be_bytes()); // urgent pointer
    tcp
}

fn icmp_echo() -> Vec<u8> {
    let mut icmp = vec![8, 0, 0, 0]; // echo request, checksum 0
    icmp.extend(1u16.to_be_bytes()); // identifier
    icmp.extend(1u16.to_be_bytes()); // sequence
    icmp.extend(b"ping");
    icmp
}

fn pcap_file(link_type: u32, records: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
    let mut file = Vec::new();
    file.extend(0xa1b2_c3d4u32.to_le_bytes()); // microsecond magic, little-endian
    file.extend(2u16.to_le_bytes());
    file.extend(4u16.to_le_bytes());
    file.extend(0i32.to_le_bytes()); // thiszone
    file.extend(0u32.to_le_bytes()); // sigfigs
    file.extend(262_144u32.to_le_bytes()); // snaplen
    file.extend(link_type.to_le_bytes());
    for (ts_sec, ts_frac, bytes) in records {
        file.extend(ts_sec.to_le_bytes());
        file.extend(ts_frac.to_le_bytes());
        file.extend((bytes.len() as u32).to_le_bytes());
        file.extend((bytes.len() as u32).to_le_bytes());
        file.extend(bytes);
    }
    file
}

fn real_capture() -> Vec<u8> {
    let dns_frame = ethernet_ipv4(
        17,
        [192, 0, 2, 10],
        [198, 51, 100, 53],
        &udp(40000, 53, &dns_query("example.com")),
    );
    let tcp_frame = ethernet_ipv4(
        6,
        [192, 0, 2, 10],
        [198, 51, 100, 20],
        &tcp_syn(),
    );
    let icmp_frame = ethernet_ipv4(
        1,
        [192, 0, 2, 10],
        [198, 51, 100, 20],
        &icmp_echo(),
    );

    pcap_file(
        LINKTYPE_ETHERNET,
        &[
            (1_700_000_000, 0, dns_frame),
            (1_700_000_001, 500_000, tcp_frame),
            (1_700_000_002, 0, icmp_frame),
        ],
    )
}

#[test]
fn imports_real_traffic_and_persists_decoded_packets() {
    let (dir, db) = temp_db("real");
    let path = dir.join("capture.pcap");
    std::fs::write(&path, real_capture()).unwrap();

    let service = CaptureService::new(&db).unwrap();
    let session = service
        .import_pcap(path.to_str().unwrap())
        .expect("real capture must import");

    assert_eq!(session.packet_count, 3);
    assert_eq!(session.status, aegiscapture_lib::models::SessionStatus::Completed);
    assert_eq!(session.duration, 2, "timestamps 1700000000..1700000002");
    assert!(session.byte_count > 0);

    let packets = service.get_packets(&session.id, 0, 10);
    assert_eq!(packets.len(), 3);

    let dns = &packets[0];
    assert_eq!(dns.ipv4.as_ref().unwrap().source_ip, "192.0.2.10");
    assert_eq!(dns.udp.as_ref().unwrap().destination_port, 53);
    let question = &dns.dns.as_ref().expect("DNS query must decode").questions[0];
    assert_eq!(question.name, "example.com");
    assert_eq!(question.type_name, "A");

    let tcp = packets[1].tcp.as_ref().expect("TCP SYN must decode");
    assert_eq!(tcp.destination_port, 443);
    assert!(tcp.flags.syn);

    let icmp = packets[2].icmp.as_ref().expect("ICMP echo must decode");
    assert_eq!(icmp.type_code, 8);

    // A fresh process must find the same session and packets on disk.
    drop(service);
    let reopened = CaptureService::new(&db).unwrap();
    let sessions = reopened.get_sessions();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].id, session.id);
    assert_eq!(reopened.get_packet(&packets[1].id).unwrap().id, packets[1].id);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rejects_malformed_files_without_creating_a_session() {
    let (dir, db) = temp_db("malformed");
    let service = CaptureService::new(&db).unwrap();
    let path = dir.join("bad.pcap");

    let mut pcapng = vec![0x0a, 0x0d, 0x0d, 0x0a];
    pcapng.extend([0u8; 40]);

    let mut truncated_payload = pcap_file(LINKTYPE_ETHERNET, &[]);
    truncated_payload.extend(1_700_000_000u32.to_le_bytes());
    truncated_payload.extend(0u32.to_le_bytes());
    truncated_payload.extend(200u32.to_le_bytes()); // claims 200 bytes
    truncated_payload.extend(200u32.to_le_bytes());
    truncated_payload.extend([0u8; 16]); // only 16 present

    let mut absurd_length = pcap_file(LINKTYPE_ETHERNET, &[]);
    absurd_length.extend(1_700_000_000u32.to_le_bytes());
    absurd_length.extend(0u32.to_le_bytes());
    absurd_length.extend(u32::MAX.to_le_bytes());
    absurd_length.extend(u32::MAX.to_le_bytes());

    let bad_record = pcap_file(
        LINKTYPE_ETHERNET,
        &[(1_700_000_000, 0, vec![0u8; 60])],
    );

    for (name, bytes) in [
        ("pcapng", pcapng),
        ("truncated-payload", truncated_payload),
        ("absurd-length", absurd_length),
        ("header-only", bad_record[..24].to_vec()),
        ("garbage", vec![0x41; 64]),
    ] {
        std::fs::write(&path, bytes).unwrap();
        assert!(
            service.import_pcap(path.to_str().unwrap()).is_err(),
            "{name} must be rejected"
        );
    }

    assert!(
        service.get_sessions().is_empty(),
        "a rejected import must not leave a session behind"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
