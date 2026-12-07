//! Simulated traffic generator for demoing the app without capture
//! privileges. This is NOT a capture source — it synthesizes fully-parsed
//! `Packet` structures that are fed through the same pipeline the live
//! capture uses (alert engine, persistence, IPC events), so every feature
//! behaves identically. Traffic is clearly labelled as simulated.

use std::collections::HashMap;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use crate::models::*;

const INTERNAL_IPS: [&str; 4] = ["192.168.1.10", "192.168.1.20", "192.168.1.30", "10.0.0.5"];
const PUBLIC_IPS: [&str; 8] = [
    "8.8.8.8", "1.1.1.1", "104.16.132.229", "142.250.191.206",
    "151.101.1.69", "13.32.0.1", "172.217.14.206", "23.32.0.1",
];
const DNS_NAMES: [&str; 8] = [
    "example.com", "google.com", "api.github.com", "cdn.cloudflare.com",
    "apple.com", "mozilla.org", "wikipedia.org", "akamai.net",
];
const HTTP_PATHS: [&str; 6] = ["/", "/index.html", "/api/v1/data", "/static/app.js", "/favicon.ico", "/images/logo.png"];
const MACS: [&str; 4] = ["aa:bb:cc:00:11:22", "aa:bb:cc:33:44:55", "aa:bb:cc:66:77:88", "aa:bb:cc:99:aa:bb"];

/// A stable per-protocol byte weight so generated traffic has a realistic mix
/// and exercises the alert rules (plaintext HTTP, unusual ports).
pub struct MockGenerator {
    rng: StdRng,
    packet_number: u64,
}

impl MockGenerator {
    pub fn new() -> Self {
        Self {
            rng: StdRng::from_entropy(),
            packet_number: 0,
        }
    }

    /// Builds the next synthetic packet. `session_id` ties it to the active
    /// capture session exactly like a live packet.
    pub fn next_packet(&mut self, session_id: &str) -> Packet {
        self.packet_number += 1;
        let number = self.packet_number;

        let mut packet = Packet::new(
            session_id.to_string(),
            number,
            Vec::new(),
            "Simulated Traffic".into(),
        );

        // Interface id sentinel lets the frontend label the session as
        // simulated so it is never mistaken for a real capture.
        packet.interface_id = "mock".into();

        let src = INTERNAL_IPS[self.rng.gen_range(0..INTERNAL_IPS.len())];
        let dst = PUBLIC_IPS[self.rng.gen_range(0..PUBLIC_IPS.len())];
        let src_mac = MACS[self.rng.gen_range(0..MACS.len())];
        let dst_mac = MACS[self.rng.gen_range(0..MACS.len())];

        packet.ethernet = Some(EthernetLayer {
            source_mac: src_mac.into(),
            destination_mac: dst_mac.into(),
            ethertype: 0x0800,
            ethertype_name: "IPv4".into(),
        });

        packet.ipv4 = Some(Ipv4Layer {
            version: 4,
            header_length: 20,
            dscp: 0,
            ecn: 0,
            total_length: 0,
            identification: self.rng.gen_range(0..65535),
            flags: 0,
            fragment_offset: 0,
            ttl: self.rng.gen_range(32..128),
            protocol: 6,
            protocol_name: "TCP".into(),
            header_checksum: 0,
            source_ip: src.into(),
            destination_ip: dst.into(),
        });

        // Weighted protocol mix.
        let roll = self.rng.gen_range(0..100);
        match roll {
            0..=44 => self.build_tcp(&mut packet, false),
            45..=54 => self.build_http(&mut packet),
            55..=74 => self.build_dns(&mut packet),
            75..=84 => self.build_udp(&mut packet),
            85..=94 => self.build_icmp(&mut packet),
            _ => self.build_tcp(&mut packet, true),
        }

        self.finalize_frame(&mut packet);
        packet.captured_length = packet.length;
        packet
    }

    /// Serializes the decoded layers into a real Ethernet frame so the packet
    /// survives a SQLite round-trip (reopened sessions re-parse it) and can be
    /// exported as a valid PCAP. Without this the demo wrote placeholder bytes
    /// that Wireshark could not decode.
    fn finalize_frame(&self, packet: &mut Packet) {
        let (Some(eth), Some(ipv4)) = (packet.ethernet.as_ref(), packet.ipv4.as_ref()) else {
            return;
        };
        let src = ipv4_bytes(&ipv4.source_ip);
        let dst = ipv4_bytes(&ipv4.destination_ip);

        let (protocol, segment, transport_checksum) = if let Some(tcp) = packet.tcp.as_ref() {
            let payload = if let Some(http) = packet.http.as_ref() {
                http_request_bytes(http)
            } else {
                vec![0u8; packet.length.saturating_sub(54).min(1200)]
            };
            let (segment, checksum) = tcp_segment(tcp, src, dst, &payload);
            (6u8, segment, checksum)
        } else if let Some(udp) = packet.udp.as_ref() {
            let payload = if let Some(dns) = packet.dns.as_ref() {
                dns_payload(dns)
            } else {
                vec![0u8; packet.length.saturating_sub(42).min(1200)]
            };
            let (segment, checksum) = udp_segment(udp, src, dst, &payload);
            (17u8, segment, checksum)
        } else if let Some(icmp) = packet.icmp.as_ref() {
            let (segment, checksum) = icmp_segment(icmp);
            (1u8, segment, checksum)
        } else {
            return;
        };

        let mut ip = Vec::with_capacity(20 + segment.len());
        ip.push(0x45);
        ip.push(0);
        ip.extend_from_slice(&((20 + segment.len()) as u16).to_be_bytes());
        ip.extend_from_slice(&ipv4.identification.to_be_bytes());
        ip.extend_from_slice(&0x4000u16.to_be_bytes()); // Don't fragment
        ip.push(ipv4.ttl);
        ip.push(protocol);
        ip.extend_from_slice(&[0, 0]); // checksum placeholder
        ip.extend_from_slice(&src);
        ip.extend_from_slice(&dst);
        let ip_checksum = internet_checksum(&ip);
        ip[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

        let mut frame = Vec::with_capacity(14 + ip.len() + segment.len());
        frame.extend_from_slice(&mac_bytes(&eth.destination_mac));
        frame.extend_from_slice(&mac_bytes(&eth.source_mac));
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&segment);

        if let Some(ipv4) = packet.ipv4.as_mut() {
            ipv4.total_length = (20 + segment.len()) as u16;
            ipv4.protocol = protocol;
            ipv4.protocol_name = match protocol {
                6 => "TCP",
                17 => "UDP",
                1 => "ICMP",
                _ => "Unknown",
            }
            .into();
            ipv4.header_checksum = ip_checksum;
        }
        match protocol {
            6 => {
                if let Some(tcp) = packet.tcp.as_mut() {
                    tcp.checksum = transport_checksum;
                }
            }
            17 => {
                if let Some(udp) = packet.udp.as_mut() {
                    udp.length = segment.len() as u16;
                    udp.checksum = transport_checksum;
                }
            }
            1 => {
                if let Some(icmp) = packet.icmp.as_mut() {
                    icmp.checksum = transport_checksum;
                }
            }
            _ => {}
        }

        packet.raw_data = frame;
        packet.length = packet.raw_data.len();
    }

    fn build_tcp(&mut self, packet: &mut Packet, unusual_port: bool) {
        let dst_port: u16 = if unusual_port {
            // Occasionally use a non-standard port to exercise the alert rules.
            [4444, 6666, 31337, 65534, 9000].choose(&mut self.rng).copied().unwrap_or(4444)
        } else {
            [443, 8443, 22, 3306].choose(&mut self.rng).copied().unwrap_or(443)
        };
        let is_syn = self.rng.gen_bool(0.3);
        packet.tcp = Some(TcpLayer {
            source_port: self.rng.gen_range(49152..65535),
            destination_port: dst_port,
            sequence_number: self.rng.gen(),
            acknowledgment_number: if is_syn { 0 } else { self.rng.gen() },
            data_offset: 5,
            flags: TcpFlags {
                fin: false,
                syn: is_syn,
                rst: !is_syn && self.rng.gen_bool(0.05),
                psh: !is_syn,
                ack: !is_syn,
                urg: false,
                ece: false,
                cwr: false,
                ns: false,
            },
            window_size: self.rng.gen_range(64240..65535),
            checksum: 0,
            urgent_pointer: 0,
        });
        packet.ipv4.as_mut().unwrap().protocol = 6;
        packet.ipv4.as_mut().unwrap().protocol_name = "TCP".into();
        // Desired frame size; finalize_frame derives the payload length.
        packet.length = self.rng.gen_range(54..=1460);
    }

    fn build_http(&mut self, packet: &mut Packet) {
        let host = DNS_NAMES[self.rng.gen_range(0..DNS_NAMES.len())];
        let path = HTTP_PATHS[self.rng.gen_range(0..HTTP_PATHS.len())];
        packet.tcp = Some(TcpLayer {
            source_port: self.rng.gen_range(49152..65535),
            destination_port: 80,
            sequence_number: self.rng.gen(),
            acknowledgment_number: self.rng.gen(),
            data_offset: 5,
            flags: TcpFlags {
                fin: false, syn: false, rst: false, psh: true, ack: true,
                urg: false, ece: false, cwr: false, ns: false,
            },
            window_size: 65535,
            checksum: 0,
            urgent_pointer: 0,
        });
        let mut headers = HashMap::new();
        headers.insert("Host".into(), host.into());
        headers.insert("User-Agent".into(), "Mozilla/5.0 (Macintosh)".into());
        packet.http = Some(HttpLayer {
            method: Some("GET".into()),
            url: Some(format!("http://{}{}", host, path)),
            version: Some("HTTP/1.1".into()),
            status_code: None,
            status_text: None,
            headers,
            is_request: true,
        });
        packet.ipv4.as_mut().unwrap().protocol = 6;
        packet.ipv4.as_mut().unwrap().protocol_name = "TCP".into();
    }

    fn build_dns(&mut self, packet: &mut Packet) {
        let name = DNS_NAMES[self.rng.gen_range(0..DNS_NAMES.len())];
        let is_response = self.rng.gen_bool(0.35);
        packet.udp = Some(UdpLayer {
            source_port: if is_response { 53 } else { self.rng.gen_range(1024..65535) },
            destination_port: if is_response { self.rng.gen_range(1024..65535) } else { 53 },
            length: 0,
            checksum: 0,
        });
        let type_code: u16 = [1, 28, 15, 5].choose(&mut self.rng).copied().unwrap_or(1);
        packet.dns = Some(DnsLayer {
            id: self.rng.gen_range(0..65535),
            flags: DnsFlags {
                qr: is_response,
                opcode: 0,
                aa: false,
                tc: false,
                rd: !is_response,
                ra: is_response,
                z: 0,
                rcode: 0,
            },
            questions: if is_response {
                Vec::new()
            } else {
                vec![DnsQuestion {
                    name: name.into(),
                    type_code,
                    type_name: dns_type_name(type_code).into(),
                    class: 1,
                }]
            },
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        });
        packet.ipv4.as_mut().unwrap().protocol = 17;
        packet.ipv4.as_mut().unwrap().protocol_name = "UDP".into();
        packet.length = self.rng.gen_range(42..=180);
    }

    fn build_udp(&mut self, packet: &mut Packet) {
        packet.udp = Some(UdpLayer {
            source_port: self.rng.gen_range(1024..65535),
            destination_port: [123, 1900, 5353, 5000].choose(&mut self.rng).copied().unwrap_or(123),
            length: 0,
            checksum: 0,
        });
        packet.ipv4.as_mut().unwrap().protocol = 17;
        packet.ipv4.as_mut().unwrap().protocol_name = "UDP".into();
        packet.length = self.rng.gen_range(42..=600);
    }

    fn build_icmp(&mut self, packet: &mut Packet) {
        packet.icmp = Some(IcmpLayer {
            type_code: 8,
            code: 0,
            type_name: "Echo Request".into(),
            checksum: 0,
            identifier: self.rng.gen_range(0..65535),
            sequence_number: self.rng.gen_range(0..65535),
        });
        packet.ipv4.as_mut().unwrap().protocol = 1;
        packet.ipv4.as_mut().unwrap().protocol_name = "ICMP".into();
        packet.length = self.rng.gen_range(28..=84);
    }
}

/// Parses a dotted IPv4 string into wire bytes, falling back to 0.0.0.0.
fn ipv4_bytes(ip: &str) -> [u8; 4] {
    let mut out = [0u8; 4];
    for (i, part) in ip.split('.').take(4).enumerate() {
        out[i] = part.parse().unwrap_or(0);
    }
    out
}

fn mac_bytes(mac: &str) -> [u8; 6] {
    let mut out = [0u8; 6];
    for (i, part) in mac.split(':').take(6).enumerate() {
        out[i] = u8::from_str_radix(part, 16).unwrap_or(0);
    }
    out
}

/// Internet checksum (RFC 1071) used by IPv4, TCP, UDP and ICMP.
fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from_be_bytes([chunk[0], 0])
        };
        sum += word as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn pseudo_header(src: [u8; 4], dst: [u8; 4], protocol: u8, length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&src);
    out.extend_from_slice(&dst);
    out.push(0);
    out.push(protocol);
    out.extend_from_slice(&(length as u16).to_be_bytes());
    out
}

fn tcp_segment(tcp: &TcpLayer, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> (Vec<u8>, u16) {
    let mut segment = Vec::with_capacity(20 + payload.len());
    segment.extend_from_slice(&tcp.source_port.to_be_bytes());
    segment.extend_from_slice(&tcp.destination_port.to_be_bytes());
    segment.extend_from_slice(&tcp.sequence_number.to_be_bytes());
    segment.extend_from_slice(&tcp.acknowledgment_number.to_be_bytes());
    segment.push(5 << 4); // data offset, no options
    let mut flags = 0u8;
    if tcp.flags.fin { flags |= 0x01; }
    if tcp.flags.syn { flags |= 0x02; }
    if tcp.flags.rst { flags |= 0x04; }
    if tcp.flags.psh { flags |= 0x08; }
    if tcp.flags.ack { flags |= 0x10; }
    if tcp.flags.urg { flags |= 0x20; }
    if tcp.flags.ece { flags |= 0x40; }
    if tcp.flags.cwr { flags |= 0x80; }
    segment.push(flags);
    segment.extend_from_slice(&tcp.window_size.to_be_bytes());
    segment.extend_from_slice(&[0, 0]); // checksum placeholder
    segment.extend_from_slice(&tcp.urgent_pointer.to_be_bytes());
    segment.extend_from_slice(payload);

    let mut checksum_data = pseudo_header(src, dst, 6, segment.len());
    checksum_data.extend_from_slice(&segment);
    let checksum = internet_checksum(&checksum_data);
    segment[16..18].copy_from_slice(&checksum.to_be_bytes());
    (segment, checksum)
}

fn udp_segment(udp: &UdpLayer, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> (Vec<u8>, u16) {
    let length = 8 + payload.len();
    let mut segment = Vec::with_capacity(length);
    segment.extend_from_slice(&udp.source_port.to_be_bytes());
    segment.extend_from_slice(&udp.destination_port.to_be_bytes());
    segment.extend_from_slice(&(length as u16).to_be_bytes());
    segment.extend_from_slice(&[0, 0]); // checksum placeholder
    segment.extend_from_slice(payload);

    let mut checksum_data = pseudo_header(src, dst, 17, segment.len());
    checksum_data.extend_from_slice(&segment);
    let mut checksum = internet_checksum(&checksum_data);
    // A zero UDP checksum means "not computed" in IPv4; use all ones instead.
    if checksum == 0 {
        checksum = 0xffff;
    }
    segment[6..8].copy_from_slice(&checksum.to_be_bytes());
    (segment, checksum)
}

fn icmp_segment(icmp: &IcmpLayer) -> (Vec<u8>, u16) {
    let mut segment = Vec::with_capacity(8 + 32);
    segment.push(icmp.type_code);
    segment.push(icmp.code);
    segment.extend_from_slice(&[0, 0]); // checksum placeholder
    segment.extend_from_slice(&icmp.identifier.to_be_bytes());
    segment.extend_from_slice(&icmp.sequence_number.to_be_bytes());
    segment.extend_from_slice(&[0u8; 32]);
    let checksum = internet_checksum(&segment);
    segment[2..4].copy_from_slice(&checksum.to_be_bytes());
    (segment, checksum)
}

fn http_request_bytes(http: &HttpLayer) -> Vec<u8> {
    let method = http.method.as_deref().unwrap_or("GET");
    let url = http.url.as_deref().unwrap_or("/");
    let version = http.version.as_deref().unwrap_or("HTTP/1.1");
    let host = http.headers.get("Host").map(String::as_str).unwrap_or("");
    format!("{} {} {}\r\nHost: {}\r\nUser-Agent: AegisCapture-Demo\r\n\r\n", method, url, version, host)
        .into_bytes()
}

fn dns_payload(dns: &DnsLayer) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&dns.id.to_be_bytes());
    let mut flags = 0u16;
    if dns.flags.qr { flags |= 0x8000; }
    flags |= ((dns.flags.opcode as u16) & 0xf) << 11;
    if dns.flags.aa { flags |= 0x0400; }
    if dns.flags.tc { flags |= 0x0200; }
    if dns.flags.rd { flags |= 0x0100; }
    if dns.flags.ra { flags |= 0x0080; }
    flags |= (dns.flags.rcode as u16) & 0xf;
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&(dns.questions.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // answers
    out.extend_from_slice(&0u16.to_be_bytes()); // authorities
    out.extend_from_slice(&0u16.to_be_bytes()); // additionals

    for question in &dns.questions {
        for label in question.name.split('.').filter(|label| !label.is_empty()) {
            let bytes = label.as_bytes();
            let len = bytes.len().min(63);
            out.push(len as u8);
            out.extend_from_slice(&bytes[..len]);
        }
        out.push(0);
        out.extend_from_slice(&question.type_code.to_be_bytes());
        out.extend_from_slice(&question.class.to_be_bytes());
    }
    out
}

impl Default for MockGenerator {
    fn default() -> Self {
        Self::new()
    }
}

fn dns_type_name(type_code: u16) -> &'static str {
    match type_code {
        1 => "A",
        5 => "CNAME",
        15 => "MX",
        28 => "AAAA",
        _ => "UNKNOWN",
    }
}

/// Tiny extension so slices support a single random pick without pulling in
/// `rand::seq` everywhere.
trait PickExt<T> {
    fn choose(&self, rng: &mut StdRng) -> Option<&T>;
}

impl<T> PickExt<T> for [T] {
    fn choose(&self, rng: &mut StdRng) -> Option<&T> {
        if self.is_empty() {
            None
        } else {
            Some(&self[rng.gen_range(0..self.len())])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_are_consistent_and_numbered() {
        let mut gen = MockGenerator::new();
        let a = gen.next_packet("s1");
        let b = gen.next_packet("s1");
        assert_eq!(a.number, 1);
        assert_eq!(b.number, 2);
        assert_eq!(a.session_id, "s1");
        assert_eq!(a.interface_id, "mock");
        assert!(a.ipv4.is_some());
        assert_eq!(a.captured_length, a.length);
        assert!(!a.raw_data.is_empty());
    }

    #[test]
    fn generator_produces_a_protocol_mix() {
        let mut gen = MockGenerator::new();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..500 {
            let p = gen.next_packet("s1");
            seen.insert(p.get_protocol());
        }
        // A 500-packet sample must exercise multiple protocols.
        assert!(seen.len() >= 4, "expected a broad mix, got {:?}", seen);
    }

    #[test]
    fn packets_carry_talker_ips() {
        let mut gen = MockGenerator::new();
        for _ in 0..200 {
            let p = gen.next_packet("s1");
            let ip = p.ipv4.as_ref().unwrap();
            assert!(!ip.source_ip.is_empty());
            assert!(!ip.destination_ip.is_empty());
        }
    }

    #[test]
    fn raw_frames_parse_back_into_layers() {
        let mut gen = MockGenerator::new();
        for _ in 0..200 {
            let packet = gen.next_packet("s1");
            assert_eq!(packet.length, packet.raw_data.len());
            let (eth, ipv4, _ipv6, tcp, udp, icmp, dns, http) =
                crate::parsers::parse_packet(&packet.raw_data);
            assert!(eth.is_some(), "raw frame is missing Ethernet");
            assert!(ipv4.is_some(), "raw frame is missing IPv4");
            assert!(
                tcp.is_some() || udp.is_some() || icmp.is_some(),
                "raw frame is missing a transport layer"
            );
            if packet.http.is_some() {
                assert!(http.is_some(), "HTTP payload did not round-trip");
            }
            if packet.dns.is_some() {
                assert!(dns.is_some(), "DNS payload did not round-trip");
            }
        }
    }
}
