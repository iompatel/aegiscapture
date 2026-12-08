use etherparse::{Ethernet2Header, Ipv4Header, Ipv6Header, TcpHeader, UdpHeader};
use tracing::debug;
use std::net::{Ipv4Addr, Ipv6Addr};
use crate::models::*;

pub type ParsedLayers = (
    Option<EthernetLayer>,
    Option<Ipv4Layer>,
    Option<Ipv6Layer>,
    Option<TcpLayer>,
    Option<UdpLayer>,
    Option<IcmpLayer>,
    Option<DnsLayer>,
    Option<HttpLayer>,
);

pub fn parse_packet(raw_data: &[u8]) -> ParsedLayers {
    let mut ethernet_layer: Option<EthernetLayer> = None;
    let mut ipv4_layer: Option<Ipv4Layer> = None;
    let mut ipv6_layer: Option<Ipv6Layer> = None;
    let mut tcp_layer: Option<TcpLayer> = None;
    let mut udp_layer: Option<UdpLayer> = None;
    let mut icmp_layer: Option<IcmpLayer> = None;
    let mut dns_layer: Option<DnsLayer> = None;
    let mut http_layer: Option<HttpLayer> = None;

    if raw_data.len() < 14 {
        return (ethernet_layer, ipv4_layer, ipv6_layer, tcp_layer, udp_layer, icmp_layer, dns_layer, http_layer);
    }

    if let Ok((eth, payload)) = Ethernet2Header::from_slice(raw_data) {
        let ether_type = eth.ether_type.0;
        let ether_type_name = match ether_type {
            0x0800 => "IPv4",
            0x0806 => "ARP",
            0x86DD => "IPv6",
            _ => "Unknown",
        };
        ethernet_layer = Some(EthernetLayer {
            source_mac: format_mac(&eth.source),
            destination_mac: format_mac(&eth.destination),
            ethertype: ether_type,
            ethertype_name: ether_type_name.into(),
        });

        match ether_type {
            0x0800 => {
                if let Ok((ipv4, ip_payload)) = Ipv4Header::from_slice(payload) {
                    ipv4_layer = Some(Ipv4Layer {
                        version: 4,
                        header_length: 20,
                        dscp: 0,
                        ecn: 0,
                        total_length: ipv4.total_len,
                        identification: ipv4.identification,
                        flags: 0,
                        fragment_offset: 0,
                        ttl: ipv4.time_to_live,
                        protocol: ipv4.protocol.0,
                        protocol_name: protocol_name(ipv4.protocol.0),
                        header_checksum: ipv4.header_checksum,
                        source_ip: Ipv4Addr::from(ipv4.source).to_string(),
                        destination_ip: Ipv4Addr::from(ipv4.destination).to_string(),
                    });

                    match ipv4.protocol.0 {
                        6 => {
                            if let Ok((tcp, tcp_payload)) = TcpHeader::from_slice(ip_payload) {
                                tcp_layer = Some(TcpLayer {
                                    source_port: tcp.source_port,
                                    destination_port: tcp.destination_port,
                                    sequence_number: tcp.sequence_number,
                                    acknowledgment_number: tcp.acknowledgment_number,
                                    data_offset: 5,
                                    flags: TcpFlags {
                                        fin: tcp.fin,
                                        syn: tcp.syn,
                                        rst: tcp.rst,
                                        psh: tcp.psh,
                                        ack: tcp.ack,
                                        urg: tcp.urg,
                                        ece: tcp.ece,
                                        cwr: tcp.cwr,
                                        ns: tcp.ns,
                                    },
                                    window_size: tcp.window_size,
                                    checksum: tcp.checksum,
                                    urgent_pointer: tcp.urgent_pointer,
                                });

                                if tcp.destination_port == 80 || tcp.source_port == 80 {
                                    if let Some(http) = parse_http(tcp_payload) {
                                        http_layer = Some(http);
                                    }
                                }
                            }
                        }
                        17 => {
                            if let Ok((udp, udp_payload)) = UdpHeader::from_slice(ip_payload) {
                                udp_layer = Some(UdpLayer {
                                    source_port: udp.source_port,
                                    destination_port: udp.destination_port,
                                    length: udp.length,
                                    checksum: udp.checksum,
                                });

                                if udp.destination_port == 53 || udp.source_port == 53 {
                                    if let Some(dns) = parse_dns(udp_payload) {
                                        dns_layer = Some(dns);
                                    }
                                }
                            }
                        }
                        1
                            if !ip_payload.is_empty() => {
                                let type_code = ip_payload[0];
                                let code = *ip_payload.get(1).unwrap_or(&0);
                                // Only echo request/reply carry an identifier and sequence.
                                let echo = type_code == 0 || type_code == 8;
                                let (checksum, identifier, sequence_number) =
                                    if echo && ip_payload.len() >= 8 {
                                        (
                                            u16::from_be_bytes([ip_payload[2], ip_payload[3]]),
                                            u16::from_be_bytes([ip_payload[4], ip_payload[5]]),
                                            u16::from_be_bytes([ip_payload[6], ip_payload[7]]),
                                        )
                                    } else {
                                        (0, 0, 0)
                                    };
                                icmp_layer = Some(IcmpLayer {
                                    type_code,
                                    code,
                                    type_name: match type_code {
                                        0 => "Echo Reply",
                                        3 => "Destination Unreachable",
                                        5 => "Redirect",
                                        8 => "Echo Request",
                                        11 => "Time Exceeded",
                                        12 => "Parameter Problem",
                                        _ => "ICMP",
                                    }.into(),
                                    checksum,
                                    identifier,
                                    sequence_number,
                                });
                            }
                        _ => {}
                    }
                }
            }
            0x86DD => {
                if let Ok((ipv6, _)) = Ipv6Header::from_slice(payload) {
                    let next_header = ipv6.next_header.0;
                    let next_header_name = match next_header {
                        6 => "TCP",
                        17 => "UDP",
                        58 => "ICMPv6",
                        _ => "Unknown",
                    };
                    ipv6_layer = Some(Ipv6Layer {
                        version: 6,
                        traffic_class: ipv6.traffic_class,
                        flow_label: 0,
                        payload_length: ipv6.payload_length,
                        next_header,
                        next_header_name: next_header_name.into(),
                        hop_limit: ipv6.hop_limit,
                        source_ip: Ipv6Addr::from(ipv6.source).to_string(),
                        destination_ip: Ipv6Addr::from(ipv6.destination).to_string(),
                    });
                    debug!("IPv6 packet parsed");
                }
            }
            _ => {}
        }
    }

    (ethernet_layer, ipv4_layer, ipv6_layer, tcp_layer, udp_layer, icmp_layer, dns_layer, http_layer)
}

fn format_mac(mac: &[u8; 6]) -> String {
    format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
}

fn protocol_name(proto: u8) -> String {
    match proto {
        1 => "ICMP",
        2 => "IGMP",
        6 => "TCP",
        17 => "UDP",
        41 => "IPv6",
        47 => "GRE",
        50 => "ESP",
        51 => "AH",
        58 => "ICMPv6",
        89 => "OSPF",
        132 => "SCTP",
        _ => "Unknown",
    }.into()
}

fn parse_http(data: &[u8]) -> Option<HttpLayer> {
    if data.is_empty() { return None; }
    let text = String::from_utf8_lossy(data);
    let first_line = text.lines().next().unwrap_or("");

    let request_methods = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"];
    if request_methods.iter().any(|m| first_line.starts_with(m)) {
        let parts: Vec<&str> = first_line.split_whitespace().collect();
        if parts.len() >= 3 {
            return Some(HttpLayer {
                method: parts.first().map(|s| s.to_string()),
                url: parts.get(1).map(|s| s.to_string()),
                version: parts.get(2).map(|s| s.to_string()),
                status_code: None,
                status_text: None,
                headers: std::collections::HashMap::new(),
                is_request: true,
            });
        }
    } else if first_line.starts_with("HTTP/") {
        let parts: Vec<&str> = first_line.split_whitespace().collect();
        if parts.len() >= 2 {
            return Some(HttpLayer {
                method: None,
                url: None,
                version: parts.first().map(|s| s.to_string()),
                status_code: parts.get(1).and_then(|s| s.parse().ok()),
                status_text: parts.get(2).map(|s| s.to_string()),
                headers: std::collections::HashMap::new(),
                is_request: false,
            });
        }
    }
    None
}

fn parse_dns(data: &[u8]) -> Option<DnsLayer> {
    if data.len() < 12 { return None; }
    let id = u16::from_be_bytes([data[0], data[1]]);
    let flags_byte = u16::from_be_bytes([data[2], data[3]]);

    let flags = DnsFlags {
        qr: (flags_byte & 0x8000) != 0,
        opcode: ((flags_byte >> 11) & 0x0F) as u8,
        aa: (flags_byte & 0x0400) != 0,
        tc: (flags_byte & 0x0200) != 0,
        rd: (flags_byte & 0x0100) != 0,
        ra: (flags_byte & 0x0080) != 0,
        z: ((flags_byte >> 4) & 0x70) as u8,
        rcode: (flags_byte & 0x000F) as u8,
    };

    let qdcount = u16::from_be_bytes([data[4], data[5]]) as usize;
    let _ancount = u16::from_be_bytes([data[6], data[7]]) as usize;
    let _nscount = u16::from_be_bytes([data[8], data[9]]) as usize;
    let _arcount = u16::from_be_bytes([data[10], data[11]]) as usize;

    let mut questions: Vec<DnsQuestion> = Vec::new();
    let mut offset = 12;

    for _ in 0..qdcount.min(16) {
        if let Some((name, new_offset)) = parse_dns_name(data, offset) {
            // Stop on a malformed record instead of rescanning the same bytes
            // for every declared question (quadratic work on a crafted packet).
            if new_offset <= offset || new_offset + 4 > data.len() {
                break;
            }
            let type_code = u16::from_be_bytes([data[new_offset], data[new_offset + 1]]);
            let class = u16::from_be_bytes([data[new_offset + 2], data[new_offset + 3]]);
            questions.push(DnsQuestion {
                name,
                type_code,
                type_name: dns_type_name(type_code).into(),
                class,
            });
            offset = new_offset + 4;
        }
    }

    Some(DnsLayer {
        id,
        flags,
        questions,
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
    })
}

fn parse_dns_name(data: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut jumped = false;
    let mut original_offset = offset;
    let mut jumps = 0;

    while offset < data.len() && jumps < 10 {
        let len = data[offset] as usize;
        if len == 0 {
            if !jumped { original_offset = offset + 1; }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= data.len() { break; }
            let pointer = (len & 0x3F) << 8 | data[offset + 1] as usize ;
            if !jumped { original_offset = offset + 2; }
            offset = pointer;
            jumped = true;
            jumps += 1;
            continue;
        }
        offset += 1;
        if offset + len > data.len() { break; }
        // DNS names are limited to 255 bytes; stop rather than growing one
        // unbounded from a malformed packet.
        if name.len() + len + 1 > 255 { break; }
        if !name.is_empty() { name.push('.'); }
        name.push_str(&String::from_utf8_lossy(&data[offset..offset + len]));
        offset += len;
    }
    Some((name, original_offset))
}

fn dns_type_name(type_code: u16) -> &'static str {
    match type_code {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        43 => "DS",
        46 => "RRSIG",
        48 => "DNSKEY",
        99 => "SPF",
        257 => "CAA",
        _ => "UNKNOWN",
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn dns_header(qdcount: u16) -> Vec<u8> {
        let mut data = vec![0u8; 12];
        data[4..6].copy_from_slice(&qdcount.to_be_bytes());
        data
    }

    #[test]
    fn dns_questions_are_capped() {
        let mut data = dns_header(32);
        for _ in 0..32 {
            // "a." type A, class IN
            data.extend([1, b'a', 0, 0, 1, 0, 1]);
        }
        let dns = parse_dns(&data).expect("valid header");
        assert_eq!(dns.questions.len(), 16);
        assert_eq!(dns.questions[0].name, "a");
    }

    #[test]
    fn malformed_dns_question_does_not_rescan() {
        let mut data = dns_header(u16::MAX);
        for _ in 0..20 {
            data.push(63);
            data.extend([b'a'; 63]);
        }
        let dns = parse_dns(&data).expect("valid header");
        assert!(dns.questions.is_empty());
    }
}
