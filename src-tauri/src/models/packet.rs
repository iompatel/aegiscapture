use serde::{Deserialize, Serialize};
use uuid::Uuid;
use chrono::Utc;
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Packet {
    pub id: String,
    pub session_id: String,
    pub number: u64,
    pub timestamp: i64,
    pub timestamp_microseconds: i64,
    pub length: usize,
    pub captured_length: usize,
    pub interface_id: String,
    pub interface_name: String,
    pub ethernet: Option<EthernetLayer>,
    pub ipv4: Option<Ipv4Layer>,
    pub ipv6: Option<Ipv6Layer>,
    pub tcp: Option<TcpLayer>,
    pub udp: Option<UdpLayer>,
    pub icmp: Option<IcmpLayer>,
    pub icmpv6: Option<Icmpv6Layer>,
    pub dns: Option<DnsLayer>,
    pub http: Option<HttpLayer>,
    pub raw_data: Vec<u8>,
    pub severity: PacketSeverity,
    pub tags: Vec<String>,
    pub is_bookmarked: bool,
    pub notes: String,
}

impl Packet {
    pub fn new(session_id: String, number: u64, raw_data: Vec<u8>, interface_name: String) -> Self {
        let timestamp = Utc::now().timestamp_millis();
        Self {
            id: Uuid::new_v4().to_string(),
            session_id,
            number,
            timestamp,
            timestamp_microseconds: timestamp * 1000,
            length: raw_data.len(),
            captured_length: raw_data.len(),
            interface_id: interface_name.clone(),
            interface_name,
            ethernet: None,
            ipv4: None,
            ipv6: None,
            tcp: None,
            udp: None,
            icmp: None,
            icmpv6: None,
            dns: None,
            http: None,
            raw_data,
            severity: PacketSeverity::Info,
            tags: Vec::new(),
            is_bookmarked: false,
            notes: String::new(),
        }
    }

    pub fn get_info(&self) -> String {
        if let Some(dns) = &self.dns {
            if !dns.questions.is_empty() {
                let q = &dns.questions[0];
                return format!(
                    "DNS {} {} {}",
                    if dns.flags.qr { "Response" } else { "Query" },
                    q.type_name,
                    q.name
                );
            }
        }
        if let Some(http) = &self.http {
            if http.is_request {
                return format!("HTTP {} {}", http.method.clone().unwrap_or_default(), http.url.clone().unwrap_or_default());
            } else {
                return format!("HTTP {} {}", http.status_code.unwrap_or(0), http.status_text.clone().unwrap_or_default());
            }
        }
        if let Some(tcp) = &self.tcp {
            let mut flags = Vec::new();
            if tcp.flags.syn { flags.push("SYN"); }
            if tcp.flags.ack { flags.push("ACK"); }
            if tcp.flags.fin { flags.push("FIN"); }
            if tcp.flags.rst { flags.push("RST"); }
            if tcp.flags.psh { flags.push("PSH"); }
            let src_ip = self.ipv4.as_ref().map(|v| v.source_ip.as_str()).unwrap_or("?");
            let dst_ip = self.ipv4.as_ref().map(|v| v.destination_ip.as_str()).unwrap_or("?");
            return format!(
                "{}:{} -> {}:{} [{}]",
                src_ip, tcp.source_port, dst_ip, tcp.destination_port, flags.join(",")
            );
        }
        if let Some(udp) = &self.udp {
            let src_ip = self.ipv4.as_ref().map(|v| v.source_ip.as_str()).unwrap_or("?");
            let dst_ip = self.ipv4.as_ref().map(|v| v.destination_ip.as_str()).unwrap_or("?");
            return format!("{}:{} -> {}:{}", src_ip, udp.source_port, dst_ip, udp.destination_port);
        }
        if let Some(icmp) = &self.icmp {
            return format!("ICMP {}", icmp.type_name);
        }
        "Unknown".to_string()
    }

    pub fn get_protocol(&self) -> String {
        if self.dns.is_some() { "DNS".into() }
        else if self.http.is_some() { "HTTP".into() }
        else if self.tcp.is_some() { "TCP".into() }
        else if self.udp.is_some() { "UDP".into() }
        else if self.icmp.is_some() { "ICMP".into() }
        else if self.ipv4.is_some() { "IPv4".into() }
        else if self.ipv6.is_some() { "IPv6".into() }
        else { "Unknown".into() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EthernetLayer {
    pub source_mac: String,
    pub destination_mac: String,
    pub ethertype: u16,
    pub ethertype_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ipv4Layer {
    pub version: u8,
    pub header_length: u8,
    pub dscp: u8,
    pub ecn: u8,
    pub total_length: u16,
    pub identification: u16,
    pub flags: u8,
    pub fragment_offset: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub protocol_name: String,
    pub header_checksum: u16,
    pub source_ip: String,
    pub destination_ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ipv6Layer {
    pub version: u8,
    pub traffic_class: u8,
    pub flow_label: u32,
    pub payload_length: u16,
    pub next_header: u8,
    pub next_header_name: String,
    pub hop_limit: u8,
    pub source_ip: String,
    pub destination_ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpLayer {
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence_number: u32,
    pub acknowledgment_number: u32,
    pub data_offset: u8,
    pub flags: TcpFlags,
    pub window_size: u16,
    pub checksum: u16,
    pub urgent_pointer: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpFlags {
    pub fin: bool,
    pub syn: bool,
    pub rst: bool,
    pub psh: bool,
    pub ack: bool,
    pub urg: bool,
    pub ece: bool,
    pub cwr: bool,
    pub ns: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UdpLayer {
    pub source_port: u16,
    pub destination_port: u16,
    pub length: u16,
    pub checksum: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IcmpLayer {
    pub type_code: u8,
    pub code: u8,
    pub type_name: String,
    pub checksum: u16,
    pub identifier: u16,
    pub sequence_number: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Icmpv6Layer {
    pub type_code: u8,
    pub code: u8,
    pub type_name: String,
    pub checksum: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[derive(Default)]
pub struct DnsLayer {
    pub id: u16,
    pub flags: DnsFlags,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsResourceRecord>,
    pub authorities: Vec<DnsResourceRecord>,
    pub additionals: Vec<DnsResourceRecord>,
}


#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DnsFlags {
    pub qr: bool,
    pub opcode: u8,
    pub aa: bool,
    pub tc: bool,
    pub rd: bool,
    pub ra: bool,
    pub z: u8,
    pub rcode: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsQuestion {
    pub name: String,
    pub type_code: u16,
    pub type_name: String,
    pub class: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsResourceRecord {
    pub name: String,
    pub type_code: u16,
    pub type_name: String,
    pub class: u16,
    pub ttl: u32,
    pub data: Vec<u8>,
    pub data_text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpLayer {
    pub method: Option<String>,
    pub url: Option<String>,
    pub version: Option<String>,
    pub status_code: Option<u16>,
    pub status_text: Option<String>,
    pub headers: HashMap<String, String>,
    pub is_request: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum PacketSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}
