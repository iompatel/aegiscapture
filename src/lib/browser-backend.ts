import type {
  NetworkInterface,
  Packet,
  CaptureSession,
  Alert,
  Bookmark,
  AnalystNote,
  AppSettings,
  Statistics,
  AlertSeverity,
  AlertRule,
} from '@/types';
import { redactSensitiveData } from '@/lib/utils';
import type { UnlistenFn } from '@tauri-apps/api/event';

/**
 * Browser-only demo backend.
 *
 * When the app is opened in a plain browser (`npm run dev`) there is no Tauri
 * host to answer `invoke`/`listen`, so we swap in this in-memory
 * implementation. It mirrors the Rust capture pipeline: a generator synthesizes
 * fully-parsed packets (the same mock traffic used by Simulated capture),
 * sessions live in memory for the page lifetime, and exports download directly
 * from the browser. Nothing here is reachable when running inside Tauri.
 */

// ---------------------------------------------------------------------------
// Tauri detection
// ---------------------------------------------------------------------------

/** True when the page is running inside the Tauri WebView, not a plain browser. */
export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

// ---------------------------------------------------------------------------
// Constants and helpers shared by the generator
// ---------------------------------------------------------------------------

const INTERNAL_IPS = ['192.168.1.10', '192.168.1.20', '192.168.1.30', '10.0.0.5'];
const PUBLIC_IPS = [
  '8.8.8.8', '1.1.1.1', '104.16.132.229', '142.250.191.206',
  '151.101.1.69', '13.32.0.1', '172.217.14.206', '23.32.0.1',
];
const DNS_NAMES = [
  'example.com', 'google.com', 'api.github.com', 'cdn.cloudflare.com',
  'apple.com', 'mozilla.org', 'wikipedia.org', 'akamai.net',
];
const HTTP_PATHS = ['/', '/index.html', '/api/v1/data', '/static/app.js', '/favicon.ico', '/images/logo.png'];
const MACS = ['aa:bb:cc:00:11:22', 'aa:bb:cc:33:44:55', 'aa:bb:cc:66:77:88', 'aa:bb:cc:99:aa:bb'];
const STANDARD_TCP_PORTS = [443, 8443, 22, 3306];
const UNUSUAL_TCP_PORTS = [4444, 6666, 31337, 65534, 9000];

const MAX_PACKETS = 10000;

const FAKE_INTERFACES: NetworkInterface[] = [
  {
    name: 'en0',
    displayName: 'Wi-Fi',
    description: 'Wi-Fi network interface',
    addresses: [{ ip: '192.168.1.10', netmask: '255.255.255.0', family: 'IPv4', broadcast: '192.168.1.255' }],
    flags: { up: true, broadcast: true, loopback: false, pointToPoint: false, multicast: true, running: true },
    mtu: 1500,
    speed: 1300,
    isUp: true,
    isLoopback: false,
    isRunning: true,
    macAddress: 'aa:bb:cc:00:11:22',
  },
  {
    name: 'en1',
    displayName: 'Ethernet',
    description: 'Wired ethernet interface',
    addresses: [{ ip: '10.0.0.5', netmask: '255.255.255.0', family: 'IPv4', broadcast: '10.0.0.255' }],
    flags: { up: true, broadcast: true, loopback: false, pointToPoint: false, multicast: true, running: true },
    mtu: 1500,
    speed: 1000,
    isUp: true,
    isLoopback: false,
    isRunning: true,
    macAddress: 'aa:bb:cc:33:44:55',
  },
  {
    name: 'lo0',
    displayName: 'Loopback',
    description: 'Loopback interface',
    addresses: [{ ip: '127.0.0.1', netmask: '255.0.0.0', family: 'IPv4', broadcast: '127.0.0.1' }],
    flags: { up: true, broadcast: false, loopback: true, pointToPoint: false, multicast: false, running: true },
    mtu: 16384,
    speed: 0,
    isUp: true,
    isLoopback: true,
    isRunning: true,
    macAddress: '00:00:00:00:00:00',
  },
];

function pick<T>(arr: readonly T[]): T {
  return arr[Math.floor(Math.random() * arr.length)];
}

function rand(min: number, max: number): number {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

/** Mirrors the frontend's protocol detection for stats/export. */
function protocolName(p: Packet): string {
  if (p.dns) return 'DNS';
  if (p.http) return 'HTTP';
  if (p.tcp) return 'TCP';
  if (p.udp) return 'UDP';
  if (p.icmp) return 'ICMP';
  return 'IPv4';
}

function dnsTypeName(typeCode: number): string {
  switch (typeCode) {
    case 1: return 'A';
    case 5: return 'CNAME';
    case 15: return 'MX';
    case 28: return 'AAAA';
    default: return 'UNKNOWN';
  }
}

function u16(value: number): number[] {
  return [(value >> 8) & 0xff, value & 0xff];
}

function u32(value: number): number[] {
  return [(value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff];
}

function ipv4Bytes(ip: string): number[] {
  const out = [0, 0, 0, 0];
  ip.split('.').slice(0, 4).forEach((part, i) => { out[i] = Number(part) & 0xff || 0; });
  return out;
}

function macBytes(mac: string): number[] {
  const out = [0, 0, 0, 0, 0, 0];
  mac.split(':').slice(0, 6).forEach((part, i) => { out[i] = parseInt(part, 16) || 0; });
  return out;
}

/** Internet checksum (RFC 1071), matching the Rust mock generator. */
function internetChecksum(data: number[]): number {
  let sum = 0;
  for (let i = 0; i < data.length; i += 2) {
    sum += ((data[i] << 8) | (data[i + 1] ?? 0)) >>> 0;
  }
  while (sum >>> 16) sum = (sum & 0xffff) + (sum >>> 16);
  return (~sum) & 0xffff;
}

function dnsPayload(dns: NonNullable<Packet['dns']>): number[] {
  const out: number[] = [...u16(dns.id)];
  let flags = 0;
  if (dns.flags.qr) flags |= 0x8000;
  flags |= (dns.flags.opcode & 0xf) << 11;
  if (dns.flags.aa) flags |= 0x0400;
  if (dns.flags.tc) flags |= 0x0200;
  if (dns.flags.rd) flags |= 0x0100;
  if (dns.flags.ra) flags |= 0x0080;
  flags |= dns.flags.rcode & 0xf;
  out.push(...u16(flags), ...u16(dns.questions.length), 0, 0, 0, 0, 0, 0);

  for (const question of dns.questions) {
    for (const label of question.name.split('.').filter(Boolean)) {
      const bytes = Array.from(label).map((c) => c.charCodeAt(0)).slice(0, 63);
      out.push(bytes.length, ...bytes);
    }
    out.push(0, ...u16(question.type), ...u16(question.class));
  }
  return out;
}

/**
 * Serializes the decoded layers into a real Ethernet frame, mirroring
 * `finalize_frame` in src-tauri/src/capture/mock.rs. Without this the browser
 * demo exported placeholder bytes that Wireshark could not decode.
 */
function finalizeFrame(packet: Packet): void {
  const eth = packet.ethernet;
  const ipv4 = packet.ipv4;
  if (!eth || !ipv4) return;

  const src = ipv4Bytes(ipv4.sourceIp);
  const dst = ipv4Bytes(ipv4.destinationIp);
  let protocol = 0;
  let segment: number[] = [];
  let transportChecksum = 0;

  if (packet.tcp) {
    const tcp = packet.tcp;
    let payload: number[];
    if (packet.http) {
      const method = packet.http.method ?? 'GET';
      const url = packet.http.url ?? '/';
      const version = packet.http.version ?? 'HTTP/1.1';
      const host = packet.http.headers.Host ?? '';
      payload = Array.from(`${method} ${url} ${version}\r\nHost: ${host}\r\nUser-Agent: AegisCapture-Demo\r\n\r\n`)
        .map((c) => c.charCodeAt(0));
    } else {
      payload = new Array(Math.min(1200, Math.max(0, packet.length - 54))).fill(0);
    }
    const f = tcp.flags;
    const flags = (f.fin ? 1 : 0) | (f.syn ? 2 : 0) | (f.rst ? 4 : 0) | (f.psh ? 8 : 0)
      | (f.ack ? 16 : 0) | (f.urg ? 32 : 0) | (f.ece ? 64 : 0) | (f.cwr ? 128 : 0);
    segment = [
      ...u16(tcp.sourcePort), ...u16(tcp.destinationPort),
      ...u32(tcp.sequenceNumber), ...u32(tcp.acknowledgmentNumber),
      5 << 4, flags, ...u16(tcp.windowSize), 0, 0, ...u16(tcp.urgentPointer),
      ...payload,
    ];
    transportChecksum = internetChecksum([...src, ...dst, 0, 6, ...u16(segment.length), ...segment]);
    segment[16] = (transportChecksum >> 8) & 0xff;
    segment[17] = transportChecksum & 0xff;
    protocol = 6;
  } else if (packet.udp) {
    const udp = packet.udp;
    const payload = packet.dns
      ? dnsPayload(packet.dns)
      : new Array(Math.min(1200, Math.max(0, packet.length - 42))).fill(0);
    segment = [
      ...u16(udp.sourcePort), ...u16(udp.destinationPort),
      ...u16(8 + payload.length), 0, 0, ...payload,
    ];
    transportChecksum = internetChecksum([...src, ...dst, 0, 17, ...u16(segment.length), ...segment]) || 0xffff;
    segment[6] = (transportChecksum >> 8) & 0xff;
    segment[7] = transportChecksum & 0xff;
    protocol = 17;
  } else if (packet.icmp) {
    const icmp = packet.icmp;
    segment = [
      icmp.typeCode, icmp.code, 0, 0,
      ...u16(icmp.identifier), ...u16(icmp.sequenceNumber),
      ...new Array(32).fill(0),
    ];
    transportChecksum = internetChecksum(segment);
    segment[2] = (transportChecksum >> 8) & 0xff;
    segment[3] = transportChecksum & 0xff;
    protocol = 1;
  } else {
    return;
  }

  const ip = [
    0x45, 0, ...u16(20 + segment.length), ...u16(ipv4.identification),
    0x40, 0x00, ipv4.ttl, protocol, 0, 0, ...src, ...dst,
  ];
  const ipChecksum = internetChecksum(ip);
  ip[10] = (ipChecksum >> 8) & 0xff;
  ip[11] = ipChecksum & 0xff;

  packet.rawData = [
    ...macBytes(eth.destinationMac), ...macBytes(eth.sourceMac), 0x08, 0x00,
    ...ip, ...segment,
  ];
  packet.length = packet.rawData.length;
  packet.capturedLength = packet.length;
  ipv4.totalLength = 20 + segment.length;
  ipv4.protocol = protocol;
  ipv4.protocolName = protocol === 6 ? 'TCP' : protocol === 17 ? 'UDP' : 'ICMP';
  ipv4.headerChecksum = ipChecksum;
  if (packet.tcp) packet.tcp.checksum = transportChecksum;
  if (packet.udp) {
    packet.udp.length = segment.length;
    packet.udp.checksum = transportChecksum;
  }
  if (packet.icmp) packet.icmp.checksum = transportChecksum;
}

// ---------------------------------------------------------------------------
// Synthetic packet generator (mirrors src-tauri/src/capture/mock.rs)
// ---------------------------------------------------------------------------

function buildTcp(p: Packet, unusualPort: boolean): void {
  const dstPort = pick(unusualPort ? UNUSUAL_TCP_PORTS : STANDARD_TCP_PORTS);
  const isSyn = Math.random() < 0.3;
  p.tcp = {
    sourcePort: rand(49152, 65534),
    destinationPort: dstPort,
    sequenceNumber: Math.floor(Math.random() * 2 ** 32),
    acknowledgmentNumber: isSyn ? 0 : Math.floor(Math.random() * 2 ** 32),
    dataOffset: 5,
    flags: {
      fin: false, syn: isSyn, rst: !isSyn && Math.random() < 0.05, psh: !isSyn,
      ack: !isSyn, urg: false, ece: false, cwr: false, ns: false,
    },
    windowSize: rand(64240, 65534),
    checksum: 0,
    urgentPointer: 0,
  };
  p.ipv4!.protocol = 6;
  p.ipv4!.protocolName = 'TCP';
  p.length = rand(54, 1460);
}

function buildHttp(p: Packet): void {
  const host = pick(DNS_NAMES);
  const path = pick(HTTP_PATHS);
  p.tcp = {
    sourcePort: rand(49152, 65534),
    destinationPort: 80,
    sequenceNumber: Math.floor(Math.random() * 2 ** 32),
    acknowledgmentNumber: Math.floor(Math.random() * 2 ** 32),
    dataOffset: 5,
    flags: { fin: false, syn: false, rst: false, psh: true, ack: true, urg: false, ece: false, cwr: false, ns: false },
    windowSize: 65535,
    checksum: 0,
    urgentPointer: 0,
  };
  p.http = {
    method: 'GET',
    url: `http://${host}${path}`,
    version: 'HTTP/1.1',
    headers: { Host: host, 'User-Agent': 'Mozilla/5.0 (Macintosh)' },
    isRequest: true,
  };
  p.ipv4!.protocol = 6;
  p.ipv4!.protocolName = 'TCP';
  p.length = 34 + host.length + path.length;
}

function buildDns(p: Packet): void {
  const name = pick(DNS_NAMES);
  const isResponse = Math.random() < 0.35;
  p.udp = {
    sourcePort: isResponse ? 53 : rand(1024, 65534),
    destinationPort: isResponse ? rand(1024, 65534) : 53,
    length: 0,
    checksum: 0,
  };
  const typeCode = pick([1, 28, 15, 5]);
  p.dns = {
    id: rand(0, 65534),
    flags: { qr: isResponse, opcode: 0, aa: false, tc: false, rd: !isResponse, ra: isResponse, z: 0, rcode: 0 },
    questions: isResponse
      ? []
      : [{ name, type: typeCode, typeName: dnsTypeName(typeCode), class: 1 }],
    answers: [],
    authorities: [],
    additionals: [],
  };
  p.ipv4!.protocol = 17;
  p.ipv4!.protocolName = 'UDP';
  p.length = rand(42, 180);
}

function buildUdp(p: Packet): void {
  p.udp = {
    sourcePort: rand(1024, 65534),
    destinationPort: pick([123, 1900, 5353, 5000]),
    length: 0,
    checksum: 0,
  };
  p.ipv4!.protocol = 17;
  p.ipv4!.protocolName = 'UDP';
  p.length = rand(42, 600);
}

function buildIcmp(p: Packet): void {
  p.icmp = {
    typeCode: 8,
    typeName: 'Echo Request',
    code: 0,
    checksum: 0,
    identifier: rand(0, 65534),
    sequenceNumber: rand(0, 65534),
  };
  p.ipv4!.protocol = 1;
  p.ipv4!.protocolName = 'ICMP';
  p.length = rand(28, 84);
}

export function nextPacket(sessionId: string, number: number, interfaceName: string): Packet {
  const now = Date.now();
  const packet: Packet = {
    id: `pkt-${sessionId}-${number}`,
    sessionId,
    number,
    timestamp: now,
    timestampMicroseconds: now * 1000 + number,
    length: 0,
    capturedLength: 0,
    interfaceId: 'mock',
    interfaceName,
    ethernet: {
      sourceMac: pick(MACS),
      destinationMac: pick(MACS),
      ethertype: 0x0800,
      ethertypeName: 'IPv4',
    },
    ipv4: {
      version: 4,
      headerLength: 20,
      dscp: 0,
      ecn: 0,
      totalLength: 0,
      identification: rand(0, 65534),
      flags: 0,
      fragmentOffset: 0,
      ttl: rand(32, 127),
      protocol: 6,
      protocolName: 'TCP',
      headerChecksum: 0,
      sourceIp: pick(INTERNAL_IPS),
      destinationIp: pick(PUBLIC_IPS),
    },
    rawData: [],
    severity: 'info',
    tags: [],
    isBookmarked: false,
    notes: '',
  };

  const roll = Math.floor(Math.random() * 100);
  if (roll <= 44) buildTcp(packet, false);
  else if (roll <= 54) buildHttp(packet);
  else if (roll <= 74) buildDns(packet);
  else if (roll <= 84) buildUdp(packet);
  else if (roll <= 94) buildIcmp(packet);
  else buildTcp(packet, true);

  finalizeFrame(packet);
  packet.capturedLength = packet.length;
  return packet;
}

// ---------------------------------------------------------------------------
// Alert generation (mirrors a subset of the Rust rule engine)
// ---------------------------------------------------------------------------

function buildAlert(
  sessionId: string,
  packet: Packet,
  ruleId: string,
  ruleName: string,
  severity: AlertSeverity,
  title: string,
  description: string,
  suggestedAction: string,
): Alert {
  return {
    id: `alert-${sessionId}-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
    sessionId,
    packetId: packet.id,
    ruleId,
    ruleName,
    severity,
    title,
    description,
    explanation: description,
    sourceIp: packet.ipv4?.sourceIp,
    destinationIp: packet.ipv4?.destinationIp,
    sourcePort: packet.tcp?.sourcePort ?? packet.udp?.sourcePort,
    destinationPort: packet.tcp?.destinationPort ?? packet.udp?.destinationPort,
    protocol: protocolName(packet),
    timestamp: Date.now(),
    suggestedAction,
    isRead: false,
    isDismissed: false,
    metadata: {},
  };
}

function alertForPacket(sessionId: string, packet: Packet): Alert | null {
  const plaintext = alertRules.find((r) => r.id === 'plaintext-protocol');
  if (plaintext?.enabled && packet.http && packet.tcp?.destinationPort === 80) {
    return buildAlert(
      sessionId, packet, 'plaintext_protocol', 'Plaintext Protocol',
      'medium', 'Plaintext HTTP traffic detected',
      `Unencrypted HTTP request to ${packet.http.url}. Payload is transmitted in clear text.`,
      'Consider enforcing HTTPS for this destination.',
    );
  }
  const unusual = alertRules.find((r) => r.id === 'unusual-port');
  const dstPort = packet.tcp?.destinationPort ?? packet.udp?.destinationPort;
  if (unusual?.enabled && (packet.tcp || packet.udp) && dstPort !== undefined && dstPort > (unusual.threshold ?? 32768)) {
    return buildAlert(
      sessionId, packet, 'unusual_port', 'Unusual Port Activity',
      'medium', `Unusual destination port ${dstPort}`,
      `Traffic to non-standard port ${dstPort} detected, which may indicate C2 or backdoor activity.`,
      'Review the destination and block if unexpected.',
    );
  }
  const failed = alertRules.find((r) => r.id === 'failed-connections');
  if (failed?.enabled && packet.tcp?.flags.rst) {
    return buildAlert(
      sessionId, packet, 'failed_connections', 'Failed Connection',
      'low', 'TCP reset (RST) observed',
      'A connection was reset, which may indicate a failed connection attempt or rejected handshake.',
      'Investigate if repeated resets target the same host.',
    );
  }
  return null;
}

/** Minimal libpcap writer mirroring the Rust exporter, for browser demos. */
function buildPcap(sessionPackets: Packet[]): Uint8Array<ArrayBuffer> {
  const withData = sessionPackets.filter((p) => p.rawData.length > 0);
  const size = 24 + withData.reduce((sum, p) => sum + 16 + p.rawData.length, 0);
  const out = new Uint8Array(size);
  const view = new DataView(out.buffer);
  let offset = 0;
  view.setUint32(offset, 0xa1b2c3d4, true); offset += 4;
  view.setUint16(offset, 2, true); offset += 2;
  view.setUint16(offset, 4, true); offset += 2;
  view.setInt32(offset, 0, true); offset += 4;
  view.setUint32(offset, 0, true); offset += 4;
  view.setUint32(offset, 65535, true); offset += 4;
  view.setUint32(offset, 1, true); offset += 4;

  for (const packet of withData) {
    view.setUint32(offset, Math.floor(packet.timestamp / 1000), true); offset += 4;
    view.setUint32(offset, (packet.timestamp % 1000) * 1000, true); offset += 4;
    view.setUint32(offset, packet.rawData.length, true); offset += 4;
    view.setUint32(offset, Math.max(packet.length, packet.rawData.length), true); offset += 4;
    out.set(packet.rawData, offset);
    offset += packet.rawData.length;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Statistics
// ---------------------------------------------------------------------------

function computeStatistics(packets: Packet[], alerts: Alert[], session: CaptureSession): Statistics {
  const totalBytes = packets.reduce((sum, p) => sum + p.length, 0);
  const byProtocol = new Map<string, { count: number; bytes: number }>();
  const byTalker = new Map<string, { sent: number; recv: number; bytesSent: number; bytesRecv: number }>();
  const connections = new Set<string>();
  let dnsQueries = 0;

  for (const p of packets) {
    const proto = protocolName(p);
    const entry = byProtocol.get(proto) ?? { count: 0, bytes: 0 };
    entry.count += 1;
    entry.bytes += p.length;
    byProtocol.set(proto, entry);

    if (p.dns) dnsQueries += 1;

    const src = p.ipv4?.sourceIp;
    const dst = p.ipv4?.destinationIp;
    if (src && dst) connections.add(`${src}->${dst}`);
    if (src) {
      const t = byTalker.get(src) ?? { sent: 0, recv: 0, bytesSent: 0, bytesRecv: 0 };
      t.sent += 1;
      t.bytesSent += p.length;
      byTalker.set(src, t);
    }
    if (dst) {
      const t = byTalker.get(dst) ?? { sent: 0, recv: 0, bytesSent: 0, bytesRecv: 0 };
      t.recv += 1;
      t.bytesRecv += p.length;
      byTalker.set(dst, t);
    }
  }

  const protocolDistribution = [...byProtocol.entries()].map(([protocol, { count, bytes }]) => ({
    protocol,
    count,
    bytes,
    percentage: packets.length ? (count / packets.length) * 100 : 0,
  }));

  const topTalkers = [...byTalker.entries()]
    .map(([ip, t]) => ({
      ip,
      packetsSent: t.sent,
      packetsReceived: t.recv,
      bytesSent: t.bytesSent,
      bytesReceived: t.bytesRecv,
      connections: 0,
    }))
    .sort((a, b) => b.bytesSent + b.bytesReceived - (a.bytesSent + a.bytesReceived))
    .slice(0, 10);

  const alertStats = { total: alerts.length, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const a of alerts) {
    if (a.severity in alertStats) alertStats[a.severity as keyof typeof alertStats] += 1;
  }

  return {
    totalPackets: packets.length,
    totalBytes,
    packetsPerSecond: session.duration ? totalBytes / session.duration : 0,
    bytesPerSecond: session.duration ? totalBytes / session.duration : 0,
    protocolDistribution,
    topTalkers,
    activeConnections: connections.size,
    dnsQueries,
    alerts: alertStats,
    captureDuration: session.duration,
    droppedPackets: 0,
  };
}

// ---------------------------------------------------------------------------
// Event bus
// ---------------------------------------------------------------------------

class DemoEventBus {
  private listeners = new Map<string, Set<(payload: unknown) => void>>();

  on(name: string, callback: (payload: unknown) => void): UnlistenFn {
    let set = this.listeners.get(name);
    if (!set) {
      set = new Set();
      this.listeners.set(name, set);
    }
    set.add(callback);
    return () => {
      const current = this.listeners.get(name);
      current?.delete(callback);
      if (current && current.size === 0) this.listeners.delete(name);
    };
  }

  emit(name: string, payload: unknown): void {
    const set = this.listeners.get(name);
    if (!set) return;
    for (const cb of [...set]) cb(payload);
  }
}

const bus = new DemoEventBus();

function emptyStatistics(): Statistics {
  return {
    totalPackets: 0,
    totalBytes: 0,
    packetsPerSecond: 0,
    bytesPerSecond: 0,
    protocolDistribution: [],
    topTalkers: [],
    activeConnections: 0,
    dnsQueries: 0,
    alerts: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    captureDuration: 0,
    droppedPackets: 0,
  };
}

function currentStatistics(): Statistics {
  return currentSession ? computeStatistics(packets, alerts, currentSession) : emptyStatistics();
}

// ---------------------------------------------------------------------------
// Engine state
// ---------------------------------------------------------------------------

const settings: AppSettings = {
  theme: 'dark',
  reducedMotion: false,
  dataRetentionDays: 30,
  alertThresholds: {
    dnsQueriesPerSecond: 50,
    failedConnectionsPerMinute: 20,
    outboundDataMBPerMinute: 100,
    connectionsToSameDestination: 100,
    unusualPortThreshold: 32768,
  },
  exportDirectory: '~/Documents/AegisCapture',
  redactByDefault: true,
  autoStartCapture: false,
  showPacketNumbers: true,
  showTimestampFormat: 'absolute',
  maxPacketsInMemory: MAX_PACKETS,
  captureBufferSize: 262144,
};

// Same bounds as AppSettings::sanitized in the Rust backend.
function sanitizeSettings(next: AppSettings): AppSettings {
  const clamp = (value: number, min: number, max: number) =>
    Math.min(max, Math.max(min, Number.isFinite(value) ? value : min));
  return {
    ...next,
    dataRetentionDays: clamp(next.dataRetentionDays, 1, 3650),
    maxPacketsInMemory: clamp(next.maxPacketsInMemory, 100, 1_000_000),
    captureBufferSize: clamp(next.captureBufferSize, 65_536, 16 * 1024 * 1024),
  };
}

// Mirrors the Rust rule defaults; only the rules the demo can trigger are
// listed, but the full set is returned so the UI looks identical.
const alertRules: AlertRule[] = [
  { id: 'plaintext-protocol', name: 'Plaintext Protocol Detection', description: 'Detects use of unencrypted protocols like HTTP, FTP, and Telnet', enabled: true, severity: 'medium', cooldownSeconds: 60, triggerCount: 0 },
  { id: 'unusual-port', name: 'Unusual Destination Port', description: 'Flags connections to non-standard or suspicious ports', enabled: true, severity: 'low', cooldownSeconds: 30, triggerCount: 0, threshold: 32768 },
  { id: 'failed-connections', name: 'Repeated Failed Connections', description: 'Detects multiple failed connection attempts', enabled: true, severity: 'medium', cooldownSeconds: 60, triggerCount: 0, threshold: 20 },
  { id: 'high-dns-freq', name: 'High DNS Request Frequency', description: 'Flags unusually high DNS query rates', enabled: true, severity: 'low', cooldownSeconds: 30, triggerCount: 0, threshold: 50 },
  { id: 'large-outbound', name: 'Large Outbound Data Transfer', description: 'Detects abnormally large outbound data transfers', enabled: true, severity: 'high', cooldownSeconds: 60, triggerCount: 0, threshold: 100 },
  { id: 'excessive-connections', name: 'Excessive Connections to One Destination', description: 'Flags too many connections to a single destination IP', enabled: true, severity: 'medium', cooldownSeconds: 60, triggerCount: 0, threshold: 100 },
  { id: 'protocol-mismatch', name: 'Suspicious Protocol/Port Mismatch', description: 'Detects when a protocol runs on an unexpected port', enabled: true, severity: 'high', cooldownSeconds: 30, triggerCount: 0 },
];

let sessions: CaptureSession[] = [];
let packets: Packet[] = [];
let alerts: Alert[] = [];
let packetsBySession = new Map<string, Packet[]>();
let alertsBySession = new Map<string, Alert[]>();
let bookmarksBySession = new Map<string, Bookmark[]>();
let notesBySession = new Map<string, AnalystNote[]>();

let currentSession: CaptureSession | null = null;
let timer: ReturnType<typeof setInterval> | null = null;
let packetNumber = 0;
let paused = false;
let lastStatusEmit = 0;
const lastAlertAt = new Map<string, number>();
const ALERT_COOLDOWN_MS = 4000;

function resetLiveState(session: CaptureSession): void {
  packets = [];
  alerts = [];
  currentSession = session;
  packetNumber = 0;
  paused = false;
  lastStatusEmit = 0;
  lastAlertAt.clear();
}

function startEngine(session: CaptureSession, packetsPerSecond: number): CaptureSession {
  resetLiveState(session);
  if (timer) clearInterval(timer);
  const intervalMs = Math.max(1, Math.round(1000 / packetsPerSecond));
  timer = setInterval(() => {
    if (paused || !currentSession) return;
    const packet = nextPacket(currentSession.id, ++packetNumber, currentSession.interfaceName);
    const cap = settings.maxPacketsInMemory;
    packets.push(packet);
    if (packets.length > cap) packets.splice(0, packets.length - cap);
    currentSession.packetCount = packetNumber;
    currentSession.byteCount = packets.reduce((sum, p) => sum + p.length, 0);
    currentSession.duration = Math.max(0, (Date.now() - currentSession.startTime) / 1000);
    bus.emit('packet-captured', packet);

    // Occasionally raise an alert (rate-limited per rule).
    if (packetNumber % 20 === 0) {
      const alert = alertForPacket(currentSession.id, packet);
      if (alert) {
        const last = lastAlertAt.get(alert.ruleId) ?? 0;
        if (Date.now() - last >= ALERT_COOLDOWN_MS) {
          lastAlertAt.set(alert.ruleId, Date.now());
          alerts.push(alert);
          bus.emit('alert-triggered', alert);
        }
      }
    }

    if (Date.now() - lastStatusEmit >= 1000) {
      lastStatusEmit = Date.now();
      bus.emit('capture-status', computeStatistics(packets, alerts, currentSession));
    }
  }, intervalMs);
  bus.emit('capture-status', computeStatistics(packets, alerts, session));
  return session;
}

function stopEngine(): CaptureSession | null {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
  const session = currentSession;
  if (session) {
    session.endTime = Date.now();
    session.duration = Math.max(0, (session.endTime - session.startTime) / 1000);
    session.status = 'stopped';
    session.updatedAt = Date.now();
    sessions = [...sessions, session];
    // Keep the session's traffic so it can be reopened later, mirroring the
    // SQLite-backed Tauri backend.
    packetsBySession.set(session.id, packets);
    alertsBySession.set(session.id, alerts);
  }
  currentSession = null;
  if (session) bus.emit('capture-stopped', session);
  return session;
}

function packetsForSession(sessionId: string): Packet[] {
  if (currentSession?.id === sessionId) return packets;
  return packetsBySession.get(sessionId) ?? [];
}

function alertsForSession(sessionId: string): Alert[] {
  if (currentSession?.id === sessionId) return alerts;
  return alertsBySession.get(sessionId) ?? [];
}

function newSession(
  name: string,
  description: string,
  interfaceName: string,
  interfaceAddresses: NetworkInterface['addresses'],
  filter: string,
): CaptureSession {
  const now = Date.now();
  return {
    id: `session-${now}-${Math.floor(Math.random() * 10000)}`,
    name,
    description,
    interfaceId: 'mock',
    interfaceName,
    interfaceAddresses,
    filter,
    startTime: now,
    packetCount: 0,
    byteCount: 0,
    duration: 0,
    status: 'active',
    tags: [],
    createdAt: now,
    updatedAt: now,
  };
}

// ---------------------------------------------------------------------------
// tauriApi-compatible surface
// ---------------------------------------------------------------------------

export const browserApi = {
  async listInterfaces(): Promise<NetworkInterface[]> {
    return FAKE_INTERFACES;
  },

  async startCapture(interfaceName: string, filter: string): Promise<CaptureSession> {
    // A plain browser cannot open a live pcap source, so this synthesizes demo
    // traffic labelled with the selected interface (same path as mock mode).
    const iface = FAKE_INTERFACES.find((i) => i.name === interfaceName) ?? FAKE_INTERFACES[0];
    const session = newSession(
      `Capture on ${iface.displayName}`,
      'Synthetic traffic (browser demo — no live capture in a web page).',
      iface.displayName,
      iface.addresses,
      filter,
    );
    return startEngine(session, 60);
  },

  async startMockCapture(packetsPerSecond: number): Promise<CaptureSession> {
    const pps = Math.min(1000, Math.max(5, Math.round(packetsPerSecond)));
    const session = newSession(
      'Simulated Traffic',
      'Synthetic traffic for demonstration (browser demo).',
      'Simulated Traffic',
      [],
      '',
    );
    return startEngine(session, pps);
  },

  async stopMockCapture(): Promise<void> {
    stopEngine();
  },

  async getCaptureMode(): Promise<'mock' | 'live'> {
    return currentSession ? 'mock' : 'live';
  },

  async pauseCapture(): Promise<void> {
    paused = true;
    if (currentSession) currentSession.status = 'paused';
  },

  async resumeCapture(): Promise<void> {
    paused = false;
    if (currentSession) currentSession.status = 'active';
  },

  async stopCapture(): Promise<void> {
    stopEngine();
  },

  async getCaptureStatus(): Promise<Statistics> {
    return currentStatistics();
  },

  async getPackets(sessionId: string, offset: number, limit: number): Promise<Packet[]> {
    return packetsForSession(sessionId).slice(offset, offset + limit);
  },

  async getPacket(packetId: string): Promise<Packet> {
    const packet = packets.find((p) => p.id === packetId)
      ?? [...packetsBySession.values()].flat().find((p) => p.id === packetId);
    if (!packet) throw new Error(`Packet ${packetId} not found`);
    return packet;
  },

  async getSessions(): Promise<CaptureSession[]> {
    return sessions;
  },

  async getSession(sessionId: string): Promise<CaptureSession> {
    const session = sessions.find((s) => s.id === sessionId)
      ?? (currentSession?.id === sessionId ? currentSession : null);
    if (!session) throw new Error(`Session ${sessionId} not found`);
    return session;
  },

  async deleteSession(sessionId: string): Promise<void> {
    sessions = sessions.filter((s) => s.id !== sessionId);
    packetsBySession.delete(sessionId);
    alertsBySession.delete(sessionId);
    bookmarksBySession.delete(sessionId);
    notesBySession.delete(sessionId);
    if (currentSession?.id === sessionId) currentSession = null;
  },

  async getAlerts(sessionId: string): Promise<Alert[]> {
    return alertsForSession(sessionId);
  },

  async dismissAlert(alertId: string): Promise<void> {
    // A dismissed alert disappears from every session, not just the live one.
    const without = (list: Alert[]) => list.filter((a) => a.id !== alertId);
    alerts = without(alerts);
    for (const [sessionId, list] of alertsBySession) {
      alertsBySession.set(sessionId, without(list));
    }
  },

  async markAlertRead(alertId: string): Promise<void> {
    const mark = (list: Alert[]) => {
      for (const alert of list) {
        if (alert.id === alertId) alert.isRead = true;
      }
    };
    mark(alerts);
    for (const list of alertsBySession.values()) mark(list);
  },

  async getAlertRules(): Promise<AlertRule[]> {
    return alertRules.map((rule) => ({ ...rule }));
  },

  async updateAlertRule(ruleId: string, enabled?: boolean, threshold?: number): Promise<AlertRule[]> {
    const rule = alertRules.find((r) => r.id === ruleId);
    if (!rule) throw new Error(`Unknown alert rule: ${ruleId}`);
    if (enabled !== undefined) rule.enabled = enabled;
    if (threshold !== undefined && rule.threshold !== undefined) {
      const max = rule.id === 'unusual-port' ? 65535 : 0xffffffff;
      rule.threshold = Math.min(max, Math.max(1, Math.round(threshold)));
    }
    return alertRules.map((r) => ({ ...r }));
  },

  async addBookmark(sessionId: string, packetId: string, title: string, description: string): Promise<Bookmark> {
    const bookmark: Bookmark = {
      id: `bookmark-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
      sessionId,
      packetId,
      title,
      description,
      color: '#60a5fa',
      createdAt: Date.now(),
    };
    bookmarksBySession.set(sessionId, [...(bookmarksBySession.get(sessionId) ?? []), bookmark]);
    return bookmark;
  },

  async removeBookmark(bookmarkId: string): Promise<void> {
    for (const [sid, list] of bookmarksBySession) {
      bookmarksBySession.set(sid, list.filter((b) => b.id !== bookmarkId));
    }
  },

  async getBookmarks(sessionId: string): Promise<Bookmark[]> {
    return bookmarksBySession.get(sessionId) ?? [];
  },

  async addNote(sessionId: string, packetId: string | null, content: string, tags: string[]): Promise<AnalystNote> {
    const note: AnalystNote = {
      id: `note-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
      sessionId,
      packetId: packetId ?? undefined,
      content,
      tags,
      createdAt: Date.now(),
      updatedAt: Date.now(),
    };
    notesBySession.set(sessionId, [...(notesBySession.get(sessionId) ?? []), note]);
    return note;
  },

  async updateNote(noteId: string, content: string, tags: string[]): Promise<void> {
    for (const [sid, list] of notesBySession) {
      notesBySession.set(
        sid,
        list.map((n) => (n.id === noteId ? { ...n, content, tags, updatedAt: Date.now() } : n)),
      );
    }
  },

  async removeNote(noteId: string): Promise<void> {
    for (const [sid, list] of notesBySession) {
      notesBySession.set(sid, list.filter((n) => n.id !== noteId));
    }
  },

  async getNotes(sessionId: string): Promise<AnalystNote[]> {
    return notesBySession.get(sessionId) ?? [];
  },

  async getSettings(): Promise<AppSettings> {
    return { ...settings };
  },

  async updateSettings(next: AppSettings): Promise<void> {
    Object.assign(settings, sanitizeSettings(next));
  },

  async exportData(
    sessionId: string,
    format: 'csv' | 'json' | 'pcap',
    includeRawData: boolean,
    redactSensitive: boolean,
    outputPath: string,
    packetIds?: string[],
  ): Promise<string> {
    const session = sessions.find((s) => s.id === sessionId)
      ?? (currentSession?.id === sessionId ? currentSession : null);
    if (!session) throw new Error('Session not found');
    let sessionPackets = packetsForSession(sessionId);
    if (packetIds?.length) {
      sessionPackets = sessionPackets.filter((p) => packetIds.includes(p.id));
    }
    const sessionAlerts = alertsForSession(sessionId);

    const sanitize = (value: string): string => (redactSensitive ? redactSensitiveData(value) : value);
    const content =
      format === 'pcap'
        ? ''
        : format === 'json'
        ? JSON.stringify(
            {
              session: { ...session, name: sanitize(session.name) },
              packets: sessionPackets.map((p) => ({
                number: p.number,
                timestamp: p.timestamp,
                source: p.ipv4?.sourceIp,
                destination: p.ipv4?.destinationIp,
                protocol: protocolName(p),
                length: p.length,
                info: sanitize([
                  p.dns?.questions[0]?.name,
                  p.http?.url,
                  p.tcp ? `${p.tcp.sourcePort}->${p.tcp.destinationPort}` : p.udp ? `${p.udp.sourcePort}->${p.udp.destinationPort}` : null,
                ].filter(Boolean).join(' ')),
                severity: p.severity,
                ...(includeRawData ? { rawData: p.rawData } : {}),
              })),
              alerts: sessionAlerts.map((a) => ({ ...a, description: sanitize(a.description) })),
            },
            null,
            2,
          )
        : [
            'number,timestamp,source,destination,protocol,length,severity',
            ...sessionPackets.map((p) =>
              [p.number, p.timestamp, p.ipv4?.sourceIp ?? '', p.ipv4?.destinationIp ?? '', protocolName(p), p.length, p.severity].join(','),
            ),
          ].join('\n');

    // No filesystem in the browser — trigger a download instead.
    const mime = format === 'json' ? 'application/json' : format === 'pcap' ? 'application/vnd.tcpdump.pcap' : 'text/csv';
    const blob = format === 'pcap'
      ? new Blob([buildPcap(sessionPackets)], { type: mime })
      : new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = outputPath;
    link.click();
    URL.revokeObjectURL(url);
    return outputPath;
  },

  async exportAlerts(
    sessionId: string,
    format: 'csv' | 'json',
    outputPath: string,
  ): Promise<string> {
    const alerts = alertsForSession(sessionId);
    const csvEscape = (value: string): string =>
      /["\n\r,]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
    const content = format === 'json'
      ? JSON.stringify(alerts, null, 2)
      : [
          'timestamp,severity,rule,title,description,source_ip,destination_ip,protocol',
          ...alerts.map((a) =>
            [
              new Date(a.timestamp).toISOString(),
              a.severity,
              a.ruleName,
              a.title,
              a.description,
              a.sourceIp ?? '',
              a.destinationIp ?? '',
              a.protocol ?? '',
            ].map(csvEscape).join(','),
          ),
        ].join('\n');

    // No filesystem in the browser — trigger a download instead.
    const mime = format === 'json' ? 'application/json' : 'text/csv';
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = outputPath;
    link.click();
    URL.revokeObjectURL(url);
    return outputPath;
  },

  async importPcap(_filePath: string): Promise<CaptureSession> {
    // Reading arbitrary files from disk is a desktop-app capability.
    throw new Error('PCAP import is available in the desktop app only.');
  },

  async generateReport(sessionId: string): Promise<string> {
    const session = sessions.find((s) => s.id === sessionId)
      ?? (currentSession?.id === sessionId ? currentSession : null);
    if (!session) throw new Error('Session not found');
    const sessionPackets = packetsForSession(sessionId);
    const sessionAlerts = alertsForSession(sessionId);
    const stats = computeStatistics(sessionPackets, sessionAlerts, session);

    const lines = [
      `# AegisCapture Incident Report`,
      ``,
      `**Session:** ${session.name}`,
      `**Interface:** ${session.interfaceName}`,
      `**Started:** ${new Date(session.startTime).toISOString()}`,
      `**Duration:** ${session.duration.toFixed(1)}s`,
      `**Filter:** ${session.filter || 'none'}`,
      ``,
      `## Summary`,
      `- Packets captured: ${sessionPackets.length}`,
      `- Total bytes: ${stats.totalBytes}`,
      `- Active connections: ${stats.activeConnections}`,
      `- DNS queries: ${stats.dnsQueries}`,
      `- Alerts raised: ${stats.alerts.total}`,
      ``,
      `## Protocol Distribution`,
      ...stats.protocolDistribution.map((p) => `- ${p.protocol}: ${p.count} packets (${p.percentage.toFixed(1)}%)`),
      ``,
      `## Top Talkers`,
      ...stats.topTalkers.map((t) => `- ${t.ip}: ${t.packetsSent + t.packetsReceived} packets`),
      ``,
      `## Alerts`,
      ...(sessionAlerts.length
        ? sessionAlerts.map((a) => `- [${a.severity.toUpperCase()}] ${a.title} — ${a.description}`)
        : ['- None']),
    ];
    return lines.join('\n');
  },

  async clearSessionData(sessionId: string): Promise<void> {
    packets = packets.filter((p) => p.sessionId !== sessionId);
    alerts = alerts.filter((a) => a.sessionId !== sessionId);
    packetsBySession.delete(sessionId);
    alertsBySession.delete(sessionId);
    bookmarksBySession.delete(sessionId);
    notesBySession.delete(sessionId);
  },

  async applyFilter(): Promise<void> {
    // The frontend validates BPF filters locally; nothing to do in the demo.
  },

  async getSystemStats(): Promise<Statistics> {
    return currentStatistics();
  },
};

// ---------------------------------------------------------------------------
// tauriEvents-compatible surface
// ---------------------------------------------------------------------------

export const browserEvents = {
  async onPacket(callback: (packet: Packet) => void): Promise<UnlistenFn> {
    return bus.on('packet-captured', (p) => callback(p as Packet));
  },
  async onAlert(callback: (alert: Alert) => void): Promise<UnlistenFn> {
    return bus.on('alert-triggered', (a) => callback(a as Alert));
  },
  async onCaptureStatus(callback: (stats: Statistics) => void): Promise<UnlistenFn> {
    return bus.on('capture-status', (s) => callback(s as Statistics));
  },
  async onCaptureStarted(callback: (session: CaptureSession) => void): Promise<UnlistenFn> {
    return bus.on('capture-started', (s) => callback(s as CaptureSession));
  },
  async onCaptureStopped(callback: (session: CaptureSession) => void): Promise<UnlistenFn> {
    return bus.on('capture-stopped', (s) => callback(s as CaptureSession));
  },
  async onCaptureError(callback: (error: string) => void): Promise<UnlistenFn> {
    return bus.on('capture-error', (e) => callback(e as string));
  },
};
