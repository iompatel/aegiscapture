export interface NetworkInterface {
  name: string;
  displayName: string;
  description: string;
  addresses: InterfaceAddress[];
  flags?: InterfaceFlags;
  mtu: number;
  speed: number;
  isUp: boolean;
  isLoopback: boolean;
  isRunning: boolean;
  macAddress?: string;
}

export interface InterfaceAddress {
  ip: string;
  netmask: string;
  family: 'IPv4' | 'IPv6';
  broadcast?: string;
}

export interface InterfaceFlags {
  up: boolean;
  broadcast: boolean;
  loopback: boolean;
  pointToPoint: boolean;
  multicast: boolean;
  running: boolean;
}

export interface Packet {
  id: string;
  sessionId: string;
  number: number;
  timestamp: number;
  timestampMicroseconds: number;
  length: number;
  capturedLength: number;
  interfaceId: string;
  interfaceName: string;
  ethernet?: EthernetLayer;
  ipv4?: IPv4Layer;
  ipv6?: IPv6Layer;
  tcp?: TCPLayer;
  udp?: UDPLayer;
  icmp?: ICMPLayer;
  icmpv6?: ICMPv6Layer;
  dns?: DNSLayer;
  http?: HTTPLayer;
  rawData: number[];
  severity: PacketSeverity;
  tags: string[];
  isBookmarked: boolean;
  notes: string;
}

export interface EthernetLayer {
  sourceMac: string;
  destinationMac: string;
  ethertype: number;
  ethertypeName: string;
}

export interface IPv4Layer {
  version: number;
  headerLength: number;
  dscp: number;
  ecn: number;
  totalLength: number;
  identification: number;
  flags: number;
  fragmentOffset: number;
  ttl: number;
  protocol: number;
  protocolName: string;
  headerChecksum: number;
  sourceIp: string;
  destinationIp: string;
  options?: IPv4Option[];
}

export interface IPv4Option {
  type: number;
  length: number;
  data: Uint8Array;
}

export interface IPv6Layer {
  version: number;
  trafficClass: number;
  flowLabel: number;
  payloadLength: number;
  nextHeader: number;
  nextHeaderName: string;
  hopLimit: number;
  sourceIp: string;
  destinationIp: string;
  extensions: IPv6Extension[];
}

export interface IPv6Extension {
  nextHeader: number;
  length: number;
  data: Uint8Array;
}

export interface TCPLayer {
  sourcePort: number;
  destinationPort: number;
  sequenceNumber: number;
  acknowledgmentNumber: number;
  dataOffset: number;
  flags: TCPFlags;
  windowSize: number;
  checksum: number;
  urgentPointer: number;
  options?: TCPOption[];
  payload?: Uint8Array;
}

export interface TCPFlags {
  fin: boolean;
  syn: boolean;
  rst: boolean;
  psh: boolean;
  ack: boolean;
  urg: boolean;
  ece: boolean;
  cwr: boolean;
  ns: boolean;
}

export interface TCPOption {
  kind: number;
  length: number;
  data: Uint8Array;
}

export interface UDPLayer {
  sourcePort: number;
  destinationPort: number;
  length: number;
  checksum: number;
  payload?: Uint8Array;
}

export interface ICMPLayer {
  typeCode?: number;
  typeName: string;
  code: number;
  checksum: number;
  identifier: number;
  sequenceNumber: number;
  payload?: Uint8Array;
}

export interface ICMPv6Layer {
  typeCode?: number;
  typeName: string;
  code: number;
  checksum: number;
  payload?: Uint8Array;
}

export interface DNSLayer {
  id: number;
  flags: DNSFlags;
  questions: DNSQuestion[];
  answers: DNSResourceRecord[];
  authorities: DNSResourceRecord[];
  additionals: DNSResourceRecord[];
}

export interface DNSFlags {
  qr: boolean;
  opcode: number;
  aa: boolean;
  tc: boolean;
  rd: boolean;
  ra: boolean;
  z: number;
  rcode: number;
}

export interface DNSQuestion {
  name: string;
  type: number;
  typeName: string;
  class: number;
}

export interface DNSResourceRecord {
  name: string;
  type: number;
  typeName: string;
  class: number;
  ttl: number;
  data: Uint8Array;
  dataText: string;
}

export interface HTTPLayer {
  method?: string;
  url?: string;
  version?: string;
  statusCode?: number;
  statusText?: string;
  headers: Record<string, string>;
  body?: Uint8Array;
  isRequest: boolean;
}

export type PacketSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface CaptureSession {
  id: string;
  name: string;
  description: string;
  interfaceId: string;
  interfaceName: string;
  interfaceAddresses: InterfaceAddress[];
  filter: string;
  startTime: number;
  endTime?: number;
  packetCount: number;
  byteCount: number;
  duration: number;
  status: SessionStatus;
  tags: string[];
  createdAt: number;
  updatedAt: number;
}

export type SessionStatus = 'active' | 'paused' | 'stopped' | 'completed' | 'error';

export interface Alert {
  id: string;
  sessionId: string;
  packetId?: string;
  ruleId: string;
  ruleName: string;
  severity: AlertSeverity;
  title: string;
  description: string;
  explanation: string;
  sourceIp?: string;
  destinationIp?: string;
  sourcePort?: number;
  destinationPort?: number;
  protocol?: string;
  timestamp: number;
  suggestedAction: string;
  isRead: boolean;
  isDismissed: boolean;
  metadata: Record<string, unknown>;
}

export type AlertSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface AlertRule {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  severity: AlertSeverity;
  cooldownSeconds: number;
  triggerCount: number;
  /** Numeric threshold the rule compares against, when it has one. */
  threshold?: number;
}

export interface Bookmark {
  id: string;
  sessionId: string;
  packetId: string;
  title: string;
  description: string;
  color: string;
  createdAt: number;
}

export interface AnalystNote {
  id: string;
  sessionId: string;
  packetId?: string;
  content: string;
  tags: string[];
  createdAt: number;
  updatedAt: number;
}

export interface CaptureSettings {
  interfaceId: string;
  filter: string;
  promiscuous: boolean;
  snaplen: number;
  timeout: number;
  bufferSize: number;
}

export interface AppSettings {
  theme: 'dark' | 'light' | 'system';
  reducedMotion: boolean;
  dataRetentionDays: number;
  alertThresholds: AlertThresholds;
  exportDirectory: string;
  redactByDefault: boolean;
  autoStartCapture: boolean;
  showPacketNumbers: boolean;
  showTimestampFormat: 'absolute' | 'relative' | 'epoch';
  maxPacketsInMemory: number;
  captureBufferSize: number;
}

export interface AlertThresholds {
  dnsQueriesPerSecond: number;
  failedConnectionsPerMinute: number;
  outboundDataMBPerMinute: number;
  connectionsToSameDestination: number;
  unusualPortThreshold: number;
}

export interface ExportOptions {
  format: 'csv' | 'json' | 'pcap';
  includeRawData: boolean;
  redactSensitive: boolean;
  packetIds?: string[];
  sessionId?: string;
  dateRange?: { start: number; end: number };
}

/** A conversation picked on the Flows page to filter the packet table by. */
export interface FlowFilter {
  sourceIp: string;
  destinationIp: string;
  sourcePort?: number;
  destinationPort?: number;
  protocol: string;
}

export interface Statistics {
  totalPackets: number;
  totalBytes: number;
  packetsPerSecond: number;
  bytesPerSecond: number;
  protocolDistribution: ProtocolStats[];
  topTalkers: TalkerStats[];
  activeConnections: number;
  dnsQueries: number;
  alerts: AlertStats;
  captureDuration: number;
  droppedPackets: number;
  interfaceStats?: InterfaceStatistics;
  systemStats?: SystemStatistics;
}

export interface ProtocolStats {
  protocol: string;
  count: number;
  bytes: number;
  percentage: number;
}

export interface TalkerStats {
  ip: string;
  hostname?: string;
  packetsSent: number;
  packetsReceived: number;
  bytesSent: number;
  bytesReceived: number;
  connections: number;
}

export interface AlertStats {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface InterfaceStatistics {
  packetsReceived: number;
  packetsSent: number;
  bytesReceived: number;
  bytesSent: number;
  errorsReceived: number;
  errorsSent: number;
  droppedReceived: number;
  droppedSent: number;
}

export interface SystemStatistics {
  cpuUsage: number;
  memoryUsage: number;
  memoryTotal: number;
  diskUsage: number;
}

export interface TauriCommandResult<T> {
  success: boolean;
  data?: T;
  error?: string;
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
}

export interface FilterOptions {
  search?: string;
  protocol?: string;
  sourceIp?: string;
  destinationIp?: string;
  sourcePort?: number;
  destinationPort?: number;
  severity?: PacketSeverity;
  isBookmarked?: boolean;
  hasNotes?: boolean;
  dateRange?: { start: number; end: number };
}

export interface SortOptions {
  field: string;
  direction: 'asc' | 'desc';
}