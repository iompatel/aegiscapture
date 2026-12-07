import type { FlowFilter, Packet } from '@/types';

export interface Flow {
  key: string;
  /** Transport name (TCP/UDP/ICMP); `protocol` may be a richer app label. */
  transport: string;
  protocol: string;
  source: string;
  destination: string;
  sourcePort?: number;
  destinationPort?: number;
  packets: number;
  bytes: number;
  start: number;
  end: number;
  firstPacketId: string;
}

function endpoint(packet: Packet, side: 'source' | 'destination'): { ip: string; port?: number } {
  const ip = side === 'source'
    ? packet.ipv4?.sourceIp ?? packet.ipv6?.sourceIp ?? 'unknown'
    : packet.ipv4?.destinationIp ?? packet.ipv6?.destinationIp ?? 'unknown';
  const port = side === 'source'
    ? packet.tcp?.sourcePort ?? packet.udp?.sourcePort
    : packet.tcp?.destinationPort ?? packet.udp?.destinationPort;
  return { ip, port };
}

function transport(packet: Packet): string {
  if (packet.tcp) return 'TCP';
  if (packet.udp) return 'UDP';
  if (packet.icmp || packet.icmpv6) return 'ICMP';
  if (packet.ipv6) return 'IPv6';
  return 'IP';
}

function protocolLabel(packet: Packet): string {
  if (packet.dns) return 'DNS';
  if (packet.http) return 'HTTP';
  return transport(packet);
}

/** Aggregates packets into bidirectional conversations, largest first. */
export function buildFlows(packets: Packet[]): Flow[] {
  const flows = new Map<string, Flow>();

  for (const packet of packets) {
    const src = endpoint(packet, 'source');
    const dst = endpoint(packet, 'destination');
    const proto = transport(packet);
    const srcKey = `${src.ip}:${src.port ?? ''}`;
    const dstKey = `${dst.ip}:${dst.port ?? ''}`;
    const key = `${proto}|${[srcKey, dstKey].sort().join('|')}`;
    const label = protocolLabel(packet);

    const existing = flows.get(key);
    if (!existing) {
      flows.set(key, {
        key,
        transport: proto,
        protocol: label,
        source: src.ip,
        destination: dst.ip,
        sourcePort: src.port,
        destinationPort: dst.port,
        packets: 1,
        bytes: packet.length,
        start: packet.timestamp,
        end: packet.timestamp,
        firstPacketId: packet.id,
      });
      continue;
    }

    existing.packets += 1;
    existing.bytes += packet.length;
    existing.start = Math.min(existing.start, packet.timestamp);
    existing.end = Math.max(existing.end, packet.timestamp);
    // Prefer an application protocol label once one is seen.
    if (existing.protocol === 'TCP' || existing.protocol === 'UDP') {
      existing.protocol = label;
    }
  }

  return [...flows.values()].sort((a, b) => b.bytes - a.bytes || b.packets - a.packets);
}

/** Narrows a conversation down to the form the packet table filters by. */
export function flowToFilter(flow: Flow): FlowFilter {
  return {
    sourceIp: flow.source,
    destinationIp: flow.destination,
    sourcePort: flow.sourcePort,
    destinationPort: flow.destinationPort,
    protocol: flow.protocol,
  };
}

/**
 * Whether a packet belongs to the conversation described by `flow`, in either
 * direction. Port matching is skipped when the flow has no ports (ICMP etc.).
 */
export function matchesFlow(packet: Packet, flow: FlowFilter): boolean {
  const srcIp = packet.ipv4?.sourceIp ?? packet.ipv6?.sourceIp;
  const dstIp = packet.ipv4?.destinationIp ?? packet.ipv6?.destinationIp;
  if (!srcIp || !dstIp) return false;

  const transportOk = flow.protocol === 'TCP'
    ? !!packet.tcp
    : flow.protocol === 'UDP'
      ? !!packet.udp
      : flow.protocol === 'ICMP'
        ? !!(packet.icmp || packet.icmpv6)
        : true;
  if (!transportOk) return false;

  const ipsMatch =
    (srcIp === flow.sourceIp && dstIp === flow.destinationIp) ||
    (srcIp === flow.destinationIp && dstIp === flow.sourceIp);
  if (!ipsMatch) return false;

  if (flow.sourcePort === undefined && flow.destinationPort === undefined) return true;
  const sport = packet.tcp?.sourcePort ?? packet.udp?.sourcePort;
  const dport = packet.tcp?.destinationPort ?? packet.udp?.destinationPort;
  const forward = sport === flow.sourcePort && dport === flow.destinationPort;
  const reverse = sport === flow.destinationPort && dport === flow.sourcePort;
  return !!(forward || reverse);
}
