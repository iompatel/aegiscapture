import type { Packet } from '@/types';

export interface StreamMessage {
  /** 'out' = the direction of the conversation's first packet, 'in' = the reply. */
  direction: 'out' | 'in';
  /** Timestamp of the first packet in this block. */
  timestamp: number;
  text: string;
}

/**
 * Reassembles a conversation's payloads into readable blocks. Payload offsets
 * come from the decoded header lengths, so no re-parsing is needed. Payloads
 * from consecutive packets in the same direction are concatenated, so a
 * response split over several segments reads as one block. Header-only
 * packets (SYN/ACK) are skipped.
 */
export function buildStream(packets: Packet[], matches: (packet: Packet) => boolean): StreamMessage[] {
  const selected = packets.filter((p) => p.rawData.length > 0 && matches(p));
  if (selected.length === 0) return [];

  const firstSender = senderOf(selected[0]);
  const messages: StreamMessage[] = [];
  for (const packet of selected) {
    const text = toText(payloadOf(packet));
    if (!text) continue;
    const direction = senderOf(packet) === firstSender ? 'out' : 'in';
    const last = messages[messages.length - 1];
    if (last && last.direction === direction) {
      last.text += text;
    } else {
      messages.push({ direction, timestamp: packet.timestamp, text });
    }
  }
  return messages;
}

function senderOf(packet: Packet): string {
  const ip = packet.ipv4?.sourceIp ?? packet.ipv6?.sourceIp ?? '';
  const port = packet.tcp?.sourcePort ?? packet.udp?.sourcePort ?? '';
  return `${ip}:${port}`;
}

function payloadOf(packet: Packet): number[] {
  const ipHeader = packet.ipv4?.headerLength ?? (packet.ipv6 ? 40 : 0);
  if (packet.tcp) {
    return packet.rawData.slice(14 + ipHeader + packet.tcp.dataOffset * 4);
  }
  if (packet.udp) {
    return packet.rawData.slice(14 + ipHeader + 8);
  }
  return [];
}

function toText(bytes: number[]): string {
  let text = '';
  for (const byte of bytes) {
    if (byte >= 32 && byte < 127) {
      text += String.fromCharCode(byte);
    } else if (byte === 9 || byte === 10 || byte === 13) {
      text += String.fromCharCode(byte);
    } else {
      text += '·';
    }
  }
  return text;
}
