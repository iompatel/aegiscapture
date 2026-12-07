import { describe, expect, it } from 'vitest';
import { buildStream } from './stream';
import type { Packet } from '@/types';

/** Builds a packet whose raw bytes are Ethernet + IPv4 + TCP + ASCII payload. */
function streamPacket(
  id: string,
  source: string,
  destination: string,
  sourcePort: number,
  destinationPort: number,
  text: string,
  timestamp: number,
): Packet {
  const headerLength = 14 + 20 + 20;
  const rawData = [
    ...new Array(headerLength).fill(0),
    ...Array.from(text, (char) => char.charCodeAt(0)),
  ];
  return {
    id,
    sessionId: 'session-1',
    number: 1,
    timestamp,
    timestampMicroseconds: timestamp * 1000,
    length: rawData.length,
    capturedLength: rawData.length,
    interfaceId: 'en0',
    interfaceName: 'en0',
    ipv4: {
      version: 4, headerLength: 20, dscp: 0, ecn: 0, totalLength: rawData.length - 14,
      identification: 0, flags: 0, fragmentOffset: 0, ttl: 64,
      protocol: 6, protocolName: 'TCP', headerChecksum: 0,
      sourceIp: source, destinationIp: destination,
    },
    tcp: {
      sourcePort, destinationPort, sequenceNumber: 0, acknowledgmentNumber: 0,
      dataOffset: 5,
      flags: { fin: false, syn: false, rst: false, psh: true, ack: true, urg: false, ece: false, cwr: false, ns: false },
      windowSize: 65535, checksum: 0, urgentPointer: 0,
    },
    rawData,
    severity: 'info',
    tags: [],
    isBookmarked: false,
    notes: '',
  };
}

describe('buildStream', () => {
  it('assigns directions relative to the first sender and skips empty payloads', () => {
    const request = streamPacket('a', '10.0.0.1', '10.0.0.2', 50000, 80, 'GET / HTTP/1.1', 1000);
    const ack = streamPacket('b', '10.0.0.2', '10.0.0.1', 80, 50000, '', 1500);
    const response = streamPacket('c', '10.0.0.2', '10.0.0.1', 80, 50000, 'HTTP/1.1 200 OK', 2000);

    const messages = buildStream([request, ack, response], (p) => !!p.tcp);

    expect(messages.map((m) => m.direction)).toEqual(['out', 'in']);
    expect(messages[0].text).toBe('GET / HTTP/1.1');
    expect(messages[1].text).toBe('HTTP/1.1 200 OK');
  });

  it('merges contiguous payloads in the same direction', () => {
    const first = streamPacket('a', '10.0.0.2', '10.0.0.1', 80, 50000, 'HTTP/1.1 200 ', 1000);
    const second = streamPacket('b', '10.0.0.2', '10.0.0.1', 80, 50000, 'OK\r\n\r\nbody', 1100);

    const messages = buildStream([first, second], () => true);

    expect(messages).toHaveLength(1);
    expect(messages[0].text).toBe('HTTP/1.1 200 OK\r\n\r\nbody');
    expect(messages[0].timestamp).toBe(1000);
  });

  it('renders non-printable bytes as dots instead of dropping them', () => {
    const packet = streamPacket('a', '10.0.0.1', '10.0.0.2', 50000, 80, 'A\u0000B', 1000);
    const messages = buildStream([packet], () => true);
    expect(messages[0].text).toBe('A·B');
  });
});
