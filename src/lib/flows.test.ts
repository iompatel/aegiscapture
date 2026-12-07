import { describe, expect, it } from 'vitest';
import { buildFlows, matchesFlow } from './flows';
import type { Packet } from '@/types';

function packet(id: string, source: string, destination: string, sourcePort: number, destinationPort: number, length: number, timestamp: number): Packet {
  return {
    id,
    sessionId: 'session-1',
    number: 1,
    timestamp,
    timestampMicroseconds: timestamp * 1000,
    length,
    capturedLength: length,
    interfaceId: 'en0',
    interfaceName: 'en0',
    ipv4: {
      version: 4, headerLength: 20, dscp: 0, ecn: 0, totalLength: length,
      identification: 0, flags: 0, fragmentOffset: 0, ttl: 64,
      protocol: 6, protocolName: 'TCP', headerChecksum: 0,
      sourceIp: source, destinationIp: destination,
    },
    tcp: {
      sourcePort, destinationPort, sequenceNumber: 0, acknowledgmentNumber: 0,
      dataOffset: 5,
      flags: { fin: false, syn: true, rst: false, psh: false, ack: false, urg: false, ece: false, cwr: false, ns: false },
      windowSize: 65535, checksum: 0, urgentPointer: 0,
    },
    rawData: [],
    severity: 'info',
    tags: [],
    isBookmarked: false,
    notes: '',
  };
}

describe('buildFlows', () => {
  it('merges both directions of a conversation', () => {
    const flows = buildFlows([
      packet('a', '10.0.0.1', '10.0.0.2', 50000, 443, 100, 1000),
      packet('b', '10.0.0.2', '10.0.0.1', 443, 50000, 200, 2500),
    ]);

    expect(flows).toHaveLength(1);
    expect(flows[0]).toMatchObject({
      source: '10.0.0.1',
      destination: '10.0.0.2',
      transport: 'TCP',
      protocol: 'TCP',
      packets: 2,
      bytes: 300,
      start: 1000,
      end: 2500,
      firstPacketId: 'a',
    });
  });

  it('keeps separate conversations apart and sorts by bytes', () => {
    const flows = buildFlows([
      packet('a', '10.0.0.1', '10.0.0.2', 50000, 443, 100, 1000),
      packet('b', '10.0.0.3', '10.0.0.4', 50001, 80, 500, 2000),
    ]);

    expect(flows).toHaveLength(2);
    expect(flows[0].bytes).toBe(500);
  });
});

describe('matchesFlow', () => {
  it('matches both directions of the 5-tuple and rejects other ports', () => {
    const forward = packet('a', '10.0.0.1', '10.0.0.2', 50000, 443, 100, 1000);
    const reverse = packet('b', '10.0.0.2', '10.0.0.1', 443, 50000, 100, 1000);
    const otherPort = packet('c', '10.0.0.1', '10.0.0.2', 50000, 80, 100, 1000);
    const filter = {
      sourceIp: '10.0.0.1',
      destinationIp: '10.0.0.2',
      sourcePort: 50000,
      destinationPort: 443,
      protocol: 'TCP',
    };

    expect(matchesFlow(forward, filter)).toBe(true);
    expect(matchesFlow(reverse, filter)).toBe(true);
    expect(matchesFlow(otherPort, filter)).toBe(false);
  });
});
