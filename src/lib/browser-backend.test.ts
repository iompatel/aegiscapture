import { describe, it, expect } from 'vitest';
import { browserApi, browserEvents, isTauriRuntime, nextPacket } from './browser-backend';

function checksum(data: number[]): number {
  let sum = 0;
  for (let i = 0; i < data.length; i += 2) {
    sum += ((data[i] << 8) | (data[i + 1] ?? 0)) >>> 0;
  }
  while (sum >>> 16) sum = (sum & 0xffff) + (sum >>> 16);
  return (~sum) & 0xffff;
}

describe('browser-backend', () => {
  it('detects a non-Tauri runtime', () => {
    expect(isTauriRuntime()).toBe(false);
  });

  it('lists demo interfaces', async () => {
    const interfaces = await browserApi.listInterfaces();
    expect(interfaces.length).toBeGreaterThan(0);
    expect(interfaces[0].displayName).toBeTruthy();
  });

  it('runs a mock capture, emits packets, and saves the stopped session', async () => {
    const received: number[] = [];
    const unlisten = await browserEvents.onPacket((packet) => {
      received.push(packet.number);
    });

    const session = await browserApi.startMockCapture(500);
    expect(session.interfaceId).toBe('mock');
    expect(session.status).toBe('active');

    // Wait until at least one packet has streamed in.
    await new Promise<void>((resolve) => {
      const started = Date.now();
      const check = () => {
        if (received.length > 0) resolve();
        else if (Date.now() - started > 2000) resolve();
        else setTimeout(check, 20);
      };
      check();
    });
    expect(received.length).toBeGreaterThan(0);

    await browserApi.stopMockCapture();
    unlisten();

    const sessions = await browserApi.getSessions();
    const saved = sessions[sessions.length - 1];
    expect(saved.id).toBe(session.id);
    expect(saved.status).toBe('stopped');
    expect(saved.packetCount).toBeGreaterThan(0);
  });

  it('clamps settings to the same bounds as the Rust backend', async () => {
    const original = await browserApi.getSettings();
    await browserApi.updateSettings({
      ...original,
      dataRetentionDays: 0,
      maxPacketsInMemory: 0,
      captureBufferSize: 1,
    });
    const clamped = await browserApi.getSettings();
    expect(clamped.dataRetentionDays).toBe(1);
    expect(clamped.maxPacketsInMemory).toBe(100);
    expect(clamped.captureBufferSize).toBe(65_536);
    await browserApi.updateSettings(original);
  });

  it('generates a text report for a saved session', async () => {
    const session = await browserApi.startMockCapture(500);
    await browserApi.stopMockCapture();
    const report = await browserApi.generateReport(session.id);
    expect(report).toContain('# AegisCapture Incident Report');
    expect(report).toContain(session.name);
  });

  it('emits parseable Ethernet/IPv4 frames for PCAP export', () => {
    for (let i = 1; i <= 200; i++) {
      const packet = nextPacket('session-1', i, 'en0');
      expect(packet.rawData.length).toBe(packet.length);
      expect(packet.rawData.length).toBeGreaterThanOrEqual(42);
      // Ethernet II + IPv4 ethertype.
      expect(packet.rawData.slice(12, 14)).toEqual([0x08, 0x00]);
      const ip = packet.rawData.slice(14, 34);
      expect(ip[0]).toBe(0x45);
      expect(((ip[2] << 8) | ip[3]) + 14).toBe(packet.rawData.length);
      // A correct IPv4 header checksum makes the header sum to zero.
      expect(checksum(ip)).toBe(0);
    }
  });
});
