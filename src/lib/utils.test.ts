import { describe, it, expect } from 'vitest';
import {
  formatBytes,
  formatBitsPerSecond,
  redactSensitiveData,
  parseBPFFilter,
  sortBy,
  clamp,
  arrayBufferToHex,
  arrayBufferToAscii,
} from './utils';

describe('formatBytes', () => {
  it('formats zero and B/KB/MB units', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1024)).toBe('1 KB');
    expect(formatBytes(1024 * 1024)).toBe('1 MB');
  });
});

describe('formatBitsPerSecond', () => {
  it('scales units by 1000', () => {
    expect(formatBitsPerSecond(500)).toBe('500.00 bps');
    expect(formatBitsPerSecond(1500)).toBe('1.50 Kbps');
    expect(formatBitsPerSecond(1_500_000)).toBe('1.50 Mbps');
  });
});

describe('redactSensitiveData', () => {
  it('redacts emails, IPs and credentials', () => {
    const out = redactSensitiveData('user@example.com from 192.168.1.5 password=secret');
    expect(out).not.toContain('user@example.com');
    expect(out).not.toContain('192.168.1.5');
    expect(out).not.toContain('secret');
    expect(out).toContain('[REDACTED]');
  });

  it('leaves benign plain text intact', () => {
    const out = redactSensitiveData('hello world, this is a normal sentence.');
    expect(out).toBe('hello world, this is a normal sentence.');
  });
});

describe('parseBPFFilter', () => {
  it('accepts empty and safe filters', () => {
    expect(parseBPFFilter('').valid).toBe(true);
    expect(parseBPFFilter('tcp port 443').valid).toBe(true);
  });

  it('rejects suspicious keywords', () => {
    expect(parseBPFFilter('inject something').valid).toBe(false);
    expect(parseBPFFilter('spoof').valid).toBe(false);
  });
});

describe('sortBy', () => {
  const rows = [{ n: 3 }, { n: 1 }, { n: 2 }];
  it('sorts numerically ascending/descending', () => {
    expect(sortBy(rows, (r) => r.n, 'asc').map((r) => r.n)).toEqual([1, 2, 3]);
    expect(sortBy(rows, (r) => r.n, 'desc').map((r) => r.n)).toEqual([3, 2, 1]);
  });
});

describe('clamp', () => {
  it('clamps to the bounds', () => {
    expect(clamp(5, 0, 10)).toBe(5);
    expect(clamp(-1, 0, 10)).toBe(0);
    expect(clamp(99, 0, 10)).toBe(10);
  });
});

describe('byte helpers', () => {
  it('converts numbers to hex and ascii', () => {
    expect(arrayBufferToHex([0x41, 0x42, 0x43])).toBe('41 42 43');
    expect(arrayBufferToAscii([0x41, 0x42, 0x43])).toBe('ABC');
    expect(arrayBufferToAscii([0x00, 0x41])).toBe('.A');
  });
});
