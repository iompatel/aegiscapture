import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatBytes(bytes: number, decimals = 2): string {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const dm = decimals < 0 ? 0 : decimals;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(dm))} ${sizes[i]}`;
}

export function formatBitsPerSecond(bps: number): string {
  const units = ['bps', 'Kbps', 'Mbps', 'Gbps', 'Tbps'];
  let value = bps;
  let unitIndex = 0;
  while (value >= 1000 && unitIndex < units.length - 1) {
    value /= 1000;
    unitIndex++;
  }
  return `${value.toFixed(2)} ${units[unitIndex]}`;
}

export function formatPacketsPerSecond(pps: number): string {
  if (pps >= 1_000_000) return `${(pps / 1_000_000).toFixed(2)} Mpps`;
  if (pps >= 1_000) return `${(pps / 1_000).toFixed(2)} Kpps`;
  return `${pps.toFixed(2)} pps`;
}

export function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms}ms`;
  const seconds = Math.floor(ms / 1000);
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ${seconds % 60}s`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ${minutes % 60}m`;
  const days = Math.floor(hours / 24);
  return `${days}d ${hours % 24}h`;
}

export function formatTimestamp(timestamp: number, format: 'absolute' | 'relative' | 'epoch' = 'absolute'): string {
  const date = new Date(timestamp);
  switch (format) {
    case 'absolute':
      return date.toLocaleString(undefined, {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        fractionalSecondDigits: 3,
      });
    case 'relative':
      return formatRelativeTime(timestamp);
    case 'epoch':
      return (timestamp / 1000).toFixed(6);
    default:
      return date.toISOString();
  }
}

export function formatRelativeTime(timestamp: number): string {
  const now = Date.now();
  const diff = now - timestamp;
  if (diff < 1000) return 'just now';
  if (diff < 60_000) return `${Math.floor(diff / 1000)}s ago`;
  if (diff < 3_600_000) return `${Math.floor(diff / 60_000)}m ago`;
  if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)}h ago`;
  return `${Math.floor(diff / 86_400_000)}d ago`;
}

export function formatDate(timestamp: number): string {
  return new Date(timestamp).toLocaleDateString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
}

export function formatDateTime(timestamp: number): string {
  return new Date(timestamp).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function getSeverityColor(severity: string): string {
  switch (severity) {
    case 'critical': return 'text-critical';
    case 'high': return 'text-red-400';
    case 'medium': return 'text-warning';
    case 'low': return 'text-blue-400';
    case 'info': return 'text-info';
    default: return 'text-text-secondary';
  }
}

export function getSeverityBg(severity: string): string {
  switch (severity) {
    case 'critical': return 'bg-critical/10 border-critical/20';
    case 'high': return 'bg-red-500/10 border-red-500/20';
    case 'medium': return 'bg-warning/10 border-warning/20';
    case 'low': return 'bg-blue-500/10 border-blue-500/20';
    case 'info': return 'bg-info/10 border-info/20';
    default: return 'bg-surface-elevated border-border';
  }
}

export function getProtocolColor(protocol: string): string {
  const colors: Record<string, string> = {
    TCP: 'text-blue-400',
    UDP: 'text-green-400',
    ICMP: 'text-yellow-400',
    ICMPv6: 'text-yellow-400',
    DNS: 'text-purple-400',
    HTTP: 'text-orange-400',
    HTTPS: 'text-orange-400',
    TLS: 'text-pink-400',
    SSH: 'text-cyan-400',
    ARP: 'text-gray-400',
    IPv4: 'text-text-secondary',
    IPv6: 'text-text-secondary',
    Ethernet: 'text-text-tertiary',
  };
  return colors[protocol.toUpperCase()] || 'text-text-secondary';
}

export function generateId(): string {
  return `${Date.now()}-${Math.random().toString(36).substring(2, 11)}`;
}

export function debounce<T extends (...args: unknown[]) => unknown>(
  func: T,
  wait: number
): (...args: Parameters<T>) => void {
  let timeout: ReturnType<typeof setTimeout> | null = null;
  return (...args: Parameters<T>) => {
    if (timeout) clearTimeout(timeout);
    timeout = setTimeout(() => func(...args), wait);
  };
}

export function throttle<T extends (...args: unknown[]) => unknown>(
  func: T,
  limit: number
): (...args: Parameters<T>) => void {
  let inThrottle = false;
  return (...args: Parameters<T>) => {
    if (!inThrottle) {
      func(...args);
      inThrottle = true;
      setTimeout(() => (inThrottle = false), limit);
    }
  };
}

export function clamp(value: number, min: number, max: number): number {
  return Math.min(Math.max(value, min), max);
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function parseBPFFilter(filter: string): { valid: boolean; error?: string } {
  if (!filter.trim()) return { valid: true };
  const dangerousPatterns = [
    /\binject\b/i,
    /\bspoof\b/i,
    /\battack\b/i,
    /\bexploit\b/i,
  ];
  for (const pattern of dangerousPatterns) {
    if (pattern.test(filter)) {
      return { valid: false, error: 'Filter contains potentially unsafe patterns' };
    }
  }
  return { valid: true };
}

export function redactSensitiveData(data: string, patterns: RegExp[] = []): string {
  const defaultPatterns = [
    /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
    /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g,
    /\b(?:password|passwd|pwd|secret|token|key|auth|authorization|bearer)\s*[=:]\s*\S+/gi,
    /\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b/g,
    /\b\d{3}-\d{2}-\d{4}\b/g,
  ];
  const allPatterns = [...defaultPatterns, ...patterns];
  let result = data;
  for (const pattern of allPatterns) {
    result = result.replace(pattern, '[REDACTED]');
  }
  return result;
}

/** Normalizes raw packet bytes (Rust serializes Vec<u8> as number[]) into a Uint8Array. */
function toUint8Array(data: ArrayBuffer | Uint8Array | number[]): Uint8Array {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  return Uint8Array.from(data);
}

export function arrayBufferToHex(buffer: ArrayBuffer | Uint8Array | number[]): string {
  const bytes = toUint8Array(buffer);
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join(' ');
}

export function arrayBufferToAscii(buffer: ArrayBuffer | Uint8Array | number[]): string {
  const bytes = toUint8Array(buffer);
  return Array.from(bytes)
    .map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.'))
    .join('');
}

export function groupBy<T>(array: T[], key: (item: T) => string): Record<string, T[]> {
  return array.reduce((groups, item) => {
    const group = key(item);
    groups[group] = groups[group] ?? [];
    groups[group].push(item);
    return groups;
  }, {} as Record<string, T[]>);
}

export function sortBy<T>(array: T[], key: (item: T) => unknown, direction: 'asc' | 'desc' = 'asc'): T[] {
  return [...array].sort((a, b) => {
    const aVal = key(a);
    const bVal = key(b);
    if (aVal == null && bVal == null) return 0;
    if (aVal == null) return direction === 'asc' ? -1 : 1;
    if (bVal == null) return direction === 'asc' ? 1 : -1;

    // Numeric values compare numerically so packet numbers/ports/bytes sort correctly.
    if (typeof aVal === 'number' && typeof bVal === 'number') {
      return direction === 'asc' ? aVal - bVal : bVal - aVal;
    }
    if (typeof aVal === 'number') return direction === 'asc' ? -1 : 1;
    if (typeof bVal === 'number') return direction === 'asc' ? 1 : -1;

    const aStr = String(aVal);
    const bStr = String(bVal);
    if (aStr < bStr) return direction === 'asc' ? -1 : 1;
    if (aStr > bStr) return direction === 'asc' ? 1 : -1;
    return 0;
  });
}

export function uniqueBy<T>(array: T[], key: (item: T) => unknown): T[] {
  const seen = new Set();
  return array.filter((item) => {
    const k = key(item);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}