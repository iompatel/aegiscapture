import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type {
  NetworkInterface,
  Packet,
  CaptureSession,
  Alert,
  AlertRule,
  Bookmark,
  AnalystNote,
  AppSettings,
  Statistics,
  TauriCommandResult,
} from '@/types';
import { browserApi, browserEvents, isTauriRuntime } from '@/lib/browser-backend';

/**
 * Thin typed wrapper around the Tauri IPC surface. Argument names here are
 * serialized to the Rust commands via Tauri's automatic camelCase -> snake_case
 * conversion, so the JS property names must match the Rust parameter names.
 *
 * When the page is opened in a plain browser (no Tauri WebView), `invoke` and
 * `listen` would throw, so the exports below transparently fall back to the
 * in-memory demo backend (see browser-backend.ts). This lets `npm run dev`
 * run the full app in a browser for development/demos.
 */
const realTauriApi = {
  async listInterfaces(): Promise<NetworkInterface[]> {
    return invoke<NetworkInterface[]>('list_interfaces');
  },

  async startCapture(interfaceId: string, filter: string): Promise<CaptureSession> {
    return invoke<CaptureSession>('start_capture', { interfaceId, filter });
  },

  /** Starts a simulated (mock) capture that generates synthetic traffic. */
  async startMockCapture(packetsPerSecond: number): Promise<CaptureSession> {
    return invoke<CaptureSession>('start_mock_capture', { packetsPerSecond });
  },

  async stopMockCapture(): Promise<void> {
    return invoke<void>('stop_mock_capture');
  },

  /** Returns 'mock' when the active session is simulated, else 'live'. */
  async getCaptureMode(): Promise<'mock' | 'live'> {
    return invoke<'mock' | 'live'>('get_capture_mode');
  },

  async pauseCapture(): Promise<void> {
    return invoke<void>('pause_capture');
  },

  async resumeCapture(): Promise<void> {
    return invoke<void>('resume_capture');
  },

  async stopCapture(): Promise<void> {
    return invoke<void>('stop_capture');
  },

  async getCaptureStatus(): Promise<Statistics> {
    return invoke<Statistics>('get_capture_status');
  },

  async getPackets(sessionId: string, offset: number, limit: number): Promise<Packet[]> {
    return invoke<Packet[]>('get_packets', { sessionId, offset, limit });
  },

  async getPacket(packetId: string): Promise<Packet> {
    return invoke<Packet>('get_packet', { packetId });
  },

  async getSessions(): Promise<CaptureSession[]> {
    return invoke<CaptureSession[]>('get_sessions');
  },

  async getSession(sessionId: string): Promise<CaptureSession> {
    return invoke<CaptureSession>('get_session', { sessionId });
  },

  async deleteSession(sessionId: string): Promise<void> {
    return invoke<void>('delete_session', { sessionId });
  },

  async getAlerts(sessionId: string): Promise<Alert[]> {
    return invoke<Alert[]>('get_alerts', { sessionId });
  },

  async dismissAlert(alertId: string): Promise<void> {
    return invoke<void>('dismiss_alert', { alertId });
  },

  async markAlertRead(alertId: string): Promise<void> {
    return invoke<void>('mark_alert_read', { alertId });
  },

  async getAlertRules(): Promise<AlertRule[]> {
    return invoke<AlertRule[]>('get_alert_rules');
  },

  async updateAlertRule(
    ruleId: string,
    enabled?: boolean,
    threshold?: number,
  ): Promise<AlertRule[]> {
    return invoke<AlertRule[]>('update_alert_rule', { ruleId, enabled, threshold });
  },

  async addBookmark(
    sessionId: string,
    packetId: string,
    title: string,
    description: string,
  ): Promise<Bookmark> {
    return invoke<Bookmark>('add_bookmark', { sessionId, packetId, title, description });
  },

  async removeBookmark(bookmarkId: string): Promise<void> {
    return invoke<void>('remove_bookmark', { bookmarkId });
  },

  async getBookmarks(sessionId: string): Promise<Bookmark[]> {
    return invoke<Bookmark[]>('get_bookmarks', { sessionId });
  },

  async addNote(
    sessionId: string,
    packetId: string | null,
    content: string,
    tags: string[],
  ): Promise<AnalystNote> {
    return invoke<AnalystNote>('add_note', { sessionId, packetId, content, tags });
  },

  async updateNote(noteId: string, content: string, tags: string[]): Promise<void> {
    return invoke<void>('update_note', { noteId, content, tags });
  },

  async removeNote(noteId: string): Promise<void> {
    return invoke<void>('remove_note', { noteId });
  },

  async getNotes(sessionId: string): Promise<AnalystNote[]> {
    return invoke<AnalystNote[]>('get_notes', { sessionId });
  },

  async getSettings(): Promise<AppSettings> {
    return invoke<AppSettings>('get_settings');
  },

  async updateSettings(settings: AppSettings): Promise<void> {
    return invoke<void>('update_settings', { settings });
  },

  async exportData(
    sessionId: string,
    format: 'csv' | 'json' | 'pcap',
    includeRawData: boolean,
    redactSensitive: boolean,
    outputPath: string,
    packetIds?: string[],
  ): Promise<string> {
    return invoke<string>('export_data', {
      sessionId,
      format,
      includeRawData,
      redactSensitive,
      outputPath,
      packetIds,
    });
  },

  async generateReport(sessionId: string): Promise<string> {
    return invoke<string>('generate_report', { sessionId });
  },

  async exportAlerts(
    sessionId: string,
    format: 'csv' | 'json',
    outputPath: string,
  ): Promise<string> {
    return invoke<string>('export_alerts', { sessionId, format, outputPath });
  },

  /** Imports a classic PCAP file from disk as a completed session. */
  async importPcap(filePath: string): Promise<CaptureSession> {
    return invoke<CaptureSession>('import_pcap', { filePath });
  },

  async clearSessionData(sessionId: string): Promise<void> {
    return invoke<void>('clear_session_data', { sessionId });
  },

  async applyFilter(filter: string): Promise<void> {
    return invoke<void>('apply_filter', { filter });
  },

  async getSystemStats(): Promise<Statistics> {
    return invoke<Statistics>('get_system_stats');
  },
};

const realTauriEvents = {
  async onPacket(callback: (packet: Packet) => void): Promise<UnlistenFn> {
    return listen<Packet>('packet-captured', (event) => callback(event.payload));
  },

  async onAlert(callback: (alert: Alert) => void): Promise<UnlistenFn> {
    return listen<Alert>('alert-triggered', (event) => callback(event.payload));
  },

  async onCaptureStatus(callback: (stats: Statistics) => void): Promise<UnlistenFn> {
    return listen<Statistics>('capture-status', (event) => callback(event.payload));
  },

  async onCaptureStarted(callback: (session: CaptureSession) => void): Promise<UnlistenFn> {
    return listen<CaptureSession>('capture-started', (event) => callback(event.payload));
  },

  async onCaptureStopped(callback: (session: CaptureSession) => void): Promise<UnlistenFn> {
    return listen<CaptureSession>('capture-stopped', (event) => callback(event.payload));
  },

  async onCaptureError(callback: (error: string) => void): Promise<UnlistenFn> {
    return listen<string>('capture-error', (event) => callback(event.payload));
  },
};

/** Real IPC bridge inside Tauri, in-memory demo backend in a plain browser. */
export const tauriApi = isTauriRuntime() ? realTauriApi : browserApi;
export const tauriEvents = isTauriRuntime() ? realTauriEvents : browserEvents;
export { isTauriRuntime };

export type { TauriCommandResult };
