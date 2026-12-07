import { create } from 'zustand';
import type { Packet, CaptureSession, Alert, Bookmark, AnalystNote, Statistics, NetworkInterface } from '@/types';
import { tauriApi, tauriEvents } from '@/lib/tauri';
import type { UnlistenFn } from '@tauri-apps/api/event';
import { useNotificationStore } from '@/stores/notification-store';
import { useUIStore } from '@/stores/ui-store';
import { useSettingsStore } from '@/stores/settings-store';

interface CaptureState {
  isActive: boolean;
  isPaused: boolean;
  /** True when the active session is simulated (mock) traffic. */
  isMock: boolean;
  selectedInterface: NetworkInterface | null;
  filter: string;
  currentSession: CaptureSession | null;
  packets: Packet[];
  alerts: Alert[];
  bookmarks: Bookmark[];
  notes: AnalystNote[];
  sessions: CaptureSession[];
  statistics: Statistics | null;
  isLoading: boolean;
  error: string | null;
  interfaces: NetworkInterface[];
  unlisteners: UnlistenFn[];
}

interface CaptureActions {
  loadInterfaces: () => Promise<void>;
  selectInterface: (iface: NetworkInterface) => void;
  setFilter: (filter: string) => void;
  startCapture: () => Promise<void>;
  startMockCapture: (packetsPerSecond?: number) => Promise<void>;
  _beginSession: (session: CaptureSession, isMock: boolean) => Promise<void>;
  pauseCapture: () => Promise<void>;
  resumeCapture: () => Promise<void>;
  stopCapture: () => Promise<void>;
  loadSessions: () => Promise<void>;
  loadSessionData: (sessionId: string) => Promise<void>;
  openSession: (sessionId: string) => Promise<void>;
  deleteSession: (sessionId: string) => Promise<void>;
  clearError: () => void;
  addPacket: (packet: Packet) => void;
  addAlert: (alert: Alert) => void;
  updateStatistics: (stats: Statistics) => void;
  dismissAlert: (alertId: string) => Promise<void>;
  addBookmark: (packetId: string, title: string, description: string) => Promise<void>;
  removeBookmark: (bookmarkId: string) => Promise<void>;
  addNote: (packetId: string, content: string, tags: string[]) => Promise<void>;
  clearPackets: () => void;
  setSelectedInterface: (iface: NetworkInterface | null) => void;
}

export const useCaptureStore = create<CaptureState & CaptureActions>((set, get) => ({
  isActive: false,
  isPaused: false,
  isMock: false,
  selectedInterface: null,
  filter: '',
  currentSession: null,
  packets: [],
  alerts: [],
  bookmarks: [],
  notes: [],
  sessions: [],
  statistics: null,
  isLoading: false,
  error: null,
  interfaces: [],
  unlisteners: [],

  loadInterfaces: async () => {
    set({ isLoading: true, error: null });
    try {
      const interfaces = await tauriApi.listInterfaces();
      set({ interfaces, isLoading: false });
    } catch (error) {
      set({ error: String(error), isLoading: false });
    }
  },

  selectInterface: (iface) => set({ selectedInterface: iface }),
  setSelectedInterface: (iface) => set({ selectedInterface: iface }),
  setFilter: (filter) => set({ filter }),

  // Tear down stale listeners and begin a new session. Shared by live and
  // simulated capture so event wiring stays consistent.
  async _beginSession(session, isMock) {
    const { unlisteners } = get();
    unlisteners.forEach((unlisten) => {
      try { unlisten(); } catch { /* already unregistered */ }
    });

    const unlistenPacket = await tauriEvents.onPacket((packet) => {
      get().addPacket(packet);
    });
    const unlistenAlert = await tauriEvents.onAlert((alert) => {
      get().addAlert(alert);
    });
    const unlistenStatus = await tauriEvents.onCaptureStatus((stats) => {
      get().updateStatistics(stats);
    });
    const unlistenStopped = await tauriEvents.onCaptureStopped(() => {
      get().unlisteners.forEach((unlisten) => {
        try { unlisten(); } catch { /* already unregistered */ }
      });
      set({ isActive: false, isPaused: false, isMock: false, currentSession: null, unlisteners: [] });
    });

    // A conversation filter from the previous session would hide new traffic.
    useUIStore.getState().setFlowFilter(null);
    set({
      isActive: true,
      isPaused: false,
      isMock,
      currentSession: session,
      isLoading: false,
      packets: [],
      alerts: [],
      bookmarks: [],
      notes: [],
      statistics: null,
      unlisteners: [unlistenPacket, unlistenAlert, unlistenStatus, unlistenStopped],
    });

    useNotificationStore.getState().success(
      isMock ? 'Simulated capture started' : 'Capture started',
      isMock
        ? 'Generating synthetic traffic for demonstration.'
        : `Capturing on ${session.interfaceName}.`,
    );
  },

  startCapture: async () => {
    const { selectedInterface, filter } = get();
    if (!selectedInterface) {
      set({ error: 'Please select a network interface before starting capture.' });
      return;
    }
    set({ isLoading: true, error: null });
    try {
      const session = await tauriApi.startCapture(selectedInterface.name, filter);
      await get()._beginSession(session, false);
    } catch (error) {
      set({ error: String(error), isLoading: false });
      useNotificationStore.getState().error('Failed to start capture', String(error));
    }
  },

  startMockCapture: async (packetsPerSecond = 60) => {
    set({ isLoading: true, error: null });
    try {
      const session = await tauriApi.startMockCapture(packetsPerSecond);
      await get()._beginSession(session, true);
    } catch (error) {
      set({ error: String(error), isLoading: false });
      useNotificationStore.getState().error('Failed to start simulated capture', String(error));
    }
  },

  pauseCapture: async () => {
    if (!get().isActive) return;
    try {
      await tauriApi.pauseCapture();
      set({ isPaused: true });
      useNotificationStore.getState().info('Capture paused');
    } catch (error) {
      set({ error: String(error) });
    }
  },

  resumeCapture: async () => {
    if (!get().isActive) return;
    try {
      await tauriApi.resumeCapture();
      set({ isPaused: false });
      useNotificationStore.getState().info('Capture resumed');
    } catch (error) {
      set({ error: String(error) });
    }
  },

  stopCapture: async () => {
    const { unlisteners, isMock } = get();
    try {
      if (isMock) {
        await tauriApi.stopMockCapture();
      } else {
        await tauriApi.stopCapture();
      }
      unlisteners.forEach((unlisten) => {
        try { unlisten(); } catch { /* already unregistered */ }
      });
      set({ isActive: false, isPaused: false, isMock: false, currentSession: null, unlisteners: [] });
      await get().loadSessions();
      useNotificationStore.getState().success(
        isMock ? 'Simulated capture stopped' : 'Capture stopped',
        'Session saved to history.',
      );
    } catch (error) {
      set({ error: String(error) });
      useNotificationStore.getState().error('Failed to stop capture', String(error));
    }
  },

  loadSessions: async () => {
    try {
      const sessions = await tauriApi.getSessions();
      set({ sessions });
    } catch (error) {
      set({ error: String(error) });
    }
  },

  loadSessionData: async (sessionId) => {
    try {
      const [bookmarks, notes] = await Promise.all([
        tauriApi.getBookmarks(sessionId),
        tauriApi.getNotes(sessionId),
      ]);
      set({ bookmarks, notes });
    } catch (error) {
      set({ error: String(error) });
    }
  },

  openSession: async (sessionId) => {
    if (get().isActive) {
      set({ error: 'Stop the active capture before opening a saved session.' });
      return;
    }
    set({ isLoading: true, error: null });
    try {
      const [session, packets, alerts, bookmarks, notes] = await Promise.all([
        tauriApi.getSession(sessionId),
        tauriApi.getPackets(sessionId, 0, useSettingsStore.getState().maxPacketsInMemory),
        tauriApi.getAlerts(sessionId),
        tauriApi.getBookmarks(sessionId),
        tauriApi.getNotes(sessionId),
      ]);
      useUIStore.getState().setFlowFilter(null);
      set({
        currentSession: session,
        packets,
        alerts,
        bookmarks,
        notes,
        statistics: null,
        isActive: false,
        isPaused: false,
        isMock: false,
        isLoading: false,
      });
      useNotificationStore.getState().success('Session opened', `${session.name} • ${packets.length.toLocaleString()} packets`);
    } catch (error) {
      set({ error: String(error), isLoading: false });
      useNotificationStore.getState().error('Failed to open session', String(error));
    }
  },

  deleteSession: async (sessionId) => {
    try {
      await tauriApi.deleteSession(sessionId);
      const { currentSession } = get();
      set({
        sessions: get().sessions.filter((s) => s.id !== sessionId),
        // Don't leave the deleted session's data on screen.
        ...(currentSession?.id === sessionId
          ? { currentSession: null, packets: [], alerts: [], bookmarks: [], notes: [], statistics: null }
          : {}),
      });
      useNotificationStore.getState().success('Session deleted');
    } catch (error) {
      set({ error: String(error) });
      useNotificationStore.getState().error('Failed to delete session', String(error));
    }
  },

  clearError: () => set({ error: null }),

  addPacket: (packet) => {
    const limit = useSettingsStore.getState().maxPacketsInMemory;
    const packets = get().packets;
    const newPackets = packets.length >= limit
      ? [...packets.slice(-limit + 1), packet]
      : [...packets, packet];
    set({ packets: newPackets });
  },

  addAlert: (alert) => {
    set({ alerts: [...get().alerts, alert] });
    if (alert.severity === 'critical' || alert.severity === 'high') {
      useNotificationStore.getState().warning(alert.title, alert.description);
    }
  },

  updateStatistics: (stats) => {
    set({ statistics: stats });
  },

  dismissAlert: async (alertId) => {
    try {
      await tauriApi.dismissAlert(alertId);
      set({ alerts: get().alerts.filter((a) => a.id !== alertId) });
    } catch (error) {
      set({ error: String(error) });
    }
  },

  addBookmark: async (packetId, title, description) => {
    const { currentSession } = get();
    if (!currentSession) return;
    try {
      const bookmark = await tauriApi.addBookmark(currentSession.id, packetId, title, description);
      set({ bookmarks: [...get().bookmarks, bookmark] });
      useNotificationStore.getState().success('Bookmark added', title);
    } catch (error) {
      set({ error: String(error) });
      useNotificationStore.getState().error('Failed to add bookmark', String(error));
    }
  },

  removeBookmark: async (bookmarkId) => {
    try {
      await tauriApi.removeBookmark(bookmarkId);
      set({ bookmarks: get().bookmarks.filter((b) => b.id !== bookmarkId) });
    } catch (error) {
      set({ error: String(error) });
    }
  },

  addNote: async (packetId, content, tags) => {
    const { currentSession } = get();
    if (!currentSession) return;
    try {
      const note = await tauriApi.addNote(currentSession.id, packetId, content, tags);
      set({ notes: [...get().notes, note] });
      useNotificationStore.getState().success('Note saved');
    } catch (error) {
      set({ error: String(error) });
      useNotificationStore.getState().error('Failed to save note', String(error));
    }
  },

  clearPackets: () => set({ packets: [], alerts: [] }),
}));
