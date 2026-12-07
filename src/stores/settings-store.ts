import { create } from 'zustand';
import { persist, createJSONStorage } from 'zustand/middleware';
import type { AppSettings } from '@/types';
import { tauriApi } from '@/lib/tauri';

interface SettingsState extends AppSettings {
  setTheme: (theme: AppSettings['theme']) => void;
  setReducedMotion: (enabled: boolean) => void;
  setDataRetentionDays: (days: number) => void;
  setAlertThresholds: (thresholds: Partial<AppSettings['alertThresholds']>) => void;
  setExportDirectory: (dir: string) => void;
  setRedactByDefault: (enabled: boolean) => void;
  setAutoStartCapture: (enabled: boolean) => void;
  setShowPacketNumbers: (enabled: boolean) => void;
  setTimestampFormat: (format: AppSettings['showTimestampFormat']) => void;
  setMaxPacketsInMemory: (value: number) => void;
  resetSettings: () => void;
  loadSettings: (settings: AppSettings) => void;
}

const defaultSettings: AppSettings = {
  theme: 'dark',
  reducedMotion: false,
  dataRetentionDays: 30,
  alertThresholds: {
    dnsQueriesPerSecond: 50,
    failedConnectionsPerMinute: 20,
    outboundDataMBPerMinute: 100,
    connectionsToSameDestination: 100,
    unusualPortThreshold: 32768,
  },
  exportDirectory: '~/Documents/AegisCapture',
  redactByDefault: true,
  autoStartCapture: false,
  showPacketNumbers: true,
  showTimestampFormat: 'absolute',
  maxPacketsInMemory: 10000,
  captureBufferSize: 262144,
};

export const useSettingsStore = create<SettingsState>()(
  persist(
    (set) => ({
      ...defaultSettings,

      setTheme: (theme) => set({ theme }),
      setReducedMotion: (enabled) => set({ reducedMotion: enabled }),
      setDataRetentionDays: (days) =>
        set({
          dataRetentionDays: Number.isFinite(days)
            ? Math.min(365, Math.max(1, Math.round(days)))
            : defaultSettings.dataRetentionDays,
        }),
      setAlertThresholds: (thresholds) =>
        set((state) => ({
          alertThresholds: { ...state.alertThresholds, ...thresholds },
        })),
      setExportDirectory: (dir) => set({ exportDirectory: dir }),
      setRedactByDefault: (enabled) => set({ redactByDefault: enabled }),
      setAutoStartCapture: (enabled) => set({ autoStartCapture: enabled }),
      setShowPacketNumbers: (enabled) => set({ showPacketNumbers: enabled }),
      setTimestampFormat: (format) => set({ showTimestampFormat: format }),
      setMaxPacketsInMemory: (value) =>
        set({
          maxPacketsInMemory: Number.isFinite(value)
            ? Math.min(1_000_000, Math.max(1_000, Math.round(value)))
            : defaultSettings.maxPacketsInMemory,
        }),
      resetSettings: () => set({ ...defaultSettings }),
      loadSettings: (settings) => set({ ...settings }),
    }),
    {
      name: 'aegiscapture-settings',
      storage: createJSONStorage(() => localStorage),
    }
  )
);

/**
 * The Rust side keeps its own copy of the settings for data retention and
 * capture buffer limits. localStorage stays authoritative for the UI, so push
 * the current values on launch and after every change. Returns the
 * unsubscribe function, which is what a `useEffect` cleanup expects.
 */
export function syncSettingsToBackend(): () => void {
  const push = (state: SettingsState) => {
    void tauriApi
      .updateSettings({
        theme: state.theme,
        reducedMotion: state.reducedMotion,
        dataRetentionDays: state.dataRetentionDays,
        alertThresholds: state.alertThresholds,
        exportDirectory: state.exportDirectory,
        redactByDefault: state.redactByDefault,
        autoStartCapture: state.autoStartCapture,
        showPacketNumbers: state.showPacketNumbers,
        showTimestampFormat: state.showTimestampFormat,
        maxPacketsInMemory: state.maxPacketsInMemory,
        captureBufferSize: state.captureBufferSize,
      })
      .catch(() => {
        // Browser demo or a startup race: the UI still runs from localStorage.
      });
  };
  push(useSettingsStore.getState());
  return useSettingsStore.subscribe(push);
}
