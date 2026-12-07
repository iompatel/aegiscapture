import { create } from 'zustand';

export type NotificationType = 'success' | 'error' | 'warning' | 'info';

export interface Notification {
  id: string;
  type: NotificationType;
  title: string;
  message?: string;
  timestamp: number;
}

interface NotificationState {
  notifications: Notification[];
  /** Maximum toasts rendered at once; the oldest are evicted. */
  notify: (type: NotificationType, title: string, message?: string) => void;
  success: (title: string, message?: string) => void;
  error: (title: string, message?: string) => void;
  warning: (title: string, message?: string) => void;
  info: (title: string, message?: string) => void;
  dismiss: (id: string) => void;
  clear: () => void;
}

const MAX_TOASTS = 4;

export const useNotificationStore = create<NotificationState>((set, get) => ({
  notifications: [],

  notify: (type, title, message) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const next = [
      { id, type, title, message, timestamp: Date.now() },
      ...get().notifications,
    ].slice(0, MAX_TOASTS);
    set({ notifications: next });
  },

  success: (title, message) => get().notify('success', title, message),
  error: (title, message) => get().notify('error', title, message),
  warning: (title, message) => get().notify('warning', title, message),
  info: (title, message) => get().notify('info', title, message),

  dismiss: (id) => {
    set({ notifications: get().notifications.filter((n) => n.id !== id) });
  },

  clear: () => set({ notifications: [] }),
}));
