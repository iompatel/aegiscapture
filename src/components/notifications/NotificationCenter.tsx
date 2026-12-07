import { useEffect } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { CheckCircle2, XCircle, AlertTriangle, Info, X } from 'lucide-react';
import { useNotificationStore, type Notification, type NotificationType } from '@/stores/notification-store';

const AUTO_DISMISS_MS: Record<NotificationType, number> = {
  success: 4000,
  info: 4000,
  warning: 6000,
  error: 8000,
};

const ICONS: Record<NotificationType, typeof Info> = {
  success: CheckCircle2,
  error: XCircle,
  warning: AlertTriangle,
  info: Info,
};

const ACCENT: Record<NotificationType, string> = {
  success: 'var(--color-success)',
  error: 'var(--color-critical)',
  warning: 'var(--color-warning)',
  info: 'var(--color-accent)',
};

function Toast({ notification }: { notification: Notification }) {
  const dismiss = useNotificationStore((s) => s.dismiss);
  const Icon = ICONS[notification.type];
  const accent = ACCENT[notification.type];

  useEffect(() => {
    const timer = setTimeout(() => dismiss(notification.id), AUTO_DISMISS_MS[notification.type]);
    return () => clearTimeout(timer);
  }, [notification.id, notification.type, dismiss]);

  return (
    <motion.div
      layout
      initial={{ opacity: 0, x: 24, scale: 0.95 }}
      animate={{ opacity: 1, x: 0, scale: 1 }}
      exit={{ opacity: 0, x: 24, scale: 0.95 }}
      transition={{ type: 'spring', stiffness: 400, damping: 32 }}
      role="status"
      aria-live="polite"
      className="glass-card w-[360px] max-w-[calc(100vw-32px)] pointer-events-auto overflow-hidden"
      style={{ borderRadius: 18, boxShadow: '0 12px 40px var(--color-shadow-color-hover)' }}
    >
      {/* Accent edge */}
      <div className="absolute left-0 top-0 bottom-0 w-1" style={{ backgroundColor: accent }} />
      <div className="flex items-start gap-3 py-3 pl-4 pr-3">
        <Icon className="w-5 h-5 mt-0.5 flex-shrink-0" style={{ color: accent }} strokeWidth={2} />
        <div className="flex-1 min-w-0">
          <p className="text-sm font-semibold text-text-primary leading-snug">{notification.title}</p>
          {notification.message && (
            <p className="text-xs text-text-secondary mt-0.5 leading-relaxed">{notification.message}</p>
          )}
        </div>
        <button
          onClick={() => dismiss(notification.id)}
          aria-label="Dismiss notification"
          className="flex-shrink-0 p-1 rounded-lg text-text-tertiary hover:text-text-primary hover:bg-bg-secondary transition-colors"
        >
          <X className="w-4 h-4" />
        </button>
      </div>
    </motion.div>
  );
}

/** Global iOS-inspired notification stack, fixed to the top-right. */
export function NotificationCenter() {
  const notifications = useNotificationStore((s) => s.notifications);

  return (
    <div
      className="fixed top-4 right-4 z-[100] flex flex-col gap-3 pointer-events-none"
      aria-live="polite"
      aria-relevant="additions"
    >
      <AnimatePresence mode="popLayout">
        {notifications.map((n) => (
          <Toast key={n.id} notification={n} />
        ))}
      </AnimatePresence>
    </div>
  );
}
