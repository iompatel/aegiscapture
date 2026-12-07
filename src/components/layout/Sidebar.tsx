import { motion } from 'framer-motion';
import {
  LayoutDashboard, Radio, Brain, FolderClock, Settings,
  Shield, Activity, ArrowLeftRight,
} from 'lucide-react';
import { useUIStore, type PageId } from '@/stores/ui-store';
import { useCaptureStore } from '@/stores/capture-store';
import { cn } from '@/lib/utils';
import { Badge } from '@/components/ui/badge';

const navItems: { id: PageId; label: string; icon: typeof LayoutDashboard; description: string }[] = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard, description: 'Overview & metrics' },
  { id: 'capture', label: 'Live Capture', icon: Radio, description: 'Real-time packets' },
  { id: 'flows', label: 'Conversations', icon: ArrowLeftRight, description: 'Bidirectional flows' },
  { id: 'intelligence', label: 'Intelligence', icon: Brain, description: 'Alerts & rules' },
  { id: 'sessions', label: 'Sessions', icon: FolderClock, description: 'History & reports' },
  { id: 'settings', label: 'Settings', icon: Settings, description: 'Configuration' },
];

export function Sidebar() {
  const currentPage = useUIStore((s) => s.currentPage);
  const setCurrentPage = useUIStore((s) => s.setCurrentPage);
  const isActive = useCaptureStore((s) => s.isActive);
  const isPaused = useCaptureStore((s) => s.isPaused);
  const alerts = useCaptureStore((s) => s.alerts);
  const packetCount = useCaptureStore((s) => s.packets.length);
  const statistics = useCaptureStore((s) => s.statistics);
  const unreadAlerts = alerts.filter((a) => !a.isRead).length;

  return (
    <aside
      className="w-64 flex-shrink-0 h-full flex flex-col"
      style={{
        backgroundColor: 'var(--color-surface)',
        borderRight: '1px solid var(--color-border-subtle)',
        backdropFilter: 'blur(40px) saturate(180%)',
      }}
    >
      {/* Logo */}
      <div className="px-6 pt-6 pb-2">
        <div className="flex items-center gap-3">
          <div
            className="w-10 h-10 rounded-2xl flex items-center justify-center"
            style={{
              background: 'linear-gradient(135deg, #0071E3 0%, #42A1EC 100%)',
              boxShadow: '0 4px 12px rgba(0, 113, 227, 0.25)',
            }}
          >
            <Shield className="w-5 h-5 text-white" />
          </div>
          <div>
            <h1 className="text-lg font-semibold tracking-tight" style={{ color: 'var(--color-text-primary)' }}>
              AegisCapture
            </h1>
            <p className="text-xs" style={{ color: 'var(--color-text-tertiary)' }}>
              Network Intelligence
            </p>
          </div>
        </div>
      </div>

      {/* Status Indicator */}
      <div className="px-4 py-3">
        <div
          className="flex items-center gap-2.5 px-3 py-2.5 rounded-2xl"
          style={{
            backgroundColor: 'var(--color-bg-secondary)',
            border: '1px solid var(--color-border-subtle)',
          }}
        >
          <div className="relative flex-shrink-0">
            <div
              className={cn(
                'w-2 h-2 rounded-full',
                isActive && !isPaused ? '' : isPaused ? '' : ''
              )}
              style={{
                backgroundColor: isActive && !isPaused ? 'var(--color-success)' : isPaused ? 'var(--color-warning)' : 'var(--color-border)',
              }}
            />
            {isActive && !isPaused && (
              <motion.div
                className="absolute inset-0 rounded-full"
                style={{ backgroundColor: 'var(--color-success)' }}
                animate={{ scale: [1, 1.8], opacity: [0.5, 0] }}
                transition={{ duration: 1.5, repeat: Infinity }}
              />
            )}
          </div>
          <div className="flex-1 min-w-0">
            <p className="text-xs font-medium truncate" style={{ color: 'var(--color-text-primary)' }}>
              {isActive ? (isPaused ? 'Paused' : 'Capturing') : 'Idle'}
            </p>
            <p className="text-[10px] truncate" style={{ color: 'var(--color-text-tertiary)' }}>
              Live Capture • {packetCount.toLocaleString()} pkts
            </p>
          </div>
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 px-3 py-2 space-y-1">
        {navItems.map((item) => {
          const isPage = currentPage === item.id;
          const Icon = item.icon;
          return (
            <button
              key={item.id}
              onClick={() => setCurrentPage(item.id)}
              className={cn(
                'w-full flex items-center gap-3 px-3 py-2.5 rounded-2xl transition-all duration-300 group relative',
              )}
              style={{
                background: isPage ? 'var(--color-bg-secondary)' : 'transparent',
                color: isPage ? 'var(--color-accent)' : 'var(--color-text-secondary)',
              }}
              onMouseEnter={(e) => {
                if (!isPage) {
                  e.currentTarget.style.backgroundColor = 'var(--color-bg-secondary)';
                  e.currentTarget.style.color = 'var(--color-text-primary)';
                }
              }}
              onMouseLeave={(e) => {
                if (!isPage) {
                  e.currentTarget.style.backgroundColor = 'transparent';
                  e.currentTarget.style.color = 'var(--color-text-secondary)';
                }
              }}
              aria-current={isPage ? 'page' : undefined}
            >
              {isPage && (
                <motion.div
                  layoutId="sidebar-active"
                  className="absolute inset-0 rounded-2xl"
                  style={{
                    backgroundColor: 'var(--color-bg-secondary)',
                    border: '1px solid var(--color-border-subtle)',
                  }}
                  transition={{ type: 'spring', damping: 25, stiffness: 300 }}
                />
              )}
              <Icon className="w-5 h-5 relative z-10 flex-shrink-0" strokeWidth={1.5} />
              <div className="flex-1 text-left relative z-10">
                <p className="text-sm font-medium leading-tight">{item.label}</p>
                <p className="text-[11px] leading-tight" style={{ color: 'var(--color-text-tertiary)' }}>
                  {item.description}
                </p>
              </div>
              {item.id === 'intelligence' && unreadAlerts > 0 && (
                <Badge variant="critical" className="relative z-10 text-[10px] px-1.5 py-0.5">
                  {unreadAlerts}
                </Badge>
              )}
            </button>
          );
        })}
      </nav>

      {/* System Status */}
      <div className="p-4" style={{ borderTop: '1px solid var(--color-border-subtle)' }}>
        <div className="glass-card p-3">
          <div className="flex items-center gap-2 mb-2">
            <Activity className="w-4 h-4" style={{ color: 'var(--color-text-tertiary)' }} strokeWidth={1.5} />
            <p className="text-xs font-medium" style={{ color: 'var(--color-text-secondary)' }}>
              System Status
            </p>
          </div>
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[11px]">
              <span style={{ color: 'var(--color-text-tertiary)' }}>CPU</span>
              <span className="font-mono" style={{ color: 'var(--color-success)' }}>
                {statistics?.systemStats ? `${statistics.systemStats.cpuUsage.toFixed(1)}%` : '—'}
              </span>
            </div>
            <div className="flex items-center justify-between text-[11px]">
              <span style={{ color: 'var(--color-text-tertiary)' }}>Memory</span>
              <span className="font-mono" style={{ color: 'var(--color-success)' }}>
                {statistics?.systemStats ? `${statistics.systemStats.memoryUsage.toFixed(1)}%` : '—'}
              </span>
            </div>
            <div className="flex items-center justify-between text-[11px]">
              <span style={{ color: 'var(--color-text-tertiary)' }}>Dropped</span>
              <span className="font-mono" style={{ color: 'var(--color-success)' }}>
                {statistics?.droppedPackets.toLocaleString() ?? '0'}
              </span>
            </div>
          </div>
        </div>
      </div>
    </aside>
  );
}