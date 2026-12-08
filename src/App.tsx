import { lazy, Suspense, useEffect } from 'react';
import { AnimatePresence, motion, MotionConfig } from 'framer-motion';
import { useUIStore } from '@/stores/ui-store';
import { useSettingsStore, syncSettingsToBackend } from '@/stores/settings-store';
import { useCaptureStore } from '@/stores/capture-store';
import { LandingPage } from '@/features/landing/LandingPage';
import { Sidebar } from '@/components/layout/Sidebar';
import { AuthorizationDialog } from '@/components/layout/AuthorizationDialog';
import { NotificationCenter } from '@/components/notifications/NotificationCenter';

// Feature pages are code-split so Recharts / TanStack only load when the
// related view is opened, keeping the initial bundle lean.
const Dashboard = lazy(() => import('@/features/dashboard/Dashboard').then((m) => ({ default: m.Dashboard })));
const LiveCapture = lazy(() => import('@/features/capture/LiveCapture').then((m) => ({ default: m.LiveCapture })));
const FlowsPage = lazy(() => import('@/features/flows/FlowsPage').then((m) => ({ default: m.FlowsPage })));
const PacketInspector = lazy(() => import('@/features/packets/PacketInspector').then((m) => ({ default: m.PacketInspector })));
const IntelligencePage = lazy(() => import('@/features/intelligence/IntelligencePage').then((m) => ({ default: m.IntelligencePage })));
const SessionsPage = lazy(() => import('@/features/sessions/SessionsPage').then((m) => ({ default: m.SessionsPage })));
const SettingsPage = lazy(() => import('@/features/settings/SettingsPage').then((m) => ({ default: m.SettingsPage })));

function App() {
  const currentPage = useUIStore((s) => s.currentPage);
  const showAuthorizationDialog = useUIStore((s) => s.showAuthorizationDialog);
  const inspectorOpen = useUIStore((s) => s.inspectorOpen);
  const theme = useSettingsStore((s) => s.theme);
  const reducedMotion = useSettingsStore((s) => s.reducedMotion);
  const loadInterfaces = useCaptureStore((s) => s.loadInterfaces);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
      return;
    }
    if (theme === 'light') {
      root.classList.remove('dark');
      return;
    }
    // "System" should follow the OS when the user changes appearance.
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const apply = () => root.classList.toggle('dark', media.matches);
    apply();
    media.addEventListener('change', apply);
    return () => media.removeEventListener('change', apply);
  }, [theme]);

  useEffect(() => {
    loadInterfaces().catch(() => {});
  }, [loadInterfaces]);

  // Keep the Rust settings copy in step with the persisted UI settings.
  useEffect(() => syncSettingsToBackend(), []);

  const renderPage = () => {
    switch (currentPage) {
      case 'landing': return <LandingPage />;
      case 'dashboard': return <Dashboard />;
      case 'capture': return <LiveCapture />;
      case 'flows': return <FlowsPage />;
      case 'intelligence': return <IntelligencePage />;
      case 'sessions': return <SessionsPage />;
      case 'settings': return <SettingsPage />;
      default: return <LandingPage />;
    }
  };

  if (currentPage === 'landing') {
    return (
      <MotionConfig reducedMotion={reducedMotion ? 'always' : 'user'}>
        <LandingPage />
        <AuthorizationDialog open={showAuthorizationDialog} />
        <NotificationCenter />
      </MotionConfig>
    );
  }

  return (
    <MotionConfig reducedMotion={reducedMotion ? 'always' : 'user'}>
      <div className="flex h-screen w-full overflow-hidden" style={{ backgroundColor: 'var(--color-bg)' }}>
        <AuthorizationDialog open={showAuthorizationDialog} />
        <Sidebar />
        <main className="flex-1 overflow-hidden">
          <AnimatePresence mode="wait">
            <motion.div
              key={currentPage}
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -8 }}
              transition={{ duration: 0.3, ease: [0.16, 1, 0.3, 1] }}
              className="h-full"
            >
              <Suspense fallback={<PageFallback />}>{renderPage()}</Suspense>
            </motion.div>
          </AnimatePresence>
        </main>
        <AnimatePresence>
          {inspectorOpen && (
            <Suspense fallback={null}>
              <PacketInspector />
            </Suspense>
          )}
        </AnimatePresence>
        <NotificationCenter />
      </div>
    </MotionConfig>
  );
}

function PageFallback() {
  return (
    <div className="h-full flex items-center justify-center">
      <div
        className="w-6 h-6 rounded-full border-2 border-t-transparent animate-spin"
        style={{ borderColor: 'var(--color-border)', borderTopColor: 'var(--color-accent)' }}
        role="status"
        aria-label="Loading"
      />
    </div>
  );
}

export default App;