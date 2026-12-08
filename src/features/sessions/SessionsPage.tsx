import { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import {
  FolderClock, Plus, Download, Trash2, FileText, Clock,
  Activity, AlertTriangle, Tag, Loader2, CheckCircle2, FolderOpen, Upload,
} from 'lucide-react';
import { Card } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Dialog } from '@/components/ui/dialog';
import { open, save } from '@tauri-apps/plugin-dialog';
import { useCaptureStore } from '@/stores/capture-store';
import { useUIStore } from '@/stores/ui-store';
import { useSettingsStore } from '@/stores/settings-store';
import { tauriApi, isTauriRuntime } from '@/lib/tauri';
import { cn, formatDateTime, formatDuration, formatBytes } from '@/lib/utils';
import type { CaptureSession } from '@/types';

export function SessionsPage() {
  const sessions = useCaptureStore((s) => s.sessions);
  const loadSessions = useCaptureStore((s) => s.loadSessions);
  const openSession = useCaptureStore((s) => s.openSession);
  const isActive = useCaptureStore((s) => s.isActive);
  const deleteSession = useCaptureStore((s) => s.deleteSession);
  const setCurrentPage = useUIStore((s) => s.setCurrentPage);
  const redactByDefault = useSettingsStore((s) => s.redactByDefault);

  const [showReportDialog, setShowReportDialog] = useState(false);
  const [selectedSession, setSelectedSession] = useState<CaptureSession | null>(null);
  const [reportText, setReportText] = useState<string>('');
  const [isReportLoading, setIsReportLoading] = useState(false);
  const [isExporting, setIsExporting] = useState(false);
  const [isImporting, setIsImporting] = useState(false);
  const [sessionToDelete, setSessionToDelete] = useState<CaptureSession | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    loadSessions().catch(() => {});
  }, [loadSessions]);

  const handleReport = async (session: CaptureSession) => {
    setSelectedSession(session);
    setShowReportDialog(true);
    setReportText('');
    setIsReportLoading(true);
    try {
      const report = await tauriApi.generateReport(session.id);
      setReportText(report);
    } catch (error) {
      setReportText(`Failed to generate report: ${error}`);
    } finally {
      setIsReportLoading(false);
    }
  };

  const handleExport = async (session: CaptureSession) => {
    setIsExporting(true);
    try {
      if (!isTauriRuntime()) {
        // No native save dialog in a plain browser — download directly.
        const filename = `aegiscapture-${session.id.slice(0, 8)}.json`;
        await tauriApi.exportData(session.id, 'json', false, redactByDefault, filename);
        setNotice(`Downloaded ${filename}`);
      } else {
        const path = await save({
          defaultPath: `aegiscapture-${session.id.slice(0, 8)}.json`,
          filters: [
            { name: 'JSON', extensions: ['json'] },
            { name: 'CSV', extensions: ['csv'] },
          ],
        });
        if (!path) return;
        const format = path.toLowerCase().endsWith('.csv') ? 'csv' : 'json';
        await tauriApi.exportData(session.id, format, false, redactByDefault, path);
        setNotice(`Exported to ${path}`);
      }
      setTimeout(() => setNotice(null), 4000);
    } catch (error) {
      setNotice(`Export failed: ${error}`);
      setTimeout(() => setNotice(null), 4000);
    } finally {
      setIsExporting(false);
    }
  };

  const handleDelete = async (session: CaptureSession) => {
    setSessionToDelete(null);
    try {
      await deleteSession(session.id);
      setNotice(`Deleted session "${session.name}"`);
      setTimeout(() => setNotice(null), 4000);
    } catch (error) {
      setNotice(`Delete failed: ${error}`);
      setTimeout(() => setNotice(null), 4000);
    }
  };

  const handleImportPcap = async () => {
    if (!isTauriRuntime()) {
      setNotice('PCAP import is available in the desktop app.');
      setTimeout(() => setNotice(null), 4000);
      return;
    }
    const path = await open({
      multiple: false,
      filters: [{ name: 'PCAP capture', extensions: ['pcap'] }],
    });
    if (!path || typeof path !== 'string') return;
    setIsImporting(true);
    try {
      const session = await tauriApi.importPcap(path);
      await loadSessions();
      await openSession(session.id);
      if (!useCaptureStore.getState().error) setCurrentPage('capture');
    } catch (error) {
      setNotice(`Import failed: ${error}`);
      setTimeout(() => setNotice(null), 5000);
    } finally {
      setIsImporting(false);
    }
  };

  const handleOpen = async (session: CaptureSession) => {
    await openSession(session.id);
    if (!useCaptureStore.getState().error) {
      setCurrentPage('capture');
    }
  };

  const handlePcap = async (session: CaptureSession) => {
    setIsExporting(true);
    try {
      const filename = `aegiscapture-${session.id.slice(0, 8)}.pcap`;
      if (!isTauriRuntime()) {
        await tauriApi.exportData(session.id, 'pcap', true, false, filename);
        setNotice(`Downloaded ${filename}`);
      } else {
        const path = await save({
          defaultPath: filename,
          filters: [{ name: 'PCAP', extensions: ['pcap'] }],
        });
        if (!path) return;
        await tauriApi.exportData(session.id, 'pcap', true, false, path);
        setNotice(`Exported to ${path}`);
      }
      setTimeout(() => setNotice(null), 4000);
    } catch (error) {
      setNotice(`PCAP export failed: ${error}`);
      setTimeout(() => setNotice(null), 4000);
    } finally {
      setIsExporting(false);
    }
  };

  const totalPackets = sessions.reduce((sum, s) => sum + s.packetCount, 0);
  const totalBytes = sessions.reduce((sum, s) => sum + s.byteCount, 0);
  const totalDuration = sessions.reduce((sum, s) => sum + s.duration, 0);

  return (
    <div className="page-container">
      <div className="main-content">
        <motion.div className="flex items-center justify-between mb-6" initial={{ opacity: 0, y: -10 }} animate={{ opacity: 1, y: 0 }}>
          <div>
            <h1 className="text-3xl font-bold text-text-primary tracking-tight">Sessions & Reports</h1>
            <p className="text-text-secondary mt-1">Saved capture sessions and incident reports</p>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="secondary" onClick={handleImportPcap} disabled={isImporting}>
              {isImporting ? <Loader2 className="w-4 h-4 animate-spin" /> : <Upload className="w-4 h-4" />}
              {isImporting ? 'Importing…' : 'Import PCAP'}
            </Button>
            <Button onClick={() => setCurrentPage('capture')}>
              <Plus className="w-4 h-4" />
              New Capture
            </Button>
          </div>
        </motion.div>

        {notice && (
          <motion.div
            initial={{ opacity: 0, y: -8 }}
            animate={{ opacity: 1, y: 0 }}
            className="mb-4 p-3 rounded-xl bg-success/10 border border-success/20 text-sm text-success flex items-center gap-2"
          >
            <CheckCircle2 className="w-4 h-4" />
            {notice}
          </motion.div>
        )}

        {/* Stats */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
          <SessionStat icon={FolderClock} label="Total Sessions" value={sessions.length.toString()} delay={0} />
          <SessionStat icon={Activity} label="Total Packets" value={totalPackets.toLocaleString()} delay={0.05} />
          <SessionStat icon={AlertTriangle} label="Total Data" value={formatBytes(totalBytes)} delay={0.1} />
          <SessionStat icon={Clock} label="Total Duration" value={formatDuration(totalDuration * 1000)} delay={0.15} />
        </div>

        {/* Sessions List */}
        {sessions.length === 0 ? (
          <Card className="p-12">
            <div className="empty-state">
              <FolderClock className="empty-state-icon" />
              <p className="empty-state-title">No capture sessions yet</p>
              <p className="empty-state-description">
                Start a capture and stop it to have it saved here for later review.
              </p>
            </div>
          </Card>
        ) : (
          <div className="space-y-3">
            {sessions.map((session, i) => (
              <SessionCard
                key={session.id}
                session={session}
                delay={i * 0.05}
                isExporting={isExporting}
                canOpen={!isActive}
                onOpen={() => handleOpen(session)}
                onReport={() => handleReport(session)}
                onExport={() => handleExport(session)}
                onPcap={() => handlePcap(session)}
                onDelete={() => setSessionToDelete(session)}
              />
            ))}
          </div>
        )}
      </div>

      {/* Report Dialog */}
      <Dialog
        open={showReportDialog}
        onClose={() => setShowReportDialog(false)}
        title="Incident Report"
        description={selectedSession?.name}
        className="max-w-3xl max-h-[80vh] overflow-auto"
      >
        <div className="space-y-4">
          {selectedSession && (
            <div className="glass-card p-4 grid grid-cols-2 gap-3">
              <MetadataItem label="Interface" value={selectedSession.interfaceName} />
              <MetadataItem label="Start Time" value={formatDateTime(selectedSession.startTime)} />
              <MetadataItem label="Duration" value={formatDuration(selectedSession.duration * 1000)} />
              <MetadataItem label="Packets" value={selectedSession.packetCount.toLocaleString()} />
            </div>
          )}
          <div className="glass-card p-4">
            <p className="text-xs text-text-tertiary uppercase font-medium mb-2">Generated Report</p>
            {isReportLoading ? (
              <div className="flex items-center gap-2 text-sm text-text-secondary py-8 justify-center">
                <Loader2 className="w-4 h-4 animate-spin" />
                Generating report...
              </div>
            ) : (
              <pre className="whitespace-pre-wrap font-mono text-xs text-text-primary leading-relaxed">
                {reportText}
              </pre>
            )}
          </div>
          <div className="flex gap-3 pt-1">
            <Button variant="secondary" onClick={() => window.print()} className="flex-1">
              <FileText className="w-4 h-4" />
              Print
            </Button>
          </div>
        </div>
      </Dialog>

      {/* Delete confirmation */}
      <Dialog
        open={sessionToDelete !== null}
        onClose={() => setSessionToDelete(null)}
        title="Delete session?"
        description={sessionToDelete?.name}
      >
        <p className="text-sm text-text-secondary">
          This permanently deletes the session and its packets, alerts, bookmarks and notes.
        </p>
        <div className="flex gap-3 pt-5">
          <Button variant="secondary" onClick={() => setSessionToDelete(null)} className="flex-1">
            Cancel
          </Button>
          <Button
            variant="danger"
            className="flex-1"
            onClick={() => sessionToDelete && handleDelete(sessionToDelete)}
          >
            <Trash2 className="w-4 h-4" />
            Delete
          </Button>
        </div>
      </Dialog>
    </div>
  );
}

function SessionStat({ icon: Icon, label, value, delay }: { icon: typeof FolderClock; label: string; value: string; delay: number }) {
  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay }}>
      <Card className="p-4">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-surface-elevated border border-border flex items-center justify-center">
            <Icon className="w-5 h-5 text-text-secondary" />
          </div>
          <div>
            <p className="text-xs text-text-tertiary">{label}</p>
            <p className="text-lg font-semibold text-text-primary">{value}</p>
          </div>
        </div>
      </Card>
    </motion.div>
  );
}

function SessionCard({ session, delay, isExporting, canOpen, onOpen, onReport, onExport, onPcap, onDelete }: {
  session: CaptureSession; delay: number; isExporting: boolean; canOpen: boolean;
  onOpen: () => void; onReport: () => void; onExport: () => void; onPcap: () => void; onDelete: () => void;
}) {
  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay }}>
      <Card hover className="p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-3 mb-2">
              <div className="w-10 h-10 rounded-xl bg-primary/10 border border-primary/20 flex items-center justify-center flex-shrink-0">
                <FileText className="w-5 h-5 text-primary" />
              </div>
              <div>
                <h3 className="font-semibold text-text-primary">{session.name}</h3>
                <p className="text-xs text-text-tertiary font-mono">
                  {session.interfaceName} • {formatDateTime(session.startTime)}
                </p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-3 text-xs text-text-secondary">
              <span className="flex items-center gap-1">
                <Activity className="w-3.5 h-3.5" />
                {session.packetCount.toLocaleString()} packets
              </span>
              <span className="flex items-center gap-1">
                <AlertTriangle className="w-3.5 h-3.5" />
                {formatBytes(session.byteCount)}
              </span>
              <span className="flex items-center gap-1">
                <Clock className="w-3.5 h-3.5" />
                {formatDuration(session.duration * 1000)}
              </span>
              <span className={cn(
                'flex items-center gap-1 px-2 py-0.5 rounded-full border',
                session.status === 'active'
                  ? 'bg-success/10 text-success border-success/20'
                  : session.status === 'paused'
                    ? 'bg-warning/10 text-warning border-warning/20'
                    : 'bg-surface-elevated text-text-secondary border-border'
              )}>
                {session.status}
              </span>
            </div>
            {session.tags.length > 0 && (
              <div className="flex flex-wrap gap-1.5 mt-3">
                {session.tags.map((tag) => (
                  <Badge key={tag} variant="neutral" className="text-[10px]">
                    <Tag className="w-2.5 h-2.5" />
                    {tag}
                  </Badge>
                ))}
              </div>
            )}
          </div>
          <div className="flex items-center gap-2 flex-shrink-0">
            <Button variant="secondary" size="sm" onClick={onOpen} disabled={!canOpen} title={canOpen ? 'Open this session' : 'Stop the active capture first'}>
              <FolderOpen className="w-3.5 h-3.5" />
              Open
            </Button>
            <Button variant="secondary" size="sm" onClick={onReport}>
              <FileText className="w-3.5 h-3.5" />
              Report
            </Button>
            <Button variant="ghost" size="sm" onClick={onPcap} disabled={isExporting} title="Export as PCAP">
              <Download className="w-3.5 h-3.5" />
              PCAP
            </Button>
            <Button variant="ghost" size="icon" onClick={onExport} disabled={isExporting} aria-label="Export session">
              <Download className="w-4 h-4" />
            </Button>
            <Button variant="ghost" size="icon" onClick={onDelete} aria-label="Delete session" className="text-critical hover:text-critical">
              <Trash2 className="w-4 h-4" />
            </Button>
          </div>
        </div>
      </Card>
    </motion.div>
  );
}

function MetadataItem({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <p className="text-xs text-text-tertiary">{label}</p>
      <p className="text-sm text-text-primary font-mono">{value}</p>
    </div>
  );
}
