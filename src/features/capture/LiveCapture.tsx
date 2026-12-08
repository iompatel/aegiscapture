import { useState, useMemo, useRef, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
  Radio, Play, Pause, Square, Filter, Search, Bookmark, Download,
  Network, AlertTriangle, RefreshCw, ChevronDown, Shield, Wifi, Sparkles,
  Trash2, ArrowLeftRight, X,
} from 'lucide-react';
import { save } from '@tauri-apps/plugin-dialog';
import { useCaptureStore } from '@/stores/capture-store';
import { useUIStore } from '@/stores/ui-store';
import { useNotificationStore } from '@/stores/notification-store';
import { useSettingsStore } from '@/stores/settings-store';
import { Card } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Dialog } from '@/components/ui/dialog';
import { cn, formatTimestamp, formatBytes, parseBPFFilter } from '@/lib/utils';
import { matchesFlow } from '@/lib/flows';
import { tauriApi, isTauriRuntime } from '@/lib/tauri';
import { useVirtualizer } from '@tanstack/react-virtual';
import type { AppSettings, Packet } from '@/types';

const FILTER_EXAMPLES = ['tcp', 'udp', 'dns', 'port 443', 'host 192.168.1.10', 'port 80 and host 10.0.0.1'];

export function LiveCapture() {
  const {
    interfaces, selectedInterface, selectInterface, filter, setFilter,
    isActive, isPaused, isMock,
    startCapture, startMockCapture, pauseCapture, resumeCapture, stopCapture,
    packets, error, clearError, loadInterfaces, isLoading,
    currentSession, bookmarks, loadSessionData, removeBookmark,
  } = useCaptureStore();
  const setSelectedPacket = useUIStore((s) => s.setSelectedPacket);
  const setShowAuthorizationDialog = useUIStore((s) => s.setShowAuthorizationDialog);
  const authorizationAccepted = useUIStore((s) => s.authorizationAccepted);
  const flowFilter = useUIStore((s) => s.flowFilter);
  const setFlowFilter = useUIStore((s) => s.setFlowFilter);
  const showPacketNumbers = useSettingsStore((s) => s.showPacketNumbers);
  const timestampFormat = useSettingsStore((s) => s.showTimestampFormat);
  const redactByDefault = useSettingsStore((s) => s.redactByDefault);

  const [showConfirmDialog, setShowConfirmDialog] = useState(false);
  const [showInterfaceMenu, setShowInterfaceMenu] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [showFilterError, setShowFilterError] = useState(false);
  const [filterError, setFilterError] = useState('');
  const [simulateMode, setSimulateMode] = useState(false);
  const [showBookmarks, setShowBookmarks] = useState(false);
  const [isExporting, setIsExporting] = useState(false);
  const tableRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    loadInterfaces();
  }, [loadInterfaces]);

  const handleStart = () => {
    // Simulated traffic is not a real network capture, so it needs neither an
    // interface nor an authorization gate — just the confirmation.
    if (!simulateMode) {
      if (!authorizationAccepted) {
        setShowAuthorizationDialog(true);
        return;
      }
      const validation = parseBPFFilter(filter);
      if (!validation.valid) {
        setShowFilterError(true);
        setFilterError(validation.error ?? 'Invalid filter');
        return;
      }
    }
    setShowConfirmDialog(true);
  };

  const confirmStart = async () => {
    setShowConfirmDialog(false);
    if (simulateMode) {
      await startMockCapture(60);
    } else {
      await startCapture();
    }
  };

  const openBookmarks = () => {
    setShowBookmarks(true);
    if (currentSession) {
      loadSessionData(currentSession.id).catch(() => {});
    }
  };

  const handleExport = async () => {
    if (!currentSession || isExporting) return;
    const filename = `aegiscapture-${currentSession.id.slice(0, 8)}.json`;
    setIsExporting(true);
    try {
      if (!isTauriRuntime()) {
        await tauriApi.exportData(currentSession.id, 'json', false, redactByDefault, filename);
        useNotificationStore.getState().success('Capture exported', filename);
      } else {
        const path = await save({
          defaultPath: filename,
          filters: [
            { name: 'JSON', extensions: ['json'] },
            { name: 'CSV', extensions: ['csv'] },
            { name: 'PCAP', extensions: ['pcap'] },
          ],
        });
        if (!path) return;
        const lower = path.toLowerCase();
        const format = lower.endsWith('.pcap') ? 'pcap' : lower.endsWith('.csv') ? 'csv' : 'json';
        await tauriApi.exportData(currentSession.id, format, false, redactByDefault, path);
        useNotificationStore.getState().success('Capture exported', path);
      }
    } catch (error) {
      useNotificationStore.getState().error('Export failed', String(error));
    } finally {
      setIsExporting(false);
    }
  };

  const filteredPackets = useMemo(() => {
    // Conversation filter picked on the Flows page narrows the list first.
    let list = flowFilter ? packets.filter((p) => matchesFlow(p, flowFilter)) : packets;
    if (searchQuery) {
      const query = searchQuery.toLowerCase();
      list = list.filter((p) => {
        const info = getPacketInfo(p).toLowerCase();
        return (
          p.ipv4?.sourceIp.toLowerCase().includes(query) ||
          p.ipv4?.destinationIp.toLowerCase().includes(query) ||
          info.includes(query) ||
          (p.dns?.questions[0]?.name.toLowerCase().includes(query) ?? false)
        );
      });
    }
    return list;
  }, [packets, searchQuery, flowFilter]);

  const rowVirtualizer = useVirtualizer({
    count: filteredPackets.length,
    getScrollElement: () => tableRef.current,
    estimateSize: () => 44,
    overscan: 20,
  });

  return (
    <div className="page-container">
      <div className="main-content">
        <CaptureHeader
          isActive={isActive}
          isPaused={isPaused}
          isMock={isMock}
          loadedSessionName={isActive ? undefined : currentSession?.name}
        />

        {/* Controls Bar */}
        {/* `relative z-30` lifts this card's stacking context (created by its
            backdrop-blur glass) above the packet table card, so the interface
            dropdown is never covered when it opens. */}
        <Card className="p-4 mb-4 relative z-30">
          <div className="flex flex-wrap items-center gap-3">
            {/* Interface Selector */}
            <div className="relative">
              <button
                onClick={() => setShowInterfaceMenu(!showInterfaceMenu)}
                disabled={isActive || simulateMode}
                className="input-field flex items-center gap-2 min-w-[200px] disabled:opacity-60"
              >
                <Network className="w-4 h-4 text-text-tertiary" />
                <span className="flex-1 text-left truncate">
                  {simulateMode ? 'Simulated traffic' : selectedInterface ? selectedInterface.displayName : 'Select interface'}
                </span>
                <ChevronDown className="w-4 h-4 text-text-tertiary" />
              </button>
              <AnimatePresence>
                {showInterfaceMenu && (
                  <motion.div
                    className="absolute top-full mt-2 w-full glass-card p-2 z-50"
                    initial={{ opacity: 0, y: -10 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: -10 }}
                  >
                    {interfaces.map((iface) => (
                      <button
                        key={iface.name}
                        onClick={() => {
                          selectInterface(iface);
                          setShowInterfaceMenu(false);
                        }}
                        className={cn(
                          'w-full flex items-center gap-3 px-3 py-2 rounded-lg transition-colors text-left',
                          selectedInterface?.name === iface.name
                            ? 'bg-primary/10 text-primary'
                            : 'hover:bg-surface-elevated text-text-secondary'
                        )}
                      >
                        <Wifi className={cn('w-4 h-4', iface.isUp ? 'text-success' : 'text-text-tertiary')} />
                        <div className="flex-1 min-w-0">
                          <p className="text-sm font-medium truncate">{iface.displayName}</p>
                          <p className="text-xs text-text-tertiary truncate font-mono">{iface.addresses[0]?.ip}</p>
                        </div>
                        {iface.isUp && <Badge variant="success" className="text-[10px]">UP</Badge>}
                      </button>
                    ))}
                  </motion.div>
                )}
              </AnimatePresence>
            </div>

            {/* Filter Input */}
            <div className="relative flex-1 min-w-[300px]">
              <Filter className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-text-tertiary" />
              <input
                type="text"
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                placeholder="BPF filter (e.g., tcp, port 443)"
                aria-label="BPF filter"
                className="input-field pl-10"
                disabled={isActive || simulateMode}
              />
              <div className="flex gap-1 mt-1.5 flex-wrap">
                {FILTER_EXAMPLES.slice(0, 4).map((ex) => (
                  <button
                    key={ex}
                    onClick={() => setFilter(ex)}
                    className="text-[10px] px-2 py-0.5 rounded-full bg-surface-elevated text-text-tertiary hover:text-text-secondary border border-border transition-colors font-mono"
                  >
                    {ex}
                  </button>
                ))}
              </div>
            </div>

            {/* Simulated traffic toggle */}
            <div
              className="flex items-center gap-2.5 px-3 py-2 rounded-2xl border"
              style={{
                backgroundColor: 'var(--color-bg-secondary)',
                borderColor: 'var(--color-border-subtle)',
                opacity: isActive ? 0.5 : 1,
              }}
              title="Generate simulated traffic for demoing without capture privileges"
            >
              <button
                role="switch"
                aria-checked={simulateMode}
                aria-label="Simulated traffic mode"
                onClick={() => setSimulateMode(!simulateMode)}
                disabled={isActive}
                className="relative inline-flex h-6 w-11 items-center rounded-full transition-colors disabled:cursor-not-allowed"
                style={{
                  backgroundColor: simulateMode ? 'var(--color-success)' : 'var(--color-border)',
                }}
              >
                <motion.span
                  className="inline-block h-5 w-5 rounded-full bg-white shadow"
                  animate={{ x: simulateMode ? 22 : 2 }}
                  transition={{ type: 'spring', stiffness: 500, damping: 30 }}
                />
              </button>
              <div className="leading-tight">
                <p className="text-xs font-medium" style={{ color: 'var(--color-text-primary)' }}>
                  Simulated
                </p>
                <p className="text-[10px]" style={{ color: 'var(--color-text-tertiary)' }}>
                  No root needed
                </p>
              </div>
            </div>

            {/* Capture Controls */}
            <div className="flex items-center gap-2">
              {!isActive ? (
                <Button onClick={handleStart} disabled={isLoading} className="min-w-[120px]">
                  <Play className="w-4 h-4" />
                  Start
                </Button>
              ) : (
                <>
                  {isPaused ? (
                    <Button variant="secondary" onClick={resumeCapture}>
                      <Play className="w-4 h-4" />
                      Resume
                    </Button>
                  ) : (
                    <Button variant="secondary" onClick={pauseCapture}>
                      <Pause className="w-4 h-4" />
                      Pause
                    </Button>
                  )}
                  <Button variant="danger" onClick={stopCapture}>
                    <Square className="w-4 h-4" />
                    Stop
                  </Button>
                </>
              )}
            </div>
          </div>

          {showFilterError && (
            <motion.div
              className="mt-3 p-3 bg-critical/10 border border-critical/20 rounded-lg flex items-center gap-2"
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: 'auto' }}
            >
              <AlertTriangle className="w-4 h-4 text-critical" />
              <span className="text-sm text-critical">{filterError}</span>
              <button onClick={() => setShowFilterError(false)} className="ml-auto text-critical">×</button>
            </motion.div>
          )}
          {error && (
            <motion.div
              className="mt-3 p-3 bg-critical/10 border border-critical/20 rounded-lg flex items-center gap-2"
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: 'auto' }}
            >
              <AlertTriangle className="w-4 h-4 text-critical" />
              <span className="text-sm text-critical">{error}</span>
              <button onClick={clearError} className="ml-auto text-critical">×</button>
            </motion.div>
          )}
        </Card>

        {/* Capture Status Bar */}
        {isActive && (
          <CaptureStatusBar packetCount={packets.length} isActive={isActive} isPaused={isPaused} />
        )}

        {/* Conversation filter chip (set from the Flows page) */}
        {flowFilter && (
          <div className="mb-3">
            <span className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-primary/10 border border-primary/20 text-xs font-mono text-primary">
              <ArrowLeftRight className="w-3 h-3" />
              {flowFilter.sourceIp}{flowFilter.sourcePort !== undefined ? `:${flowFilter.sourcePort}` : ''}
              {' ⇄ '}
              {flowFilter.destinationIp}{flowFilter.destinationPort !== undefined ? `:${flowFilter.destinationPort}` : ''}
              <span className="text-[10px] uppercase tracking-wide text-text-tertiary">{flowFilter.protocol}</span>
              <button
                onClick={() => setFlowFilter(null)}
                aria-label="Clear conversation filter"
                className="rounded-full p-0.5 hover:bg-primary/20 transition-colors"
              >
                <X className="w-3 h-3" />
              </button>
            </span>
          </div>
        )}

        {/* Packet Table */}
        <Card className="p-0 overflow-hidden">
          <div className="toolbar border-b border-border">
            <div className="flex items-center gap-2">
              <Search className="w-4 h-4 text-text-tertiary" />
              <input
                type="text"
                placeholder="Search packets..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="bg-transparent text-sm text-text-primary placeholder-text-tertiary outline-none flex-1 min-w-[200px]"
              />
            </div>
            <div className="flex items-center gap-2">
              <Button variant="ghost" size="sm" onClick={openBookmarks} aria-label="Open bookmarks">
                <Bookmark className="w-3.5 h-3.5" />
                Bookmarks
                {bookmarks.length > 0 && (
                  <Badge variant="info" className="text-[10px] px-1.5 py-0.5">{bookmarks.length}</Badge>
                )}
              </Button>
              <Button
                variant="ghost"
                size="sm"
                onClick={handleExport}
                disabled={!currentSession || isExporting}
                aria-label="Export capture"
              >
                <Download className="w-3.5 h-3.5" />
                {isExporting ? 'Exporting…' : 'Export'}
              </Button>
            </div>
          </div>

          {/* Table Header */}
          <div className={cn('grid gap-2 px-4 py-2 bg-surface-elevated/50 border-b border-border text-xs font-medium text-text-tertiary uppercase tracking-wide', packetGridClass(showPacketNumbers))}>
            {showPacketNumbers && <div>No.</div>}
            <div>Time</div>
            <div>Source</div>
            <div>Destination</div>
            <div>Protocol</div>
            <div>Length</div>
            <div>Info</div>
            <div>Severity</div>
          </div>

          {/* Virtualized Packet List */}
          <div ref={tableRef} className="overflow-auto" style={{ height: 'calc(100vh - 420px)', minHeight: '300px' }}>
            {filteredPackets.length === 0 ? (
              <EmptyState isActive={isActive} hasFilter={!!flowFilter || !!searchQuery} />
            ) : (
              <div style={{ height: rowVirtualizer.getTotalSize(), position: 'relative' }}>
                {rowVirtualizer.getVirtualItems().map((virtualRow) => {
                  const packet = filteredPackets[virtualRow.index];
                  return (
                    <div
                      key={packet.id}
                      style={{
                        position: 'absolute',
                        top: 0,
                        left: 0,
                        width: '100%',
                        transform: `translateY(${virtualRow.start}px)`,
                      }}
                    >
                      <PacketRow
                        packet={packet}
                        onClick={() => setSelectedPacket(packet.id)}
                        showNumber={showPacketNumbers}
                        timestampFormat={timestampFormat}
                      />
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </Card>
      </div>

      {/* Confirmation Dialog */}
      <Dialog
        open={showConfirmDialog}
        onClose={() => setShowConfirmDialog(false)}
        title="Confirm Capture"
        description="Please confirm you want to start capturing network traffic."
      >
        <div className="space-y-4">
          <div className="glass-card p-4">
            <div className="flex items-center gap-3 mb-3">
              <Shield className="w-5 h-5 text-primary" />
              <h4 className="font-semibold text-text-primary">Authorization Required</h4>
            </div>
            <p className="text-sm text-text-secondary mb-3">
              You are about to capture network traffic on the following interface. Ensure you have proper authorization.
            </p>
            <div className="bg-surface-elevated rounded-lg p-3 space-y-2">
              <div className="flex justify-between">
                <span className="text-text-tertiary text-sm">Interface:</span>
                <span className="text-text-primary text-sm font-medium">
                  {simulateMode ? 'Simulated Traffic' : (selectedInterface?.displayName ?? 'Not selected')}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-text-tertiary text-sm">IP Address:</span>
                <span className="text-text-primary text-sm font-mono">
                  {selectedInterface?.addresses[0]?.ip ?? 'N/A'}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-text-tertiary text-sm">Filter:</span>
                <span className="text-text-primary text-sm font-mono">{filter || 'none'}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-text-tertiary text-sm">Mode:</span>
                <span className="text-text-primary text-sm font-medium">
                  {simulateMode ? 'Simulated Traffic (demo)' : 'Live Capture'}
                </span>
              </div>
            </div>
          </div>
          <div className="flex gap-3">
            <Button onClick={confirmStart} className="flex-1">
              Start Capture
            </Button>
            <Button variant="ghost" onClick={() => setShowConfirmDialog(false)}>
              Cancel
            </Button>
          </div>
        </div>
      </Dialog>

      {/* Bookmarks */}
      <Dialog
        open={showBookmarks}
        onClose={() => setShowBookmarks(false)}
        title="Bookmarks"
        description="Packets you flagged during this capture"
        className="max-w-xl"
      >
        {bookmarks.length === 0 ? (
          <div className="empty-state py-10">
            <Bookmark className="empty-state-icon" />
            <p className="empty-state-title">No bookmarks yet</p>
            <p className="empty-state-description">
              Open a packet and click the bookmark icon to save it here.
            </p>
          </div>
        ) : (
          <div className="space-y-2 max-h-[60vh] overflow-auto">
            {bookmarks.map((bookmark) => (
              <div
                key={bookmark.id}
                className="flex items-center gap-3 p-3 rounded-xl"
                style={{
                  backgroundColor: 'var(--color-bg-secondary)',
                  border: '1px solid var(--color-border-subtle)',
                }}
              >
                <button
                  onClick={() => {
                    setSelectedPacket(bookmark.packetId);
                    setShowBookmarks(false);
                  }}
                  className="flex-1 min-w-0 text-left"
                >
                  <p className="text-sm font-medium text-text-primary truncate">{bookmark.title}</p>
                  <p className="text-xs text-text-secondary truncate">{bookmark.description || 'No description'}</p>
                  <p className="text-[10px] text-text-tertiary mt-1">{formatTimestamp(bookmark.createdAt)}</p>
                </button>
                <Button
                  variant="ghost"
                  size="icon"
                  onClick={() => removeBookmark(bookmark.id)}
                  aria-label={`Delete bookmark ${bookmark.title}`}
                >
                  <Trash2 className="w-4 h-4" />
                </Button>
              </div>
            ))}
          </div>
        )}
      </Dialog>
    </div>
  );
}

function CaptureHeader({ isActive, isPaused, isMock, loadedSessionName }: {
  isActive: boolean; isPaused: boolean; isMock: boolean; loadedSessionName?: string;
}) {
  return (
    <motion.div className="flex items-center justify-between mb-6" initial={{ opacity: 0, y: -10 }} animate={{ opacity: 1, y: 0 }}>
      <div>
        <h1 className="text-3xl font-bold text-text-primary tracking-tight">Live Capture</h1>
        <p className="text-text-secondary mt-1">
          {isActive
            ? (isMock ? 'Simulated traffic for demonstration' : 'Real-time packet capture and monitoring')
            : loadedSessionName
              ? `Viewing saved session: ${loadedSessionName}`
              : 'Real-time packet capture and monitoring'}
        </p>
      </div>
      <div className="flex items-center gap-2">
        {isMock && (
          <Badge variant="neutral">
            <Sparkles className="w-3.5 h-3.5" />
            Simulated
          </Badge>
        )}
        <Badge variant={isActive ? (isPaused ? 'warning' : 'success') : 'neutral'}>
          <Radio className="w-3.5 h-3.5" />
          {isActive ? (isPaused ? 'Paused' : 'Capturing') : 'Idle'}
        </Badge>
      </div>
    </motion.div>
  );
}

function CaptureStatusBar({ packetCount, isActive, isPaused }: { packetCount: number; isActive: boolean; isPaused: boolean }) {
  return (
    <motion.div className="mb-4" initial={{ opacity: 0, height: 0 }} animate={{ opacity: 1, height: 'auto' }}>
      <div className="glass-card p-3 flex items-center gap-4">
        <div className="flex items-center gap-2">
          <div className="relative">
            <div className={cn('w-2.5 h-2.5 rounded-full', isPaused ? 'bg-warning' : 'bg-success')} />
            {isActive && !isPaused && (
              <motion.div
                className="absolute inset-0 rounded-full bg-success"
                animate={{ scale: [1, 2], opacity: [0.6, 0] }}
                transition={{ duration: 1.5, repeat: Infinity }}
              />
            )}
          </div>
          <span className="text-sm font-medium text-text-primary">{isPaused ? 'Capture Paused' : 'Capture Active'}</span>
        </div>
        <div className="h-4 w-px bg-border" />
        <span className="text-sm text-text-secondary">{packetCount.toLocaleString()} packets captured</span>
      </div>
    </motion.div>
  );
}

/** Header and rows share this template so hiding the number column stays aligned. */
function packetGridClass(showNumbers: boolean): string {
  return showNumbers
    ? 'grid-cols-[60px_140px_140px_140px_80px_80px_1fr_80px]'
    : 'grid-cols-[140px_140px_140px_80px_80px_1fr_80px]';
}

function PacketRow({ packet, onClick, showNumber, timestampFormat }: { packet: Packet; onClick: () => void; showNumber: boolean; timestampFormat: AppSettings['showTimestampFormat'] }) {
  const info = getPacketInfo(packet);
  const severityClass = cn(
    'px-2 py-0.5 rounded-full text-[10px] font-medium border',
    packet.severity === 'critical' ? 'bg-critical/10 text-critical border-critical/20' :
    packet.severity === 'high' ? 'bg-red-500/10 text-red-400 border-red-500/20' :
    packet.severity === 'medium' ? 'bg-warning/10 text-warning border-warning/20' :
    packet.severity === 'low' ? 'bg-blue-500/10 text-blue-400 border-blue-500/20' :
    'bg-info/10 text-info border-info/20'
  );
  return (
    <div
      onClick={onClick}
      className={cn('grid gap-2 px-4 h-11 items-center text-xs cursor-pointer hover:bg-surface-elevated/50 transition-colors border-b border-border-subtle', packetGridClass(showNumber))}
    >
      {showNumber && <div className="text-text-tertiary font-mono">{packet.number}</div>}
      <div className="text-text-secondary font-mono">{formatTimestamp(packet.timestamp, timestampFormat)}</div>
      <div className="text-text-primary font-mono truncate">{packet.ipv4?.sourceIp ?? '—'}</div>
      <div className="text-text-primary font-mono truncate">{packet.ipv4?.destinationIp ?? '—'}</div>
      <div className={cn('font-medium', getProtocolColor(packet))}>{getProtocolName(packet)}</div>
      <div className="text-text-secondary font-mono">{formatBytes(packet.length)}</div>
      <div className="text-text-secondary truncate">{info}</div>
      <div><span className={severityClass}>{packet.severity}</span></div>
    </div>
  );
}

function getPacketInfo(packet: Packet): string {
  if (packet.dns && packet.dns.questions.length > 0) {
    const q = packet.dns.questions[0];
    return `DNS ${packet.dns.flags.qr ? 'Response' : 'Query'} ${q.typeName} ${q.name}`;
  }
  if (packet.http) {
    if (packet.http.isRequest) return `HTTP ${packet.http.method} ${packet.http.url}`;
    return `HTTP ${packet.http.statusCode} ${packet.http.statusText}`;
  }
  if (packet.tcp) {
    const flags = [];
    if (packet.tcp.flags.syn) flags.push('SYN');
    if (packet.tcp.flags.ack) flags.push('ACK');
    if (packet.tcp.flags.fin) flags.push('FIN');
    if (packet.tcp.flags.rst) flags.push('RST');
    return `${packet.ipv4?.sourceIp}:${packet.tcp.sourcePort} → ${packet.ipv4?.destinationIp}:${packet.tcp.destinationPort} [${flags.join(',') || '...'}]`;
  }
  if (packet.udp) {
    return `${packet.ipv4?.sourceIp}:${packet.udp.sourcePort} → ${packet.ipv4?.destinationIp}:${packet.udp.destinationPort}`;
  }
  if (packet.icmp) {
    return `ICMP ${packet.icmp.typeName}`;
  }
  return 'Unknown protocol';
}

function getProtocolName(packet: Packet): string {
  if (packet.dns) return 'DNS';
  if (packet.http) return 'HTTP';
  if (packet.tcp) return 'TCP';
  if (packet.udp) return 'UDP';
  if (packet.icmp) return 'ICMP';
  if (packet.ipv4) return 'IPv4';
  return 'Unknown';
}

function getProtocolColor(packet: Packet): string {
  const name = getProtocolName(packet);
  const colors: Record<string, string> = {
    TCP: 'text-blue-400', UDP: 'text-green-400', DNS: 'text-purple-400',
    HTTP: 'text-orange-400', ICMP: 'text-yellow-400', IPv4: 'text-text-secondary',
  };
  return colors[name] ?? 'text-text-secondary';
}

function EmptyState({ isActive, hasFilter }: { isActive: boolean; hasFilter: boolean }) {
  if (hasFilter) {
    return (
      <div className="empty-state">
        <Search className="empty-state-icon" />
        <p className="empty-state-title">No packets match</p>
        <p className="empty-state-description">Clear the conversation or search filter to see all captured packets.</p>
      </div>
    );
  }
  if (isActive) {
    return (
      <div className="empty-state">
        <RefreshCw className="empty-state-icon animate-spin" />
        <p className="empty-state-title">Waiting for packets...</p>
        <p className="empty-state-description">Capture is active. Packets will appear here as they arrive.</p>
      </div>
    );
  }
  return (
    <div className="empty-state">
      <Radio className="empty-state-icon" />
      <p className="empty-state-title">No capture active</p>
      <p className="empty-state-description">
        Select a network interface, set a filter if needed, and click Start to begin capturing.
      </p>
    </div>
  );
}