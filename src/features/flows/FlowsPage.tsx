import { useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import {
  ArrowLeftRight, Search, Activity, Clock, HardDrive, Network,
  ListFilter, Waves, FileQuestion,
} from 'lucide-react';
import { useCaptureStore } from '@/stores/capture-store';
import { useUIStore } from '@/stores/ui-store';
import { Card, CardHeader, CardTitle, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Dialog } from '@/components/ui/dialog';
import { buildFlows, flowToFilter, matchesFlow, type Flow } from '@/lib/flows';
import { buildStream, type StreamMessage } from '@/lib/stream';
import { cn, formatBytes, formatDuration } from '@/lib/utils';
import type { Packet } from '@/types';

export function FlowsPage() {
  const packets = useCaptureStore((s) => s.packets);
  const currentSession = useCaptureStore((s) => s.currentSession);
  const setSelectedPacket = useUIStore((s) => s.setSelectedPacket);
  const setCurrentPage = useUIStore((s) => s.setCurrentPage);
  const setFlowFilter = useUIStore((s) => s.setFlowFilter);
  const [query, setQuery] = useState('');
  const [streamFlow, setStreamFlow] = useState<Flow | null>(null);

  const flows = useMemo(() => buildFlows(packets), [packets]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return flows;
    return flows.filter((flow) =>
      flow.source.toLowerCase().includes(q) ||
      flow.destination.toLowerCase().includes(q) ||
      flow.protocol.toLowerCase().includes(q) ||
      String(flow.sourcePort ?? '').includes(q) ||
      String(flow.destinationPort ?? '').includes(q)
    );
  }, [flows, query]);

  const totals = useMemo(() => {
    const bytes = packets.reduce((sum, p) => sum + p.length, 0);
    const longest = flows.reduce((max, f) => Math.max(max, f.end - f.start), 0);
    return { bytes, longest };
  }, [packets, flows]);

  // Rendering thousands of DOM rows makes the page sluggish; the filter and
  // the byte-descending sort keep the most important conversations on top.
  const visible = filtered.slice(0, 250);

  return (
    <div className="page-container">
      <div className="main-content">
        <motion.div className="flex items-center justify-between mb-6" initial={{ opacity: 0, y: -10 }} animate={{ opacity: 1, y: 0 }}>
          <div>
            <h1 className="text-3xl font-bold text-text-primary tracking-tight">Conversations</h1>
            <p className="text-text-secondary mt-1">
              Bidirectional flows aggregated across the loaded packets
              {currentSession ? ` • ${currentSession.name}` : ''}
            </p>
          </div>
        </motion.div>

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
          <FlowStat icon={Network} label="Conversations" value={flows.length.toLocaleString()} delay={0} />
          <FlowStat icon={Activity} label="Packets" value={packets.length.toLocaleString()} delay={0.05} />
          <FlowStat icon={HardDrive} label="Total Bytes" value={formatBytes(totals.bytes)} delay={0.1} />
          <FlowStat icon={Clock} label="Longest Flow" value={totals.longest ? formatDuration(totals.longest) : '—'} delay={0.15} />
        </div>

        <Card className="overflow-hidden">
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <CardTitle>Top Conversations</CardTitle>
                <p className="text-sm text-text-secondary mt-1">Sorted by bytes transferred; click a flow to inspect its first packet.</p>
              </div>
              <div className="flex items-center gap-2 input-field min-w-[240px]">
                <Search className="w-4 h-4 text-text-tertiary" />
                <input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filter by IP, port, or protocol..."
                  className="bg-transparent text-sm text-text-primary placeholder-text-tertiary outline-none flex-1"
                />
              </div>
            </div>
          </CardHeader>
          <CardContent className="p-0">
            <div className="grid grid-cols-[1fr_90px_90px_100px_100px_88px] gap-2 px-4 py-2 bg-surface-elevated/50 border-y border-border text-xs font-medium text-text-tertiary uppercase tracking-wide">
              <div>Conversation</div>
              <div>Protocol</div>
              <div className="text-right">Packets</div>
              <div className="text-right">Bytes</div>
              <div className="text-right">Duration</div>
              <div className="text-right">Actions</div>
            </div>

            {filtered.length === 0 ? (
              <div className="empty-state py-12">
                <ArrowLeftRight className="empty-state-icon" />
                <p className="empty-state-title">{packets.length === 0 ? 'No packets loaded' : 'No matching conversations'}</p>
                <p className="empty-state-description">
                  {packets.length === 0
                    ? 'Start a capture or open a saved session to explore its conversations.'
                    : 'Try a different IP, port, or protocol.'}
                </p>
              </div>
            ) : (
              <div className="max-h-[calc(100vh-420px)] overflow-auto">
                {visible.map((flow) => (
                  <div
                    key={flow.key}
                    role="button"
                    tabIndex={0}
                    onClick={() => setSelectedPacket(flow.firstPacketId)}
                    onKeyDown={(e) => { if (e.key === 'Enter') setSelectedPacket(flow.firstPacketId); }}
                    className="w-full grid grid-cols-[1fr_90px_90px_100px_100px_88px] gap-2 px-4 py-2.5 border-b border-border/60 text-left text-sm hover:bg-surface-elevated/60 transition-colors cursor-pointer"
                  >
                    <div className="min-w-0 flex items-center gap-2 font-mono text-xs">
                      <span className="text-text-primary truncate">
                        {flow.source}{flow.sourcePort !== undefined ? `:${flow.sourcePort}` : ''}
                      </span>
                      <ArrowLeftRight className="w-3 h-3 text-text-tertiary flex-shrink-0" />
                      <span className="text-text-primary truncate">
                        {flow.destination}{flow.destinationPort !== undefined ? `:${flow.destinationPort}` : ''}
                      </span>
                    </div>
                    <div>
                      <Badge variant="neutral" className="text-[10px]">{flow.protocol}</Badge>
                    </div>
                    <div className="text-right font-mono text-xs text-text-secondary">{flow.packets.toLocaleString()}</div>
                    <div className="text-right font-mono text-xs text-text-secondary">{formatBytes(flow.bytes)}</div>
                    <div className={cn('text-right font-mono text-xs', flow.end > flow.start ? 'text-text-secondary' : 'text-text-tertiary')}>
                      {flow.end > flow.start ? formatDuration(flow.end - flow.start) : '—'}
                    </div>
                    <div className="flex items-center justify-end gap-1">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          setFlowFilter(flowToFilter(flow));
                          setCurrentPage('capture');
                        }}
                        aria-label={`Show packets of this conversation in the packet table`}
                        title="Show these packets in the packet table"
                        className="p-1.5 rounded-md hover:bg-surface-elevated text-text-tertiary hover:text-primary transition-colors"
                      >
                        <ListFilter className="w-3.5 h-3.5" />
                      </button>
                      {(flow.transport === 'TCP' || flow.transport === 'UDP') && (
                        <button
                          onClick={(e) => { e.stopPropagation(); setStreamFlow(flow); }}
                          aria-label="Follow this conversation's stream"
                          title={`Follow ${flow.transport} stream`}
                          className="p-1.5 rounded-md hover:bg-surface-elevated text-text-tertiary hover:text-primary transition-colors"
                        >
                          <Waves className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                  </div>
                ))}
                {filtered.length > visible.length && (
                  <div className="px-4 py-3 text-xs text-text-tertiary">
                    Showing the top {visible.length} of {filtered.length.toLocaleString()} conversations. Use the filter to narrow the list.
                  </div>
                )}
              </div>
            )}
          </CardContent>
        </Card>

        <StreamDialog flow={streamFlow} packets={packets} onClose={() => setStreamFlow(null)} />
      </div>
    </div>
  );
}

function StreamDialog({ flow, packets, onClose }: {
  flow: Flow | null;
  packets: Packet[];
  onClose: () => void;
}) {
  const messages = useMemo<StreamMessage[]>(() => {
    if (!flow) return [];
    const filter = flowToFilter(flow);
    return buildStream(packets, (p) => matchesFlow(p, filter));
  }, [flow, packets]);

  return (
    <Dialog
      open={!!flow}
      onClose={onClose}
      title="Conversation Stream"
      description={flow
        ? `${flow.source}${flow.sourcePort !== undefined ? `:${flow.sourcePort}` : ''} ⇄ ${flow.destination}${flow.destinationPort !== undefined ? `:${flow.destinationPort}` : ''} (${flow.protocol})`
        : ''}
      className="max-w-3xl"
    >
      {messages.length === 0 ? (
        <div className="empty-state py-10">
          <FileQuestion className="empty-state-icon" />
          <p className="empty-state-title">No stream payloads</p>
          <p className="empty-state-description">
            This conversation has no payload bytes — it may be handshakes and acknowledgements only, or its packets are outside the loaded window.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          <p className="text-xs text-text-tertiary">
            {messages.length.toLocaleString()} payload block{messages.length === 1 ? '' : 's'} in capture order; → is the first sender, ← the reply direction. Contiguous packets are merged. Non-printable bytes show as ·.
          </p>
          <div className="font-mono text-xs space-y-1 max-h-[55vh] overflow-auto rounded-lg bg-surface-elevated/60 border border-border p-3">
            {messages.slice(0, 1000).map((message, index) => (
              <div key={index} className="flex gap-2">
                <span className={message.direction === 'out' ? 'text-info flex-shrink-0' : 'text-warning flex-shrink-0'}>
                  {message.direction === 'out' ? '→' : '←'}
                </span>
                <span className="whitespace-pre-wrap break-all text-text-secondary">{message.text}</span>
              </div>
            ))}
            {messages.length > 1000 && (
              <p className="text-text-tertiary pt-2">Showing the first 1000 payloads of {messages.length.toLocaleString()}.</p>
            )}
          </div>
        </div>
      )}
    </Dialog>
  );
}

function FlowStat({ icon: Icon, label, value, delay }: {
  icon: typeof Network; label: string; value: string; delay: number;
}) {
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
