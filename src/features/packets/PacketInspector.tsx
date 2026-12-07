import { useState, useEffect } from 'react';
import { motion } from 'framer-motion';
import {
  X, Layers, FileX, Type, StickyNote, Bookmark, Download,
  ChevronRight, Copy, Shield, Network, Globe, Server,
} from 'lucide-react';
import { useUIStore } from '@/stores/ui-store';
import { useCaptureStore } from '@/stores/capture-store';
import { useNotificationStore } from '@/stores/notification-store';
import { useSettingsStore } from '@/stores/settings-store';
import { save } from '@tauri-apps/plugin-dialog';
import { isTauriRuntime, tauriApi } from '@/lib/tauri';
import { Button } from '@/components/ui/button';
import { Textarea } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { cn, formatTimestamp, formatBytes, arrayBufferToHex, arrayBufferToAscii } from '@/lib/utils';
import type { AnalystNote, Packet } from '@/types';

type Tab = 'overview' | 'decoded' | 'hex' | 'ascii' | 'notes';

export function PacketInspector() {
  const selectedPacketId = useUIStore((s) => s.selectedPacketId);
  const setInspectorOpen = useUIStore((s) => s.setInspectorOpen);
  const packets = useCaptureStore((s) => s.packets);
  const notes = useCaptureStore((s) => s.notes);
  const addBookmark = useCaptureStore((s) => s.addBookmark);
  const addNote = useCaptureStore((s) => s.addNote);
  const redactByDefault = useSettingsStore((s) => s.redactByDefault);

  const [activeTab, setActiveTab] = useState<Tab>('overview');
  const [noteContent, setNoteContent] = useState('');

  const packet = packets.find((p) => p.id === selectedPacketId);

  // If the selected packet no longer exists (e.g. the session buffer was
  // cleared), close the inspector. This must run in an effect — mutating
  // store state during render causes React to bail out and re-render.
  useEffect(() => {
    if (selectedPacketId && !packet) {
      setInspectorOpen(false);
    }
  }, [selectedPacketId, packet, setInspectorOpen]);

  // Exports the single packet as JSON through the normal export pipeline.
  const exportPacket = async () => {
    if (!packet) return;
    try {
      if (!isTauriRuntime()) {
        // No native save dialog in a plain browser — download directly.
        const blob = new Blob([JSON.stringify(packet, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement('a');
        anchor.href = url;
        anchor.download = `packet-${packet.number}.json`;
        anchor.click();
        URL.revokeObjectURL(url);
      } else {
        const path = await save({
          defaultPath: `packet-${packet.number}.json`,
          filters: [{ name: 'JSON', extensions: ['json'] }],
        });
        if (!path) return;
        await tauriApi.exportData(packet.sessionId, 'json', true, redactByDefault, path, [packet.id]);
      }
      useNotificationStore.getState().success('Packet exported', `packet-${packet.number}.json`);
    } catch (error) {
      useNotificationStore.getState().error('Export failed', String(error));
    }
  };

  if (!packet) return null;

  const tabs = [
    { id: 'overview' as const, label: 'Overview', icon: Layers },
    { id: 'decoded' as const, label: 'Decoded', icon: Network },
    { id: 'hex' as const, label: 'Hex', icon: FileX },
    { id: 'ascii' as const, label: 'ASCII', icon: Type },
    { id: 'notes' as const, label: 'Notes', icon: StickyNote },
  ];

  return (
    <motion.div
      className="fixed right-0 top-0 bottom-0 w-full max-w-2xl glass-card rounded-none border-l border-glass-border z-40 flex flex-col"
      initial={{ x: '100%' }}
      animate={{ x: 0 }}
      exit={{ x: '100%' }}
      transition={{ type: 'spring', damping: 30, stiffness: 300 }}
    >
      {/* Header */}
      <div className="flex items-center justify-between p-4 border-b border-border">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded-lg bg-primary/10 border border-primary/20 flex items-center justify-center">
            <Layers className="w-4 h-4 text-primary" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-text-primary">Packet #{packet.number}</h2>
            <p className="text-xs text-text-tertiary font-mono">{getProtocolName(packet)} • {formatBytes(packet.length)}</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="ghost" size="icon" onClick={() => addBookmark(packet.id, `Packet ${packet.number}`, getPacketInfo(packet))} aria-label="Bookmark packet">
            <Bookmark className="w-4 h-4" />
          </Button>
          <Button variant="ghost" size="icon" onClick={() => exportPacket()} aria-label="Export packet">
            <Download className="w-4 h-4" />
          </Button>
          <Button variant="ghost" size="icon" onClick={() => setInspectorOpen(false)} aria-label="Close inspector">
            <X className="w-4 h-4" />
          </Button>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-1 px-4 py-2 border-b border-border">
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={cn(
                'flex items-center gap-2 px-3 py-2 rounded-lg text-sm transition-colors',
                active ? 'bg-primary/10 text-primary' : 'text-text-secondary hover:text-text-primary hover:bg-surface-elevated'
              )}
            >
              <Icon className="w-4 h-4" />
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* Content */}
      <div className="flex-1 overflow-auto p-4">
        {activeTab === 'overview' && <OverviewTab packet={packet} />}
        {activeTab === 'decoded' && <DecodedTab packet={packet} />}
        {activeTab === 'hex' && <HexTab packet={packet} />}
        {activeTab === 'ascii' && <AsciiTab packet={packet} />}
        {activeTab === 'notes' && (
          <NotesTab
            packet={packet}
            existingNotes={notes.filter((note) => note.packetId === packet.id)}
            content={noteContent}
            onChange={setNoteContent}
            onSave={() => {
              if (noteContent.trim()) {
                addNote(packet.id, noteContent, []);
                setNoteContent('');
              }
            }}
          />
        )}
      </div>
    </motion.div>
  );
}

function OverviewTab({ packet }: { packet: Packet }) {
  const items = [
    { label: 'Packet Number', value: packet.number.toString() },
    { label: 'Timestamp', value: formatTimestamp(packet.timestamp) },
    { label: 'Length', value: `${formatBytes(packet.length)} (${packet.capturedLength} captured)` },
    { label: 'Interface', value: packet.interfaceName },
    { label: 'Protocol', value: getProtocolName(packet) },
    { label: 'Severity', value: packet.severity },
  ];
  return (
    <div className="space-y-4">
      <div className="glass-card p-4">
        <h3 className="text-sm font-semibold text-text-primary mb-3 flex items-center gap-2">
          <Shield className="w-4 h-4 text-primary" />
          General Information
        </h3>
        <div className="space-y-2">
          {items.map((item) => (
            <div key={item.label} className="flex justify-between py-1.5 border-b border-border-subtle last:border-0">
              <span className="text-sm text-text-secondary">{item.label}</span>
              <span className="text-sm text-text-primary font-mono">{item.value}</span>
            </div>
          ))}
        </div>
      </div>

      {packet.ipv4 && (
        <div className="glass-card p-4">
          <h3 className="text-sm font-semibold text-text-primary mb-3 flex items-center gap-2">
            <Network className="w-4 h-4 text-success" />
            Network Information
          </h3>
          <div className="space-y-2">
            <div className="flex justify-between py-1.5 border-b border-border-subtle">
              <span className="text-sm text-text-secondary">Source IP</span>
              <span className="text-sm text-text-primary font-mono">{packet.ipv4.sourceIp}</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-border-subtle">
              <span className="text-sm text-text-secondary">Destination IP</span>
              <span className="text-sm text-text-primary font-mono">{packet.ipv4.destinationIp}</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-border-subtle">
              <span className="text-sm text-text-secondary">TTL</span>
              <span className="text-sm text-text-primary font-mono">{packet.ipv4.ttl}</span>
            </div>
            <div className="flex justify-between py-1.5">
              <span className="text-sm text-text-secondary">Protocol</span>
              <span className="text-sm text-text-primary font-mono">{packet.ipv4.protocolName}</span>
            </div>
          </div>
        </div>
      )}

      {packet.tcp && (
        <div className="glass-card p-4">
          <h3 className="text-sm font-semibold text-text-primary mb-3 flex items-center gap-2">
            <Server className="w-4 h-4 text-info" />
            Transport (TCP)
          </h3>
          <div className="space-y-2">
            <div className="flex justify-between py-1.5 border-b border-border-subtle">
              <span className="text-sm text-text-secondary">Source Port</span>
              <span className="text-sm text-text-primary font-mono">{packet.tcp.sourcePort}</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-border-subtle">
              <span className="text-sm text-text-secondary">Destination Port</span>
              <span className="text-sm text-text-primary font-mono">{packet.tcp.destinationPort}</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-border-subtle">
              <span className="text-sm text-text-secondary">Sequence Number</span>
              <span className="text-sm text-text-primary font-mono">{packet.tcp.sequenceNumber}</span>
            </div>
            <div className="flex justify-between py-1.5">
              <span className="text-sm text-text-secondary">Flags</span>
              <div className="flex gap-1">
                {Object.entries(packet.tcp.flags).filter(([, v]) => v).map(([k]) => (
                  <Badge key={k} variant="info" className="text-[10px]">{k.toUpperCase()}</Badge>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {packet.udp && (
        <div className="glass-card p-4">
          <h3 className="text-sm font-semibold text-text-primary mb-3 flex items-center gap-2">
            <Server className="w-4 h-4 text-info" />
            Transport (UDP)
          </h3>
          <div className="space-y-2">
            <div className="flex justify-between py-1.5 border-b border-border-subtle">
              <span className="text-sm text-text-secondary">Source Port</span>
              <span className="text-sm text-text-primary font-mono">{packet.udp.sourcePort}</span>
            </div>
            <div className="flex justify-between py-1.5">
              <span className="text-sm text-text-secondary">Destination Port</span>
              <span className="text-sm text-text-primary font-mono">{packet.udp.destinationPort}</span>
            </div>
          </div>
        </div>
      )}

      {packet.dns && (
        <div className="glass-card p-4">
          <h3 className="text-sm font-semibold text-text-primary mb-3 flex items-center gap-2">
            <Globe className="w-4 h-4 text-warning" />
            DNS Information
          </h3>
          <div className="space-y-2">
            <div className="flex justify-between py-1.5 border-b border-border-subtle">
              <span className="text-sm text-text-secondary">Type</span>
              <span className="text-sm text-text-primary">{packet.dns.flags.qr ? 'Response' : 'Query'}</span>
            </div>
            {packet.dns.questions.map((q, i) => (
              <div key={i} className="py-1.5 border-b border-border-subtle">
                <p className="text-xs text-text-tertiary mb-1">Question {i + 1}</p>
                <p className="text-sm text-text-primary font-mono">{q.name} ({q.typeName})</p>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function DecodedTab({ packet }: { packet: Packet }) {
  return (
    <div className="space-y-2">
      <DecodedLayer title="Ethernet II" defaultOpen>
        {packet.ethernet && (
          <>
            <DecodedRow label="Source MAC" value={packet.ethernet.sourceMac} />
            <DecodedRow label="Destination MAC" value={packet.ethernet.destinationMac} />
            <DecodedRow label="Ethertype" value={`0x${packet.ethernet.ethertype.toString(16).toUpperCase()} (${packet.ethernet.ethertypeName})`} />
          </>
        )}
      </DecodedLayer>

      <DecodedLayer title="IPv4" defaultOpen>
        {packet.ipv4 && (
          <>
            <DecodedRow label="Version" value={packet.ipv4.version} />
            <DecodedRow label="Header Length" value={`${packet.ipv4.headerLength} bytes`} />
            <DecodedRow label="Total Length" value={packet.ipv4.totalLength} />
            <DecodedRow label="Identification" value={packet.ipv4.identification} />
            <DecodedRow label="TTL" value={packet.ipv4.ttl} />
            <DecodedRow label="Protocol" value={packet.ipv4.protocolName} />
            <DecodedRow label="Source IP" value={packet.ipv4.sourceIp} />
            <DecodedRow label="Destination IP" value={packet.ipv4.destinationIp} />
          </>
        )}
      </DecodedLayer>

      {packet.tcp && (
        <DecodedLayer title="TCP" defaultOpen>
          <DecodedRow label="Source Port" value={packet.tcp.sourcePort} />
          <DecodedRow label="Destination Port" value={packet.tcp.destinationPort} />
          <DecodedRow label="Sequence Number" value={packet.tcp.sequenceNumber} />
          <DecodedRow label="Ack Number" value={packet.tcp.acknowledgmentNumber} />
          <DecodedRow label="Window Size" value={packet.tcp.windowSize} />
        </DecodedLayer>
      )}

      {packet.udp && (
        <DecodedLayer title="UDP" defaultOpen>
          <DecodedRow label="Source Port" value={packet.udp.sourcePort} />
          <DecodedRow label="Destination Port" value={packet.udp.destinationPort} />
          <DecodedRow label="Length" value={packet.udp.length} />
        </DecodedLayer>
      )}

      {packet.dns && (
        <DecodedLayer title="DNS" defaultOpen>
          <DecodedRow label="ID" value={packet.dns.id} />
          <DecodedRow label="Type" value={packet.dns.flags.qr ? 'Response' : 'Query'} />
          {packet.dns.questions.map((q, i) => (
            <DecodedRow key={i} label={`Question ${i + 1}`} value={`${q.name} (${q.typeName})`} />
          ))}
        </DecodedLayer>
      )}

      {packet.http && (
        <DecodedLayer title="HTTP" defaultOpen>
          {packet.http.isRequest ? (
            <>
              <DecodedRow label="Method" value={packet.http.method} />
              <DecodedRow label="URL" value={packet.http.url} />
              <DecodedRow label="Version" value={packet.http.version} />
            </>
          ) : (
            <>
              <DecodedRow label="Status Code" value={packet.http.statusCode} />
              <DecodedRow label="Status Text" value={packet.http.statusText} />
            </>
          )}
        </DecodedLayer>
      )}
    </div>
  );
}

function DecodedLayer({ title, children, defaultOpen = false }: { title: string; children: React.ReactNode; defaultOpen?: boolean }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="glass-card overflow-hidden">
      <button
        onClick={() => setOpen(!open)}
        className="w-full flex items-center gap-2 p-3 text-left hover:bg-surface-elevated/50 transition-colors"
      >
        <ChevronRight className={cn('w-4 h-4 text-text-tertiary transition-transform', open && 'rotate-90')} />
        <span className="text-sm font-semibold text-text-primary">{title}</span>
      </button>
      {open && (
        <motion.div initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} className="px-3 pb-3">
          <div className="space-y-1 pl-6">{children}</div>
        </motion.div>
      )}
    </div>
  );
}

function DecodedRow({ label, value }: { label: string; value: unknown }) {
  return (
    <div className="flex justify-between py-1 text-xs">
      <span className="text-text-secondary">{label}:</span>
      <span className="text-text-primary font-mono">{String(value)}</span>
    </div>
  );
}

function HexTab({ packet }: { packet: Packet }) {
  const hex = arrayBufferToHex(packet.rawData);
  return (
    <div>
      <div className="flex items-center justify-between mb-2">
        <p className="text-xs text-text-tertiary">Hex View ({packet.length} bytes)</p>
        <Button variant="ghost" size="sm" onClick={() => navigator.clipboard.writeText(hex)}>
          <Copy className="w-3 h-3" />
          Copy
        </Button>
      </div>
      <div className="glass-card p-4 font-mono text-xs text-text-primary overflow-auto whitespace-pre">
        {hex.slice(0, 5000)}
        {hex.length > 5000 && '\n... (truncated)'}
      </div>
    </div>
  );
}

function AsciiTab({ packet }: { packet: Packet }) {
  const ascii = arrayBufferToAscii(packet.rawData);
  return (
    <div>
      <div className="flex items-center justify-between mb-2">
        <p className="text-xs text-text-tertiary">ASCII View</p>
        <Button variant="ghost" size="sm" onClick={() => navigator.clipboard.writeText(ascii)}>
          <Copy className="w-3 h-3" />
          Copy
        </Button>
      </div>
      <div className="glass-card p-4 font-mono text-xs text-text-primary overflow-auto whitespace-pre">
        {ascii.slice(0, 5000)}
        {ascii.length > 5000 && '\n... (truncated)'}
      </div>
    </div>
  );
}

function NotesTab({ packet, existingNotes, content, onChange, onSave }: {
  packet: Packet; existingNotes: AnalystNote[]; content: string;
  onChange: (v: string) => void; onSave: () => void;
}) {
  return (
    <div className="space-y-4">
      {existingNotes.length > 0 && (
        <div className="glass-card p-4">
          <h3 className="text-sm font-semibold text-text-primary mb-3">Saved Notes</h3>
          <div className="space-y-2">
            {existingNotes.map((note) => (
              <div key={note.id} className="p-3 rounded-lg bg-surface-elevated/60 border border-border">
                <p className="text-sm text-text-primary whitespace-pre-wrap">{note.content}</p>
                <p className="text-[10px] text-text-tertiary mt-1">
                  {new Date(note.createdAt).toLocaleString()}
                </p>
              </div>
            ))}
          </div>
        </div>
      )}
      <div className="glass-card p-4">
        <h3 className="text-sm font-semibold text-text-primary mb-3">Analyst Notes</h3>
        <p className="text-xs text-text-tertiary mb-3">Add observations or analysis for packet #{packet.number}</p>
        <Textarea
          value={content}
          onChange={(e) => onChange(e.target.value)}
          placeholder="Enter your analysis notes..."
          className="mb-3"
        />
        <Button onClick={onSave} disabled={!content.trim()} className="w-full">
          Save Note
        </Button>
      </div>
    </div>
  );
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

function getPacketInfo(packet: Packet): string {
  if (packet.dns && packet.dns.questions.length > 0) {
    return `DNS ${packet.dns.flags.qr ? 'Response' : 'Query'} ${packet.dns.questions[0].name}`;
  }
  if (packet.http) {
    return `HTTP ${packet.http.method} ${packet.http.url}`;
  }
  if (packet.tcp) {
    return `${packet.ipv4?.sourceIp}:${packet.tcp.sourcePort} → ${packet.ipv4?.destinationIp}:${packet.tcp.destinationPort}`;
  }
  return 'Unknown';
}