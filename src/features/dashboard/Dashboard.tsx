import { useEffect, useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import {
  Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis,
  PieChart, Pie, Cell, BarChart, Bar, CartesianGrid,
} from 'recharts';
import {
  Activity, ArrowRight, ArrowLeftRight, AlertTriangle, Search,
  Radio, Clock, Network, Server, Globe, Zap, AlertCircle,
} from 'lucide-react';
import { useCaptureStore } from '@/stores/capture-store';
import { Card, CardHeader, CardTitle, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import {
  formatBytes, formatBitsPerSecond, formatPacketsPerSecond, formatDuration, cn,
} from '@/lib/utils';
import type { Alert } from '@/types';

const CHART_COLORS = ['#0A84FF', '#30D158', '#FFD60A', '#FF453A', '#BF5AF2', '#64D2FF', '#FF9F0A', '#8E8E93'];

export function Dashboard() {
  const isActive = useCaptureStore((s) => s.isActive);
  const isPaused = useCaptureStore((s) => s.isPaused);
  const isMock = useCaptureStore((s) => s.isMock);
  const packets = useCaptureStore((s) => s.packets);
  const alerts = useCaptureStore((s) => s.alerts);
  const selectedInterface = useCaptureStore((s) => s.selectedInterface);
  const statistics = useCaptureStore((s) => s.statistics);

  // The bandwidth chart is driven by real `capture-status` updates emitted by
  // the backend every second while a capture is active.
  const [bandwidthData, setBandwidthData] = useState<{ time: string; in: number; out: number }[]>([]);

  useEffect(() => {
    if (!statistics) return;
    const now = new Date();
    setBandwidthData((prev) => {
      const newData = {
        time: now.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' }),
        in: statistics.bytesPerSecond,
        out: 0,
      };
      return [...prev.slice(-29), newData];
    });
  }, [statistics]);

  // When no live capture is running the backend emits no statistics, so fall
  // back to values derived from the packets still held in memory.
  const stats = statistics ?? {
    totalPackets: packets.length,
    totalBytes: packets.reduce((sum, p) => sum + p.length, 0),
    packetsPerSecond: 0,
    bytesPerSecond: 0,
    protocolDistribution: [],
    topTalkers: [],
    activeConnections: 0,
    dnsQueries: 0,
    alerts: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    captureDuration: 0,
    droppedPackets: 0,
  };
  const activeAlerts = alerts.length;
  const criticalAlerts = alerts.filter((a) => a.severity === 'critical').length;

  return (
    <div className="page-container">
      <div className="main-content">
        <DashboardHeader isActive={isActive} isPaused={isPaused} />

        {/* Top Stat Cards */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
          <StatCard
            icon={Radio}
            label="Capture Status"
            value={isActive ? (isPaused ? 'Paused' : 'Active') : 'Idle'}
            subvalue={
              isActive
                ? isMock
                  ? 'Simulated traffic'
                  : selectedInterface?.displayName ?? 'Live traffic'
                : 'No active capture'
            }
            color={isActive && !isPaused ? 'success' : 'neutral'}
            delay={0}
          />
          <StatCard
            icon={Activity}
            label="Packet Rate"
            value={isActive ? formatPacketsPerSecond(stats.packetsPerSecond) : '—'}
            subvalue={`${stats.totalPackets.toLocaleString()} total`}
            color="info"
            delay={0.05}
          />
          <StatCard
            icon={Zap}
            label="Bandwidth"
            value={isActive ? formatBitsPerSecond(stats.bytesPerSecond * 8) : '—'}
            subvalue={`${formatBytes(stats.totalBytes)} transferred`}
            color="info"
            delay={0.1}
          />
          <StatCard
            icon={AlertTriangle}
            label="Active Alerts"
            value={activeAlerts.toString()}
            subvalue={`${criticalAlerts} critical`}
            color={criticalAlerts > 0 ? 'critical' : 'neutral'}
            delay={0.15}
          />
        </div>

        {/* Interface & System Stats */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
          <StatBadge icon={Network} label="Interface" value={isMock ? 'Simulated' : selectedInterface?.displayName ?? 'Not selected'} subvalue={isMock ? 'Mock Mode' : selectedInterface?.addresses[0]?.ip ?? 'N/A'} delay={0.15} />
          <StatBadge icon={ArrowLeftRight} label="Active Connections" value={stats.activeConnections.toLocaleString()} subvalue="Unique flows" delay={0.2} />
          <StatBadge icon={Search} label="DNS Queries" value={stats.dnsQueries.toLocaleString()} subvalue="This capture" delay={0.25} />
          <StatBadge icon={Clock} label="Duration" value={stats.captureDuration > 0 ? formatDuration(stats.captureDuration * 1000) : '—'} subvalue={`${stats.droppedPackets} dropped`} delay={0.3} />
        </div>

        {/* Charts Row */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 mb-6">
          <BandwidthChart data={bandwidthData} />
          <ProtocolDonutChart data={stats.protocolDistribution} />
        </div>

        {/* Bottom Widgets */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <TopTalkersWidget data={stats.topTalkers} />
          <AlertSummaryWidget alerts={alerts} stats={stats.alerts} />
        </div>

        {/* Active Connections & DNS */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 mt-4">
          <ActiveConnectionsWidget count={stats.activeConnections} packets={packets} />
          <DnsQueryWidget packets={packets} totalQueries={stats.dnsQueries} />
        </div>
      </div>
    </div>
  );
}

function DashboardHeader({ isActive, isPaused }: { isActive: boolean; isPaused: boolean }) {
  return (
    <motion.div
      className="flex items-center justify-between mb-6"
      initial={{ opacity: 0, y: -10 }}
      animate={{ opacity: 1, y: 0 }}
    >
      <div>
        <h1 className="text-3xl font-bold text-text-primary tracking-tight">Dashboard</h1>
        <p className="text-text-secondary mt-1">Capture and alert overview</p>
      </div>
      <div className="flex items-center gap-2">
        <Badge variant={isActive && !isPaused ? 'success' : 'neutral'}>
          <div className={cn('w-2 h-2 rounded-full', isActive && !isPaused ? 'bg-success' : 'bg-border')} />
          {isActive ? (isPaused ? 'Paused' : 'Live') : 'Not Capturing'}
        </Badge>
      </div>
    </motion.div>
  );
}

function StatCard({ icon: Icon, label, value, subvalue, color, delay }: {
  icon: typeof Activity; label: string; value: string; subvalue: string;
  color: 'primary' | 'success' | 'warning' | 'critical' | 'info' | 'neutral'; delay: number;
}) {
  const colorMap = {
    primary: 'text-primary bg-primary/10 border-primary/20',
    success: 'text-success bg-success/10 border-success/20',
    warning: 'text-warning bg-warning/10 border-warning/20',
    critical: 'text-critical bg-critical/10 border-critical/20',
    info: 'text-info bg-info/10 border-info/20',
    neutral: 'text-text-secondary bg-surface-elevated border-border',
  };
  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay }}>
      <Card hover className="p-5">
        <div className="flex items-center justify-between mb-3">
          <p className="text-sm text-text-secondary font-medium">{label}</p>
          <div className={cn('w-9 h-9 rounded-xl border flex items-center justify-center', colorMap[color])}>
            <Icon className="w-4 h-4" />
          </div>
        </div>
        <p className="text-2xl font-bold text-text-primary">{value}</p>
        <p className="text-xs text-text-tertiary mt-1">{subvalue}</p>
      </Card>
    </motion.div>
  );
}

function StatBadge({ icon: Icon, label, value, subvalue, delay }: {
  icon: typeof Activity; label: string; value: string; subvalue: string; delay: number;
}) {
  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay }}>
      <Card className="p-4 flex items-center gap-3">
        <div className="w-10 h-10 rounded-xl bg-surface-elevated border border-border flex items-center justify-center flex-shrink-0">
          <Icon className="w-5 h-5 text-text-secondary" />
        </div>
        <div className="min-w-0 flex-1">
          <p className="text-xs text-text-tertiary">{label}</p>
          <p className="text-sm font-semibold text-text-primary truncate">{value}</p>
          <p className="text-xs text-text-tertiary truncate font-mono">{subvalue}</p>
        </div>
      </Card>
    </motion.div>
  );
}

function BandwidthChart({ data }: { data: { time: string; in: number; out: number }[] }) {
  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.3 }} className="lg:col-span-2">
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between">
            <div>
              <CardTitle>Bandwidth</CardTitle>
              <p className="text-sm text-text-secondary mt-1">Inbound / Outbound traffic over time</p>
            </div>
            <div className="flex items-center gap-4">
              <div className="flex items-center gap-2">
                <div className="w-3 h-3 rounded-full bg-primary" />
                <span className="text-xs text-text-secondary">In</span>
              </div>
              <div className="flex items-center gap-2">
                <div className="w-3 h-3 rounded-full bg-success" />
                <span className="text-xs text-text-secondary">Out</span>
              </div>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <ResponsiveContainer width="100%" height={240}>
            <AreaChart data={data}>
              <defs>
                <linearGradient id="colorIn" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#0A84FF" stopOpacity={0.3} />
                  <stop offset="95%" stopColor="#0A84FF" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="colorOut" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#30D158" stopOpacity={0.3} />
                  <stop offset="95%" stopColor="#30D158" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#2A2E39" vertical={false} />
              <XAxis dataKey="time" stroke="#48484A" fontSize={11} tickLine={false} axisLine={false} />
              <YAxis stroke="#48484A" fontSize={11} tickLine={false} axisLine={false} tickFormatter={(v) => formatBytes(v)} />
              <Tooltip
                contentStyle={{ backgroundColor: '#121419', border: '1px solid #2A2E39', borderRadius: 12, color: '#fff' }}
                labelStyle={{ color: '#8E8E93' }}
                formatter={(value) => formatBytes(Number(value))}
              />
              <Area type="monotone" dataKey="in" stroke="#0A84FF" strokeWidth={2} fill="url(#colorIn)" />
              <Area type="monotone" dataKey="out" stroke="#30D158" strokeWidth={2} fill="url(#colorOut)" />
            </AreaChart>
          </ResponsiveContainer>
        </CardContent>
      </Card>
    </motion.div>
  );
}

function ProtocolDonutChart({ data }: { data: { protocol: string; count: number; percentage: number }[] }) {
  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.35 }}>
      <Card>
        <CardHeader>
          <CardTitle>Protocol Distribution</CardTitle>
          <p className="text-sm text-text-secondary">Traffic by protocol</p>
        </CardHeader>
        <CardContent>
          <ResponsiveContainer width="100%" height={240}>
            <PieChart>
              <Pie
                data={data}
                dataKey="count"
                nameKey="protocol"
                cx="50%"
                cy="50%"
                innerRadius={50}
                outerRadius={90}
                paddingAngle={2}
              >
                {data.map((_, i) => (
                  <Cell key={i} fill={CHART_COLORS[i % CHART_COLORS.length]} stroke="#121419" strokeWidth={2} />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{ backgroundColor: '#121419', border: '1px solid #2A2E39', borderRadius: 12, color: '#fff' }}
                formatter={(value, name) => [`${value} packets`, String(name)]}
              />
            </PieChart>
          </ResponsiveContainer>
          <div className="grid grid-cols-2 gap-2 mt-3">
            {data.slice(0, 6).map((item, i) => (
              <div key={item.protocol} className="flex items-center gap-2 text-xs">
                <div className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: CHART_COLORS[i] }} />
                <span className="text-text-secondary flex-1">{item.protocol}</span>
                <span className="text-text-tertiary font-mono">{item.percentage.toFixed(1)}%</span>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </motion.div>
  );
}

function TopTalkersWidget({ data }: { data: { ip: string; packetsSent: number; packetsReceived: number; bytesSent: number; bytesReceived: number }[] }) {
  const chartData = useMemo(() =>
    data.map((t) => ({ ip: t.ip.split('.').slice(-2).join('.'), sent: t.bytesSent, received: t.bytesReceived })),
    [data]
  );
  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.4 }}>
      <Card>
        <CardHeader>
          <CardTitle>Top Talkers</CardTitle>
          <p className="text-sm text-text-secondary">Most active endpoints</p>
        </CardHeader>
        <CardContent>
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={chartData} layout="vertical">
              <CartesianGrid strokeDasharray="3 3" stroke="#2A2E39" horizontal={false} />
              <XAxis type="number" stroke="#48484A" fontSize={10} tickLine={false} axisLine={false} tickFormatter={(v) => formatBytes(v)} />
              <YAxis type="category" dataKey="ip" stroke="#48484A" fontSize={11} tickLine={false} axisLine={false} width={60} />
              <Tooltip
                contentStyle={{ backgroundColor: '#121419', border: '1px solid #2A2E39', borderRadius: 12, color: '#fff' }}
                formatter={(value) => formatBytes(Number(value))}
              />
              <Bar dataKey="sent" fill="#0A84FF" radius={[0, 4, 4, 0]} />
              <Bar dataKey="received" fill="#30D158" radius={[0, 4, 4, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </CardContent>
      </Card>
    </motion.div>
  );
}

function AlertSummaryWidget({ alerts, stats }: { alerts: Alert[]; stats: { critical: number; high: number; medium: number; low: number; info: number } }) {
  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.45 }}>
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between">
            <div>
              <CardTitle>Security Alerts</CardTitle>
              <p className="text-sm text-text-secondary mt-1">Detected anomalies</p>
            </div>
            <AlertCircle className="w-5 h-5 text-warning" />
          </div>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-4 gap-3">
            {[
              { label: 'Critical', value: stats.critical, color: 'text-critical', bg: 'bg-critical/10' },
              { label: 'High', value: stats.high, color: 'text-red-400', bg: 'bg-red-500/10' },
              { label: 'Medium', value: stats.medium, color: 'text-warning', bg: 'bg-warning/10' },
              { label: 'Low', value: stats.low, color: 'text-info', bg: 'bg-info/10' },
            ].map((item) => (
              <div key={item.label} className="text-center">
                <div className={cn('rounded-xl p-3 mb-2', item.bg)}>
                  <p className={cn('text-2xl font-bold', item.color)}>{item.value}</p>
                </div>
                <p className="text-xs text-text-secondary">{item.label}</p>
              </div>
            ))}
          </div>
          {alerts.length > 0 && (
            <div className="mt-4 pt-4 border-t border-border">
              <p className="text-xs text-text-tertiary mb-2">Recent alerts</p>
              <div className="space-y-1.5">
                {alerts.slice(0, 3).map((alert) => (
                  <div key={alert.id} className="flex items-center gap-2 text-xs">
                    <div className={cn('w-2 h-2 rounded-full',
                      alert.severity === 'critical' ? 'bg-critical' :
                      alert.severity === 'high' ? 'bg-red-400' :
                      alert.severity === 'medium' ? 'bg-warning' : 'bg-info')} />
                    <span className="text-text-secondary truncate">{alert.ruleName ?? `Alert ${alert.severity}`}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </motion.div>
  );
}

function ActiveConnectionsWidget({ count, packets }: { count: number; packets: { ipv4?: { sourceIp: string; destinationIp: string } }[] }) {
  const connections = useMemo(() => {
    const seen = new Set<string>();
    const result: { source: string; dest: string }[] = [];
    for (const p of packets) {
      if (p.ipv4) {
        const key = `${p.ipv4.sourceIp}-${p.ipv4.destinationIp}`;
        if (!seen.has(key)) {
          seen.add(key);
          result.push({ source: p.ipv4.sourceIp, dest: p.ipv4.destinationIp });
        }
      }
    }
    return result.slice(0, 5);
  }, [packets]);

  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.5 }}>
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between">
            <div>
              <CardTitle>Active Connections</CardTitle>
              <p className="text-sm text-text-secondary mt-1">{count} total connections</p>
            </div>
            <Server className="w-5 h-5 text-text-tertiary" />
          </div>
        </CardHeader>
        <CardContent>
          {connections.length > 0 ? (
            <div className="space-y-2">
              {connections.map((c, i) => (
                <div key={i} className="flex items-center gap-2 text-xs font-mono">
                  <span className="text-text-secondary">{c.source}</span>
                  <ArrowRight className="w-3 h-3 text-text-tertiary" />
                  <span className="text-text-primary">{c.dest}</span>
                </div>
              ))}
            </div>
          ) : (
            <EmptyState icon={Server} title="No active connections" description="Start a capture to see connections" />
          )}
        </CardContent>
      </Card>
    </motion.div>
  );
}

function DnsQueryWidget({ packets, totalQueries }: { packets: { dns?: { questions: { name: string }[] } }[]; totalQueries: number }) {
  const queries = useMemo(() => {
    return packets
      .filter((p) => p.dns && p.dns.questions.length > 0)
      .slice(0, 5)
      .map((p) => p.dns!.questions[0].name);
  }, [packets]);

  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.55 }}>
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between">
            <div>
              <CardTitle>Recent DNS Queries</CardTitle>
              <p className="text-sm text-text-secondary mt-1">{totalQueries.toLocaleString()} total queries</p>
            </div>
            <Globe className="w-5 h-5 text-text-tertiary" />
          </div>
        </CardHeader>
        <CardContent>
          {queries.length > 0 ? (
            <div className="space-y-2">
              {queries.map((q, i) => (
                <div key={i} className="flex items-center gap-2 text-sm font-mono">
                  <Globe className="w-3.5 h-3.5 text-info" />
                  <span className="text-text-secondary truncate">{q}</span>
                </div>
              ))}
            </div>
          ) : (
            <EmptyState icon={Globe} title="No DNS queries" description="DNS queries will appear here during capture" />
          )}
        </CardContent>
      </Card>
    </motion.div>
  );
}

function EmptyState({ icon: Icon, title, description }: { icon: typeof Server; title: string; description: string }) {
  return (
    <div className="empty-state py-8">
      <Icon className="empty-state-icon" />
      <p className="empty-state-title text-sm">{title}</p>
      <p className="empty-state-description text-xs">{description}</p>
    </div>
  );
}