import { useEffect, useMemo, useState, type MouseEvent } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
  Brain, AlertTriangle, Info, Shield, Filter, Activity,
  CheckCircle2, AlertCircle, Clock, ArrowRight, Loader2, Crosshair, Download,
} from 'lucide-react';
import { save } from '@tauri-apps/plugin-dialog';
import { useCaptureStore } from '@/stores/capture-store';
import { useUIStore } from '@/stores/ui-store';
import { useNotificationStore } from '@/stores/notification-store';
import { Card, CardHeader, CardTitle, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Toggle } from '@/components/ui/toggle';
import { tauriApi, isTauriRuntime } from '@/lib/tauri';
import { cn } from '@/lib/utils';
import type { Alert, AlertRule, AlertSeverity } from '@/types';

const RULE_ICONS: Record<string, typeof Shield> = {
  'plaintext-protocol': Shield,
  'unusual-port': AlertCircle,
  'failed-connections': Activity,
  'high-dns-freq': Activity,
  'large-outbound': ArrowRight,
  'excessive-connections': Activity,
  'protocol-mismatch': AlertCircle,
};

const RULE_UNITS: Record<string, string> = {
  'unusual-port': 'max port',
  'failed-connections': 'max/min',
  'high-dns-freq': 'max/sec',
  'large-outbound': 'MB/min',
  'excessive-connections': 'max',
};

export function IntelligencePage() {
  const alerts = useCaptureStore((s) => s.alerts);
  const currentSession = useCaptureStore((s) => s.currentSession);
  const [filter, setFilter] = useState<AlertSeverity | 'all'>('all');
  const [showRules, setShowRules] = useState(false);
  const [rules, setRules] = useState<AlertRule[]>([]);
  const [thresholdDrafts, setThresholdDrafts] = useState<Record<string, string>>({});
  const [savingRule, setSavingRule] = useState<string | null>(null);
  const [ruleError, setRuleError] = useState<string | null>(null);
  const [isExportingAlerts, setIsExportingAlerts] = useState(false);

  useEffect(() => {
    let cancelled = false;
    tauriApi.getAlertRules()
      .then((loaded) => {
        if (cancelled) return;
        setRules(loaded);
        setThresholdDrafts(
          Object.fromEntries(
            loaded
              .filter((rule) => typeof rule.threshold === 'number')
              .map((rule) => [rule.id, String(rule.threshold)]),
          ),
        );
      })
      .catch((error) => {
        if (!cancelled) setRuleError(String(error));
      });
    return () => { cancelled = true; };
  }, []);

  const applyRules = (next: AlertRule[], syncedRuleId?: string) => {
    setRules(next);
    setThresholdDrafts((prev) => {
      const merged = { ...prev };
      for (const rule of next) {
        if (typeof rule.threshold !== 'number') continue;
        // Only overwrite the rule that just changed; keep other drafts so a
        // toggle doesn't discard a threshold the user is still typing.
        if (syncedRuleId === undefined || rule.id === syncedRuleId) {
          merged[rule.id] = String(rule.threshold);
        }
      }
      return merged;
    });
  };

  const handleToggle = async (rule: AlertRule, enabled: boolean) => {
    setRuleError(null);
    setSavingRule(rule.id);
    setRules((prev) => prev.map((r) => (r.id === rule.id ? { ...r, enabled } : r)));
    try {
      applyRules(await tauriApi.updateAlertRule(rule.id, enabled), rule.id);
    } catch (error) {
      setRuleError(String(error));
      setRules((prev) => prev.map((r) => (r.id === rule.id ? { ...r, enabled: rule.enabled } : r)));
    } finally {
      setSavingRule(null);
    }
  };

  const commitThreshold = async (rule: AlertRule) => {
    if (typeof rule.threshold !== 'number') return;
    const parsed = Math.round(Number(thresholdDrafts[rule.id]));
    if (!Number.isFinite(parsed)) {
      setThresholdDrafts((prev) => ({ ...prev, [rule.id]: String(rule.threshold) }));
      return;
    }
    // The backend stores a u32, and the unusual-port rule stores a u16.
    const max = rule.id === 'unusual-port' ? 65535 : 0xffffffff;
    const value = Math.min(max, Math.max(1, parsed));
    if (value === rule.threshold) {
      setThresholdDrafts((prev) => ({ ...prev, [rule.id]: String(rule.threshold) }));
      return;
    }
    setRuleError(null);
    setSavingRule(rule.id);
    setRules((prev) => prev.map((r) => (r.id === rule.id ? { ...r, threshold: value } : r)));
    try {
      applyRules(await tauriApi.updateAlertRule(rule.id, undefined, value), rule.id);
    } catch (error) {
      setRuleError(String(error));
      setRules((prev) => prev.map((r) => (r.id === rule.id ? { ...r, threshold: rule.threshold } : r)));
      setThresholdDrafts((prev) => ({ ...prev, [rule.id]: String(rule.threshold) }));
    } finally {
      setSavingRule(null);
    }
  };

  const handleExportAlerts = async () => {
    // After a capture stops the store clears currentSession while the alerts
    // stay on screen; the alerts still know which session they belong to.
    const sessionId = currentSession?.id ?? alerts[0]?.sessionId;
    if (!sessionId) {
      useNotificationStore.getState().error('Nothing to export', 'No session is loaded.');
      return;
    }
    if (alerts.length === 0) {
      useNotificationStore.getState().info('Nothing to export', 'This session has no alerts.');
      return;
    }
    setIsExportingAlerts(true);
    try {
      const base = `aegiscapture-alerts-${sessionId.slice(0, 8)}`;
      let format: 'csv' | 'json' = 'csv';
      let path = `${base}.csv`;
      if (isTauriRuntime()) {
        const chosen = await save({
          defaultPath: `${base}.csv`,
          filters: [
            { name: 'CSV', extensions: ['csv'] },
            { name: 'JSON', extensions: ['json'] },
          ],
        });
        if (!chosen) return;
        path = chosen;
        if (path.toLowerCase().endsWith('.json')) format = 'json';
        else if (!path.toLowerCase().endsWith('.csv')) path += '.csv';
      }
      await tauriApi.exportAlerts(sessionId, format, path);
      useNotificationStore.getState().success('Alerts exported', `${alerts.length} alerts saved as ${format.toUpperCase()}`);
    } catch (error) {
      useNotificationStore.getState().error('Export failed', String(error));
    } finally {
      setIsExportingAlerts(false);
    }
  };

  // Alerts come exclusively from the backend alert engine — never fabricated.
  const displayAlerts = alerts;

  const filteredAlerts = useMemo(() => {
    if (filter === 'all') return displayAlerts;
    return displayAlerts.filter((a) => a.severity === filter);
  }, [displayAlerts, filter]);

  const alertStats = useMemo(() => {
    const stats = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: displayAlerts.length };
    displayAlerts.forEach((a) => {
      stats[a.severity as keyof typeof stats]++;
    });
    return stats;
  }, [displayAlerts]);

  return (
    <div className="page-container">
      <div className="main-content">
        <motion.div className="flex items-center justify-between mb-6" initial={{ opacity: 0, y: -10 }} animate={{ opacity: 1, y: 0 }}>
          <div>
            <h1 className="text-3xl font-bold text-text-primary tracking-tight">Intelligence</h1>
            <p className="text-text-secondary mt-1">Local rule-based security alerts and analysis</p>
          </div>
          <div className="flex items-center gap-2">
            <Button
              variant="secondary"
              onClick={() => handleExportAlerts()}
              disabled={isExportingAlerts || alerts.length === 0}
            >
              {isExportingAlerts ? <Loader2 className="w-4 h-4 animate-spin" /> : <Download className="w-4 h-4" />}
              Export Alerts
            </Button>
            <Button variant="secondary" onClick={() => setShowRules(!showRules)}>
              <Shield className="w-4 h-4" />
              Alert Rules
            </Button>
          </div>
        </motion.div>

        {/* Stats */}
        <div className="grid grid-cols-2 md:grid-cols-5 gap-4 mb-6">
          <AlertStatCard label="Total" value={alertStats.total} icon={Brain} color="neutral" delay={0} />
          <AlertStatCard label="Critical" value={alertStats.critical} icon={AlertTriangle} color="critical" delay={0.05} />
          <AlertStatCard label="High" value={alertStats.high} icon={AlertCircle} color="critical" delay={0.1} />
          <AlertStatCard label="Medium" value={alertStats.medium} icon={AlertTriangle} color="warning" delay={0.15} />
          <AlertStatCard label="Low" value={alertStats.low} icon={Info} color="info" delay={0.2} />
        </div>

        {/* Alert Rules Panel */}
        <AnimatePresence>
          {showRules && (
            <motion.div
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: 'auto' }}
              exit={{ opacity: 0, height: 0 }}
              className="mb-6"
            >
              <Card>
                <CardHeader>
                  <CardTitle>Detection Rules</CardTitle>
                  <p className="text-sm text-text-secondary">Transparent, local rule-based detection</p>
                </CardHeader>
                <CardContent>
                  {ruleError && (
                    <div className="mb-3 p-2.5 rounded-lg bg-critical/10 border border-critical/20 text-xs text-critical">
                      Rule update failed: {ruleError}
                    </div>
                  )}
                  {rules.length === 0 ? (
                    <div className="flex items-center gap-2 text-sm text-text-secondary py-6 justify-center">
                      {ruleError ? 'Rules unavailable.' : <><Loader2 className="w-4 h-4 animate-spin" /> Loading rules...</>}
                    </div>
                  ) : (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      {rules.map((rule) => {
                        const Icon = RULE_ICONS[rule.id] ?? Shield;
                        const unit = RULE_UNITS[rule.id];
                        const saving = savingRule === rule.id;
                        return (
                          <div key={rule.id} className={cn('glass-card p-4 transition-opacity', saving && 'opacity-70')}>
                            <div className="flex items-start justify-between mb-2">
                              <div className="flex items-center gap-2">
                                <div className={cn('w-8 h-8 rounded-lg flex items-center justify-center',
                                  rule.severity === 'high' || rule.severity === 'critical' ? 'bg-critical/10' :
                                  rule.severity === 'medium' ? 'bg-warning/10' : 'bg-info/10'
                                )}>
                                  <Icon className={cn('w-4 h-4',
                                    rule.severity === 'high' || rule.severity === 'critical' ? 'text-critical' :
                                    rule.severity === 'medium' ? 'text-warning' : 'text-info'
                                  )} />
                                </div>
                                <div>
                                  <span className="font-medium text-text-primary text-sm">{rule.name}</span>
                                  <p className="text-[10px] text-text-tertiary capitalize">{rule.severity} • cooldown {rule.cooldownSeconds}s</p>
                                </div>
                              </div>
                              <div className="flex items-center gap-2">
                                {saving && <Loader2 className="w-3.5 h-3.5 animate-spin text-text-tertiary" />}
                                <Toggle
                                  checked={rule.enabled}
                                  onCheckedChange={(checked) => handleToggle(rule, checked)}
                                  disabled={saving}
                                />
                              </div>
                            </div>
                            <p className="text-xs text-text-secondary">{rule.description}</p>
                            {typeof rule.threshold === 'number' && unit && (
                              <div className="flex items-center gap-2 mt-3">
                                <label htmlFor={`threshold-${rule.id}`} className="text-[11px] text-text-tertiary">
                                  Threshold
                                </label>
                                <input
                                  id={`threshold-${rule.id}`}
                                  type="number"
                                  min={1}
                                  max={rule.id === 'unusual-port' ? 65535 : undefined}
                                  value={thresholdDrafts[rule.id] ?? String(rule.threshold)}
                                  onChange={(e) => setThresholdDrafts((prev) => ({ ...prev, [rule.id]: e.target.value }))}
                                  onBlur={() => commitThreshold(rule)}
                                  onKeyDown={(e) => { if (e.key === 'Enter') e.currentTarget.blur(); }}
                                  disabled={saving || !rule.enabled}
                                  className="input-field w-24 py-1 text-xs font-mono disabled:opacity-50"
                                />
                                <span className="text-[10px] text-text-tertiary">{unit}</span>
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </CardContent>
              </Card>
            </motion.div>
          )}
        </AnimatePresence>

        {/* Filter Bar */}
        <div className="flex items-center gap-2 mb-4">
          <Filter className="w-4 h-4 text-text-tertiary" />
          <button
            onClick={() => setFilter('all')}
            className={cn('px-3 py-1.5 rounded-lg text-sm transition-colors', filter === 'all' ? 'bg-primary/10 text-primary' : 'text-text-secondary hover:bg-surface-elevated')}
          >
            All
          </button>
          {(['critical', 'high', 'medium', 'low', 'info'] as AlertSeverity[]).map((sev) => (
            <button
              key={sev}
              onClick={() => setFilter(sev)}
              className={cn('px-3 py-1.5 rounded-lg text-sm transition-colors capitalize', filter === sev ? 'bg-primary/10 text-primary' : 'text-text-secondary hover:bg-surface-elevated')}
            >
              {sev}
            </button>
          ))}
        </div>

        {/* Alerts List */}
        <div className="space-y-3">
          {filteredAlerts.length > 0 ? (
            filteredAlerts.map((alert, i) => (
              <AlertCard key={alert.id} alert={alert} delay={i * 0.05} />
            ))
          ) : (
            <Card className="p-12">
              <div className="empty-state">
                <CheckCircle2 className="empty-state-icon text-success" />
                <p className="empty-state-title">No alerts detected</p>
                <p className="empty-state-description">All clear! No security alerts match your current filter.</p>
              </div>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}

function AlertStatCard({ label, value, icon: Icon, color, delay }: {
  label: string; value: number; icon: typeof Brain; color: 'critical' | 'warning' | 'info' | 'neutral'; delay: number;
}) {
  const colorMap = {
    critical: 'text-critical bg-critical/10 border-critical/20',
    warning: 'text-warning bg-warning/10 border-warning/20',
    info: 'text-info bg-info/10 border-info/20',
    neutral: 'text-text-primary bg-surface-elevated border-border',
  };
  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay }}>
      <Card hover className="p-4">
        <div className="flex items-center justify-between mb-2">
          <p className="text-xs text-text-secondary">{label}</p>
          <div className={cn('w-8 h-8 rounded-lg border flex items-center justify-center', colorMap[color])}>
            <Icon className="w-4 h-4" />
          </div>
        </div>
        <p className="text-2xl font-bold text-text-primary">{value}</p>
      </Card>
    </motion.div>
  );
}

function AlertCard({ alert, delay }: { alert: Alert; delay: number }) {
  const [expanded, setExpanded] = useState(false);
  const setSelectedPacket = useUIStore((s) => s.setSelectedPacket);

  const jumpToPacket = (e: MouseEvent) => {
    e.stopPropagation();
    if (!alert.packetId) return;
    // Read packets on click: subscribing every alert card to the live packet
    // array would re-render the whole list on every captured packet.
    if (!useCaptureStore.getState().packets.some((p) => p.id === alert.packetId)) {
      useNotificationStore.getState().warning(
        'Packet not loaded',
        'The packet that triggered this alert is outside the loaded packet window.',
      );
      return;
    }
    setSelectedPacket(alert.packetId);
  };
  const severityConfig = {
    critical: { bg: 'bg-critical/10', border: 'border-critical/20', text: 'text-critical', badge: 'badge-critical' },
    high: { bg: 'bg-red-500/10', border: 'border-red-500/20', text: 'text-red-400', badge: 'bg-red-500/10 text-red-400 border-red-500/20' },
    medium: { bg: 'bg-warning/10', border: 'border-warning/20', text: 'text-warning', badge: 'badge-warning' },
    low: { bg: 'bg-blue-500/10', border: 'border-blue-500/20', text: 'text-blue-400', badge: 'bg-blue-500/10 text-blue-400 border-blue-500/20' },
    info: { bg: 'bg-info/10', border: 'border-info/20', text: 'text-info', badge: 'badge-info' },
  };
  const config = severityConfig[alert.severity];
  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ delay }}
    >
      <Card hover className={cn('p-5 cursor-pointer', config.border)} onClick={() => setExpanded(!expanded)}>
        <div className="flex items-start gap-3">
          <div className={cn('w-10 h-10 rounded-xl border flex items-center justify-center flex-shrink-0', config.bg, config.border)}>
            <AlertTriangle className={cn('w-5 h-5', config.text)} />
          </div>
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 mb-1">
              <h3 className="font-semibold text-text-primary">{alert.title}</h3>
              <span className={cn('badge text-[10px]', config.badge)}>{alert.severity.toUpperCase()}</span>
              {alert.packetId && (
                <button
                  onClick={jumpToPacket}
                  aria-label="View the packet that triggered this alert"
                  title="View triggering packet"
                  className="ml-auto p-1.5 rounded-md text-text-tertiary hover:text-primary hover:bg-surface-elevated transition-colors"
                >
                  <Crosshair className="w-4 h-4" />
                </button>
              )}
            </div>
            <p className="text-sm text-text-secondary mb-2">{alert.description}</p>
            <div className="flex items-center gap-3 text-xs text-text-tertiary">
              <span className="flex items-center gap-1">
                <Clock className="w-3 h-3" />
                {new Date(alert.timestamp).toLocaleTimeString()}
              </span>
              {alert.sourceIp && <span className="font-mono">{alert.sourceIp}</span>}
              {alert.destinationIp && (
                <>
                  <ArrowRight className="w-3 h-3" />
                  <span className="font-mono">{alert.destinationIp}</span>
                </>
              )}
              {alert.protocol && <span>{alert.protocol}</span>}
            </div>
          </div>
        </div>

        <AnimatePresence>
          {expanded && (
            <motion.div
              initial={{ height: 0, opacity: 0 }}
              animate={{ height: 'auto', opacity: 1 }}
              exit={{ height: 0, opacity: 0 }}
              className="mt-4 pt-4 border-t border-border"
            >
              <div className="space-y-3">
                <div>
                  <p className="text-xs text-text-tertiary uppercase font-medium mb-1">Explanation</p>
                  <p className="text-sm text-text-secondary">{alert.explanation}</p>
                </div>
                <div>
                  <p className="text-xs text-text-tertiary uppercase font-medium mb-1">Suggested Action</p>
                  <p className="text-sm text-text-secondary flex items-start gap-2">
                    <Shield className="w-4 h-4 text-success flex-shrink-0 mt-0.5" />
                    {alert.suggestedAction}
                  </p>
                </div>
                {alert.sourcePort && alert.destinationPort && (
                  <div className="flex items-center gap-4 text-xs">
                    <span className="text-text-tertiary">Port: {alert.sourcePort} → {alert.destinationPort}</span>
                  </div>
                )}
              </div>
            </motion.div>
          )}
        </AnimatePresence>
      </Card>
    </motion.div>
  );
}

