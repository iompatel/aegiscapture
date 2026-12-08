import { motion } from 'framer-motion';
import {
  Settings, Palette, Zap, Database, FolderOpen, Shield,
  Eye, RefreshCw, AlertTriangle, Moon, Sun,
} from 'lucide-react';
import { useSettingsStore } from '@/stores/settings-store';
import { useUIStore } from '@/stores/ui-store';
import { Card, CardHeader, CardTitle, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Toggle, Input } from '@/components/ui/toggle';
import { cn } from '@/lib/utils';

export function SettingsPage() {
  const settings = useSettingsStore();
  const setCurrentPage = useUIStore((s) => s.setCurrentPage);

  return (
    <div className="page-container">
      <div className="main-content">
        <motion.div className="mb-6" initial={{ opacity: 0, y: -10 }} animate={{ opacity: 1, y: 0 }}>
          <h1 className="text-3xl font-bold text-text-primary tracking-tight">Settings</h1>
          <p className="text-text-secondary mt-1">Configure AegisCapture to your preferences</p>
        </motion.div>

        <div className="space-y-6 max-w-4xl">
          {/* Appearance */}
          <SettingsSection icon={Palette} title="Appearance" delay={0}>
            <SettingsRow label="Theme" description="Choose your preferred color scheme">
              <div className="flex items-center gap-2">
                {(['dark', 'light', 'system'] as const).map((theme) => (
                  <button
                    key={theme}
                    onClick={() => settings.setTheme(theme)}
                    className={cn(
                      'flex items-center gap-2 px-4 py-2 rounded-lg text-sm capitalize transition-colors border',
                      settings.theme === theme
                        ? 'bg-primary/10 text-primary border-primary/20'
                        : 'bg-surface-elevated text-text-secondary border-border hover:bg-surface'
                    )}
                  >
                    {theme === 'dark' ? <Moon className="w-3.5 h-3.5" /> : theme === 'light' ? <Sun className="w-3.5 h-3.5" /> : <Palette className="w-3.5 h-3.5" />}
                    {theme}
                  </button>
                ))}
              </div>
            </SettingsRow>

            <SettingsRow label="Reduced Motion" description="Minimize animations and transitions">
              <Toggle checked={settings.reducedMotion} onCheckedChange={settings.setReducedMotion} />
            </SettingsRow>
          </SettingsSection>

          {/* Data & Retention */}
          <SettingsSection icon={Database} title="Data & Retention" delay={0.05}>
            <SettingsRow label="Data Retention" description="Number of days to keep capture data">
              <div className="flex items-center gap-3">
                <Input
                  type="number"
                  aria-label="Data retention in days"
                  value={settings.dataRetentionDays}
                  onChange={(e: React.ChangeEvent<HTMLInputElement>) => settings.setDataRetentionDays(Number(e.target.value))}
                  className="w-24"
                  min={1}
                  max={365}
                />
                <span className="text-sm text-text-secondary">days</span>
              </div>
            </SettingsRow>

            <SettingsRow label="Max Packets in Memory" description="Maximum packets to keep in memory during capture">
              <div className="flex items-center gap-3">
                <Input
                  type="number"
                  aria-label="Maximum packets kept in memory"
                  value={settings.maxPacketsInMemory}
                  onChange={(e) => settings.setMaxPacketsInMemory(Number((e.target as HTMLInputElement).value))}
                  className="w-32"
                  min={1000}
                  max={1000000}
                />
                <span className="text-sm text-text-secondary">packets</span>
              </div>
            </SettingsRow>
          </SettingsSection>

          {/* Alert Thresholds */}
          <SettingsSection icon={AlertTriangle} title="Alert Thresholds" delay={0.1}>
            <SettingsRow label="Detection rules" description="Enable, disable, and tune the threshold of each rule on the Intelligence page">
              <Button variant="secondary" size="sm" onClick={() => setCurrentPage('intelligence')}>
                Open Intelligence
              </Button>
            </SettingsRow>
          </SettingsSection>

          {/* Export */}
          <SettingsSection icon={FolderOpen} title="Export" delay={0.15}>
            <SettingsRow label="Redact Sensitive Data" description="Automatically redact sensitive info in CSV and JSON exports">
              <Toggle checked={settings.redactByDefault} onCheckedChange={settings.setRedactByDefault} />
            </SettingsRow>
          </SettingsSection>

          {/* Capture */}
          <SettingsSection icon={Zap} title="Capture" delay={0.2}>
            <SettingsRow label="Show Packet Numbers" description="Display packet sequence numbers in table">
              <Toggle checked={settings.showPacketNumbers} onCheckedChange={settings.setShowPacketNumbers} />
            </SettingsRow>
            <SettingsRow label="Timestamp Format" description="How timestamps are displayed">
              <div className="flex items-center gap-2">
                {(['absolute', 'relative', 'epoch'] as const).map((format) => (
                  <button
                    key={format}
                    onClick={() => settings.setTimestampFormat(format)}
                    className={cn(
                      'px-3 py-1.5 rounded-lg text-sm capitalize transition-colors border',
                      settings.showTimestampFormat === format
                        ? 'bg-primary/10 text-primary border-primary/20'
                        : 'bg-surface-elevated text-text-secondary border-border hover:bg-surface'
                    )}
                  >
                    {format}
                  </button>
                ))}
              </div>
            </SettingsRow>
          </SettingsSection>

          {/* Privacy */}
          <SettingsSection icon={Shield} title="Privacy" delay={0.25}>
            <div className="glass-card p-4 space-y-2">
              <h4 className="text-sm font-semibold text-text-primary flex items-center gap-2">
                <Eye className="w-4 h-4 text-success" />
                Privacy Statement
              </h4>
              <p className="text-sm text-text-secondary leading-relaxed">
                AegisCapture keeps packet data, alerts, sessions, and analyst notes in a local
                SQLite database on your device.
              </p>
              <ul className="text-sm text-text-secondary space-y-1.5 mt-2">
                <li>• No data is ever uploaded to any cloud service</li>
                <li>• Sensitive fields are redacted by default in CSV and JSON exports</li>
                <li>• Capture requires explicit interface selection and authorization</li>
                <li>• Data retention is configurable and can be cleared at any time</li>
                <li>• The application operates entirely offline</li>
              </ul>
            </div>
          </SettingsSection>

          {/* Danger Zone */}
          <SettingsSection icon={RefreshCw} title="Reset" delay={0.3}>
            <SettingsRow label="Reset Settings" description="Reset all settings to their defaults">
              <Button variant="danger" onClick={() => settings.resetSettings()}>
                Reset to Defaults
              </Button>
            </SettingsRow>
          </SettingsSection>
        </div>
      </div>
    </div>
  );
}

function SettingsSection({ icon: Icon, title, delay, children }: { icon: typeof Settings; title: string; delay: number; children: React.ReactNode }) {
  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay }}>
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <div className="w-9 h-9 rounded-xl bg-surface-elevated border border-border flex items-center justify-center">
              <Icon className="w-4 h-4 text-text-secondary" />
            </div>
            <CardTitle>{title}</CardTitle>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {children}
        </CardContent>
      </Card>
    </motion.div>
  );
}

function SettingsRow({ label, description, children }: { label: string; description: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-4 py-2 border-b border-border-subtle last:border-0">
      <div className="flex-1 min-w-0">
        <p className="text-sm font-medium text-text-primary">{label}</p>
        <p className="text-xs text-text-tertiary">{description}</p>
      </div>
      <div className="flex-shrink-0">{children}</div>
    </div>
  );
}
