import { motion, useScroll, useTransform, useMotionValueEvent } from 'framer-motion';
import { useRef, useState } from 'react';
import {
  Shield, Radio, Eye, Brain, Lock, ArrowRight, Zap, Network,
  Cpu, Database, Activity, Terminal,
} from 'lucide-react';
import { useUIStore } from '@/stores/ui-store';
import { Button } from '@/components/ui/button';

export function LandingPage() {
  const setCurrentPage = useUIStore((s) => s.setCurrentPage);

  const handleLaunch = () => setCurrentPage('dashboard');

  return (
    <div className="min-h-screen" style={{ backgroundColor: 'var(--color-bg)' }}>
      <NavBar onLaunch={handleLaunch} />
      <Hero onLaunch={handleLaunch} />
      <Features />
      <Architecture />
      <CTA onLaunch={handleLaunch} />
      <Footer onLaunch={handleLaunch} />
    </div>
  );
}

/* ===== Sticky Glass Navigation ===== */
function NavBar({ onLaunch }: { onLaunch: () => void }) {
  const [scrolled, setScrolled] = useState(false);
  const { scrollY } = useScroll();
  useMotionValueEvent(scrollY, 'change', (y) => setScrolled(y > 20));

  return (
    <motion.nav
      className={`fixed top-0 left-0 right-0 z-50 transition-colors duration-300 ${scrolled ? 'landing-nav-scrolled' : ''}`}
    >
      <div className="max-w-[1280px] mx-auto px-6 h-12 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <div
            className="w-7 h-7 rounded-lg flex items-center justify-center"
            style={{ background: 'linear-gradient(135deg, #0071E3 0%, #42A1EC 100%)' }}
          >
            <Shield className="w-4 h-4 text-white" strokeWidth={2} />
          </div>
          <span className="text-sm font-semibold tracking-tight" style={{ color: 'var(--color-text-primary)' }}>
            AegisCapture
          </span>
        </div>
        <div className="flex items-center gap-1">
          {[
            { label: 'Features', target: 'features' },
            { label: 'Architecture', target: 'architecture' },
            { label: 'Privacy', target: 'privacy' },
          ].map((item) => (
            <button
              key={item.label}
              onClick={() => document.getElementById(item.target)?.scrollIntoView({ behavior: 'smooth' })}
              className="px-3 py-1.5 text-sm rounded-full transition-colors"
              style={{ color: 'var(--color-text-secondary)' }}
              onMouseEnter={(e) => { e.currentTarget.style.color = 'var(--color-text-primary)'; }}
              onMouseLeave={(e) => { e.currentTarget.style.color = 'var(--color-text-secondary)'; }}
            >
              {item.label}
            </button>
          ))}
        </div>
        <div className="flex items-center gap-3">
          <Button variant="primary" size="sm" onClick={onLaunch}>
            Open Dashboard
            <ArrowRight className="w-3.5 h-3.5" />
          </Button>
        </div>
      </div>
    </motion.nav>
  );
}

/* ===== Hero Section ===== */
function Hero({ onLaunch }: { onLaunch: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  const { scrollYProgress } = useScroll({ target: ref, offset: ['start start', 'end start'] });
  const opacity = useTransform(scrollYProgress, [0, 0.5], [1, 0]);
  const scale = useTransform(scrollYProgress, [0, 0.5], [1, 0.95]);

  return (
    <section ref={ref} className="relative min-h-screen flex items-center justify-center px-6 overflow-hidden" style={{ backgroundColor: 'var(--color-bg)' }}>
      {/* Subtle background glow */}
      <div className="absolute inset-0 overflow-hidden pointer-events-none">
        <motion.div
          className="absolute top-1/4 left-1/2 w-[600px] h-[600px] rounded-full"
          style={{ background: 'radial-gradient(circle, rgba(0,113,227,0.06) 0%, transparent 70%)' }}
          animate={{ x: [-100, 100, -100], y: [-50, 50, -50] }}
          transition={{ duration: 20, repeat: Infinity, ease: 'easeInOut' }}
        />
      </div>

      <motion.div style={{ opacity, scale }} className="relative z-10 max-w-4xl mx-auto text-center">
        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5 }}
          className="inline-block mb-6"
        >
          <span
            className="inline-flex items-center gap-2 px-4 py-1.5 rounded-full text-sm font-medium"
            style={{
              backgroundColor: 'var(--color-bg-secondary)',
              color: 'var(--color-accent)',
              border: '1px solid var(--color-border-subtle)',
            }}
          >
            <Shield className="w-3.5 h-3.5" strokeWidth={2} />
            Runs entirely on your machine
          </span>
        </motion.div>

        <motion.h1
          className="text-hero font-display mb-6"
          style={{ color: 'var(--color-text-primary)' }}
          initial={{ opacity: 0, y: 30 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.6, delay: 0.1 }}
        >
          See what your network
          <br />
          is actually doing.
        </motion.h1>

        <motion.p
          className="text-body max-w-2xl mx-auto mb-10"
          style={{ color: 'var(--color-text-secondary)' }}
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.6, delay: 0.2 }}
        >
          Capture live traffic or import a PCAP file. Inspect packets, follow streams, and review
          rule-based alerts. Everything stays in a local database on your machine.
        </motion.p>

        <motion.div
          className="flex items-center justify-center gap-4 flex-wrap"
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.6, delay: 0.3 }}
        >
          <Button variant="primary" size="lg" onClick={onLaunch} className="group">
            Open Dashboard
            <ArrowRight className="w-4 h-4 group-hover:translate-x-0.5 transition-transform" />
          </Button>
        </motion.div>

        {/* Network Visualization */}
        <motion.div
          className="mt-20 relative h-48 max-w-3xl mx-auto"
          initial={{ opacity: 0, scale: 0.95 }}
          animate={{ opacity: 1, scale: 1 }}
          transition={{ duration: 1, delay: 0.5 }}
        >
          <svg className="absolute inset-0 w-full h-full" viewBox="0 0 600 200">
            {[20, 50, 80, 110, 140, 170, 190].map((y, i) => (
              <motion.line
                key={i}
                x1="40" y1={y + 5} x2="560" y2={y + 5}
                stroke="var(--color-accent)"
                strokeWidth="1"
                strokeOpacity="0.15"
                initial={{ pathLength: 0 }}
                animate={{ pathLength: 1 }}
                transition={{ duration: 1.5, delay: i * 0.1 + 0.6 }}
              />
            ))}
            {[100, 175, 250, 325, 400, 475, 550].map((x, i) => (
              <motion.circle
                key={i}
                cx={x} cy="100" r="3"
                fill="var(--color-accent)"
                initial={{ scale: 0, opacity: 0 }}
                animate={{ scale: [0, 1.2, 1], opacity: [0, 1, 0.4] }}
                transition={{ duration: 2, delay: i * 0.12 + 0.7, repeat: Infinity, repeatType: 'reverse' }}
              />
            ))}
          </svg>
        </motion.div>
      </motion.div>
    </section>
  );
}

/* ===== Features Section ===== */
function Features() {
  const features = [
    { icon: Radio, title: 'Capture', description: 'Capture live traffic from a local interface, with BPF filters to narrow it down.', color: '#0071E3' },
    { icon: Eye, title: 'Inspect', description: 'Open a packet to see its decoded layers, hex and ASCII views, and your notes.', color: '#34C759' },
    { icon: Brain, title: 'Intelligence', description: 'Seven local rules flag plaintext protocols, unusual ports, failed connections, and similar patterns.', color: '#FF9F0A' },
    { icon: Lock, title: 'Privacy', description: 'Captures stay in a local database. CSV and JSON exports redact sensitive fields by default.', color: '#5856D6' },
  ];

  return (
    <section id="features" className="py-32 px-6 scroll-mt-20" style={{ backgroundColor: 'var(--color-bg-secondary)' }}>
      <div className="max-w-[1280px] mx-auto">
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={{ once: true, margin: '-100px' }}
          transition={{ duration: 0.5 }}
          className="text-center mb-16"
        >
          <h2 className="text-h1 font-display mb-4" style={{ color: 'var(--color-text-primary)' }}>
            What it does
          </h2>
          <p className="text-body max-w-2xl mx-auto" style={{ color: 'var(--color-text-secondary)' }}>
            The workflow runs on your machine, from capture to export.
          </p>
        </motion.div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
          {features.map((feature, i) => {
            const Icon = feature.icon;
            return (
              <motion.div
                key={feature.title}
                className="glass-card-hover p-8"
                style={{
                  backgroundColor: 'var(--color-surface)',
                  border: '1px solid var(--color-border-subtle)',
                  borderRadius: '20px',
                }}
                initial={{ opacity: 0, y: 40 }}
                whileInView={{ opacity: 1, y: 0 }}
                viewport={{ once: true, margin: '-50px' }}
                transition={{ duration: 0.5, delay: i * 0.1, ease: [0.16, 1, 0.3, 1] }}
              >
                <div
                  className="w-12 h-12 rounded-2xl flex items-center justify-center mb-5"
                  style={{ backgroundColor: `${feature.color}12` }}
                >
                  <Icon className="w-6 h-6" style={{ color: feature.color }} strokeWidth={1.5} />
                </div>
                <h3 className="text-h4 font-semibold mb-2" style={{ color: 'var(--color-text-primary)' }}>
                  {feature.title}
                </h3>
                <p className="text-small" style={{ color: 'var(--color-text-secondary)' }}>
                  {feature.description}
                </p>
              </motion.div>
            );
          })}
        </div>
      </div>
    </section>
  );
}

/* ===== Architecture Section ===== */
function Architecture() {
  const layers = [
    { icon: Terminal, title: 'Frontend', tech: 'React + TypeScript + Vite', desc: 'React UI with Tailwind styles and Framer Motion transitions.' },
    { icon: Cpu, title: 'Backend', tech: 'Rust + Tauri v2', desc: 'Packet capture with pcap, decoding with etherparse, on a Tauri v2 host.' },
    { icon: Database, title: 'Storage', tech: 'Local SQLite', desc: 'Sessions, bookmarks, notes, and alerts in a local SQLite database with configurable retention.' },
    { icon: Activity, title: 'Alerts', tech: 'Rule-based engine', desc: 'Rule-based checks run locally; no data leaves the app.' },
  ];

  return (
    <section id="architecture" className="py-32 px-6 scroll-mt-20" style={{ backgroundColor: 'var(--color-bg)' }}>
      <div className="max-w-[1280px] mx-auto">
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={{ once: true, margin: '-100px' }}
          transition={{ duration: 0.5 }}
          className="text-center mb-16"
        >
          <span
            className="inline-flex items-center gap-2 px-4 py-1.5 rounded-full text-sm font-medium mb-4"
            style={{ backgroundColor: 'var(--color-bg-secondary)', color: 'var(--color-text-secondary)', border: '1px solid var(--color-border-subtle)' }}
          >
            <Network className="w-3.5 h-3.5" strokeWidth={1.5} />
            Architecture
          </span>
          <h2 className="text-h1 font-display mb-4" style={{ color: 'var(--color-text-primary)' }}>
            How it's built
          </h2>
          <p className="text-body max-w-2xl mx-auto" style={{ color: 'var(--color-text-secondary)' }}>
            A React webview over a Rust core, with SQLite for storage. No server involved.
          </p>
        </motion.div>

        <div className="space-y-4 max-w-3xl mx-auto">
          {layers.map((layer, i) => {
            const Icon = layer.icon;
            return (
              <motion.div
                key={layer.title}
                className="glass-card-hover flex items-center gap-6 p-6"
                style={{ backgroundColor: 'var(--color-surface)', border: '1px solid var(--color-border-subtle)' }}
                initial={{ opacity: 0, x: i % 2 === 0 ? -40 : 40 }}
                whileInView={{ opacity: 1, x: 0 }}
                viewport={{ once: true }}
                transition={{ duration: 0.5, delay: i * 0.1, ease: [0.16, 1, 0.3, 1] }}
              >
                <div
                  className="w-14 h-14 rounded-2xl flex items-center justify-center flex-shrink-0"
                  style={{ backgroundColor: 'var(--color-bg-secondary)' }}
                >
                  <Icon className="w-7 h-7" style={{ color: 'var(--color-accent)' }} strokeWidth={1.5} />
                </div>
                <div className="flex-1">
                  <div className="flex items-center gap-3 mb-1">
                    <h3 className="text-lg font-semibold" style={{ color: 'var(--color-text-primary)' }}>{layer.title}</h3>
                    <span
                      className="text-xs font-medium px-2.5 py-0.5 rounded-full"
                      style={{ backgroundColor: 'rgba(0,113,227,0.08)', color: 'var(--color-accent)', border: '1px solid rgba(0,113,227,0.15)' }}
                    >
                      {layer.tech}
                    </span>
                  </div>
                  <p className="text-sm" style={{ color: 'var(--color-text-secondary)' }}>{layer.desc}</p>
                </div>
              </motion.div>
            );
          })}
        </div>
      </div>
    </section>
  );
}

/* ===== CTA Section ===== */
function CTA({ onLaunch }: { onLaunch: () => void }) {
  return (
    <section className="py-32 px-6" style={{ backgroundColor: 'var(--color-bg-secondary)' }}>
      <motion.div
        className="max-w-3xl mx-auto text-center p-16 rounded-[28px]"
        style={{
          backgroundColor: 'var(--color-surface)',
          border: '1px solid var(--color-border-subtle)',
          boxShadow: '0 4px 24px var(--color-shadow-color)',
        }}
        initial={{ opacity: 0, y: 40 }}
        whileInView={{ opacity: 1, y: 0 }}
        viewport={{ once: true }}
        transition={{ duration: 0.6 }}
      >
        <div
          className="w-16 h-16 rounded-full flex items-center justify-center mx-auto mb-6"
          style={{ backgroundColor: 'rgba(0,113,227,0.08)' }}
        >
          <Zap className="w-8 h-8" style={{ color: 'var(--color-accent)' }} strokeWidth={1.5} />
        </div>
        <h2 className="text-h1 font-display mb-4" style={{ color: 'var(--color-text-primary)' }}>
          Try it
        </h2>
        <p className="text-body max-w-xl mx-auto mb-8" style={{ color: 'var(--color-text-secondary)' }}>
          Start a live capture, import a PCAP file, or try Mock Mode, which needs no capture privileges.
        </p>
        <Button variant="primary" size="lg" onClick={onLaunch} className="group">
          Open Dashboard
          <ArrowRight className="w-4 h-4 group-hover:translate-x-0.5 transition-transform" />
        </Button>
      </motion.div>
    </section>
  );
}

/* ===== Footer ===== */
function Footer({ onLaunch }: { onLaunch: () => void }) {
  return (
    <footer className="py-16 px-6" style={{ borderTop: '1px solid var(--color-border-subtle)', backgroundColor: 'var(--color-bg)' }}>
      <div className="max-w-[1280px] mx-auto">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-8 mb-12">
          <div>
            <div className="flex items-center gap-3 mb-4">
              <div
                className="w-10 h-10 rounded-2xl flex items-center justify-center"
                style={{ background: 'linear-gradient(135deg, #0071E3 0%, #42A1EC 100%)' }}
              >
                <Shield className="w-5 h-5 text-white" strokeWidth={2} />
              </div>
              <div>
                <h3 className="font-semibold" style={{ color: 'var(--color-text-primary)' }}>AegisCapture</h3>
                <p className="text-xs" style={{ color: 'var(--color-text-tertiary)' }}>Local packet capture</p>
              </div>
            </div>
            <p className="text-sm leading-relaxed" style={{ color: 'var(--color-text-secondary)' }}>
              A local packet capture and analysis tool for macOS, Linux, and Windows.
            </p>
          </div>
          <div id="privacy" className="scroll-mt-20">
            <h4 className="font-semibold mb-3" style={{ color: 'var(--color-text-primary)' }}>Privacy</h4>
            <ul className="space-y-2 text-sm" style={{ color: 'var(--color-text-secondary)' }}>
              {[
                { icon: Lock, text: 'Captures stored locally' },
                { icon: Shield, text: 'No cloud uploads' },
                { icon: Eye, text: 'Redaction on by default' },
              ].map((item, i) => {
                const Icon = item.icon;
                return (
                  <li key={i} className="flex items-center gap-2">
                    <Icon className="w-4 h-4" style={{ color: 'var(--color-success)' }} strokeWidth={1.5} />
                    {item.text}
                  </li>
                );
              })}
            </ul>
          </div>
          <div>
            <h4 className="font-semibold mb-3" style={{ color: 'var(--color-text-primary)' }}>Get Started</h4>
            <p className="text-sm mb-4" style={{ color: 'var(--color-text-secondary)' }}>
              Open the dashboard to start a capture or import a file.
            </p>
            <Button variant="secondary" size="sm" onClick={onLaunch}>
              Open Dashboard
            </Button>
          </div>
        </div>
        <div className="pt-8 flex flex-col md:flex-row items-center justify-between gap-4" style={{ borderTop: '1px solid var(--color-border-subtle)' }}>
          <p className="text-xs" style={{ color: 'var(--color-text-tertiary)' }}>
            © 2026 AegisCapture. Use only on networks you own or are authorized to monitor.
          </p>
          <p className="text-xs" style={{ color: 'var(--color-text-tertiary)' }}>
            Tauri v2 • Rust • React • TypeScript
          </p>
        </div>
      </div>
    </footer>
  );
}