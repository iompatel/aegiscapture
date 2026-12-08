<p align="center">
  <img src="assets/banner.svg" alt="AegisCapture — local-first network packet capture and analysis" width="100%">
</p>

<p align="center">
  <a href="https://github.com/iompatel/aegiscapture/actions/workflows/ci.yml"><img src="https://github.com/iompatel/aegiscapture/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22c55e.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-0ea5e9.svg" alt="Platforms">
  <img src="https://img.shields.io/badge/Tauri-2-24C8DB.svg" alt="Tauri 2">
  <img src="https://img.shields.io/badge/Rust-1.88%2B-f97316.svg" alt="Rust 1.88+">
  <img src="https://img.shields.io/badge/React-19-61DAFB.svg" alt="React 19">
</p>

<p align="center">
  <strong>See your network. Understand every signal.</strong><br>
  A local-first packet capture and analysis desktop app for macOS, Linux, and Windows.<br>
  No account. No cloud. No telemetry. Your packets stay on your machine.
</p>

<p align="center">
  <a href="#about">About</a> ·
  <a href="#features">Features</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#capture-permissions">Permissions</a> ·
  <a href="#development">Development</a> ·
  <a href="#releases">Releases</a> ·
  <a href="#roadmap">Roadmap</a>
</p>

---

## About

**AegisCapture** is a desktop tool for capturing and understanding traffic on a network you own or are authorized to monitor. It captures live packets from a local interface, decodes the common layers, groups traffic into conversations, and keeps the evidence in a local SQLite database.

It is built for network engineers, security analysts, students, and developers who want a focused offline workflow. The UI is React + TypeScript; capture, parsing, storage, and export are Rust on top of Tauri v2. The two halves talk over Tauri IPC — there is no HTTP server, no account, and no remote backend.

AegisCapture is intentionally **not** a Wireshark replacement. It covers the protocols and workflows that matter for quick triage, and it is honest about today's limits: classic Ethernet `.pcap` import only, and Follow Stream merges packets in capture order. See the [roadmap](#roadmap) for what is next.

| | |
|---|---|
| **Local by design** | Sessions, packets, alerts, and notes stay on disk. There is no telemetry or cloud sync. |
| **Transparent detection** | Rule-based alerts you can read and reason about — no black-box scoring. |
| **Evidence-ready** | Saved sessions, alert export, and JSON/CSV export with redaction. |
| **Demo without root** | Mock Mode generates realistic traffic for demos, screenshots, and UI work. |
| **Cross-platform** | Tauri v2 bundles for macOS, Linux, and Windows. |

## Features

| Feature | What it does |
|---|---|
| **Live capture** | Pick a local interface, apply a BPF filter, and watch packets arrive in real time. |
| **Packet inspector** | Decodes Ethernet, IPv4/IPv6, TCP/UDP, DNS, and HTTP with hex and ASCII views plus analyst notes. |
| **Conversations** | Groups packets into flows, filters the packet table, and follows TCP/UDP streams. |
| **PCAP import** | Opens a classic Ethernet `.pcap` and analyzes it like a saved session. |
| **Intelligence** | Local rules for plaintext protocols, unusual ports, failed connections, high DNS frequency, large outbound transfers, excessive connections, and protocol/port mismatches. |
| **Alert workflow** | Jumps from an alert to the packet that triggered it, and exports alerts for a report. |
| **Dashboard** | Bandwidth charts, protocol mix, top talkers, active connections, DNS queries, and alert summaries. |
| **Sessions and reports** | Save, reopen, and export sessions; generate incident reports. |
| **Privacy controls** | Redacts IPs, emails, credentials, card numbers, and SSNs in exports by default. |
| **Mock Mode** | Simulated TCP, UDP, DNS, HTTP, HTTPS, and ICMP traffic for demos and development. |

> **Scope today:** classic Ethernet `.pcap` import (not PCAPNG), and Follow Stream merges packets in capture order. Out-of-order reassembly and PCAPNG are on the [roadmap](#roadmap).

## Architecture

```mermaid
flowchart LR
  subgraph Frontend["React + TypeScript"]
    UI["Live capture · Inspector · Intelligence · Dashboard · Sessions"]
  end
  subgraph Core["Tauri + Rust"]
    Capture["Capture service"]
    Parser["Packet parsers"]
    Alerts["Alert engine"]
    Store["SQLite storage"]
    Export["CSV / JSON exporters"]
  end
  UI <-->|"Tauri IPC + events"| Capture
  Capture --> Parser --> Alerts --> Store
  Store --> Export
  DB[("SQLite database")] --- Store
```

The full architecture diagram is in [`docs/architecture.svg`](docs/architecture.svg).
For the data flow, storage schema, threading model and trade-offs, see
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

```
src/                     React UI — features, components, stores, Tauri bridge
src-tauri/src/           Rust core — capture, parsers, alerts, storage, exporters
src-tauri/capabilities/  Tauri permission scopes
.github/workflows/       CI and tagged release pipelines
assets/banner.svg        Animated README banner
docs/architecture.svg    Full system diagram
docs/ARCHITECTURE.md     Layers, data flow, schema, threading
docs/PRIVACY.md          Data handling, redaction, deletion
SECURITY.md              Threat model and vulnerability reporting
```

## Quick start

### Prerequisites

| Requirement | Notes |
|---|---|
| **Node.js** | `^20.19.0` or `>=22.12.0` (required by Vite) |
| **Rust** | 1.88+ via [rustup](https://rustup.rs) |
| **System tools** | macOS 13+: Xcode Command Line Tools. Linux: libpcap + WebKitGTK. Windows: MSVC Build Tools + Npcap. |

```bash
git clone https://github.com/iompatel/aegiscapture.git
cd aegiscapture
npm install
npm run tauri dev
```

Start with **Mock Mode** — it needs no capture privileges. To capture real traffic, see [Capture permissions](#capture-permissions).

### Platform dependencies

**macOS**

```bash
xcode-select --install
```

**Linux (Ubuntu/Debian)**

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential curl wget file libssl-dev libxdo-dev \
  libpcap-dev libgtk-3-dev libwebkit2gtk-4.1-dev \
  libayatana-appindicator3-dev librsvg2-dev
```

**Windows**

- Install the [Npcap](https://npcap.com/) driver with **“Install Npcap in WinPcap API-compatible Mode”** for live capture.
- Install the Microsoft C++ Build Tools.

### Production build

```bash
npm run tauri build
```

Bundles land in `src-tauri/target/release/bundle/`.

## Usage

1. Launch the app and choose **Mock Mode** or a real interface.
2. Apply a BPF filter if you want to narrow the capture.
3. Press **Start** and watch the packet table fill.
4. Click a packet to inspect its layers, hex, ASCII, and notes.
5. Open **Conversations** to group flows and follow a TCP/UDP stream.
6. Review **Intelligence** alerts, jump to the triggering packet, and export alerts.
7. Save the session, then export JSON/CSV with redaction.
8. Import a `.pcap` from the toolbar to analyze a capture offline.

## Capture permissions

AegisCapture **never elevates itself**. Mock Mode needs no privileges; real capture does.

| Platform | How to grant access | Notes |
|---|---|---|
| **macOS** | ChmodBPF, or run with `sudo` | macOS restricts BPF devices. Wireshark's **ChmodBPF** helper is the cleanest option: install it, add your user to the `access_bpf` group, and log back in. For development, `sudo npm run tauri dev` also works. |
| **Linux** | `sudo`, `setcap`, or the `pcap` group | Example: `sudo setcap cap_net_raw,cap_net_admin+eip src-tauri/target/release/aegiscapture`. Some interfaces still require root. |
| **Windows** | Npcap + administrator | Install Npcap in WinPcap API-compatible mode. Run elevated if the interface requires it. |

## Privacy and safe use

- **Local only.** Sessions, packets, alerts, and notes live in SQLite under the OS app-data directory. The app does not upload captures and does not include analytics or telemetry.
- **Redaction is on by default.** CSV and JSON exports mask IPs, emails, credentials, card numbers, and SSNs unless you explicitly disable it. PCAP exports stay raw so they open correctly in Wireshark.
- **Authorized use only.** Capture traffic only on networks you own or have written permission to monitor. No packet injection, spoofing, credential theft, stealth, or remote capture. You are responsible for local law and policy.
- **Security reports.** Please use GitHub's private **Security → Report a vulnerability** flow instead of a public issue.

Full details: [`docs/PRIVACY.md`](docs/PRIVACY.md) · threat model and hardening: [`SECURITY.md`](SECURITY.md).

| Data | Location |
|---|---|
| Database | macOS: `~/Library/Application Support/com.aegiscapture.app` · Linux: `~/.local/share/com.aegiscapture.app` · Windows: `%APPDATA%\com.aegiscapture.app` |
| Logs | The OS log directory (macOS: `~/Library/Logs/com.aegiscapture.app`), rotated at 5 MB × 3 files |

## Development

| Command | What it does |
|---|---|
| `npm run dev` | Vite frontend only, using the browser demo backend |
| `npm run tauri dev` | Full desktop app (Vite + Rust) |
| `npm run typecheck` | TypeScript project build check |
| `npm run lint` | oxlint |
| `npm test` | Vitest frontend tests |
| `npm run build` | Typecheck + production frontend build |
| `npm run tauri build` | Native desktop bundles |
| `cd src-tauri && cargo test` | Rust unit tests |
| `cargo clippy --all-targets -- -D warnings` | Rust lints (CI gate) |

The test suite covers redaction, CSV/JSON export, stream reconstruction, conversations, alert rules, and storage migrations.

## Releases

- **CI** (`.github/workflows/ci.yml`) runs on every push and pull request to `main`: typecheck, lint, frontend tests, production build, Rust tests, and clippy with `-D warnings`.
- **Release** (`.github/workflows/release.yml`) runs on tags matching `v*`: it builds macOS (universal), Linux, and Windows bundles and opens a **draft** GitHub Release for review.

What changed in each version is in [`CHANGELOG.md`](CHANGELOG.md).

```bash
git tag v0.1.1
git push origin v0.1.1
```

macOS builds are ad-hoc signed. For a warning-free public release, configure a Developer ID certificate and notarization credentials (`APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID`). Windows CI installs the Npcap SDK for `wpcap.lib`; users still install the Npcap driver at runtime.

## Roadmap

- [x] Live capture, packet inspector, conversations, and Follow Stream
- [x] Classic PCAP import
- [x] Alert-to-packet jump and alert export
- [x] Versioned SQLite migrations and rotating logs
- [ ] PCAPNG import
- [ ] Out-of-order TCP reassembly for Follow Stream
- [ ] Visual custom alert-rule editor
- [ ] Network topology view
- [ ] Multi-interface capture
- [ ] Plugin system for parsers and exporters
- [ ] Wireshark-style display filters
- [ ] Fully local anomaly detection

## Contributing

Issues and pull requests are welcome. Before opening a PR, run:

```bash
npm run typecheck && npm run lint && npm test && npm run build
cd src-tauri && cargo test
```

Keep the local-first and privacy constraints intact: no telemetry, no cloud dependency, and redaction on by default.

## License

MIT — see [LICENSE](LICENSE).

## Acknowledgments

- [Tauri](https://tauri.app) — secure, lightweight desktop framework
- [etherparse](https://crates.io/crates/etherparse) — packet parsing
- [pcap](https://crates.io/crates/pcap) — capture bindings
- [React](https://react.dev) and [Recharts](https://recharts.org) — UI and charts
- [shadcn/ui](https://ui.shadcn.com) — component patterns
- [Framer Motion](https://www.framer.com/motion) — animation
- [Lucide](https://lucide.dev) — icons

---

<p align="center"><sub>Built with privacy at its core. Your packets stay yours.</sub></p>
