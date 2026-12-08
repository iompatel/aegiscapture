# Architecture

AegisCapture is one desktop process: a Rust core captures, decodes, stores and
exports; a React webview renders it. There is no server, no background service
and no network access.

## Stack

| Layer | Choice |
|---|---|
| Shell | Tauri 2 (WebView + Rust host) |
| Core | Rust, `pcap` (libpcap/Npcap), `etherparse`, `rusqlite` (bundled SQLite) |
| UI | React 19, TypeScript, Zustand, Tailwind, Recharts, Motion |
| Storage | SQLite in the OS app-data directory, WAL mode |

## Process and threads

One process, three kinds of execution:

| Where | What runs there |
|---|---|
| Main thread | The OS webview (React) |
| Tauri async runtime | `#[tauri::command]` handlers. They do short, non-blocking work and return immediately. |
| Capture worker | One OS thread per session running the blocking libpcap loop, or the simulated-traffic loop. Stopped through a `CancellationToken`. |

Shared state is `Arc<Mutex<…>>` (session, packet buffer, settings, SQLite
connection) plus atomics for counters and the pause flag. The database has a
single connection behind a mutex, so writes are serialized — simple and
adequate at desktop packet rates.

```mermaid
flowchart LR
  subgraph UI["Webview"]
    P[Pages] --> Z[Zustand stores]
    Z --> A["lib/tauri.ts<br/>typed IPC adapter"]
  end
  A -- "invoke" --> C["commands/*"]
  A -- "events" --> Z
  C --> S["CaptureService"]
  S --> M["CaptureManager<br/>session lifecycle"]
  S --> R["Parser<br/>Ethernet · IPv4/6 · TCP/UDP/ICMP · DNS · HTTP"]
  R --> E["AlertEngine<br/>7 rules"]
  S --> D[("SQLite<br/>WAL")]
  S --> X["Exporters<br/>pcap · csv · json · report"]
  D --> X
```

## Capture pipeline

1. `start_capture` validates the interface, opens the device with
   `promisc(true)`, `snaplen(262144)`, immediate mode and a 100 ms read timeout,
   **persists the session row**, then spawns the worker.
2. Each packet is decoded, run through the alert rules, appended to the capped
   in-memory buffer, and emitted to the UI as `packet-captured`.
3. Persistence is batched: 256 packets, or one second, whichever comes first.
4. `capture-status` (counts, rates, drops) is emitted once per second.
5. On stop the worker flushes the last batch, finalizes the session, emits
   `capture-stopped`, and retention cleanup runs.

| Event | Payload | Consumer |
|---|---|---|
| `packet-captured` | `Packet` | Live capture, inspector, conversations |
| `alert-triggered` | `Alert` | Intelligence, notifications |
| `capture-status` | `Statistics` | Dashboard, sidebar |
| `capture-started` / `capture-stopped` | `CaptureSession` | Stores, session list |

The in-memory buffer is capped by `max_packets_in_memory` (10,000 by default).
Persistence is independent of that cap: everything captured goes to SQLite.

## Storage model

| Table | Holds | Cascade |
|---|---|---|
| `sessions` | One row per capture or import | — |
| `packets` | Decoded metadata plus `raw_data` BLOB | `session_id` → `sessions` |
| `alerts` | Rule hits with explanation and suggested action | `session_id` → `sessions` |
| `bookmarks` | Analyst bookmarks | session and packet |
| `notes` | Analyst notes | `session_id` → `sessions` |
| `settings`, `app_settings` | UI and capture preferences | — |
| `schema_migrations` | Applied migration ids | — |

Two constraints are load-bearing and easy to break:

- **The session row must exist before the first packet batch.** `packets.session_id`
  is a foreign key and `PRAGMA foreign_keys = ON` is set, so writing packets
  first fails every batch. `start_capture` and `start_mock_capture` persist the
  session before spawning the worker.
- **Session updates must be an upsert, not `INSERT OR REPLACE`.** Replacing a
  row deletes it, which fires `ON DELETE CASCADE` and wipes the session's
  packets and alerts. `save_session` uses `ON CONFLICT(id) DO UPDATE`. The
  regression test is `resaving_a_session_does_not_delete_its_packets`.

Retention (`cleanup_old_data`) deletes packets and alerts older than the cutoff
and sessions whose `end_time` is older. It runs at startup and after a capture
stops. Migrations are an append-only array, applied once and recorded.

## IPC surface

35 commands, grouped:

- **Capture** — `start_capture`, `start_mock_capture`, `stop_mock_capture`,
  `pause_capture`, `resume_capture`, `stop_capture`, `get_capture_status`,
  `get_capture_mode`, `list_interfaces`
- **Data** — `get_packets`, `get_packet`, `get_alerts`, `dismiss_alert`,
  `mark_alert_read`, `get_alert_rules`, `update_alert_rule`, `apply_filter`
- **Analyst** — `add_bookmark`, `remove_bookmark`, `get_bookmarks`, `add_note`,
  `update_note`, `remove_note`, `get_notes`
- **Sessions** — `get_session`, `get_sessions`, `delete_session`,
  `clear_session_data`
- **Files** — `import_pcap`, `export_data`, `export_alerts`, `generate_report`
- **Settings / stats** — `get_settings`, `update_settings`, `get_system_stats`

## Frontend

- `src/features/*` — one folder per page (landing, dashboard, capture,
  inspector, flows, intelligence, sessions, settings).
- `src/stores/*` — Zustand stores for capture state, settings, notifications and
  UI. Event listeners are registered once and disposed on unmount.
- `src/lib/tauri.ts` — typed wrapper over `invoke`/`listen`. It detects the
  runtime and falls back to `browser-backend.ts`, an in-memory implementation
  that mirrors the Rust pipeline, so `npm run dev` works in a plain browser.

## Design decisions and trade-offs

| Decision | Why | Cost |
|---|---|---|
| Local-first | Capture data is sensitive; no upload path exists to leak | No remote viewing, no shared dashboards |
| Single SQLite file | Zero setup, portable, easy to delete | One writer; not built for concurrent processes |
| Batched persistence | Avoids a transaction per packet | Up to one second of data can be lost on a hard kill |
| In-process capture | No helper daemon or privileged service to install | The app itself needs BPF/root permissions |
| Local rule engine | Works offline, no data leaves the device | No threat intel, no signature updates |
| Two backends | UI development without Tauri or privileges | Two implementations to keep in sync |

## Known limits

- Captures only traffic that reaches the host's interface. Other devices on a
  switched network require port mirroring or a tap.
- No TLS decryption: encrypted payloads are metadata only (IP, port, volume).
- Classic Ethernet `.pcap` import only; no PCAPNG.
- No VLAN tag decoding.
- Once the in-memory cap is reached, the buffer trims with `Vec::remove(0)`,
  which is O(n) per packet. Fine at desktop rates, a scaling limit at very high
  packet rates.
- Exports build the whole file in memory, so exporting a very large session
  needs comparable RAM. Imports are capped at 256 MB for the same reason.
- The UI is not sandboxed beyond Tauri's capability model; it is a desktop app,
  not a browser.
