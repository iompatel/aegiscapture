# Privacy

AegisCapture is local-only. It captures traffic that reaches your machine,
stores it in a local SQLite database, and never sends it anywhere. There are no
accounts, no telemetry, no crash reporting and no update pings.

The app can only see traffic you could already see with `tcpdump` on the same
machine, and only while you explicitly start a capture.

## What is stored

| Data | Contents | Location |
|---|---|---|
| Database | Sessions, decoded packet metadata, **raw packet bytes**, alerts, bookmarks, notes, settings | OS app-data directory (`aegiscapture.db`, plus `-wal` / `-shm`) |
| Logs | Startup, migrations, capture start/stop, and the file paths you import or export. No packet payloads. | OS log directory, 5 MB × 3 files, rotated |
| Exports | Only the files you explicitly save through a dialog | Wherever you choose |

Default locations:

| Platform | Database | Logs |
|---|---|---|
| macOS | `~/Library/Application Support/com.aegiscapture.app/` | `~/Library/Logs/com.aegiscapture.app/` |
| Linux | `~/.local/share/com.aegiscapture.app/` | `~/.local/share/com.aegiscapture.app/logs/` |
| Windows | `%APPDATA%\com.aegiscapture.app\` | `%LOCALAPPDATA%\com.aegiscapture.app\logs\` |

**Raw bytes matter.** The database keeps the captured packet payloads in a
`raw_data` BLOB so the inspector, Follow Stream and PCAP export work. On an
unencrypted connection that can include HTTP bodies, credentials sent in
plaintext, DNS queries and file contents. Treat the database as sensitive as
the traffic you captured.

On Unix, the app creates its data directory with `0700` permissions and the
database, exports and log directory with `0600`/`0700`, so other local accounts
cannot read them.

## What never happens

- No outbound connections. No HTTP client is compiled into the app (no
  `reqwest`, `hyper`, `curl` or similar dependency), and the Content Security
  Policy sets `connect-src 'self'`.
- No analytics, telemetry, A/B testing or crash reporting SDK.
- No account, licence check, or "phone home" on launch.
- No packet injection, spoofing, or capture of other machines.

The only plugin capability granted to the webview is `dialog` (open/save
dialogs), on top of Tauri's core APIs. There is no shell, filesystem or HTTP
plugin.

## Verify it yourself

```bash
# No network client dependency
grep -E 'reqwest|hyper|ureq|curl' src-tauri/Cargo.toml        # no output

# No analytics SDKs
grep -riE 'sentry|analytics|posthog|segment|telemetry' package.json src/

# The webview cannot reach the network
grep csp src-tauri/tauri.conf.json

# Watch the running app's sockets (should show nothing outbound)
lsof -nP -i -a -p "$(pgrep -f AegisCapture.app/Contents/MacOS/aegiscapture)"
```

## Redaction

Redaction is **on by default** for text exports (CSV and JSON). It replaces:

| Pattern | Placeholder |
|---|---|
| IPv4 addresses | `[IP-REDACTED]` |
| Email addresses | `[EMAIL-REDACTED]` |
| `password=`, `token=`, `authorization:` and similar | `[SECRET-REDACTED]` |
| 16-digit card numbers | `[CARD-REDACTED]` |
| US SSN format | `[SSN-REDACTED]` |

Two limits:

- **PCAP export is raw by design.** A packet capture that rewrote payloads
  would not open correctly in Wireshark. Redact with CSV/JSON, or anonymize the
  PCAP with a dedicated tool, before sharing it.
- **Redaction is regex-based.** It catches common shapes, not every possible
  secret (for example, a bare API key with no `key=` prefix). Review an export
  before sending it anywhere.

## Retention and deletion

- Default retention is **30 days**. At startup and after each capture, packets
  and alerts older than the cutoff are deleted, along with sessions that ended
  before it.
- Deleting a session in the UI removes its packets, alerts, bookmarks and notes
  (foreign keys cascade).
- To remove everything, quit the app and delete the app-data directory listed
  above. Exports you saved elsewhere are unaffected.

## Privileges

Live capture needs BPF access on macOS/Linux (or Npcap plus administrator on
Windows). That permission lets the app read packets from the network stack — it
does not grant access to files, and the app never asks for more. Prefer
granting capture capability to the binary (ChmodBPF, `setcap`) over running the
whole GUI as root. See [Capture permissions](../README.md#capture-permissions).

## Authorized use

Capture only traffic on networks you own or have written permission to monitor.
Captured data can contain other people's personal information; handle it
accordingly and follow the law where you are.
