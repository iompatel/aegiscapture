# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

This is a 0.1 project. Security fixes land on `main` and are released as a new
patch version.

## Reporting a vulnerability

Please use GitHub's private reporting flow: **Security → Report a vulnerability**
on this repository. Do not open a public issue for a suspected vulnerability.

Include the version, platform, steps to reproduce, and what you expected
versus what happened. A proof of concept helps but is not required. You can
expect an initial response within a few days.

## Security model

AegisCapture is a single-user desktop application that reads packets from the
local machine and stores them locally.

**Assets worth protecting**

- Captured traffic, including raw payloads in SQLite and in exported PCAP files.
- The integrity of what the analyst sees (a forged or dropped packet must not
  silently change the story).
- The user's filesystem, via the export and import paths.

**Trust boundaries**

| Boundary | Trust |
|---|---|
| The OS and its capture driver (libpcap/Npcap) | Trusted; the app only asks it for packets |
| Capture files opened by the user (`.pcap`) | **Untrusted input** |
| The webview | Trusted, but constrained by CSP and Tauri capabilities |
| Network | Not used at all |

The main untrusted input is an imported capture file. A malicious PCAP is the
most realistic attack surface: it can contain hostile lengths, truncated
records, or unexpected link types.

## Defensive measures

- **Bounded PCAP parser.** Each record's length is checked against a 262,144-byte
  maximum before slicing, and against the bytes actually remaining. Truncated
  and oversized records are rejected without allocating. PCAPNG and unknown
  link types are rejected. Imports are capped at 256 MB and must be regular
  files. End-to-end tests cover real traffic and malformed files.
- **Bounded DNS parser.** Question count and name length are capped, so a
  malformed packet cannot make parsing scan the same bytes repeatedly.
- **Owner-only files.** On Unix the data directory, database, WAL sidecars,
  exports and logs are `0600`/`0700` rather than inherited from the umask.
- **Clamped settings.** Retention, in-memory packet cap and capture buffer are
  bounded on load and on update, so a stale or hostile settings row cannot
  delete everything or panic the capture thread.
- **Parameterized SQL everywhere.** No string-built queries; the schema is
  fixed by versioned migrations.
- **Foreign keys enabled**, so deleting a session cannot leave orphaned packet
  or alert rows.
- **Export path validation.** The format is checked against an allow-list, the
  extension must match, and the parent directory must already exist. No path is
  taken from captured data.
- **Spreadsheet-safe CSV.** Cells beginning with `=`, `+`, `-`, `@`, tab or CR
  are prefixed, so attacker-controlled DNS names and HTTP hosts cannot execute
  as formulas when an export is opened in Excel or Sheets.
- **Minimal capability surface.** The webview gets `dialog` only — no shell, no
  filesystem, no HTTP plugin.
- **Content Security Policy.** `default-src 'self'`, `script-src 'self'`,
  `connect-src 'self'`. No remote script or style origins.
- **No dynamic code execution** from captured data; packet contents are only
  ever parsed as data and rendered as text.

## Known limitations

- **The database is not encrypted.** It relies on OS disk encryption (FileVault,
  LUKS, BitLocker) and on file permissions. Anyone with access to your unlocked
  account can read it.
- **PCAP exports are unredacted by design**, and CSV/JSON redaction is
  regex-based and can miss secrets. See [Privacy](docs/PRIVACY.md#redaction).
- **Live capture needs elevated privilege.** Prefer `setcap` or ChmodBPF over
  running the GUI as root; an app running as root has far more access than it
  needs.
- **Builds are not notarized** (macOS) or Authenticode-signed (Windows), so the
  OS will warn on first launch. Verify that you downloaded from this
  repository's Releases page.
- **No automatic updates.** Check Releases for new versions.
- The UI has no multi-user separation: whoever can use the desktop session can
  read every capture.

## Dependencies

Runtime dependencies are kept small and pinned by `Cargo.lock` and
`package-lock.json`. `npm audit` runs as part of normal maintenance; Rust
advisories should be checked with `cargo audit` before a release.
