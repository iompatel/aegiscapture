# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-09

### Fixed

- **Captured packets are now persisted.** The session row is written before the
  capture thread starts. Previously every batch failed with
  `FOREIGN KEY constraint failed`: the UI showed traffic while the database
  stored nothing.
- **Stopping a capture no longer deletes its packets.** Saving a session used
  `INSERT OR REPLACE`, which deletes the row and fires `ON DELETE CASCADE`. It
  is now an upsert that updates in place.
- **Session names use local time**, matching the timestamps rendered next to
  them.

### Added

- End-to-end PCAP import test: real DNS/TCP/ICMP traffic is decoded and read
  back from SQLite, and malformed, truncated, oversized, PCAPNG and unknown
  link-type files are rejected without creating a session.
- Regression test proving a re-saved session keeps its packets.
- `docs/ARCHITECTURE.md`, `docs/PRIVACY.md`, and `SECURITY.md`.

### Security

- The capture database, its WAL files, exports and logs are now owner-only
  (`0600`/`0700`); previously they inherited the umask and could be
  world-readable.
- Settings are clamped on load and on update. A zero retention window could
  delete all captures, and a zero packet cap could panic the capture thread.
- PCAP import rejects non-regular files and files over 256 MB, and packet
  queries are capped, so a crafted or huge file cannot exhaust memory.
- CSV exports neutralize cells starting with `=`, `+`, `-`, `@`, tab or CR, so
  attacker-controlled DNS names and HTTP hosts cannot become spreadsheet
  formulas.
- DNS parsing bounds question count and name length; a malformed packet can no
  longer trigger quadratic work.

### Changed

- README redaction claim corrected: CSV and JSON exports redact by default;
  PCAP exports stay raw so they open in Wireshark.
- Dashboard shows live rates only while capturing, reports duration in the
  correct unit, and replaces the never-populated CPU/memory readouts with
  connection and DNS counts.
- Deleting a session now asks for confirmation; dialogs close on Escape and
  expose their role to assistive technology.
- Number inputs no longer clip their value behind the native spinner.
- README, landing page, banner, and in-app copy rewritten in plain language;
  the window title is now simply **AegisCapture**. Landing nav links scroll to
  the Features, Architecture, and Privacy sections, and every landing button
  opens the dashboard.
- The dashboard capture card names the active interface (or simulated mode)
  instead of showing a static "Live Capture" label, and settings now say that
  redaction applies to CSV and JSON exports.

## [0.1.0] - 2026-12-07

### Added

- Initial release.
- Live capture with interface selection and BPF filters, plus a simulated
  traffic mode that needs no privileges.
- Packet inspector with Ethernet, IPv4/IPv6, TCP/UDP, DNS and HTTP decoding,
  hex/ASCII views, bookmarks and analyst notes.
- Conversations with flow aggregation, filtering and stream following.
- Seven local alert rules: plaintext protocols, unusual ports,
  protocol/port mismatch, failed connections, high DNS frequency, large
  outbound transfers, and excessive connections to one destination.
- Dashboard with bandwidth, protocol mix, top talkers and alert summaries.
- Sessions with reports, PCAP import/export, CSV/JSON export and retention.
- Local SQLite storage with versioned migrations; no network access.

[0.1.1]: https://github.com/iompatel/aegiscapture/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/iompatel/aegiscapture/releases/tag/v0.1.0
