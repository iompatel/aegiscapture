# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-08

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

### Changed

- README redaction claim corrected: CSV and JSON exports redact by default;
  PCAP exports stay raw so they open in Wireshark.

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
