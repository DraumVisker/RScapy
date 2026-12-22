

# Changelog

All notable changes to RScapy are documented here.

## 1.0.0-rc.1 - Unreleased

### Added

- Public SDK release contract tests.
- Standalone offline SDK example.
- Versioned internal dependencies.
- Bounded malformed-input parser regression tests.
- Release verification and distribution artifacts.
- Security and contribution documentation.
- Interactive dissection with linked field, hex and ASCII selection, supported field edits, undo/redo and explicit application to a workspace copy.
- Independent SDK extension tests and registry-wide checks for help and completion.
- Offline editing and SVG benchmarks, recorder backpressure and recovery checks, and deterministic packet and capture mutations.
- Offline cookbook and generated Wiki navigation. Generation does not publish pages.

### Fixed

- `inspect-pcap` exits cleanly when a downstream reader closes the pipe early. Other output errors still fail the command.

### Changed

- PNG dissection export now uses resvg 0.51 with HarfRust and Skrifa instead of the unmaintained rustybuzz and ttf-parser crates. Labels still use system fonts, so glyphs and spacing can vary by host.

### Release status

- Candidate only, not a stable release.
- Public publication is disabled.
- Live request-response remains pending.
- License and security acceptance remain required.

## 0.9.0-beta.1 - Unreleased

### Added

- Public SDK release contract tests.
- Standalone offline packet construction example.
- Versioned internal workspace dependencies.
- Package descriptions and repository metadata.
- Contribution and vulnerability reporting policies.
- Release verification and feature matrix.

### Status

- Publication remains disabled.
- License selection remains pending approval.
- Live request-response remains planned.
- The public SDK is not yet a stable 1.0 contract.

## 0.7.0-alpha.10

### Added

- Background capture worker and cancellation.
- Interactive capture packet selection.
- Expandable protocol inspection.
- Protocol-aware hexadecimal colors.
- Searchable workspace command palette.
- Selectable API completion.
- Keyboard-controlled panel resizing.

## 0.7.0-alpha.9

### Added

- Bounded generic byte manipulation.
- Typed public field access.
- Layer snapshots and extraction.
- Supported IPv6 extension manipulation.
- Transactional packet drafts.
- Generic registered-layer construction.
- Supported dependency repair.
- Packet document undo integration.

## 0.7.0-alpha.8

### Added

- PCAP and PCAPNG collection support.
- Bounded capture framework.
- Professional Dracula terminal interface.

## Earlier alpha releases

- Native protocol registry.
- Packet construction and manipulation.
- Protocol metadata and inspection.
- Session and network backend foundations.

## RC1 Continuous Capture Update

- Disk-first continuous PCAPNG capture.
- Live capture dashboard.
- Interface selection and BPF configuration.
- Foreground and background operation.
- Capture retention and storage counters.
- Truncated frame preservation.
- Raw frame preview.
- MIT OR Apache-2.0 dual license.
- Capture documentation.
- Archive retention regression tests.
