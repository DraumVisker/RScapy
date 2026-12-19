# Interactive Packet Workbench

Version: 0.7.0-alpha.1

RScapy provides a shared packet command model
and a dedicated Ratatui packet workbench.

## Launch

    rscapy workbench

    rscapy workbench ipv4 HEX

## Supported operations

- Load and inspect packet bytes.
- Display protocol details and hexadecimal data.
- Inspect individual fields.
- Modify supported structured unsigned fields.
- Insert, replace and remove raw bytes.
- Normalize supported IP packets.
- Resolve IPv4 UDP field dependencies.
- Insert and remove supported IPv6 extensions.
- Compare original and modified packets.
- Undo, redo and reset packet changes.
- Inspect registered protocol identifiers.
- Recall bounded in-memory command history.
- Complete command names.

## Keyboard controls

F1: Packet and hexadecimal view.
F2: Full protocol inspector.
F3: Command history.
Enter: Execute command.
Tab: Complete command name.
Up and Down: Recall history.
Page Up and Page Down: Scroll.
Escape or Ctrl+C: Exit.

## Command model

The shared Workbench model is independent of
terminal rendering.

A noninteractive CLI adapter exposes the same
command model for regression testing.

    rscapy workbench-command ipv4 HEX show

    rscapy workbench-command ipv4 HEX compare

## Safety

All packet operations are offline.

The workbench does not transmit packets.

Packet changes are managed through PacketDocument.

Raw edits may produce malformed packets and
do not automatically repair protocol dependencies.

History remains in memory and is not automatically
written to disk by this workbench.

## Limitations

This is an initial interactive packet editor.

Existing Shell, Rhai and TUI implementations
remain available separately.

Persistent shared history, multi-line Rhai editing,
PCAP browsing inside the new workbench, direct
Zed integration, field-aware completion, mouse
selection and complete terminal acceptance tests
remain pending.

The command editor supports append and backspace
editing rather than a full text editing model.

Live Glance refreshes after command execution,
not after every unsubmitted character.

No full Scapy compatibility is claimed.
