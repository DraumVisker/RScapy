
# RScapy Public Alpha Roadmap

0.7.0-alpha.1 - Interactive Workbench
0.7.0-alpha.2 - Native Packet Runtime
0.7.0-alpha.3 - Common API Registry
0.7.0-alpha.4 - Layer Composition and PacketList
0.7.0-alpha.5 - Unified TUI Runtime
0.7.0-alpha.6 - Network I/O: send and sendp
0.7.0-alpha.7 - Request and Response
0.7.0-alpha.8 - Capture and PCAP
0.7.0-alpha.9 - Fuzzing and Security Hardening

Public Release Audit:
Security, licenses, Git history, CI,
installation and documentation.

Public Alpha:
Requires explicit publication approval.

0.8.0:
Standard and Contrib protocol expansion.

## Primary interface

RScapy launches the interactive TUI without
requiring startup subcommands.

All new scripting APIs must be accessible
from the unified interactive runtime.

CLI commands remain for automation.

Generic protocol composition and remaining
interactive acceptance requirements must be
completed before claiming full compatibility.

## Network I/O milestone clarification

Version 0.7.0-alpha.6 introduces initial L2
transmission and offline transport APIs.

Native L3 send, routing and neighbor resolution
require additional implementation.

These remain required before full Network I/O
compatibility is claimed.

Dracula is the default theme.

Professional TUI refinement remains scheduled
before the public release audit.

## Dracula refinement

0.7.0-alpha.6.1 adds initial live lexical syntax
highlighting without changing network behavior.

Full syntax parsing, richer packet tree rendering,
adaptive hex columns and professional TUI
refinement remain future work.

## Alpha.7 foundation status

Initial UDP response matching and ResponseSet
are implemented for offline packet collections.

Live Layer 3 transmission, live response capture,
routing and protocol-specific correlation remain
required before the milestone is complete.

## Alpha.7.1 multi-phase foundation increment

The development direction is library-first and TUI-complete.

This increment adds limited native IPv4 send, selectable inspection, optional SDK dependencies, registry metadata, offline robustness checks, and a public-release checklist.

It does not complete the six major phases.

## Alpha.8

Bounded CaptureCollection, PCAP and PCAPNG export,
synchronous non-blocking capture, TUI capture view
and developer SDK integration.

Async jobs, interactive cancellation, live SR and
generic protocol composition remain pending.

## Alpha.9 generic packet foundation

Shared generic draft construction, transactional
layer manipulation, bounded payload editing,
supported dependency resolution and SDK integration.

Automatic checksum repair remains limited to
the supported protocol families.

Comprehensive protocol fuzzing, custom TUI registry
loading and fully generic dependency inference
remain open.

Next milestone: asynchronous network operations,
interactive capture and professional TUI inspection.

## Alpha.10 advanced workspace milestone

Background capture, capture selection, keyboard
panel resizing, layer navigation, protocol-aware
hex colors, expandable protocol inspection,
searchable commands and completion selection.

Live request-response and complete asynchronous
execution remain open.

Next milestone: Developer SDK and Protocol Ecosystem.
