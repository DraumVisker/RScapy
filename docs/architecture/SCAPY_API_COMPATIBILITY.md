
# Scapy API compatibility roadmap

Reference:

https://scapy.readthedocs.io/en/stable/api/scapy.html

Status: planned API families, not a claim of
complete Scapy compatibility.

## Architecture requirements

RScapy must remain a native Rust programmable
packet framework.

Packet crafting and packet manipulation are
primary architectural features.

All frontends should ultimately expose the
same shared API.

No Python runtime dependency is required.

## Native runtime

Target: 0.7.0-alpha.2

Native Packet objects, Rhai scripting,
print, println, show, summary, field access,
raw editing, cloning, undo and redo.

## Shared API registry

Target: 0.7.0-alpha.3

ls, lsc, help, print, show, summary,
hexdump, hexstr, linehexdump,
chexdump, hexdiff.

Registry metadata, function signatures,
documentation and autocomplete.

## Packet composition

Target: 0.7.0-alpha.4

Ether, IP, IPv6, TCP, UDP, ARP,
ICMP, DNS and Raw constructors.

Layer stacking, serialization,
PacketList, getlayer, haslayer,
getfieldval, setfieldval, copy,
add_payload and remove_payload.

## Network I/O

Target: 0.7.0-alpha.5

send, sendp, interface selection,
bounded replay backends and explicit
network transmission policy.

## Request and response

Target: 0.7.0-alpha.6

sr, sr1, srp, srp1, bounded srloop
and srploop.

Response matching, timeout handling,
session tracking and unanswered packets.

## Capture and PCAP

Target: 0.7.0-alpha.7

sniff, AsyncSniffer, rdpcap,
wrpcap, wrpcapng, capture readers
and writers.

## Unified scripting environment

Target: 0.7.0-alpha.8

Shared Rhai runtime, CLI, Ratatui,
persistent variables, multiline editor,
output capture, bounded history,
packet selection and autocomplete.

## Security hardening

Target: 0.7.0-alpha.9

Fuzzing, resource limits, malformed
packet handling, dependency auditing
and regression testing.

## Further API inventory

Protocol bindings, fragmentation,
routing, PacketList operations,
external tools, Standard modules
and Contrib modules.

Track each API as planned, implemented,
tested or unsupported.

Live I/O must be explicit.

Use offline backends by default in tests.

## Public release

Audit licenses, Git history, secrets,
CI and clean installation.

Do not claim complete Scapy compatibility
until the corresponding APIs are implemented
and validated.

## Common API Registry

Milestone 0.7.0-alpha.3 introduces a native
API metadata registry and scripting inventory.

Callable discovery and completion exclude
planned-only entries.

Each API records its implementation status
and expected side-effect category.

The inventory is intentionally separate from
claims of complete Scapy compatibility.

Future milestones must connect actual function
registration, typed signatures, authorization
policies and frontend completion to the shared
metadata model.

## Layer composition milestone

The 0.7.0-alpha.4 milestone adds initial native
Ether, IP, IPv6, TCP, UDP and Raw constructors,
layer composition and bounded PacketList support.

These constructors have partial compatibility
status because complete field configuration and
generic protocol stacking remain pending.

The build operation serializes a supported stack
into the existing NativePacket representation.
