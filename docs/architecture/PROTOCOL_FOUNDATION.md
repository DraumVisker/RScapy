# RScapy Protocol Development Foundation

Version: 0.6.0-alpha.1

## Shared path

Protocol implementation
    -> Protocol metadata
    -> Catalog registration
    -> Layer or application binding
    -> Checked packet pipeline
    -> Structured packet model
    -> Inspection or manipulation
    -> Serialization

## Available capabilities

- Standard protocol registration.
- Instance-specific UDP application bindings.
- IPv6 extension layer promotion.
- IPv6 extension body serialization.
- BOOTP, DHCP and DHCPv6 construction.
- Resource-bounded raw packet editing.
- Structured field and payload mutation.
- Existing wire policy serialization.
- Extension-aware transport checksum inspection.
- Existing packet comparison and PCAP processing.

## Important boundaries

Raw edits do not recalculate checksums or lengths.

Structured mutation does not guarantee protocol
validity until the corresponding encoder and
validation steps run.

Protocol-specific derived field recalculation
remains dependent on the encoder implementation.

DHCP encoding does not guarantee exact preservation
of original option ordering or padding.

IPv6 extension encoding exposes raw extension
bodies rather than complete typed option builders.

Fragments requiring reassembly are not passed
to a transport decoder by the extension bridge.

The shell and TUI still require integration with
all new catalog capabilities.

Offline operation remains the default.
