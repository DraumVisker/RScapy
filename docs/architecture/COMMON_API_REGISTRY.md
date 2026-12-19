
# Common API Registry

Version: 0.7.0-alpha.3

## Architecture

The shared API metadata model is located in
rscapy-core.

The native scripting API inventory is located
in rscapy-script.

The registry stores identifiers, categories,
signatures, return descriptions, effects,
implementation status and documentation.

## Status model

Implemented: callable functionality exists.

Partial: callable but limited functionality exists.

Planned: inventory entry only, not callable.

Planned entries must not appear in callable
completion results.

## API discovery

    ls()
    lsc()
    help()
    help("send")
    api_status("sniff")
    api_counts()
    api_inventory()
    complete("hex")

These functions return values.

Use print to display returned text in scripts.

## Packet utilities

    raw(pkt)
    hexstr(pkt)
    hexdump(pkt)
    hexdiff(pkt, other)
    copy(pkt)
    haslayer(pkt, "ipv4")
    layers(pkt)

## Effect classification

API metadata distinguishes offline operations,
local state access, file reads, file writes,
network capture, network transmission and
external processes.

Classification is descriptive and is not
an enforcement mechanism.

## Current limitations

This is an initial metadata registry.

Existing Rhai function registration remains
separate from metadata definitions.

The registry does not yet enforce correspondence
between every signature and callable implementation.

Argument schemas are textual descriptions rather
than typed parameter contracts.

CLI, Shell and Ratatui do not yet all consume
this registry for completion.

The inventory is a selected compatibility
baseline, not a complete enumeration of Scapy.

Live network APIs remain planned.

No network traffic is transmitted by this module.
