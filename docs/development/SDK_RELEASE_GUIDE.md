
# RScapy SDK Release Guide

Version: 1.2.0

The public SDK package is `rscapy-sdk`. Its library target is named `rscapy`, so existing `use rscapy::prelude::*;` imports do not change.

The SDK does not require the terminal UI.

## Registry dependency

Use these commands when the exact [application](https://crates.io/crates/rscapy) and [SDK](https://crates.io/crates/rscapy-sdk) versions are available. Otherwise, use a 1.2.0 checkout as described below. See the [installation guide](../RSCAPY_HANDBOOK.md#install-and-run).

| Package | Purpose | Command |
| --- | --- | --- |
| `rscapy` | Application with Dracula | `cargo install rscapy --version '=1.2.0' --locked` then `rscapy` |
| `rscapy-sdk` | Rust library | `cargo add rscapy-sdk@=1.2.0` |
| `rscapy-tui` | Dracula terminal engine | Application dependency |
| `rscapy-shell` | Interactive shell engine | Application dependency |

Install libpcap development files for the application and default SDK. To omit optional network and scripting dependencies use `cargo add rscapy-sdk@=1.2.0 --no-default-features`.

## Local dependency

    rscapy-sdk = { path = "/path/to/RScapy/crates/rscapy", default-features = false }

## Features

- Default: network-io, pcap, sessions, scripting.
- network-io: native packet IO backends.
- pcap: capture collections and PCAP processing.
- sessions: session infrastructure.
- scripting: Rhai integration and network IO.

The minimal offline feature configuration excludes
the optional network and scripting dependencies.

## Offline example

    cargo run --locked -p rscapy-sdk --no-default-features --example offline_packet

## Public API

The prelude provides packet construction,
typed fields, protocol registration, packet
drafts, layer inspection and bounded byte edits.

The stable contract covers the documented offline SDK subset only. See the [custom protocol walkthrough](../RSCAPY_HANDBOOK.md#extend-the-catalog) and [stable release plan](V1_RELEASE_PLAN.md).

## Offline APIs in 1.2.0

The standard catalog has 24 protocol entries, not 24 complete codecs. Native packet inspection remains available without the scripting feature.

- **Composition:** `rscapy::prelude::LayerSpec` retains `Ethernet`, `Ipv4`, `Ipv6`, `Udp`, `Tcp` and `Raw`. Existing exhaustive matches remain valid. For the extended API, depend directly on `rscapy-packet` 1.2.0 and use `rscapy_packet::standard::composition::extended::{LayerSpec, LayerStack}`. These are distinct types, not new variants of the SDK enum.
- **`sessions`:** `rscapy::session::fragmentation::fragment_ipv4(data, size)` takes an exact IPv4 datagram and a payload limit divisible by eight. The first fragment retains all options; later headers retain only copy-flagged options plus padding. `reassemble_ipv4(&[Option<&[u8]>])` returns an `Ipv4Part` decision per input: `Unfragmented`, `Rebuilt`, `Consumed` or `Unresolved`. Use `None` for non-IP records. Separate link prefixes and capture contexts before grouping. Both operations are bounded to 32 packets; malformed input can return an error.
- **`scripting`:** Use `rscapy::script::evaluator::ScriptEngine::with_scapy_views()` or `rscapy::script::interactive_runtime::InteractiveRuntime::with_scapy_views()` for the defaults selected by `--scapy-views`. `new()` retains native defaults. The opt-in is engine-local, not a Cargo feature or a change to the catalog. See [view limits](SCAPY_COMPATIBILITY.md#opt-in-script-views).

## Offline compatibility checks

Run `cargo xtask check-downstream` from the repository root with dependencies cached. It builds a separate consumer with only the public `rscapy-sdk` dependency, first without default features and then with scripting enabled. Both configurations run the two-byte custom codec example and the packed-field extension tests, including profile restoration, invalid registration, bit offsets and wire round trips. This checks local path compatibility, not installation from a package registry.

## Publication

The workspace defaults to `publish = false`. The four named packages and nine component dependencies opt in to `crates-io`. The placeholders `rscapy-protocols`, `rscapy-contrib` and the development tool `xtask` stay unpublished. Optional SDK dependencies also need registry versions.

The 1.2.0 candidate keeps `rscapy-core`, `rscapy-fields`, `rscapy-registry` and `rscapy-engine` pinned at 1.0.0. Do not republish them. The nine 1.2.0 packages are listed in dependency order:

1. `rscapy-io`, `rscapy-pcap`, `rscapy-session`, `rscapy-packet`
2. `rscapy-script`
3. `rscapy-shell`, `rscapy-sdk`
4. `rscapy-tui`
5. `rscapy` (application)

Before publication, check registry versions and omit any packages already present at 1.2.0. For a full candidate dry run, use current stable Cargo and libpcap development files from a clean checkout:

```sh
cargo publish --locked --registry crates-io --dry-run \
  -p rscapy-io -p rscapy-pcap -p rscapy-session -p rscapy-packet \
  -p rscapy-script -p rscapy-shell -p rscapy-tui -p rscapy-sdk -p rscapy
```

Review the normalized archives and license texts. For an authorized release only, authenticate with `cargo login` in a private terminal and repeat without `--dry-run`. Cargo orders the exact-version dependencies before their dependents. If a batch stops, verify ownership and versions on crates.io before resuming with only the unpublished packages. Published versions are immutable.
