# Offline framework benchmark

From the workspace root, with stable Rust, GNU `timeout` and locked dependencies already cached:

```sh
timeout 120s cargo bench --locked --offline -p rscapy --no-default-features --bench framework
```

The timeout covers compilation and execution. This `harness = false` target uses only the SDK and the standard library. It opens no sockets and needs no capture files or privileges.

## Workload

`crates/rscapy/benches/framework.rs` constructs the IPv4/UDP packet with the three-byte `SDK` payload from `offline_sdk_build_and_decode` in `crates/rscapy/tests/sdk_tests.rs`. It creates one standard catalog and checks for two decoded layers, the expected payload and byte-for-byte equality on both output paths before timing.

- **Catalog decode:** decode the same wire bytes into a fresh packet.
- **Catalog encode:** encode an already decoded packet with the default wire policy. Decode is excluded.
- **Draft roundtrip:** import the wire bytes with `PacketDraft::from_wire` and build the draft with the default wire policy. Both steps are timed.

Each case runs on one thread with a 100 ms warm-up and five 200 ms samples (about 3.3 seconds total, excluding setup and compilation). Each sample finishes its current operation and divides actual elapsed time by completed operations. Inputs and outputs pass through `std::hint::black_box`. Timings include result destruction and a clock check per operation, not fixture or catalog setup.

## Local baseline — 2026-12-20

One run on an Intel Core i7-12700H, `x86_64-unknown-linux-gnu`, rustc 1.100.1, optimized bench profile with debug info. The working tree included uncommitted changes on top of `9f9b74a`.

| Operation | Median ns/op | Sample range ns/op |
| --- | ---: | ---: |
| Catalog decode | 1,717 | 1,697–1,744 |
| Catalog encode | 903 | 861–932 |
| Draft roundtrip | 5,934 | 5,766–8,003 |

These are sample averages, not individual packet latency percentiles or release thresholds. Repeat on the same host and toolchain under similar load before comparing changes. The single small, repeatedly reused packet does not represent other packet sizes, protocol mixes, malformed input, concurrent workloads, live I/O, capture processing or optional features.
