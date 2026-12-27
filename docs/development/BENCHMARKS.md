# Offline framework benchmark

From the workspace root, with stable Rust, GNU `timeout` and locked dependencies already cached:

```sh
timeout 120s cargo bench --locked --offline -p rscapy-sdk --no-default-features --bench framework
```

The timeout covers compilation and execution. This `harness = false` target uses only the SDK and the standard library. It opens no sockets and needs no capture files or privileges.

## Scapy comparison

On 2026-12-27 we compared fresh IPv4/UDP layer construction **and** serialization, not decoding or sending. The [comparison example](../../crates/rscapy/examples/compare_udp.rs) uses the working tree based on `19ca76f`, including the new layer constructors, not the published 1.1.0 SDK. The fixture uses documentation addresses, TTL 64, ID 0, ports 12345 and 53, and the 12 bytes `Hello Scapy!`. Both checksums are generated. We checked the entire serialized datagram before each timed workflow.

On Linux, build once, then run the following pair twice in order. Change CPU 2 if necessary. The Scapy commands are for an existing Scapy shell, not a dependency of RScapy. Stop if any assertion fails.

```sh
cargo build --offline --locked --release -p rscapy-sdk --example compare_udp
taskset -c 2 target/release/examples/compare_udp
taskset -c 2 scapy -H -C -P
```

Paste into the Scapy shell:

```python
import timeit, statistics
stmt = 'bytes(IP(src="192.0.2.1",dst="192.0.2.2",id=0)/UDP(sport=12345,dport=53)/Raw(b"Hello Scapy!"))'
assert eval(stmt).hex() == '45000028000000004011f6c1c0000201c0000202303900350014f96c48656c6c6f20536361707921'
timer = timeit.Timer(stmt, globals=globals())
_ = timer.timeit(number=100)
samples = [t * 1e6 / 10000 for t in timer.repeat(repeat=7, number=10000)]
print(sorted(samples), statistics.median(samples))
exit()
```

Environment: Intel Core i7-12700H, logical CPU 2, powersave governor, Arch Linux 7.3.11-arch1-2 x86-64, rustc 1.100.1, Cargo release profile (opt-level 3, thin LTO, one codegen unit), Rhai 1.27.0, Scapy 2.8.0 and CPython 3.14.10. One thread per measurement, no simultaneous benchmarks. Each path warms up with 100 operations, then measures seven batches of 10,000. Values below are median **batch means** with min–max in µs/packet, not latency percentiles.

| Path | Run 1 | Run 2 |
| --- | ---: | ---: |
| Rust SDK | 0.2430 (0.2403–0.3967) | 0.2869 (0.2540–0.2926) |
| Rhai | 6.1599 (5.9287–6.3003) | 6.1221 (6.0850–6.2886) |
| Scapy | 216.7756 (213.7608–217.7485) | 212.1608 (209.9679–212.7728) |

The Rust harness uses `Instant` and passes each output through `black_box`. The SDK builds typed layers; the compiler can optimize fixed inputs. `ScriptEngine::eval` reuses one engine but parses the Rhai source on every iteration. Python `timeit` reuses compiled code and disables cyclic garbage collection while timing. The comparison measures these specific APIs, not language speed. No initialization, printing, network I/O or file I/O is timed. One small repeated input, short native batches, CPU scaling and background load limit generalization. A separate preliminary Scapy-only run before the paired measurements had a higher median (271.426 µs); it was not used for a paired ratio.

## Workload

`crates/rscapy/benches/framework.rs` constructs the IPv4/UDP packet with the three-byte `SDK` payload from `offline_sdk_build_and_decode` in `crates/rscapy/tests/sdk_tests.rs`. It creates one standard catalog and checks for two decoded layers, the expected payload and byte-for-byte equality on both output paths before timing.

- **Catalog decode:** decode the same wire bytes into a fresh packet.
- **Catalog encode:** encode an already decoded packet with the default wire policy. Decode is excluded.
- **Draft roundtrip:** import the wire bytes with `PacketDraft::from_wire` and build the draft with the default wire policy. Both steps are timed.

- **Clone and edit TTL:** clone the decoded packet and set IPv4 TTL to 32 without serializing.
- **Dissection SVG:** render a precomputed field diagram into a fresh SVG string, excluding inspection and disk I/O.

Each case runs on one thread with a 100 ms warm-up and five 200 ms samples (about 5.5 seconds total, excluding setup and compilation). Each sample finishes its current operation and divides actual elapsed time by completed operations. Inputs and outputs pass through `std::hint::black_box`. Timings include result destruction and a clock check per operation, not fixture or catalog setup.

## Local baseline — 2026-12-20

One run on an Intel Core i7-12700H, `x86_64-unknown-linux-gnu`, rustc 1.100.1, optimized bench profile with debug info. The working tree included uncommitted changes on top of `9f9b74a`.

| Operation | Median ns/op | Sample range ns/op |
| --- | ---: | ---: |
| Catalog decode | 1,717 | 1,697–1,744 |
| Catalog encode | 903 | 861–932 |
| Draft roundtrip | 5,934 | 5,766–8,003 |

These are sample averages, not individual packet latency percentiles or release thresholds. Repeat on the same host and toolchain under similar load before comparing changes. The single small, repeatedly reused packet does not represent other packet sizes, protocol mixes, malformed input, concurrent workloads, live I/O, capture processing or optional features.

## Offline resource checkpoint — 2026-12-22

Same CPU and Rust version as above, Linux x86-64, powersave governor, workspace based on `30ace61`. Two consecutive executions of the optimized benchmark after compilation:

| Operation | Run 1 median ns/op | Run 2 median ns/op | Future investigation budget ns/op |
| --- | ---: | ---: | ---: |
| Catalog decode | 1,537 | 1,580 | 2,150 |
| Catalog encode | 817 | 837 | 1,130 |
| Draft roundtrip | 5,660 | 5,713 | 7,420 |
| Clone and edit TTL | 715 | 715 | 900 |
| Dissection SVG | 16,932 | 16,787 | 21,200 |

Budgets are rounded local review triggers (approximately 25% above the original medians or the new two-run baseline), not portable CI assertions. Repeat twice under comparable load before investigating a sustained overrun. Neither rerun exceeded the original medians on the three comparable cases. No production optimization was made. Combined wall time was 11.006 s, child CPU 10.969 s user and 0.001 s system, maximum observed resident high-water mark 2,692 KiB.

### Recorder pressure and recovery

```sh
cargo test --locked --offline -p rscapy-pcap --lib
cargo test --locked --offline -p rscapy-pcap --release --test recording_pipeline --no-run
```

Run the resulting `recording_pipeline` test executable with `--exact bounded_recording_pressure_and_restart --nocapture` 64 times sequentially. Set `TMPDIR` to an empty writable directory on the test filesystem (Btrfs here, not tmpfs). Each invocation creates 16 fresh synthetic sessions with a one-record queue, rotating every 256 records. Alternate 4,096-record runs with explicit cancellation at 32 records while the source idles. Each record contains three bytes of a declared 100. Archives are reopened and counted before temporary directory cleanup. Each session has a 10 s policy limit. Require equal received, saved and reopened counts and exactly 36 logical bytes per record plus 48 per segment. The full-session archive budget is 148,224 bytes.

- 512 full and 512 cancelled sessions; 2,113,536 received and saved, zero count discrepancy, 76,505,088 cumulative logical archive bytes. These are not physical writes or simultaneous disk occupancy.
- 2,104,632 queue stalls. The deliberate one-slot bottleneck blocks the producer. The source injects a cumulative drop count of seven per session, verified independently of saved counts. No kernel or network loss was measured.
- Full-session elapsed time: median 36.790 ms, p95 88.891 ms, maximum 122.069 ms (nearest rank, not per-packet latency). Full sessions averaged 100,736 records/s over summed recorder time. Including cancellations, process launch, readback and cleanup: 89,713 records/s over 23.559 s wall, 3.446 s user and 13.565 s system CPU, maximum observed high-water mark 4,252 KiB.
- Both workloads used monotonic wall time, child user/system CPU deltas and Linux `/proc/<pid>/status` `VmHWM` sampled every 2 ms. Sampling can miss the final peak. Review repeated runs above 16 MiB observed RSS per process or 150 ms full-session p95 on this host. These short runs do not establish long-term memory stability or live capture capacity.
- `stalled_writer_drains_in_order_after_backpressure` holds the first write until queue pressure is observed and checks all 64 records in order. This models a blocked writer, not a physical disk failure. The archive suite also checks torn rotation and recovery of complete records in a partial final segment.

### Reproducible decoder stress test

`seeded_wire_inputs_respect_catalog_limits_and_layer_bounds` replays 1,024 seeded inputs per registered root through the public SDK. It cycles through lengths 0–129 bytes with a 128-byte packet and payload budget and an eight-layer limit. Oversized inputs must fail with a resource-limit error before decoding. For accepted inputs it checks layer count, payload length and checked layer ends against the supplied slice. A decoder may reject malformed input. This is bounded randomized regression coverage, not a coverage-guided fuzzing run.

```sh
cargo test --locked --offline -p rscapy-sdk --no-default-features --test foundation_tests seeded_wire_inputs_respect_catalog_limits_and_layer_bounds
```

### Deterministic mutation corpus

```sh
cargo test --locked --offline -p rscapy-sdk --no-default-features --test foundation_tests
cargo test --locked --offline -p rscapy-pcap --test recording_pipeline
```

These bounded cases run in normal tests: 1,681 IPv4 truncation/bit mutations including empty input, 533 sequence width/depth combinations against 32-node and eight-level limits, 65 repeated-field sizes sharing a 64-byte packet budget, and 324 capture length combinations including `u32::MAX` with at most 65 actual data bytes. Check decoded layer bounds, resource accounting and rejection before archive growth. This is deterministic mutation testing, not coverage-guided fuzzing or a guarantee about arbitrary inputs.
