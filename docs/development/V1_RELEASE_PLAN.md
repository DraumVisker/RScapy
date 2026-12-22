# RScapy 1.0 release decision

**Decision: keep the current tree at release candidate status.** There is no evidence-based release date yet. Release when the gates below are met on a specific reviewed commit, not when a particular test count is reached. This plan proposes a sequence; it does not waive [stable gates](STABLE_RELEASE_GATES.md) or the [public checklist](PUBLIC_RELEASE_CHECKLIST.md).

## Qualification checkpoint

The [selected scope](RELEASE_SCOPE.md) is GitHub source plus a Linux x86-64 binary. This decision does not authorize promotion of an unqualified build. At `16c0d1e`, an isolated source export passed 1,106 workspace tests, all six SDK configurations, the downstream consumer checks, strict Clippy and the release build. Documentation tests ran zero examples. The installed CLI reported 23 protocols and 162 registry entries (70 implemented, 69 partial, 23 planned).

A previous build recorded six filtered loopback frames. The `16c0d1e` executable could read the archive, but its own live acquisition attempt failed when Linux denied packet-socket creation. The previous run does not qualify this binary. Remote CI, live acceptance, advisory freshness, third-party notices, private reporting and fuzzing evidence still require review.

## Historical visualization snapshot

Local working tree, 2026-12-20: `1.0.0-rc.1`, 23 unified protocol entries. The [generated inventory](COMMANDS.md) including [offline visualization](../VISUALIZATION.md) contains **149 declarations**: 64 implemented, 61 partial, 24 planned.

The visualization run passed 1,004 workspace all-targets tests, none failed or ignored. Formatting, check, strict Clippy, minimal/individual/all SDK feature tests and the optimized workspace build passed locally. The documentation test command succeeded but found no tests. These are working-tree results, not evidence for a published tag. The checked-out commit at review time was `9f9b74a` (beta); the RC includes uncommitted and untracked files. **Do not tag that beta commit as the RC.** The [first RC report](RELEASE_CANDIDATE_STATUS.md) is historical.

## 1. Agree on the contract

- [ ] Name the supported Linux targets, Rust toolchain policy, libpcap requirements, CLI commands, script interfaces and SDK exports. Mark experimental capabilities explicitly in release notes and generated help.
- [x] Align the public checklist and stable gates with the offline-first contract. Experimental exclusions do not waive safety testing.
- [x] Select bounded offline packets, capture files, editing/history, extension interfaces and the documented command subset. Keep partial Wi-Fi explicitly decode-only.

## 2. Prove a new protocol does not require core changes

`Framework::new` validates a configured catalog, then shares an immutable snapshot. The [example](../../crates/rscapy/examples/custom_protocol.rs) verifies an extension through SDK, workbench and optional scripting. The [framework contracts](../../crates/rscapy/tests/framework_contract.rs) cover alias, link type, scope and worker isolation. CLI and Dracula tests use an alias in-process, not an installed plugin. The [independent consumer check](../../xtask/src/main.rs) runs the extension in a separate Cargo workspace with default features disabled and again with scripting. The consumer uses a path dependency, not a packaged crate. The [worker tests](../../crates/rscapy/tests/framework_worker.rs) exercise simultaneous configurations, errors, cancellation and unwind isolation. [Capture tests](../../crates/rscapy-script/tests/capture_api_tests.rs) verify opt-in custom PCAP and PCAPNG export and metadata retention. Only one file link type per collection is supported.

- [x] Define [extension contract 1](../architecture/PROTOCOL_CONTRACT.md), validate versions and metadata at registration, document offsets, wire policies, typed errors, resource limits and compatibility rules, and exercise an independent Cargo consumer. Final release scope approval remains separate.
- [x] Share one catalog in a synchronous scope across SDK decode/build, in-process CLI, Dracula, workbench, capture selection and Rhai. Test two isolated configurations and unwind safety.
- [x] Verify explicit worker handoff, custom capture export and a separate downstream application against the proposed public contract. See the [handbook](../RSCAPY_HANDBOOK.md#share-a-configured-catalog) for scope limitations.
- [x] Register aliases, link types, layer/port bindings, help and capabilities with the extension. Keep dispatch, history, file handling and UI rendering generic. Specify duplicate handling and deterministic binding precedence.
- [ ] Acceptance test: build an independent consumer using only public APIs. Add a sample protocol, a binding, field metadata and fixtures **without modifying core or interface code**. Decode through each supported interface, discover the same fields, check offsets and errors, and round-trip where writable. Reject truncated input, collisions and oversized records. Confirm a fresh standard instance remains unchanged.
- [ ] Repeat with a structurally different decoder, such as a repeated Wi-Fi information element with an outer trailer. Compare to independent reference captures. If only one example works, the boundary is not proven.

## 3. Qualify an exact candidate

**Terminal dependency review.** Ratatui 0.30.2, ratatui-textarea 0.9.5 and Crossterm 0.29.0 replace the previous terminal stack. The candidate lockfile no longer includes `paste` ([RUSTSEC-2024-0436](https://rustsec.org/advisories/RUSTSEC-2024-0436)) and resolves `lru` to 0.18.5, outside the affected ranges of [RUSTSEC-2026-0002](https://rustsec.org/advisories/RUSTSEC-2026-0002) and [RUSTSEC-2026-0253](https://rustsec.org/advisories/RUSTSEC-2026-0253). Verify with `cargo tree --locked -i lru` and `cargo audit` using a fresh advisory database before tagging. A cached `cargo audit --no-fetch` is not a release sign-off. Repeat manual keyboard, mouse, resize and editor checks on the target terminal.

**Local reliability evidence.** The [history model](../../crates/rscapy/tests/document_properties.rs) checks 65,536 deterministic transitions plus size-limit and overflow cases. [Benchmark results](BENCHMARKS.md) cover one small offline fixture. Neither replaces fuzzing, memory measurements or acceptance under sustained load.

- [ ] Review tracked changes and untracked files, including both license texts, examples, generated references and tests. Exclude local logs, captures and credentials. Review full Git history for secrets and private data before any public visibility change. Resolve findings before proceeding.
- [ ] Approve the declared dual license and attribution, check dependency licenses and advisories, configure a repeatable policy, verify package metadata and set up private reporting per [SECURITY.md](../SECURITY.md).
- [ ] Add actual fuzz targets and recorded runs for malformed/truncated headers, repeated elements, capture lengths, nesting and allocation limits. Establish benchmark baselines for decode, encode, large inputs and memory usage. Record budgets and investigate regressions.
- [ ] Run the [handbook checks](../RSCAPY_HANDBOOK.md#validate-a-change) and the [CI workflow](../../.github/workflows/rscapy-ci.yml) on a clean checkout of the reviewed revision. Archive platform, toolchain, commit, test output and build artifacts. Confirm remote Actions success on each supported platform.
- [ ] Run the [visualization examples](../VISUALIZATION.md) against the candidate. Check prefix selection, timestamp ordering, missing fields, bin limits, SVG and DOT output, and PDF/PostScript no-overwrite behavior. Compare `api_counts()` and help with the generated inventory.
- [ ] Manually test palette, completion, history, packet selection, tree expansion, hex colors, Alt+G view selection, pan and zoom, scrolling, resize, permission denial, cancellation and clean shutdown. Record authorized local backend acceptance separately. Automated offline tests do not establish live behavior.
- [x] Select GitHub-only distribution. A stable release still needs qualification and final approval. Crate name availability, packaging and dependency publication order are deferred with crates.io distribution.

## 4. Publish deliberately

1. **Private testing now:** use local builds from reviewed source. Do not change visibility or create a release from an unreviewed tree.
2. **GitHub prerelease:** after public prerequisites and approval, select a unique RC version, verify internal exact versions and lockfile, review the commit and tag that revision. Mark the release as a prerelease. Include known limitations, platform requirements, checksums for supplied artifacts, reporting instructions and migration notes. Retest any fixes as a new candidate.
3. **GitHub stable:** only after the above gates and user acceptance. Update the workspace version, exact internal dependency requirements and lockfile together; regenerate versioned documentation and command inventory. Repeat all gates on the final `1.0.0` commit. Verify the tag, source archive and binaries match. Publish `v1.0.0` only with explicit approval. Never move a published tag; issue a corrective release if needed.
4. **crates.io:** separate decision. `publish = false` blocks Cargo publication, not GitHub releases. Do not flip it workspace-wide. Review each intended crate, registry names, dependency order and normalized package contents; validate packaging and dry runs before seeking separate publication approval.

## After 1.0

Ship compatible fixes as patches and additive protocol support as minor releases. Treat changes to existing binding priority, decoded layer shape, field names, defaults or scripting output as compatibility-sensitive even when the Rust compiler accepts them. Deprecate before removing; reserve incompatible stable-contract changes for a major release. Keep a downstream compatibility fixture, changelog, security contact and dependency review schedule. The realistic goal is **no routine core edits for a new codec**, not zero maintenance.
