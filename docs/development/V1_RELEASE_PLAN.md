# RScapy 1.0 release decision

**Decision: release 1.0.0 for the [offline scope](RELEASE_SCOPE.md).** The maintainer accepted the remaining limitations for this release. The evidence below is revision-specific. Open items in the [stable gates](STABLE_RELEASE_GATES.md) and [public checklist](PUBLIC_RELEASE_CHECKLIST.md), including extended malformed-input testing, terminal acceptance and live testing of the exact binary, remain follow-up work, not successful test results.

## Qualification checkpoint

The [selected scope](RELEASE_SCOPE.md) is GitHub source plus a Linux x86-64 binary. At `508bf99`, an isolated source export passed formatting, compilation, strict Clippy, 1,107 workspace tests, all six SDK configurations, downstream checks, command inventory comparison and the release build. Documentation tests ran zero examples. [GitHub Actions](https://github.com/DraumVisker/RScapy/actions/runs/51048411932) passed for that revision. The isolated installation matched the tested executable byte for byte. Local source and binary archive checksum checks, extraction and offline ARP inspection passed. This is not a clean-host installation test or distribution approval.

**Controlled live acceptance.** After the initial packet-socket permission denial, the authorized loopback run verified an 18-byte submission and six ordered records across three PCAPNG segments, with no reported drops. Interactive dissection, recording cancellation and shutdown worked. The owner removed the test capability; removing it from a hard-linked build intermediate also cleared the original release executable. A recursive check found no executable capabilities under `target/`. This does not establish sustained throughput or lossless capture.

**Follow-up at `ce38fcc`.** [GitHub Actions](https://github.com/DraumVisker/RScapy/actions/runs/51052240671) passed. The core, framework and release contract suites passed with minimal features (16 tests) and all features (18 tests), as did the independent downstream checks. Gitleaks 8.30.1 reported no findings in 44 reachable commits, the exported tree or the local bundle. This is a rule-based scan, not proof that every historical artifact is safe.

**Renderer migration.** Moving to `resvg` 0.51.0 removed both `rustybuzz` (RUSTSEC-2026-0206) and `ttf-parser` (RUSTSEC-2026-0192) from the lockfile. `usvg` now uses HarfRust and Skrifa with an explicit system font resolver. The minimal SDK still includes this rendering stack. Use trusted system fonts and check label rendering on the target host. The renderer requires Rust 1.89 or later; this is not a tested workspace minimum. The new executable is not the previously loopback-tested binary.

Cargo Audit checked 301 dependencies against 1,683 advisories from RustSec snapshot `29d9e4e844651b31bd6068413007e75158cdb6e4` without advisory exceptions. It reported no vulnerabilities or warnings. Linux source and ban checks passed with four duplicate-version warnings.

**Linux bundle review.** Compare the unique external names and versions from `cargo tree --locked -p rscapy-cli -e normal,build --prefix none --no-dedupe` with the notice inventory. The updated local notice inventory matched all 165 entries and referenced 299 nonempty files, including Unicode license texts for `yoke`, `zerofrom` and their derive crates. It retained Unicode notices and included the checksum-verified `smartstring` source and MPL text. For `rhai_codegen` 3.3.0, the bundle included the [upstream license texts](https://github.com/rhaiscript/rhai/tree/aaf90906bfa7eae090fc236b8572a67528cab3ed) because the macro crate omitted them. Its VCS metadata marks a modified checkout, so verify attribution before distribution. The archive passed checksum verification, extraction, installation and offline ARP inspection with networking disabled and host libraries mounted. Repeat on a clean target host for the final artifact.

**Offline editing experiment.** A temporary LLVM libFuzzer harness fed eight-byte operations to the history model below, with coverage instrumentation in `rscapy-packet`. Starting with `abcdefghabcdefgh`, seed 8, 512-byte input limit, 64-byte document limit, 512 MiB RSS limit and three-second per-input timeout, 100,000 runs finished in under one reported second without assertion failure. Coverage rose from 6 to 43 counters (254 features; 132 corpus inputs). This was not a sanitizer run or coverage-guided testing of protocol headers, nesting or capture lengths.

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
