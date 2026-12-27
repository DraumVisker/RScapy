
# Stable Release Gates

## Automated local gates

- Workspace formatting.
- Workspace compilation.
- Strict Clippy.
- Existing regression tests.
- Public SDK contract tests.
- Documentation tests.
- Minimal offline SDK.
- Individual feature configurations.
- All-features SDK.
- Standalone offline example.
- Release binary.
- Protocol and API inventory regression.

## Security gates

- Dependency advisory review.
- Dependency license compatibility review.
- Full Git history secret audit.
- Private capture and fixture review.
- Resource exhaustion review.
- Malformed-input fuzzing.
- Benchmark regression review.

## Manual acceptance

- Command palette.
- API completion.
- Capture packet selection.
- Protocol tree expansion.
- Protocol hex coloring.
- Panel resize and scroll controls.
- Background capture cancellation.
- Network operation permission behavior.
- Authorized local live network test.

## Live networking qualification

Live capture and transmission remain experimental. The [historical loopback run](V1_RELEASE_PLAN.md#qualification-checkpoint) covered a different executable. Memory backends and pre-cancelled capture tests cannot verify kernel permissions, libpcap behavior or actual drops.

**1.2.0 local checkpoint (2026-12-27).** On Arch Linux with libpcap 1.11.1, the release binary (SHA256 `ffbe424f45f6bbe5c385ae88c39c08930c3e3f07c1ab86da750e340d67e36d72`) ran in a separate network namespace with only loopback. Dracula denied `sniff` without F12. An authorized idle capture returned zero records with a 900 ms timeout. Two separate launches each received three synthetic UDP datagrams on two ports; with a three-record limit and a single destination-port filter, both runs returned exactly the two expected records, including the expected payload suffixes. A separate count-limited run returned two records. No host interfaces were captured. This does not qualify sustained load, cancellation under load, drop accounting, raw transmission or other platforms.

For each candidate, record its SHA256, OS, libpcap version and approved isolated test scope. Test permission denial first. On a separately authorized, non-promiscuous loopback fixture verify filter isolation, count and idle timeout, one-shot permission consumption, cancellation while idle and busy, restart, and clean shutdown. Reconcile synthetic frame bytes, order, timestamps, truncation and drop counters with the recorded segments. Check bounded memory under sustained input, storage failures and recovery. Report unavailable counters as unknown, not zero. Qualify capture and transmission separately; memory-only response matching does not establish live request/response support.

## Features outside the first stable contract

- Live request-response.
- Complete asynchronous scripting.
- Full generic protocol dependency inference.
- Persistent custom TUI registry.
- Broader protocol ecosystem.

See the [selected release scope](RELEASE_SCOPE.md). These exclusions do not remove the need to test the safety of experimental features included in the executable.

## Distribution gates

- Project license approval.
- License text and package metadata.
- GitHub distribution: install the candidate binary in a clean environment, check runtime dependencies, verify source and binary checksums, and include third-party notices.
- Only for separately approved crates.io publication: check crate names, normalized packages and dependency publication order.
- Successful intended-platform CI.
- Security reporting channel.
- Explicit maintainer publication approval.

No automatic public release is authorized.
