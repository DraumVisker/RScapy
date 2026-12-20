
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

## Remaining feature decisions

- Live request-response.
- Complete asynchronous scripting.
- Full generic protocol dependency inference.
- Persistent custom TUI registry.
- Broader protocol ecosystem.

These items must either be completed or explicitly
excluded from the first stable release scope.

## Distribution gates

- Project license approval.
- License text and package metadata.
- Crate name availability.
- Cargo package validation.
- Crate dependency publication order.
- Successful intended-platform CI.
- Security reporting channel.
- Explicit maintainer publication approval.

No automatic public release is authorized.
