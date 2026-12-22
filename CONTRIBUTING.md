
# Contributing to RScapy

RScapy is a native Rust packet manipulation framework.

## Architecture

Reuse the existing protocol registry, packet
pipeline, typed fields and resource limits.

Avoid creating competing encoders or independent
implementations of existing core functions.

## Protocol contributions

Protocol implementations should include:

- Protocol metadata.
- Field definitions.
- Bounded decoding.
- Explicit encoding capabilities, including decode-only limitations.
- Dependency behavior documentation.
- Valid and malformed input tests.
- Explicit limitations.

Contributed protocol code must not execute
network operations during ordinary offline tests.

## Quality gates

    cargo fmt --all -- --check

    cargo check --locked --workspace --all-targets

    cargo clippy --locked --workspace --all-targets -- -D warnings

    cargo test --locked --workspace --all-targets

    cargo test --locked --workspace --doc

## Documentation and examples

Use the installed `rscapy` command for user-facing examples. Test offline examples with synthetic inputs and check expected output, including error cases. For command changes, compare `cargo run --locked -q -p rscapy-script --example command_inventory` with the [command inventory](docs/development/COMMANDS.md) and update help, completion and shortcuts together.

Run `cargo xtask wiki` and review links and images in `target/wiki/`. Edit the [source guides](docs/wiki/Home.md), not generated pages. See [Wiki maintenance](docs/development/WIKI.md) for the separate publication process.

For SDK changes, run `cargo xtask check-downstream` with cached dependencies. For performance claims, include the [benchmark workload and environment](docs/development/BENCHMARKS.md), not just a throughput number.

## Dependency policy

Avoid unnecessary dependencies.

Document the reason for adding dependencies
and review their security and licensing.

## Test data

Use synthetic or explicitly authorized data.

Never commit credentials, private packet captures
or confidential network information.

## Licensing

RScapy is licensed under MIT OR Apache-2.0.
