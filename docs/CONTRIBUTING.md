# Independent development and feedback

RScapy is independently developed and maintained by DraumVisker. External code contributions are not currently accepted. Bug reports, feature suggestions, and responsible security disclosures are welcome.

This policy describes how the upstream project is maintained. Please do not submit pull requests or patches. It does not restrict your rights to use, modify, fork or redistribute RScapy under either the [MIT](../LICENSE-MIT) or [Apache-2.0](../LICENSE-APACHE) license.

## Report a bug or suggest a feature

Search [GitHub Issues](https://github.com/DraumVisker/RScapy/issues) for an existing report. For a new bug, include the RScapy version, operating system, minimal offline reproduction, expected behavior and actual result. Use synthetic data and redact sensitive details. For a feature suggestion or constructive feedback, describe the task, where the current workflow falls short and the outcome you need.

## Report a vulnerability privately

Follow the [security policy](SECURITY.md#reporting-vulnerabilities). Do not post vulnerability details, credentials or private captures in public issues.

## Engineering reference

The following checks document the maintainer's workflow and are also useful for independent review and downstream development.

## Architecture

Reuse the existing protocol registry, packet
pipeline, typed fields and resource limits.

Avoid creating competing encoders or independent
implementations of existing core functions.

## Protocol implementation

Protocol implementations should include:

- Protocol metadata.
- Field definitions.
- Bounded decoding.
- Explicit encoding capabilities, including decode-only limitations.
- Dependency behavior documentation.
- Valid and malformed input tests.
- Explicit limitations.

Protocol code must not execute
network operations during ordinary offline tests.

## Quality gates

    cargo fmt --all -- --check

    cargo check --locked --workspace --all-targets

    cargo clippy --locked --workspace --all-targets -- -D warnings

    cargo test --locked --workspace --all-targets

    cargo test --locked --workspace --doc

## Documentation and examples

Use the installed `rscapy` command for user-facing examples. Test offline examples with synthetic inputs and check expected output, including error cases. For command changes, compare `cargo run --locked -q -p rscapy-script --example command_inventory` with the [command inventory](development/COMMANDS.md) and update help, completion and shortcuts together.

Run `cargo xtask wiki` and review links and images in `target/wiki/`. Edit the [source guides](wiki/Home.md), not generated pages. See [Wiki maintenance](development/WIKI.md) for the separate publication process.

For SDK changes, run `cargo xtask check-downstream` with cached dependencies. For performance claims, include the [benchmark workload and environment](development/BENCHMARKS.md), not just a throughput number.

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
