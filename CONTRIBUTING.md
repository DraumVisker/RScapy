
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
- Encoding support.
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

## Dependency policy

Avoid unnecessary dependencies.

Document the reason for adding dependencies
and review their security and licensing.

## Test data

Use synthetic or explicitly authorized data.

Never commit credentials, private packet captures
or confidential network information.

## Licensing

The project license remains pending maintainer
approval. External contributions and public
distribution should wait until the licensing
policy is finalized.
