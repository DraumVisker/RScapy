# RScapy Quality Gates

Run:

    cargo fmt --all -- --check
    cargo check --workspace --all-targets
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace --all-targets
    cargo test --workspace --doc
    cargo build --workspace --release

Do not suppress legitimate compiler or Clippy warnings.

Do not run the entire application with elevated privileges.

Do not transmit network traffic during automated tests.

Protocol compatibility must be established through
independent fixtures and reference implementations.
