# RScapy Quality Gates

Run:

    cargo fmt --all -- --check
    cargo check --workspace --all-targets
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace --all-targets
    cargo test --workspace --doc
    cargo build --workspace --release

After the workspace dependencies are cached, validate the SDK from outside the workspace and measure the offline baseline:

    python3 scripts/check_downstream.py
    cargo bench --locked --offline -p rscapy --no-default-features --bench framework

See [benchmark methodology](BENCHMARKS.md). Review `cargo audit` findings separately; a successful exit can still include soundness and maintenance warnings.

Do not suppress legitimate compiler or Clippy warnings.

Do not run the entire application with elevated privileges.

Do not transmit network traffic during automated tests.

Protocol compatibility must be established through
independent fixtures and reference implementations.
