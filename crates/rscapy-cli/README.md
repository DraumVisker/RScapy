# RScapy

A native Rust packet analysis application with the Dracula terminal workspace, Rhai scripting, offline capture inspection and packet visualization.

## Install and run

Use current stable Rust, a C linker, pkg-config and libpcap development files. Make sure Cargo's binary directory is on your PATH.

```sh
cargo install rscapy --locked
rscapy
```

Running `rscapy` with no arguments opens Dracula. Press **F4** for help and **F10** to exit. To inspect the available protocols without opening the UI, run `rscapy protocol-list`.

For Rust applications, use **`cargo add rscapy-sdk`** and import `rscapy::prelude::*`. The application package is not the SDK.

The stable contract covers documented offline workflows. Live networking is experimental. Only use it with explicit authorization. Do not rely on this tool for production-critical monitoring or enforcement.

[Handbook](https://github.com/DraumVisker/RScapy/wiki) · [Source](https://github.com/DraumVisker/RScapy) · [Security](https://github.com/DraumVisker/RScapy/security)

RScapy is independently developed and maintained by DraumVisker. External code contributions are not currently accepted. Bug reports, feature suggestions, and responsible security disclosures are welcome.

[☕ Buy Me a Coffee](https://github.com/DraumVisker/RScapy/wiki/Support-RScapy)

Licensed under MIT OR Apache-2.0.
