#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

pub use rscapy_core as core;
pub use rscapy_engine as engine;
pub use rscapy_fields as fields;
#[cfg(feature = "network-io")]
pub use rscapy_io as io;
pub use rscapy_packet as packet;
#[cfg(feature = "pcap")]
pub use rscapy_pcap as pcap;
pub use rscapy_registry as registry;
#[cfg(feature = "scripting")]
pub use rscapy_script as script;
#[cfg(feature = "scripting")]
pub use rscapy_script::{config, config_catalog};
#[cfg(feature = "sessions")]
pub use rscapy_session as session;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod prelude;
pub mod worker;

pub use worker::FrameworkWorkerExt;
