pub use rscapy_core::error::{Error, Result};
pub use rscapy_core::limits::ResourceLimits;
pub use rscapy_core::types::{BitOrder, ByteOrder, DecodeMode, EncodeMode, ProtocolId};

pub use rscapy_fields::value::{FieldValue, Fields};

pub use rscapy_fields::schema::{FieldConstraint, FieldSchema, FieldSpec};

pub use rscapy_packet::checked::CheckedPipeline;
pub use rscapy_packet::layer::Layer;
pub use rscapy_packet::payload::Packet;

pub use rscapy_packet::wire::{FieldPolicy, ValidationPolicy, WireMode, WirePacket, WirePolicy};

pub use rscapy_registry::binding::{BindingKey, LayerBindings};

pub use rscapy_registry::discovery::ProtocolRegistry;
pub use rscapy_registry::protocol::Protocol;

#[cfg(feature = "network-io")]
pub use rscapy_io::backend::CaptureBackend;
#[cfg(feature = "network-io")]
pub use rscapy_io::memory::MemoryBackend;
#[cfg(feature = "network-io")]
pub use rscapy_io::transmit::TransmissionBackend;

pub use rscapy_packet::analysis::{
    AnalysisReport, Finding, InspectedField, InspectedLayer, Severity, inspect,
};

pub use rscapy_registry::inspection::FieldSpan;

pub use rscapy_core::metadata::{FieldKind, FieldMetadata, ProtocolMetadata};

pub use rscapy_packet::standard::catalog::{Catalog, UdpBinding};

pub use rscapy_packet::standard::composition::{BuiltPacket, LayerSpec, LayerStack};

pub use rscapy_registry::protocol::DecodedLayer;

#[cfg(feature = "pcap")]
pub use rscapy_pcap::{
    collection::CaptureCollection,
    live::{CaptureEnd, LiveCaptureResult},
    reader::CaptureRecord,
};
