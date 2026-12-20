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

pub use rscapy_packet::byte_engine::{ByteEdit, ByteEditError, MAX_PACKET_BYTES, packet_slice};

pub use rscapy_packet::field_engine::{
    LayerSnapshot, edit_field, find_layer, inspect_layer, layer_bytes, read_field,
};

pub use rscapy_packet::standard::layer_engine::{
    ExtensionType, insert_empty_extension, remove_extension,
};

pub use rscapy_packet::generic_engine::{
    DraftResult, MAX_DRAFT_BYTES, MAX_DRAFT_LAYERS, PacketDraft,
};

#[cfg(feature = "pcap")]
pub use rscapy_pcap::jobs::{CaptureJob, CaptureJobStatus, CaptureJobs};
