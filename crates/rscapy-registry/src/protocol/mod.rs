use rscapy_core::error::Result;
use rscapy_core::limits::ResourceLimits;
use rscapy_core::metadata::ProtocolMetadata;
use rscapy_core::types::{DecodeMode, ProtocolId};
use rscapy_fields::value::Fields;

#[derive(Debug, Clone)]
pub struct DecodedLayer {
    pub fields: Fields,
    pub consumed: usize,
    pub next: Option<ProtocolId>,
}

/// Source contract accepted by this registry, independent of the crate version.
pub const PROTOCOL_CONTRACT_VERSION: u32 = 1;

/// Codec declarations, not inferred from sample packets. `None` means unknown,
/// not unsupported. A declaration does not guarantee every input is encodable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CodecCapabilities {
    pub encoding: Option<bool>,
    pub field_spans: Option<bool>,
}

impl CodecCapabilities {
    pub const fn new(encoding: bool, field_spans: bool) -> Self {
        Self {
            encoding: Some(encoding),
            field_spans: Some(field_spans),
        }
    }
}

/// Offline codec shared by registries and framework snapshots. Metadata must
/// remain stable after registration. Implementations must respect the supplied
/// limits, check input lengths and never initiate network or file operations.
pub trait Protocol: Send + Sync {
    /// Existing implementations target contract 1. Registration rejects other
    /// versions before mutating the registry. This is not a dynamic-library ABI.
    fn contract_version(&self) -> u32 {
        1
    }
    /// Existing codecs need not declare capabilities to remain usable.
    fn capabilities(&self) -> CodecCapabilities {
        CodecCapabilities::default()
    }

    /// Optional location of a decoded field.
    ///
    /// Offsets are relative to the beginning
    /// of the protocol layer.
    fn field_span(&self, _name: &str, _fields: &Fields) -> Option<crate::inspection::FieldSpan> {
        None
    }

    /// Optional human-readable protocol summary.
    fn explain_layer(&self, _fields: &Fields) -> Option<String> {
        None
    }

    /// Bytes at the end of the remaining frame that belong to this layer,
    /// not to the next decoder or the opaque payload.
    fn trailer_len(&self, _fields: &Fields) -> usize {
        0
    }

    fn decode_with_context(
        &self,
        data: &[u8],
        context: &crate::context::DecodeContext<'_>,
    ) -> Result<DecodedLayer> {
        self.decode(data, context.mode, context.limits)
    }

    fn encode_with_context(
        &self,
        fields: &Fields,
        payload: &[u8],
        context: &crate::context::EncodeContext<'_>,
    ) -> Result<Vec<u8>> {
        self.encode(fields, payload, context.limits)
    }

    fn validate_fields(&self, _fields: &Fields) -> Result<()> {
        Ok(())
    }

    fn metadata(&self) -> &ProtocolMetadata;

    /// On success consume at least one header byte, excluding any trailer.
    /// Return a typed error on invalid input rather than panicking.
    fn decode(
        &self,
        data: &[u8],
        mode: DecodeMode,
        limits: &ResourceLimits,
    ) -> Result<DecodedLayer>;

    /// Return the complete layer and child bytes, or `Error::UnsupportedOperation`
    /// for a decode-only extension.
    fn encode(&self, fields: &Fields, payload: &[u8], limits: &ResourceLimits) -> Result<Vec<u8>>;
}
