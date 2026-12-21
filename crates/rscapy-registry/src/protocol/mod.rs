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

pub trait Protocol: Send + Sync {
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

    fn decode(
        &self,
        data: &[u8],
        mode: DecodeMode,
        limits: &ResourceLimits,
    ) -> Result<DecodedLayer>;

    fn encode(&self, fields: &Fields, payload: &[u8], limits: &ResourceLimits) -> Result<Vec<u8>>;
}
