//! Metadata-driven, fixed-width network headers.

use rscapy_core::bytes::{BitReader, BitWriter};
use rscapy_core::error::{Error, Result};
use rscapy_core::limits::ResourceLimits;
use rscapy_core::metadata::{FieldKind, ProtocolMetadata};
use rscapy_core::types::{BitOrder, DecodeMode};
use rscapy_fields::value::{FieldValue, Fields};
use rscapy_registry::inspection::FieldSpan;
use rscapy_registry::protocol::{CodecCapabilities, DecodedLayer, Protocol};

/// Fields occupy consecutive bits in declaration order, most significant bit first.
/// Missing optional values encode as zero bits; decoding always returns every slot.
#[derive(Debug, Clone)]
pub struct FixedProtocol {
    metadata: ProtocolMetadata,
    spans: Vec<FieldSpan>,
    header_len: usize,
}

impl FixedProtocol {
    /// Accepts unsigned integers (1–128 bits), booleans (1 bit), and whole
    /// octets at any bit offset. The nonempty header must end on a byte boundary.
    /// Default packet and field limits bound layouts even before registration.
    pub fn new(metadata: ProtocolMetadata) -> Result<Self> {
        let limits = ResourceLimits::default();
        limits.check_fields(metadata.fields.len())?;
        metadata.validate()?;
        let mut spans = Vec::with_capacity(metadata.fields.len());
        let mut bits = 0usize;
        for field in &metadata.fields {
            let width = match (&field.kind, field.bit_width) {
                (FieldKind::Unsigned | FieldKind::Boolean, Some(width)) => width,
                (FieldKind::Bytes, Some(width)) if width.is_multiple_of(8) => width,
                _ => {
                    return Err(Error::InvalidConfiguration {
                        reason: format!("unsupported fixed field kind or width: {}", field.name),
                    });
                }
            };
            spans.push(FieldSpan {
                bit_offset: bits,
                bit_length: width,
            });
            bits = bits.checked_add(width).ok_or(Error::ArithmeticOverflow)?;
        }
        if bits == 0 || !bits.is_multiple_of(8) {
            return Err(Error::InvalidConfiguration {
                reason: "fixed header must contain a positive whole number of bytes".into(),
            });
        }
        let header_len = bits / 8;
        limits.check_packet_size(header_len)?;
        Ok(Self {
            metadata,
            spans,
            header_len,
        })
    }

    fn check_limits(&self, size: usize, limits: &ResourceLimits) -> Result<()> {
        limits.check_fields(self.spans.len())?;
        limits.check_packet_size(size)?;
        let payload = size
            .checked_sub(self.header_len)
            .ok_or(Error::UnexpectedEof {
                offset: 0,
                expected: self.header_len,
                remaining: size,
            })?;
        limits.check_payload_size(payload)
    }
}

impl Protocol for FixedProtocol {
    fn capabilities(&self) -> CodecCapabilities {
        CodecCapabilities::new(true, true)
    }

    fn metadata(&self) -> &ProtocolMetadata {
        &self.metadata
    }

    fn field_span(&self, name: &str, _: &Fields) -> Option<FieldSpan> {
        let index = self
            .metadata
            .fields
            .iter()
            .position(|field| field.name == name)?;
        self.spans.get(index).copied()
    }

    fn validate_fields(&self, fields: &Fields) -> Result<()> {
        let mut known = 0;
        for (field, span) in self.metadata.fields.iter().zip(&self.spans) {
            let width = span.bit_length;
            let valid = match (&field.kind, fields.get(&field.name)) {
                (_, None) if !field.required => continue,
                (FieldKind::Unsigned, Some(FieldValue::Unsigned(n))) => {
                    width == 128 || *n < (1u128 << width)
                }
                (FieldKind::Boolean, Some(FieldValue::Boolean(_))) => true,
                (FieldKind::Bytes, Some(FieldValue::Bytes(bytes))) => bytes.len() == width / 8,
                _ => false,
            };
            if !valid {
                return Err(Error::InvalidField {
                    field: field.name.clone(),
                    reason: format!("expected a {:?} value of {width} bits", field.kind),
                });
            }
            known += 1;
        }
        if known != fields.len() {
            return Err(Error::InvalidField {
                field: "fields".into(),
                reason: "unknown fixed header field".into(),
            });
        }
        Ok(())
    }

    fn decode(&self, data: &[u8], _: DecodeMode, limits: &ResourceLimits) -> Result<DecodedLayer> {
        self.check_limits(data.len(), limits)?;
        let mut reader = BitReader::new(&data[..self.header_len], BitOrder::MsbFirst, limits)?;
        let mut fields = Fields::new();
        for (field, span) in self.metadata.fields.iter().zip(&self.spans) {
            let value = match field.kind {
                FieldKind::Unsigned => FieldValue::Unsigned(reader.read_bits(span.bit_length)?),
                FieldKind::Boolean => FieldValue::Boolean(reader.read_bit()?),
                FieldKind::Bytes => {
                    let mut bytes = Vec::with_capacity(span.bit_length / 8);
                    for _ in 0..span.bit_length / 8 {
                        bytes.push(reader.read_bits(8)? as u8);
                    }
                    FieldValue::Bytes(bytes)
                }
                _ => {
                    return Err(Error::InvalidConfiguration {
                        reason: "unsupported fixed field".into(),
                    });
                }
            };
            fields.insert(field.name.clone(), value);
        }
        Ok(DecodedLayer {
            fields,
            consumed: self.header_len,
            next: None,
        })
    }

    fn encode(&self, fields: &Fields, payload: &[u8], limits: &ResourceLimits) -> Result<Vec<u8>> {
        let size = self
            .header_len
            .checked_add(payload.len())
            .ok_or(Error::ArithmeticOverflow)?;
        self.check_limits(size, limits)?;
        limits.check_fields(fields.len())?;
        self.validate_fields(fields)?;
        let mut writer = BitWriter::new(BitOrder::MsbFirst, limits);
        for (field, span) in self.metadata.fields.iter().zip(&self.spans) {
            match fields.get(&field.name) {
                Some(FieldValue::Unsigned(n)) => writer.write_bits(*n, span.bit_length)?,
                Some(FieldValue::Boolean(b)) => writer.write_bit(*b)?,
                Some(FieldValue::Bytes(bytes)) => {
                    for &byte in bytes {
                        writer.write_bits(byte.into(), 8)?;
                    }
                }
                None => {
                    let mut remaining = span.bit_length;
                    while remaining > 0 {
                        let chunk = remaining.min(128);
                        writer.write_bits(0, chunk)?;
                        remaining -= chunk;
                    }
                }
                _ => {
                    return Err(Error::InvalidField {
                        field: field.name.clone(),
                        reason: "unsupported fixed value".into(),
                    });
                }
            }
        }
        let mut data = writer.into_bytes();
        data.try_reserve(payload.len())
            .map_err(|error| Error::Internal {
                reason: error.to_string(),
            })?;
        data.extend_from_slice(payload);
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rscapy_core::metadata::FieldMetadata;
    use rscapy_core::types::ProtocolId;

    fn layout() -> ProtocolMetadata {
        ProtocolMetadata {
            id: ProtocolId::new("fixture").unwrap(),
            name: "Fixture".into(),
            description: String::new(),
            references: vec![],
            fields: [
                ("tag", FieldKind::Unsigned, 3),
                ("flag", FieldKind::Boolean, 1),
                ("blob", FieldKind::Bytes, 16),
                ("count", FieldKind::Unsigned, 12),
            ]
            .into_iter()
            .map(|(name, kind, width)| FieldMetadata {
                name: name.into(),
                description: String::new(),
                kind,
                bit_width: Some(width),
                required: true,
            })
            .collect(),
        }
    }

    #[test]
    fn packed_network_order_and_payload() {
        let codec = FixedProtocol::new(layout()).unwrap();
        let limits = ResourceLimits::default();
        let wire = [0xba, 0xbc, 0xd1, 0x23, 0xff];
        let layer = codec.decode(&wire, DecodeMode::default(), &limits).unwrap();
        assert_eq!(layer.consumed, 4);
        assert!(layer.next.is_none());
        assert_eq!(layer.fields["tag"], FieldValue::Unsigned(5));
        assert_eq!(layer.fields["flag"], FieldValue::Boolean(true));
        assert_eq!(layer.fields["blob"], FieldValue::Bytes(vec![0xab, 0xcd]));
        assert_eq!(layer.fields["count"], FieldValue::Unsigned(0x123));
        assert_eq!(
            codec.field_span("count", &layer.fields),
            Some(FieldSpan {
                bit_offset: 20,
                bit_length: 12
            })
        );
        assert_eq!(codec.field_span("other", &layer.fields), None);
        assert_eq!(
            codec
                .encode(&layer.fields, &wire[layer.consumed..], &limits)
                .unwrap(),
            wire
        );
    }

    #[test]
    fn rejects_invalid_layouts() {
        for (index, width) in [
            (0, None),
            (0, Some(0)),
            (0, Some(129)),
            (1, Some(2)),
            (2, Some(15)),
            (3, Some(11)),
            (2, Some(usize::MAX - 7)),
            (2, Some(ResourceLimits::default().max_packet_size * 8)),
        ] {
            let mut meta = layout();
            meta.fields[index].bit_width = width;
            assert!(FixedProtocol::new(meta).is_err());
        }
        let mut meta = layout();
        meta.fields[0].kind = FieldKind::Signed;
        assert!(FixedProtocol::new(meta).is_err());
        let mut meta = layout();
        meta.fields[0].name = "flag".into();
        assert!(FixedProtocol::new(meta.clone()).is_err());
        meta.fields.clear();
        assert!(FixedProtocol::new(meta).is_err());
    }

    #[test]
    fn rejects_invalid_values_and_short_headers() {
        let codec = FixedProtocol::new(layout()).unwrap();
        let limits = ResourceLimits::default();
        for n in 0..4 {
            assert!(matches!(
                codec.decode(&[0; 4][..n], DecodeMode::default(), &limits),
                Err(Error::UnexpectedEof { .. })
            ));
        }
        let mut fields = codec
            .decode(&[0; 4], DecodeMode::default(), &limits)
            .unwrap()
            .fields;
        for (name, value) in [
            ("tag", FieldValue::Unsigned(8)),
            ("flag", FieldValue::Unsigned(1)),
            ("blob", FieldValue::Bytes(vec![0])),
            ("other", FieldValue::Auto),
        ] {
            let mut invalid = fields.clone();
            invalid.insert(name.into(), value);
            assert!(codec.encode(&invalid, &[], &limits).is_err());
        }
        fields.remove("count");
        assert!(codec.validate_fields(&fields).is_err());
    }

    #[test]
    fn full_width_and_optional_slots() {
        let mut meta = layout();
        meta.fields[2].required = false;
        meta.fields[3].bit_width = Some(128);
        meta.fields[0].bit_width = Some(7);
        let codec = FixedProtocol::new(meta).unwrap();
        let limits = ResourceLimits::default();
        let mut fields = codec
            .decode(&[255; 19], DecodeMode::default(), &limits)
            .unwrap()
            .fields;
        assert_eq!(fields["count"], FieldValue::Unsigned(u128::MAX));
        fields.remove("blob");
        let mut expected = [255; 19];
        expected[1..3].fill(0);
        assert_eq!(codec.encode(&fields, &[], &limits).unwrap(), expected);
    }

    #[test]
    fn enforces_limits_in_both_directions() {
        let codec = FixedProtocol::new(layout()).unwrap();
        let mut limits = ResourceLimits::default();
        let fields = codec
            .decode(&[0; 6], DecodeMode::default(), &limits)
            .unwrap()
            .fields;
        for (count, packet, payload) in [(3, 6, 2), (4, 5, 2), (4, 6, 1)] {
            limits.max_fields = count;
            limits.max_packet_size = packet;
            limits.max_payload_size = payload;
            assert!(matches!(
                codec.decode(&[0; 6], DecodeMode::default(), &limits),
                Err(Error::ResourceLimitExceeded { .. })
            ));
            assert!(matches!(
                codec.encode(&fields, &[0; 2], &limits),
                Err(Error::ResourceLimitExceeded { .. })
            ));
        }
    }
}
