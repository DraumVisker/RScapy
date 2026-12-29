use rscapy_core::{
    error::{Error, Result},
    limits::ResourceLimits,
};

use rscapy_fields::value::{FieldValue, Fields};

use super::dhcp_protocol::{self, Kind};

fn invalid(reason: impl Into<String>) -> Error {
    Error::InvalidField {
        field: "dhcp".into(),

        reason: reason.into(),
    }
}

pub fn with_wire(mut fields: Fields, data: &[u8]) -> Fields {
    fields.insert("_header".into(), FieldValue::Bytes(data.to_vec()));

    fields
}

fn number(fields: &Fields, name: &str, default: u128, maximum: u128) -> Result<u128> {
    let value = match fields.get(name) {
        None | Some(FieldValue::Auto) => default,

        Some(FieldValue::Unsigned(n)) => *n,

        _ => return Err(invalid(name)),
    };

    if value > maximum {
        return Err(invalid(name));
    }

    Ok(value)
}

fn options(fields: &Fields) -> Result<Vec<(u16, &[u8])>> {
    let Some(value) = fields.get("options") else {
        return Ok(Vec::new());
    };

    if matches!(value, FieldValue::Auto) {
        return Ok(Vec::new());
    }

    let FieldValue::Sequence(items) = value else {
        return Err(invalid("Options must be a sequence"));
    };

    if items.len() > 256 {
        return Err(invalid("Too many options"));
    }

    let mut result = Vec::new();

    for item in items {
        let FieldValue::Structure(option) = item else {
            return Err(invalid("Invalid option structure"));
        };

        let code = number(option, "code", 0, u128::from(u16::MAX))? as u16;

        let Some(FieldValue::Bytes(data)) = option.get("data") else {
            return Err(invalid("Invalid option data"));
        };

        if data.len() > 65535 {
            return Err(invalid("Option is too large"));
        }

        result.push((code, data.as_slice()));
    }

    Ok(result)
}

// Decoding exposes the same byte as a scalar and as option 53. If a valid
// template identifies the unchanged copy, use the other copy's edit.
fn message_type(fields: &Fields, items: &[(u16, &[u8])], original: Option<u8>) -> Result<u8> {
    let mut values = items.iter().filter(|(code, _)| *code == 53);
    let option = match values.next() {
        None => None,
        Some((_, [value])) if *value != 0 && values.next().is_none() => Some(*value),
        _ => {
            return Err(invalid(
                "Expected one nonzero byte in a single DHCP option 53",
            ));
        }
    };
    let scalar = number(fields, "message_type", u128::from(option.unwrap_or(1)), 255)? as u8;
    if scalar == 0 {
        return Err(invalid("Invalid DHCP message type"));
    }
    match option {
        Some(value) if value != scalar && original == Some(scalar) => Ok(value),
        Some(value) if value != scalar && original != Some(value) => {
            Err(invalid("Conflicting DHCP message_type and option 53"))
        }
        _ => Ok(scalar),
    }
}

pub fn encode(
    kind: Kind,
    fields: &Fields,
    payload: &[u8],
    limits: &ResourceLimits,
) -> Result<Vec<u8>> {
    if !payload.is_empty() {
        return Err(invalid("DHCP is a terminal message"));
    }

    if let Some(FieldValue::Sequence(items)) = fields.get("options") {
        limits.check_collection_items(items.len())?;
    }
    let mut result;

    if kind == Kind::Dhcpv6 {
        let message = number(fields, "message_type", 1, 11)? as u8;

        let xid = number(fields, "xid", 0, 0x00ff_ffff)? as u32;

        result = vec![message];

        result.extend_from_slice(&xid.to_be_bytes()[1..]);

        for (code, data) in options(fields)? {
            let length =
                u16::try_from(data.len()).map_err(|_| invalid("DHCPv6 option too large"))?;

            result.extend_from_slice(&code.to_be_bytes());

            result.extend_from_slice(&length.to_be_bytes());

            result.extend_from_slice(data);

            if result.len() > 65535 {
                return Err(invalid("DHCPv6 message too large"));
            }
        }
    } else {
        result = match fields.get("_header") {
            Some(FieldValue::Bytes(data)) if data.len() >= 236 => data[..236].to_vec(),

            _ => {
                let mut header = vec![0; 236];

                header[0] = 1;
                header[1] = 1;
                header[2] = 6;

                header
            }
        };

        for (i, name) in ["op", "htype", "hlen", "hops"].into_iter().enumerate() {
            result[i] = number(fields, name, u128::from(result[i]), 255)? as u8;
        }

        let xid = number(
            fields,
            "xid",
            u128::from(u32::from_be_bytes([
                result[4], result[5], result[6], result[7],
            ])),
            u128::from(u32::MAX),
        )? as u32;

        result[4..8].copy_from_slice(&xid.to_be_bytes());

        let flags = number(
            fields,
            "flags",
            u128::from(u16::from_be_bytes([result[10], result[11]])),
            65535,
        )? as u16;

        result[10..12].copy_from_slice(&flags.to_be_bytes());

        for (i, name) in ["ciaddr", "yiaddr", "siaddr", "giaddr"]
            .into_iter()
            .enumerate()
        {
            if let Some(value) = fields.get(name) {
                match value {
                    FieldValue::Auto => {}

                    FieldValue::Bytes(data) if data.len() == 4 => {
                        result[12 + i * 4..16 + i * 4].copy_from_slice(data);
                    }

                    _ => return Err(invalid(name)),
                }
            }
        }

        if result[2] > 16 {
            return Err(invalid("Hardware address too large"));
        }

        if let Some(value) = fields.get("chaddr") {
            match value {
                FieldValue::Auto => {}

                FieldValue::Bytes(data) if data.len() == usize::from(result[2]) => {
                    result[28..28 + data.len()].copy_from_slice(data);
                }

                _ => return Err(invalid("Hardware address length mismatch")),
            }
        }

        if kind == Kind::Bootp {
            if let Some(FieldValue::Bytes(data)) = fields.get("vendor") {
                result.extend_from_slice(data);
            }
        } else {
            // Rebuilding emits exactly one message type, even if the caller
            // omitted option 53. Pad and End are not collection items.
            let items = options(fields)?;
            let emitted = 1 + items.iter().filter(|(code, _)| *code != 53).count();
            limits.check_collection_items(emitted)?;
            let template = match fields.get("_header") {
                Some(FieldValue::Bytes(wire)) => {
                    dhcp_protocol::parse_with_message_offset(kind, wire)
                        .ok()
                        .and_then(|(original, pos)| Some((wire, original, pos?)))
                }
                _ => None,
            };
            let message = message_type(
                fields,
                &items,
                template.as_ref().map(|(wire, _, pos)| wire[*pos]),
            )?;
            if let Some((wire, original, pos)) = template {
                let previous = options(&original)?;
                if previous.len() == items.len()
                    && previous
                        .iter()
                        .zip(&items)
                        .all(|(a, b)| a == b || (a.0 == 53 && b.0 == 53))
                {
                    // Preserve Pad, End and trailing bytes, even on message-type edits.
                    limits.check_packet_size(wire.len())?;
                    result.extend_from_slice(&wire[236..]);
                    result[pos] = message;
                    dhcp_protocol::parse(kind, &result)?;
                    return Ok(result);
                }
            }

            result.extend_from_slice(&[99, 130, 83, 99]);
            result.extend_from_slice(&[53, 1, message]);

            for (code, data) in items {
                if code == 53 {
                    continue;
                }

                if code == 0 || code >= 255 {
                    return Err(invalid("Invalid DHCP option code"));
                }

                let length =
                    u8::try_from(data.len()).map_err(|_| invalid("DHCP option too large"))?;

                result.push(code as u8);

                result.push(length);

                result.extend_from_slice(data);

                if result.len() > 65534 {
                    return Err(invalid("DHCP message too large"));
                }
            }

            result.push(255);
        }
    }

    limits.check_packet_size(result.len())?;

    dhcp_protocol::parse(kind, &result)?;

    Ok(result)
}
