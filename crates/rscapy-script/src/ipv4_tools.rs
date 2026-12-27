//! Bounded offline IPv4 operations. Never forward fragments or resolve overlaps.
use crate::{native_packet::NativePacket, packet_list::NativePacketList};
use rhai::{Array, Dynamic, Engine, EvalAltResult, INT};
use rscapy_session::fragmentation::{Ipv4Part, fragment_ipv4, reassemble_ipv4};

type Result<T> = std::result::Result<T, Box<EvalAltResult>>;

// Only peel a link prefix that the registered decoders actually recognized.
fn split(p: &NativePacket) -> Result<Option<(&[u8], &[u8])>> {
    if p.protocol() == "ipv4" {
        return Ok(Some((&[], p.bytes())));
    }
    if !matches!(p.protocol(), "ethernet" | "vlan") {
        return Ok(None);
    }
    let decoded = rscapy_packet::standard::unified::decode(p.protocol(), p.bytes())?;
    for layer in decoded.layers {
        match layer.protocol.as_str() {
            "ethernet" | "vlan" => continue,
            "ipv4" => {
                let (prefix, payload) = p
                    .bytes()
                    .split_at_checked(layer.offset)
                    .ok_or("Invalid layer offset")?;
                let bounds = rscapy_packet::standard::boundary::locate("ipv4", payload)?
                    .ok_or("Missing IPv4 boundary")?;
                if bounds.truncated {
                    return Err("Truncated IPv4 datagram".into());
                }
                // Padding belongs to the captured frame, not to synthesized frames.
                return Ok(Some((prefix, &payload[..bounds.declared_end])));
            }
            _ => break,
        }
    }
    Ok(None)
}
fn fragment(input: &mut NativePacket, size: INT) -> Result<NativePacketList> {
    let (prefix, data) = split(input)?.ok_or("Expected IPv4 datagram")?;
    let size = usize::try_from(size).map_err(|_| "Invalid fragment payload size")?;
    let mut output = NativePacketList::default();
    for bytes in fragment_ipv4(data, size)? {
        if bytes == data {
            output.push(input.clone())?;
        } else {
            output.push(NativePacket::from_bytes(
                input.protocol(),
                [prefix, &bytes].concat(),
            )?)?;
        }
    }
    Ok(output)
}

fn reassemble(input: &NativePacketList, partition: bool) -> Result<[NativePacketList; 3]> {
    let mut batches = std::collections::BTreeMap::new();
    let mut parts: Vec<_> = input.iter().map(|_| Ipv4Part::Unfragmented).collect();
    for (index, p) in input.iter().enumerate() {
        if let Some((prefix, data)) = split(p)? {
            batches
                .entry((p.protocol(), prefix))
                .or_insert_with(Vec::new)
                .push((index, Some(data)));
        }
    }
    for ((_, prefix), batch) in batches {
        let items: Vec<_> = batch.iter().map(|(_, data)| *data).collect();
        for ((i, _), part) in batch.into_iter().zip(reassemble_ipv4(&items)?) {
            parts[i] = match part {
                Ipv4Part::Rebuilt(data) => Ipv4Part::Rebuilt([prefix, &data].concat()),
                other => other,
            };
        }
    }
    let mut output = NativePacketList::default();
    let mut complete = NativePacketList::default();
    let mut unresolved = NativePacketList::default();
    for (p, part) in input.iter().zip(parts) {
        match part {
            Ipv4Part::Consumed => (),
            Ipv4Part::Rebuilt(bytes) => {
                let packet = NativePacket::from_bytes(p.protocol(), bytes)?;
                if partition {
                    complete.push(packet)?;
                } else {
                    output.push(packet)?;
                }
            }
            Ipv4Part::Unresolved if partition => unresolved.push(p.clone())?,
            _ => output.push(p.clone())?,
        }
    }
    Ok([output, complete, unresolved])
}

fn ids(list: &mut NativePacketList, gap: INT) -> Result<Array> {
    if !(0..=65535).contains(&gap) {
        return Err("Invalid IPv4 ID gap".into());
    }
    let mut values = Vec::new();
    for p in list.iter() {
        let decoded = rscapy_packet::standard::unified::decode(p.protocol(), p.bytes())?;
        if let Some(layer) = decoded
            .layers
            .iter()
            .find(|l| l.protocol.as_str() == "ipv4")
            && let Some(rscapy_fields::value::FieldValue::Unsigned(id)) = layer.getfieldval("id")
        {
            values.push(INT::try_from(*id).map_err(|_| "Invalid IPv4 ID")?);
        }
    }
    values.sort_unstable();
    let mut groups: Array = Vec::new();
    for group in values.chunk_by(|a, b| b - a <= gap) {
        groups.push(Dynamic::from_array(
            group.iter().copied().map(Dynamic::from_int).collect(),
        ));
    }
    Ok(groups)
}

pub(crate) fn register(engine: &mut Engine) {
    engine.register_fn("IPID_count", ids);
    engine.register_fn("IPID_count", |list: &mut NativePacketList| ids(list, 50));
    engine.register_fn("fragment", fragment);
    engine.register_fn("fragment", |p: &mut NativePacket| fragment(p, 1480));
    engine.register_fn("defrag", |list: &mut NativePacketList| -> Result<Array> {
        Ok(reassemble(list, true)?.map(Dynamic::from).to_vec())
    });
    engine.register_fn(
        "defragment",
        |list: &mut NativePacketList| -> Result<NativePacketList> {
            let [result, _, _] = reassemble(list, false)?;
            Ok(result)
        },
    );
}
