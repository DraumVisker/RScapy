//! Bounded offline IPv4 operations. Never forward fragments or resolve overlaps.
use crate::{native_packet::NativePacket, packet_list::NativePacketList};
use rhai::{Array, Dynamic, Engine, EvalAltResult, INT};
use rscapy_session::fragmentation::{Ipv4Part, fragment_ipv4, reassemble_ipv4};

type Result<T> = std::result::Result<T, Box<EvalAltResult>>;

fn fragment(input: &mut NativePacket, size: INT) -> Result<NativePacketList> {
    if input.protocol() != "ipv4" {
        return Err("Expected a standalone IPv4 packet".into());
    }
    let size = usize::try_from(size).map_err(|_| "Invalid fragment payload size")?;
    let mut output = NativePacketList::default();
    for bytes in fragment_ipv4(input.bytes(), size)? {
        if bytes == input.bytes() {
            output.push(input.clone())?;
        } else {
            output.push(NativePacket::from_bytes("ipv4", bytes)?)?;
        }
    }
    Ok(output)
}

fn reassemble(input: &NativePacketList, partition: bool) -> Result<[NativePacketList; 3]> {
    let items: Vec<_> = input
        .iter()
        .map(|p| (p.protocol() == "ipv4").then(|| p.bytes()))
        .collect();
    let mut output = NativePacketList::default();
    let mut complete = NativePacketList::default();
    let mut unresolved = NativePacketList::default();
    for (p, part) in input.iter().zip(reassemble_ipv4(&items)?) {
        match part {
            Ipv4Part::Consumed => (),
            Ipv4Part::Rebuilt(bytes) => {
                let packet = NativePacket::from_bytes("ipv4", bytes)?;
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

fn ids(list: &mut NativePacketList) -> Result<Array> {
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
    for group in values.chunk_by(|a, b| b - a <= 50) {
        groups.push(Dynamic::from_array(
            group.iter().copied().map(Dynamic::from_int).collect(),
        ));
    }
    Ok(groups)
}

pub(crate) fn register(engine: &mut Engine) {
    engine.register_fn("IPID_count", ids);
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
