use rscapy::prelude::*;

fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let catalog = Catalog::standard()?;

    let mut draft = PacketDraft::new();

    let ip = Fields::from([
        ("src".into(), FieldValue::Bytes(vec![192, 0, 2, 1])),
        ("dst".into(), FieldValue::Bytes(vec![192, 0, 2, 2])),
        ("ttl".into(), FieldValue::Unsigned(64)),
    ]);

    let udp = Fields::from([
        ("sport".into(), FieldValue::Unsigned(49152)),
        ("dport".into(), FieldValue::Unsigned(9000)),
    ]);

    draft.push_layer(&catalog, "ipv4", ip)?;

    draft.push_layer(&catalog, "udp", udp)?;

    draft.set_payload(&catalog, b"RScapy SDK".to_vec())?;

    let packet = draft.build(&catalog, WirePolicy::default())?;

    println!("{} | {} bytes", packet.protocol, packet.bytes.len(),);

    let layer = inspect_layer(&packet.protocol, &packet.bytes, 1)?;

    println!(
        "{} | offset={} | length={}",
        layer.protocol, layer.offset, layer.length,
    );

    Ok(())
}
