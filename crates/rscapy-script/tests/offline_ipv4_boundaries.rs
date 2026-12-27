use rhai::{Engine, Scope};
use rscapy_core::checksum::internet_checksum;
use rscapy_packet::standard::{
    construction,
    normalize::{UdpChecksum, normalize},
    unified,
};
use rscapy_script::{native_packet::NativePacket, packet_api};

fn datagram(options: &[u8]) -> Vec<u8> {
    let mut ip = construction::ipv4_udp(
        [192, 0, 2, 1].into(),
        [192, 0, 2, 2].into(),
        9000,
        9001,
        &[42; 9],
    )
    .unwrap();
    ip.splice(20..20, options.iter().copied());
    ip[0] += (options.len() / 4) as u8;
    let len = ip.len() as u16;
    ip[2..4].copy_from_slice(&len.to_be_bytes());
    ip[10..12].fill(0);
    let checksum = internet_checksum(&ip[..20 + options.len()]);
    ip[10..12].copy_from_slice(&checksum.to_be_bytes());
    ip
}

#[test]
fn options_survive_checksum_repair_and_field_edits() {
    for options in [&[1, 1, 0, 0][..], &[148, 4, 0, 0, 30, 3, 42, 0], &[1; 40]] {
        let original = datagram(options);
        let mut damaged = original.clone();
        damaged[10] ^= 1;
        damaged[24 + options.len()..28 + options.len()].fill(0);
        assert_eq!(
            normalize(&damaged, UdpChecksum::Calculate).unwrap(),
            original
        );
        let mut p = NativePacket::from_bytes("ipv4", damaged).unwrap();
        p.resolve().unwrap();
        assert_eq!(p.bytes(), original);
        p.set_field(1, "sport", 1234).unwrap();
        assert_eq!(&p.bytes()[20..20 + options.len()], options);
        assert_eq!(internet_checksum(&p.bytes()[..20 + options.len()]), 0);
        assert!(p.show().unwrap().contains("TRANSPORT_CHECKSUM_VALID"));
        assert!(p.undo());
        assert_eq!(p.bytes(), original);
    }
}

#[test]
fn unsafe_options_and_short_headers_are_rejected() {
    for options in [
        [0, 0, 1, 0],
        [1, 1, 1, 7],
        [7, 1, 0, 0],
        [7, 5, 0, 0],
        [131, 3, 4, 0],
        [137, 3, 4, 0],
    ] {
        let bytes = datagram(&options);
        assert!(normalize(&bytes, UdpChecksum::Calculate).is_err());
        let mut p = NativePacket::from_bytes("ipv4", bytes.clone()).unwrap();
        assert!(p.resolve().is_err());
        assert!(p.set_field(0, "ttl", 1).is_err());
        assert_eq!(p.bytes(), bytes);
        assert!(!p.undo());
    }
    let bytes = datagram(&[1; 40]);
    for end in 0..bytes.len() {
        assert!(normalize(&bytes[..end], UdpChecksum::Calculate).is_err());
    }
}

#[test]
fn truncated_payload_is_inspectable_but_not_editable() {
    let mut ip = datagram(&[1, 1, 0, 0]);
    ip.pop();
    for (protocol, prefix) in [
        ("ipv4", vec![]),
        (
            "ethernet",
            rscapy_packet::standard::workbench::parse_hex("0200000000010200000000020800").unwrap(),
        ),
    ] {
        let bytes = [prefix.as_slice(), &ip].concat();
        let (_, report) = unified::inspect(protocol, &bytes).unwrap();
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "CAPTURE_TRUNCATED")
        );
        let mut p = NativePacket::from_bytes(protocol, bytes.clone()).unwrap();
        assert!(p.normalize().is_err());
        assert!(p.resolve().is_err());
        assert!(
            p.set_field(usize::from(!prefix.is_empty()), "ttl", 1)
                .is_err()
        );
        assert_eq!(p.bytes(), bytes);
        let mut e = Engine::new();
        packet_api::register(&mut e);
        let mut scope = Scope::new();
        scope.push("p", p);
        for expr in ["fragment(p,8)", "defrag(PacketList([p]))"] {
            assert!(
                e.eval_with_scope::<rhai::Dynamic>(&mut scope, expr)
                    .is_err()
            );
        }
    }
}

#[test]
fn padding_is_frame_local_on_split_reassembly_and_edit() {
    let mut e = Engine::new();
    packet_api::register(&mut e);
    let mut scope = Scope::new();
    scope.push("ip", datagram(&[148, 4, 0, 0, 1, 1, 0, 0]));
    assert!(
        e.eval_with_scope::<bool>(
            &mut scope,
            r#"
        let prefix=hex_bytes("020000000001020000000002810000010800");
        let pad=hex_bytes("00aabbcc");
        let p=packet("ethernet",prefix+ip+pad);
        p.set(2,"ttl",17);
        if p.slice_bytes(18+ip.len(),4)!=pad || !p.undo() { return false; }
        let f=fragment(p,16);
        let a=packet("ethernet",raw(f[0])+pad);
        let b=packet("ethernet",raw(f[1])+blob(8,255));
        let parts=defrag(PacketList([b,a]));
        raw(fragment(p,32)[0])==raw(p) && raw(p)==prefix+ip+pad &&
        f.length==2 && f[0].length==18+28+16 && f[1].length==18+24+1 &&
        raw(parts[1][0])==prefix+ip && raw(defragment(PacketList([b]))[0])==raw(b)
    "#
        )
        .unwrap()
    );
}
