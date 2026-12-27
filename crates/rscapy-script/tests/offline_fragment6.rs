use rscapy_session::fragmentation::fragment_ipv6;

fn packet(next: u8, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0; 40];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    p[6] = next;
    p[7] = 64;
    p.extend_from_slice(payload);
    p
}

#[test]
fn chain_and_contiguous_offsets() {
    let mut payload = vec![];
    for next in [60, 43, 60, 17] {
        payload.extend([next, 0, 0, 0, 0, 0, 0, 0]);
    }
    payload.extend([0, 1, 0, 2, 0, 45, 0xab, 0xcd]);
    payload.extend(0..37);
    let p = packet(0, &payload);
    assert!(fragment_ipv6(&p, 87, 0).is_err());
    let parts = fragment_ipv6(&p, 91, 0x12345678).unwrap();
    assert_eq!(parts.len(), 4);
    let mut rebuilt = vec![];
    for (i, f) in parts.iter().enumerate() {
        assert!(f.len() <= 91);
        assert_eq!(usize::from(u16::from_be_bytes([f[4], f[5]])), f.len() - 40);
        assert_eq!(&f[6..56], &p[6..56]);
        assert_eq!(f[56], 44);
        assert_eq!(&f[57..64], &p[57..64]);
        assert_eq!(&f[64..66], &[60, 0]);
        assert_eq!(&f[68..72], &[0x12, 0x34, 0x56, 0x78]);
        assert_eq!(
            usize::from(u16::from_be_bytes([f[66], f[67]])),
            rebuilt.len() | usize::from(i + 1 < parts.len())
        );
        rebuilt.extend_from_slice(&f[72..]);
    }
    assert_eq!(rebuilt, p[64..]);
    assert_eq!(fragment_ipv6(&p, 93, 1).unwrap().len(), 3);
}

#[test]
fn malformed_and_unsupported_even_when_fitting() {
    let p = packet(17, &[0, 1, 0, 2, 0, 8, 1, 2]);
    for end in 0..p.len() {
        assert!(fragment_ipv6(&p[..end], 1280, 1).is_err());
    }
    for bad in [
        [p, vec![0]].concat(),
        packet(44, &[0; 8]),
        packet(51, &[0; 8]),
        packet(50, &[0; 8]),
        packet(17, &[0; 8]),
        packet(6, &[0; 20]),
        packet(0, &[59, 1, 0, 0, 0, 0, 0, 0]),
        packet(60, &[59, 0, 1, 5, 0, 0, 0, 0]),
        packet(0, &[59, 0, 194, 4, 0, 0, 0, 1]),
        packet(43, &[59, 0, 0, 1, 0, 0, 0, 0]),
        packet(60, &[0, 0, 0, 0, 0, 0, 0, 0, 59, 0, 0, 0, 0, 0, 0, 0]),
    ] {
        assert!(fragment_ipv6(&bad, 1280, 1).is_err());
    }
}

#[test]
fn complete_tcp_header_and_count_limit() {
    let mut tcp = [0; 64];
    tcp[12] = 0x70;
    assert!(fragment_ipv6(&packet(6, &tcp), 79, 1).is_err());
    assert_eq!(fragment_ipv6(&packet(6, &tcp), 80, 1).unwrap().len(), 2);
    let mut echo = [0; 257];
    echo[0] = 128;
    assert_eq!(
        fragment_ipv6(&packet(58, &echo[..256]), 56, 1)
            .unwrap()
            .len(),
        32
    );
    assert!(fragment_ipv6(&packet(58, &echo), 56, 1).is_err());
}

#[test]
fn rhai_fragment6_true() {
    let mut engine = rhai::Engine::new();
    rscapy_script::packet_api::register(&mut engine);
    assert!(
        engine
            .eval::<bool>(
                r#"
        let p=(IPv6()/UDP(9000)/Raw(blob(37,42))).build();
        let before=raw(p);
        let f=fragment6(p,64,42);
        let prefix=hex_bytes("0200000000010200000000028100000186dd");
        let frame=packet("ethernet",prefix+before+blob(4,255));
        let tagged=fragment6(frame,64,42);
        f.length==3 && raw(f[0])[6]==44 && raw(f[0])[47]==42 &&
        raw(f[1])[43]==17 && raw(f[2])[43]==32 &&
        raw(tagged[2])==prefix+raw(f[2]) && raw(fragment6(frame)[0])==raw(frame) &&
        fragment6(p,64).length==3 && raw(p)==before
    "#
            )
            .unwrap()
    );
    for expr in [
        "fragment6(p,-1)",
        "fragment6(p,55)",
        "fragment6(p,64,-1)",
        "fragment6(p,64,4294967296)",
        "fragment6(fragment6(p,64)[0],64)",
    ] {
        let script = format!("let p=(IPv6()/UDP(9000)/Raw(blob(37,42))).build(); {expr}");
        assert!(engine.eval::<rhai::Dynamic>(&script).is_err());
    }
}
