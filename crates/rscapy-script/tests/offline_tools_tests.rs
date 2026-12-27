use rhai::{Blob, Engine, INT};
use rscapy_script::{api_inventory, interactive_runtime::InteractiveRuntime, packet_api};

fn engine() -> Engine {
    let mut e = Engine::new();
    packet_api::register(&mut e);
    e
}
fn check(source: &str) {
    assert!(engine().eval::<bool>(source).unwrap(), "{source}");
}
fn reject(items: &[&str]) {
    let e = engine();
    for code in items {
        assert!(e.eval::<rhai::Dynamic>(code).is_err(), "{code}");
    }
}

#[test]
fn inventory_completion_and_interactive_help() {
    let mut runtime = InteractiveRuntime::new();
    let output = runtime.submit("lsc()");
    assert!(output.success);
    for name in [
        "explore",
        "bind_layers",
        "split_layers",
        "rfc",
        "import_hexcap",
        "fletcher16_checksum",
        "fletcher16_checkbytes",
        "corrupt_bits",
        "corrupt_bytes",
        "pem2der",
        "der2pem",
        "IPID_count",
        "fragment",
        "defrag",
        "defragment",
    ] {
        let entry = api_inventory::registry()
            .unwrap()
            .get(name)
            .unwrap()
            .clone();
        assert!(entry.status.callable());
        assert!(output.output.contains(&entry.signature), "{name}");
        assert!(runtime.complete(name).contains(&name.to_string()));
        assert!(
            api_inventory::help(name)
                .unwrap()
                .contains(&entry.description)
        );
    }
    assert!(output.output.contains("Fletcher-16"));
    assert!(
        runtime
            .submit("fletcher16_checksum(hex_bytes(\"6162636465\"))")
            .success
    );
}
#[test]
fn discovery_and_field_ranges() {
    check(
        r#"explore().contains("rarp") && explore("ReVeRSe").contains("rarp") && !explore("udp").contains("tcp") && explore("notpresent")=="""#,
    );
    check(r#"rfc("IP").contains("32..47 | id") && rfc("rarp").contains("dynamic/unknown | sha")"#);
    reject(&[r#"rfc("missing")"#]);
}
#[test]
fn fletcher_known_vectors_and_every_slot() {
    assert_eq!(
        engine()
            .eval::<INT>(r#"fletcher16_checksum(hex_bytes("6162636465"))"#)
            .unwrap(),
        0xc8f0
    );
    check("fletcher16_checksum(blob(0)) == 0");
    let e = engine();
    for i in 0..=4 {
        let mut data = vec![0, 255, 1, 7, 9, 23];
        let b = e
            .eval::<Blob>(&format!(
                "fletcher16_checkbytes(hex_bytes(\"00ff01070917\"),{i})"
            ))
            .unwrap();
        data[i..i + 2].copy_from_slice(&b);
        assert_eq!(rscapy_core::checksum::fletcher16(&data), 0);
    }
    check(
        r#"let s=IP("192.0.2.1","192.0.2.2")/UDP(1,2); fletcher16_checksum(s)==fletcher16_checksum(s.build())"#,
    );
    reject(&[
        "fletcher16_checkbytes(blob(2),-1)",
        "fletcher16_checkbytes(blob(2),1)",
        "fletcher16_checkbytes(blob(0),0)",
        "fletcher16_checksum(blob(65536))",
    ]);
}
#[test]
fn hex_dump_round_trips_and_word_input() {
    check(
        r#"let b=hex_bytes("007c207eff0102030405060708090a0b0c");import_hexcap(hexdump(b))==b && hexstr(b)==repr_hex(b)"#,
    );
    check(r#"hexstr(import_hexcap("0x0000:  0102 03\n0x0003:  ff"))=="010203ff""#);
    check(r#"hexdiff(blob(2),blob(2,1))!=hexdiff(blob(2),blob(2))"#);
    reject(&[
        r#"import_hexcap("0001  00")"#,
        r#"import_hexcap("0000  000")"#,
        r#"import_hexcap("0000  01\n0002  02")"#,
        r#"import_hexcap("0000  gg")"#,
        r#"import_hexcap(hexdump(blob(4097)))"#,
    ]);
}
#[test]
fn pem_single_block_round_trip() {
    let pem = engine()
        .eval::<String>(r#"der2pem(hex_bytes("3000"))"#)
        .unwrap();
    assert_eq!(
        pem,
        "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"
    );
    check(r#"let b=blob(100,42); pem2der(der2pem(b,"TEST DATA"))==b"#);
    check(r#"pem2der("-----BEGIN X-----\r\nMAA=\r\n-----END X-----")==hex_bytes("3000")"#);
    reject(&[
        r#"der2pem(blob(1),"X\nY")"#,
        r#"der2pem(blob(0))"#,
        r#"pem2der("-----BEGIN X-----\nAA==\n-----END Y-----")"#,
        r#"pem2der("-----BEGIN X-----\n%%\n-----END X-----")"#,
        r#"let b=der2pem(blob(1));pem2der(b+b)"#,
    ]);
}
#[test]
fn corruption_counts_and_input_preservation() {
    let e = engine();
    for (fn_name, arg, count) in [
        ("corrupt_bits", "3", 3),
        ("corrupt_bits", "0.5", 16),
        ("corrupt_bytes", "4", 4),
        ("corrupt_bytes", "0.5", 2),
    ] {
        let out = e
            .eval::<Blob>(&format!("{fn_name}(blob(4),{arg})"))
            .unwrap();
        let actual = if fn_name == "corrupt_bits" {
            out.iter().map(|b| b.count_ones() as usize).sum()
        } else {
            out.iter().filter(|b| **b != 0).count()
        };
        assert_eq!(actual, count);
    }
    check(
        "let b=blob(4); corrupt_bytes(b)!=b && b==blob(4) && corrupt_bits(b,0)==b && corrupt_bits(blob(0))==blob(0)",
    );
    reject(&[
        "corrupt_bits(blob(1),9)",
        "corrupt_bytes(blob(1),-1)",
        "corrupt_bytes(blob(1),1.2)",
    ]);
}

const SETUP: &str = r#"let p=ipv4_udp("192.0.2.1","192.0.2.2",1234,9999,blob(29,17));"#;
#[test]
fn id_classes_preserve_duplicates_and_skip_non_ip() {
    check(&format!(
        "{SETUP} {}",
        r#"let b=p.copy();b.set(0,"id",99);p.set(0,"id",1);let u=packet_hex("udp","0001000200080000"); IPID_count(PacketList([b,p,u,p]))==[[1,1],[99]]"#
    ));
}
#[test]
fn unordered_reassembly_and_partition() {
    check(&format!(
        "{SETUP} {}",
        r#"let f=fragment(p,16);let items=PacketList([f[2],p,f[0],f[1]]);let groups=defrag(items);let restored=defragment(items);f.length==3 && groups[0].length==1 && groups[1].length==1 && groups[2].length==0 && raw(groups[1][0])==raw(p) && restored.length==2 && raw(restored[0])==raw(p) && fragment(p).length==1"#
    ));
}
#[test]
fn incomplete_groups_and_conflicts_are_preserved() {
    check(&format!(
        "{SETUP} {}",
        r#"let f=fragment(p,16); let b=raw(f[1]);b[22]=99; let conflict=packet("ipv4",b);let items=PacketList([f[0],f[1],conflict,f[2]]);let groups=defrag(items);let incomplete=defragment(PacketList([f[2],f[0]])); groups[1].length==0 && groups[2].length==4 && incomplete.length==2 && raw(incomplete[0])==raw(f[2])"#
    ));
}
#[test]
fn fragment_rejects_bad_sizes_df_and_excessive_count() {
    let e = engine();
    for expr in [
        "fragment(p,0)",
        "fragment(p,9)",
        "fragment(p,-8)",
        "fragment(p,65536)",
        "fragment(fragment(p,16)[0],8)",
        r#"p.set(0,"flags",2);fragment(p,8)"#,
        r#"fragment(ipv4_udp("192.0.2.1","192.0.2.2",1,2,blob(249)),8)"#,
    ] {
        assert!(
            e.eval::<rhai::Dynamic>(&format!("{SETUP} {expr}")).is_err(),
            "{expr}"
        );
    }
}

#[test]
fn selectors_are_explicit_and_removal_is_local() {
    check(
        r#"
        let p=packet_hex("ethernet","ffffffffffff02000000000188b50001000200080000");
        let rules=bind_layers("ethernet","udp","ethertype",34997);
        let isolated=!haslayer(p,"udp") && haslayer(p,"udp",rules) && layers(p,rules)==["ethernet","udp"];
        let original=rules;
        rules.bind_layers("ethernet","tcp","ethertype",34998);
        split_layers(rules,"ethernet","udp","ethertype",34997);
        isolated && !haslayer(p,"udp",rules) && haslayer(p,"udp",original)
    "#,
    );
}
#[test]
fn selectors_validate_fields_values_and_collisions() {
    reject(&[
        r#"bind_layers("ethernet","udp","ethertype",65536)"#,
        r#"bind_layers("ethernet","udp","bad",10)"#,
        r#"bind_layers("ethernet","missing","ethertype",7)"#,
        r#"bind_layers("ethernet","tcp","ethertype",-1)"#,
        r#"let r=bind_layers("ethernet","udp","ethertype",7);r.bind_layers("ethernet","tcp","ethertype",7)"#,
        r#"let r=bind_layers("ethernet","udp","ethertype",7);split_layers(r,"ethernet","udp","ethertype",8)"#,
    ]);
}

#[test]
fn scoped_wire_rules_and_atomic_draft_edits() {
    check(
        r#"
        let r=bind_layers("ethernet","udp","ethertype",34997);
        let d=PacketDraft();d.add_layer("udp");d.insert_layer(0,"ethernet");
        d.replace_layer(1,"udp");
        let b=d.build_wire("automatic",r);let p=packet("ethernet",b);
        let imported=p.packet_draft(r);
        let before=raw(p);imported.setfieldval(1,"sport",1234);p.apply_draft(imported,r);
        b[12]==136 && b[13]==181 && p.haslayer("udp",r) && !p.haslayer("udp") && raw(p)!=before && p.undo() && raw(p)==before
    "#,
    );
    check(
        r#"let d=PacketDraft();d.add_layer("ipv4");d.add_layer("udp"); d.build_wire()==d.build_wire("automatic")"#,
    );
    reject(&[
        r#"let d=PacketDraft();d.add_layer("not_a_layer")"#,
        r#"let d=PacketDraft();d.insert_layer(2,"udp")"#,
        r#"let d=PacketDraft();d.replace_layer(0,"udp")"#,
    ]);
}
#[test]
fn seeded_changes_and_gap_boundaries() {
    check(
        r#"let b=blob(100);corrupt_bits(b,7,10)==corrupt_bits(b,7,10) && corrupt_bytes(b,6,9)==corrupt_bytes(b,6,9) && b==blob(100)"#,
    );
    check(
        r#"let a=(IP(#{id:3})/UDP()).build();let b=(IP(#{id:5})/UDP()).build();let l=PacketList([a,b]);IPID_count(l,2)==[[3,5]] && IPID_count(l,1)==[[3],[5]] && ls("udp",false)=="udp" && ls("udp",true).contains("sport") && a.get(0,"len")==28"#,
    );
    reject(&[
        "IPID_count(PacketList(),-1)",
        "IPID_count(PacketList(),65536)",
        "corrupt_bytes(blob(1),2,7)",
    ]);
}
#[test]
fn tagged_fragments_are_isolated() {
    check(
        r#"
        let b=raw(IP()/UDP()/Raw(blob(27,1)));
        let a=packet("ethernet",hex_bytes("ffffffffffff020000000001810000010800")+b);
        let c=packet("ethernet",hex_bytes("ffffffffffff020000000001810000020800")+b);
        let x=fragment(a,16);let y=fragment(c,16);
        let z=defrag(PacketList([x[1],y[0],x[0],x[2]]));
        z[1].length==1 && raw(z[1][0])==raw(a) && z[2].length==1 && raw(z[2][0])==raw(y[0])
    "#,
    );
}
