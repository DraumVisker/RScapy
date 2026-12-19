use rscapy_io::transmit::ipv4::prepare_ipv4;

fn packet() -> Vec<u8> {
    let mut bytes = vec![0; 20];

    bytes[0] = 0x45;
    bytes[3] = 20;

    bytes[12..16].copy_from_slice(&[192, 0, 2, 1]);
    bytes[16..20].copy_from_slice(&[192, 0, 2, 2]);

    bytes
}

#[test]
fn ipv4_plan_reads_endpoints() {
    let plan = prepare_ipv4(&packet()).unwrap();

    assert_eq!(plan.source.octets(), [192, 0, 2, 1]);
    assert_eq!(plan.destination.octets(), [192, 0, 2, 2]);
    assert_eq!(plan.bytes, 20);
}

#[test]
fn ipv4_plan_rejects_truncation() {
    assert!(prepare_ipv4(&packet()[..19]).is_err());
}

#[test]
fn ipv4_plan_rejects_unspecified_source() {
    let mut data = packet();

    data[12..16].fill(0);

    assert!(prepare_ipv4(&data).is_err());
}

#[test]
fn ipv4_plan_rejects_fragments() {
    let mut data = packet();

    data[6] = 0x20;

    assert!(prepare_ipv4(&data).is_err());
}

#[test]
fn ipv4_plan_rejects_broadcast() {
    let mut data = packet();

    data[16..20].fill(255);

    assert!(prepare_ipv4(&data).is_err());
}
