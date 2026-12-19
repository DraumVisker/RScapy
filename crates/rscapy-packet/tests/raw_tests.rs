use rscapy_core::limits::ResourceLimits;
use rscapy_packet::mutation::{Mutation, apply_transaction};
use rscapy_packet::policy::{BuildMode, FieldPolicy, PacketPolicy};
use rscapy_packet::raw::RawPacket;

fn packet() -> RawPacket {
    RawPacket::new(vec![1, 2, 3, 4], &ResourceLimits::default()).unwrap()
}

#[test]
fn raw_replace() {
    let mut packet = packet();

    packet.replace(1, &[9, 8]).unwrap();

    assert_eq!(packet.as_slice(), &[1, 9, 8, 4]);
}

#[test]
fn raw_insert() {
    let mut packet = packet();

    packet.insert(2, &[8, 9]).unwrap();

    assert_eq!(packet.as_slice(), &[1, 2, 8, 9, 3, 4]);
}

#[test]
fn raw_append() {
    let mut packet = packet();

    packet.append(&[5, 6]).unwrap();

    assert_eq!(packet.as_slice(), &[1, 2, 3, 4, 5, 6]);
}

#[test]
fn raw_remove() {
    let mut packet = packet();

    packet.remove(1, 2).unwrap();

    assert_eq!(packet.as_slice(), &[1, 4]);
}

#[test]
fn raw_resize() {
    let mut packet = packet();

    packet.resize(6, 0xff).unwrap();

    assert_eq!(packet.as_slice(), &[1, 2, 3, 4, 0xff, 0xff]);
}

#[test]
fn raw_xor() {
    let mut packet = packet();

    packet.xor_byte(0, 0xff).unwrap();

    assert_eq!(packet.as_slice()[0], 0xfe);
}

#[test]
fn raw_invalid_offset() {
    let mut packet = packet();

    assert!(packet.replace(100, &[1]).is_err());

    assert_eq!(packet.as_slice(), &[1, 2, 3, 4]);
}

#[test]
fn raw_resource_limit() {
    let mut limits = ResourceLimits::default();

    limits.max_packet_size = 4;
    limits.max_payload_size = 4;

    let mut packet = RawPacket::new(vec![1, 2, 3, 4], &limits).unwrap();

    assert!(packet.append(&[5]).is_err());

    assert_eq!(packet.len(), 4);
}

#[test]
fn mutation_transaction_success() {
    let mut packet = packet();

    let operations = [
        Mutation::Replace {
            offset: 0,
            bytes: vec![9],
        },
        Mutation::Insert {
            offset: 1,
            bytes: vec![8],
        },
    ];

    apply_transaction(&mut packet, &operations).unwrap();

    assert_eq!(packet.as_slice(), &[9, 8, 2, 3, 4]);
}

#[test]
fn mutation_transaction_rollback() {
    let mut packet = packet();

    let operations = [
        Mutation::Replace {
            offset: 0,
            bytes: vec![9],
        },
        Mutation::Remove {
            offset: 100,
            length: 1,
        },
    ];

    assert!(apply_transaction(&mut packet, &operations).is_err());

    assert_eq!(packet.as_slice(), &[1, 2, 3, 4]);
}

#[test]
fn manual_policy_preserves_fields() {
    let policy = PacketPolicy::manual();

    assert_eq!(policy.mode, BuildMode::Manual);
    assert_eq!(policy.checksum, FieldPolicy::Preserve);
    assert_eq!(policy.length, FieldPolicy::Preserve);
}

#[test]
fn raw_policy() {
    let policy = PacketPolicy::raw();

    assert_eq!(policy.mode, BuildMode::Raw);
}
