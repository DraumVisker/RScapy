use rscapy_packet::standard::{
    catalog::Catalog,
    construction,
    framing::{LengthPrefixedFramer, decode_complete},
    tcp_session::{
        Direction, DirectionStream, FlowKey, SessionLimits, SessionState, SessionTable, TcpFlags,
        TcpSegment, TcpSession,
    },
};

fn flags(bits: u8) -> TcpFlags {
    TcpFlags::from_bits(bits)
}

fn stream() -> DirectionStream {
    DirectionStream::new(1024).unwrap()
}

fn segment(reverse: bool, sequence: u32, bits: u8, payload: &[u8]) -> TcpSegment {
    let a = "192.0.2.1:49152".parse().unwrap();

    let b = "192.0.2.2:9000".parse().unwrap();

    let (source, destination) = if reverse { (b, a) } else { (a, b) };

    TcpSegment {
        source,
        destination,
        sequence,
        flags: flags(bits),
        payload: payload.to_vec(),
    }
}

#[test]
fn flag_decoding() {
    let f = flags(0x12);

    assert!(f.syn);
    assert!(f.ack);
    assert!(!f.fin);
    assert!(!f.rst);
}

#[test]
fn syn_consumes_sequence() {
    let mut s = stream();

    s.ingest(100, flags(2), &[]).unwrap();

    let result = s.ingest(101, flags(16), &[1, 2, 3]).unwrap();

    assert_eq!(result.contiguous, vec![1, 2, 3],);
}

#[test]
fn syn_with_payload() {
    let mut s = stream();

    let result = s.ingest(100, flags(2), &[1, 2]).unwrap();

    assert_eq!(result.contiguous, vec![1, 2]);
    assert!(s.syn_seen());
}

#[test]
fn out_of_order_segment() {
    let mut s = stream();

    s.ingest(99, flags(2), &[]).unwrap();

    let result = s.ingest(103, flags(16), &[4, 5]).unwrap();

    assert!(result.contiguous.is_empty());
    assert!(s.has_gap());

    let result = s.ingest(100, flags(16), &[1, 2, 3]).unwrap();

    assert_eq!(result.contiguous, vec![1, 2, 3, 4, 5],);

    assert!(!s.has_gap());
}

#[test]
fn retransmission_after_delivery() {
    let mut s = stream();

    s.ingest(100, flags(16), &[1, 2, 3]).unwrap();

    let result = s.ingest(100, flags(16), &[1, 2, 3]).unwrap();

    assert_eq!(result.added_bytes, 0);
    assert_eq!(result.duplicate_bytes, 3);
    assert!(result.contiguous.is_empty());
}

#[test]
fn partial_retransmission() {
    let mut s = stream();

    s.ingest(100, flags(16), &[1, 2, 3]).unwrap();

    let result = s.ingest(102, flags(16), &[3, 4, 5]).unwrap();

    assert_eq!(result.duplicate_bytes, 1);
    assert_eq!(result.added_bytes, 2);
    assert_eq!(result.contiguous, vec![4, 5]);
}

#[test]
fn overlap_conflict_is_atomic() {
    let mut s = stream();

    s.ingest(100, flags(16), &[1, 2, 3]).unwrap();

    assert!(s.ingest(102, flags(16), &[9, 4, 5],).is_err());

    assert_eq!(s.stored_bytes(), 3);
    assert_eq!(s.delivered_bytes(), 3);
}

#[test]
fn sequence_wraparound() {
    let mut s = stream();

    s.ingest(u32::MAX - 1, flags(2), &[]).unwrap();

    let result = s.ingest(u32::MAX, flags(16), &[1, 2, 3]).unwrap();

    assert_eq!(result.contiguous, vec![1, 2, 3],);

    let result = s.ingest(2, flags(16), &[4, 5]).unwrap();

    assert_eq!(result.contiguous, vec![4, 5]);
}

#[test]
fn sequence_before_origin_rejected() {
    let mut s = stream();

    s.ingest(100, flags(16), &[1, 2, 3]).unwrap();

    assert!(s.ingest(99, flags(16), &[0],).is_err());
}

#[test]
fn excessive_sequence_distance_rejected() {
    let mut s = stream();

    s.ingest(100, flags(16), &[1]).unwrap();

    assert!(s.ingest(10000, flags(16), &[2],).is_err());
}

#[test]
fn fin_after_payload() {
    let mut s = stream();

    let result = s.ingest(100, flags(0x11), &[1, 2, 3]).unwrap();

    assert!(result.fin_complete);
    assert!(s.fin_complete());
}

#[test]
fn fin_waits_for_gap() {
    let mut s = stream();

    s.ingest(99, flags(2), &[]).unwrap();

    let result = s.ingest(103, flags(0x11), &[]).unwrap();

    assert!(!result.fin_complete);
    assert!(s.has_gap());

    let result = s.ingest(100, flags(16), &[1, 2, 3]).unwrap();

    assert!(result.fin_complete);
}

#[test]
fn data_after_fin_rejected() {
    let mut s = stream();

    s.ingest(100, flags(0x11), &[1, 2, 3]).unwrap();

    assert!(s.ingest(103, flags(16), &[4],).is_err());
}

#[test]
fn fin_conflict_rejected() {
    let mut s = stream();

    s.ingest(100, flags(0x11), &[1, 2, 3]).unwrap();

    assert!(s.ingest(102, flags(0x11), &[],).is_err());
}

#[test]
fn direction_memory_limit() {
    let mut s = DirectionStream::new(4).unwrap();

    s.ingest(100, flags(16), &[1, 2, 3, 4]).unwrap();

    assert!(s.ingest(104, flags(16), &[5],).is_err());

    assert_eq!(s.stored_bytes(), 4);
}

#[test]
fn flow_key_is_bidirectional() {
    let a = segment(false, 100, 2, &[]);
    let b = segment(true, 200, 2, &[]);

    let (first, dir_a) = FlowKey::from_endpoints(a.source, a.destination);

    let (second, dir_b) = FlowKey::from_endpoints(b.source, b.destination);

    assert_eq!(first, second);
    assert_ne!(dir_a, dir_b);
}

#[test]
fn independent_session_directions() {
    let mut s = TcpSession::new(1024, 0).unwrap();

    let a = s
        .ingest(Direction::AtoB, 100, flags(16), &[1, 2, 3], 1)
        .unwrap();

    let b = s
        .ingest(Direction::BtoA, 500, flags(16), &[4, 5], 2)
        .unwrap();

    assert_eq!(a.contiguous, vec![1, 2, 3]);
    assert_eq!(b.contiguous, vec![4, 5]);
    assert_eq!(s.stored_bytes(), 5);
}

#[test]
fn both_syn_observed() {
    let mut s = TcpSession::new(1024, 0).unwrap();

    s.ingest(Direction::AtoB, 100, flags(2), &[], 1).unwrap();

    assert_eq!(s.state(), SessionState::SynObserved,);

    s.ingest(Direction::BtoA, 500, flags(0x12), &[], 2).unwrap();

    assert_eq!(s.state(), SessionState::BothSynObserved,);
}

#[test]
fn half_closed_session() {
    let mut s = TcpSession::new(1024, 0).unwrap();

    s.ingest(Direction::AtoB, 100, flags(0x11), &[1], 1)
        .unwrap();

    assert_eq!(s.state(), SessionState::HalfClosed,);
}

#[test]
fn fully_closed_session() {
    let mut s = TcpSession::new(1024, 0).unwrap();

    for direction in [Direction::AtoB, Direction::BtoA] {
        s.ingest(direction, 100, flags(0x11), &[1], 1).unwrap();
    }

    assert_eq!(s.state(), SessionState::Closed,);
}

#[test]
fn reset_session() {
    let mut s = TcpSession::new(1024, 0).unwrap();

    s.ingest(Direction::AtoB, 100, flags(4), &[], 1).unwrap();

    assert_eq!(s.state(), SessionState::Reset,);

    assert!(s.ingest(Direction::AtoB, 101, flags(16), &[1], 2,).is_err());
}

#[test]
fn session_timeout() {
    let mut table = SessionTable::new(SessionLimits {
        idle_timeout: 10,
        ..SessionLimits::default()
    })
    .unwrap();

    table.ingest(&segment(false, 100, 2, &[]), 1).unwrap();

    assert_eq!(table.expire(10).unwrap(), 0);
    assert_eq!(table.expire(11).unwrap(), 1);
    assert!(table.is_empty());
}

#[test]
fn session_table_bidirectional() {
    let mut table = SessionTable::new(SessionLimits::default()).unwrap();

    table.ingest(&segment(false, 100, 2, &[]), 1).unwrap();

    table.ingest(&segment(true, 500, 0x12, &[]), 2).unwrap();

    assert_eq!(table.len(), 1);
}

#[test]
fn nonmonotonic_clock_rejected() {
    let mut table = SessionTable::new(SessionLimits::default()).unwrap();

    table.expire(100).unwrap();

    assert!(table.expire(99).is_err());
}

#[test]
fn session_capacity_limit() {
    let mut table = SessionTable::new(SessionLimits {
        max_sessions: 1,
        ..SessionLimits::default()
    })
    .unwrap();

    table.ingest(&segment(false, 100, 2, &[]), 1).unwrap();

    let mut another = segment(false, 200, 2, &[]);

    another.source.set_port(49153);

    assert!(table.ingest(&another, 2).is_err());

    assert_eq!(table.len(), 1);
}

#[test]
fn invalid_global_capacity() {
    assert!(
        SessionTable::new(SessionLimits {
            max_sessions: 4096,
            max_direction_bytes: 1024 * 1024,
            idle_timeout: 120,
        })
        .is_err()
    );
}

#[test]
fn framing_split_header() {
    let mut f = LengthPrefixedFramer::new(1024, 2048).unwrap();

    assert!(f.push(&[0]).unwrap().is_empty());

    assert_eq!(f.push(&[3, 1, 2, 3]).unwrap(), vec![vec![1, 2, 3]],);
}

#[test]
fn framing_split_payload() {
    let mut f = LengthPrefixedFramer::new(1024, 2048).unwrap();

    assert!(f.push(&[0, 4, 1, 2]).unwrap().is_empty());

    assert_eq!(f.push(&[3, 4]).unwrap(), vec![vec![1, 2, 3, 4]],);
}

#[test]
fn framing_multiple_messages() {
    let mut f = LengthPrefixedFramer::new(1024, 2048).unwrap();

    assert_eq!(
        f.push(&[0, 2, 1, 2, 0, 3, 3, 4, 5],).unwrap(),
        vec![vec![1, 2], vec![3, 4, 5],],
    );
}

#[test]
fn zero_frame_rejected() {
    let mut f = LengthPrefixedFramer::new(1024, 2048).unwrap();

    assert!(f.push(&[0, 0]).is_err());
    assert_eq!(f.pending(), 0);
}

#[test]
fn oversized_frame_rejected() {
    let mut f = LengthPrefixedFramer::new(16, 32).unwrap();

    assert!(f.push(&[0, 17]).is_err());
    assert_eq!(f.pending(), 0);
}

#[test]
fn framed_dns_decoding() {
    let query = construction::dns_query("example.com", 1).unwrap();

    let mut wire = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();

    wire.extend_from_slice(&query);

    let mut f = LengthPrefixedFramer::new(1024, 2048).unwrap();

    assert!(f.push(&wire[..5]).unwrap().is_empty());

    let messages = f.push(&wire[5..]).unwrap();

    assert_eq!(messages.len(), 1);

    let catalog = Catalog::standard().unwrap();

    let packet = decode_complete(&catalog, "dns", &messages[0]).unwrap();

    assert_eq!(packet.layers[0].protocol.as_str(), "dns",);
}

#[test]
fn reassembled_dns_message() {
    let query = construction::dns_query("example.com", 1).unwrap();

    let mut wire = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();

    wire.extend_from_slice(&query);

    let mut s = stream();

    s.ingest(99, flags(2), &[]).unwrap();

    let late = s.ingest(105, flags(16), &wire[5..]).unwrap();

    assert!(late.contiguous.is_empty());

    let early = s.ingest(100, flags(16), &wire[..5]).unwrap();

    assert_eq!(early.contiguous, wire);

    let mut framer = LengthPrefixedFramer::new(1024, 2048).unwrap();

    let messages = framer.push(&early.contiguous).unwrap();

    assert_eq!(messages, vec![query]);
}
