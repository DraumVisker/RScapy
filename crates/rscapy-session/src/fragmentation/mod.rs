//! Bounded offline IP splitting and IPv4 reconstruction.
mod ipv6;
use crate::reassembly::ReassemblyBuffer;
pub use ipv6::fragment_ipv6;
use rscapy_core::checksum::internet_checksum;
use std::collections::BTreeMap;
const MAX_PACKETS: usize = 32;
const HEADER: usize = 20;
const MAX_PAYLOAD: usize = u16::MAX as usize - HEADER;

fn validate(data: &[u8]) -> Result<(usize, Vec<u8>), String> {
    if data.len() < HEADER
        || data[0] >> 4 != 4
        || usize::from(u16::from_be_bytes([data[2], data[3]])) != data.len()
    {
        return Err("Expected an exact IPv4 datagram".into());
    }
    if data[6] & 0x80 != 0 || (data[6] & 0x40 != 0 && (data[6] & 0x3f != 0 || data[7] != 0)) {
        return Err("Invalid IPv4 fragmentation flags".into());
    }
    let len = usize::from(data[0] & 15) * 4;
    let mut options = data.get(HEADER..len).ok_or("Invalid IPv4 IHL")?;
    let later = data[6] & 31 != 0 || data[7] != 0;
    let mut copied = Vec::new();
    while let Some(&kind) = options.first() {
        match kind {
            0 => {
                if options.iter().any(|&v| v != 0) {
                    return Err("Invalid IPv4 option padding".into());
                }
                break;
            }
            1 => options = &options[1..],
            _ => {
                let size = usize::from(*options.get(1).ok_or("Missing option length")?);
                if !(2..=options.len()).contains(&size) {
                    return Err("Invalid IPv4 option length".into());
                }
                if kind & 128 != 0 {
                    copied.extend_from_slice(&options[..size]);
                } else if later {
                    return Err("Non-copied option in later fragment".into());
                }
                options = &options[size..];
            }
        }
    }
    Ok((len, copied))
}

fn packet(header: &[u8], body: &[u8], flags: u16) -> Result<Vec<u8>, String> {
    let len = usize::from(header[0] & 15) * 4;
    let size = u16::try_from(len + body.len()).map_err(|_| "IPv4 length overflow")?;
    let mut bytes = header[..len].to_vec();
    bytes[2..4].copy_from_slice(&size.to_be_bytes());
    bytes[6..8].copy_from_slice(&flags.to_be_bytes());
    bytes[10..12].fill(0);
    let checksum = internet_checksum(&bytes);
    bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
    bytes.extend_from_slice(body);
    Ok(bytes)
}

/// Split an exact IPv4 datagram into at most 32 non-overlapping
/// fragments. `size` is the maximum payload per fragment, not the link MTU.
pub fn fragment_ipv4(data: &[u8], size: usize) -> Result<Vec<Vec<u8>>, String> {
    if !(8..=MAX_PAYLOAD).contains(&size) || !size.is_multiple_of(8) {
        return Err(
            "Fragment payload size must be a positive multiple of eight within IPv4 limits".into(),
        );
    }
    let (len, copied) = validate(data)?;
    if data[6] & 0x3f != 0 || data[7] != 0 {
        return Err("Cannot split an existing fragment".into());
    }
    let body = &data[len..];
    let mut result = Vec::new();
    if body.len() <= size {
        result.push(data.to_vec());
        return Ok(result);
    }
    if data[6] & 0x40 != 0 {
        return Err("IPv4 Don't Fragment is set".into());
    }
    if body.len().div_ceil(size) > MAX_PACKETS {
        return Err("IPv4 fragment count limit exceeded".into());
    }
    let mut later = data[..HEADER].to_vec();
    later.extend(copied);
    later.resize(later.len().next_multiple_of(4), 0);
    later[0] = 0x40 | (later.len() / 4) as u8;
    for (i, chunk) in body.chunks(size).enumerate() {
        let offset = i * size;
        let more = if offset + chunk.len() < body.len() {
            0x2000
        } else {
            0
        };
        result.push(packet(
            if i == 0 { data } else { &later },
            chunk,
            more | (offset / 8) as u16,
        )?);
    }
    Ok(result)
}

struct Group {
    pieces: ReassemblyBuffer,
    indices: Vec<usize>,
    first: Option<Vec<u8>>,
    copied: Option<Vec<u8>>,
    last: Option<usize>,
    nonfinal_end: usize,
    ecn_seen: u8,
    invalid: bool,
}
impl Group {
    fn new() -> Self {
        Self {
            pieces: ReassemblyBuffer::new(MAX_PAYLOAD, MAX_PACKETS),
            indices: Vec::new(),
            first: None,
            copied: None,
            last: None,
            nonfinal_end: 0,
            ecn_seen: 0,
            invalid: false,
        }
    }
    fn add(&mut self, index: usize, data: &[u8], len: usize, copied: Vec<u8>) {
        self.invalid |= self.copied.as_ref().is_some_and(|old| old != &copied);
        self.copied = Some(copied);
        self.indices.push(index);
        self.ecn_seen |= 1 << (data[1] & 3);
        let offset = usize::from(u16::from_be_bytes([data[6], data[7]]) & 0x1fff) * 8;
        let body = &data[len..];
        let end = offset + body.len();
        if data[6] & 0x20 != 0 {
            self.invalid |= !body.len().is_multiple_of(8);
            self.nonfinal_end = self.nonfinal_end.max(end);
        } else {
            self.invalid |= self.last.is_some_and(|old| old != offset)
                || self.pieces.set_total_length(end).is_err();
            self.last = Some(offset);
        }
        if offset == 0 {
            self.invalid |= self.first.as_deref().is_some_and(|old| old != &data[..len]);
            self.first = Some(data[..len].to_vec());
        }
        self.invalid |= self.pieces.insert(offset, body.to_vec()).is_err();
    }
    fn assemble(&mut self) -> Option<Vec<u8>> {
        if self.invalid || self.nonfinal_end > self.last? {
            return None;
        }
        // RFC 3168 §5.3: propagate CE, never onto a Not-ECT fragment. Treat
        // any mix of Not-ECT and ECN-capable fragments as an unresolved group.
        const NOT_ECT: u8 = 1 << 0;
        const CE: u8 = 1 << 3;
        if self.ecn_seen & NOT_ECT != 0 && self.ecn_seen != NOT_ECT {
            return None;
        }
        let first = self.first.as_mut()?;
        if self.ecn_seen & CE != 0 {
            first[1] |= 3;
        }
        packet(first, &self.pieces.assemble().ok()?, 0).ok()
    }
}

/// Reconstruction decision at the original input position.
#[derive(Debug, PartialEq, Eq)]
pub enum Ipv4Part {
    Unfragmented,
    Unresolved,
    Rebuilt(Vec<u8>),
    Consumed,
}

/// Group one bounded batch by source, destination, protocol and ID. `None`
/// denotes a non-IP record. Invalid groups are never partially consumed.
/// ECN-capable groups retain the offset-zero fragment's DSCP and ECN unless
/// any fragment signals congestion. Mixed Not-ECT/ECN groups remain unresolved.
pub fn reassemble_ipv4(input: &[Option<&[u8]>]) -> Result<Vec<Ipv4Part>, String> {
    if input.len() > MAX_PACKETS {
        return Err("IPv4 batch limit exceeded".into());
    }
    let mut groups = BTreeMap::new();

    let mut result: Vec<_> = input.iter().map(|_| Ipv4Part::Unfragmented).collect();
    for (i, &item) in input.iter().enumerate() {
        let Some(data) = item else { continue };
        let (len, copied) = validate(data)?;

        if data[6] & 0x3f == 0 && data[7] == 0 {
            continue;
        }
        result[i] = Ipv4Part::Unresolved;
        let key = (&data[12..20], data[9], &data[4..6]);
        groups
            .entry(key)
            .or_insert_with(Group::new)
            .add(i, data, len, copied);
    }
    for group in groups.values_mut() {
        if let Some(data) = group.assemble() {
            for &i in &group.indices {
                result[i] = Ipv4Part::Consumed;
            }
            result[group.indices[0]] = Ipv4Part::Rebuilt(data);
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn datagram(n: usize, id: u8) -> Vec<u8> {
        let mut header = [0; HEADER];
        header[0] = 0x45;
        header[5] = id;
        header[8] = 64;
        header[9] = 253;
        header[12..20].copy_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
        packet(&header, &vec![id; n], 0).unwrap()
    }

    fn mark(fragment: &mut [u8], ds: u8) {
        fragment[1] = ds;
        fragment[10..12].fill(0);
        let sum = internet_checksum(&fragment[..HEADER]);
        fragment[10..12].copy_from_slice(&sum.to_be_bytes());
    }

    #[test]
    fn reassembly_preserves_congestion_and_first_dscp_in_either_order() {
        let data = datagram(16, 9);
        let mut fragments = fragment_ipv4(&data, 8).unwrap();
        for (first, last, expected) in [
            (2, 3, 3),
            (3, 1, 3),
            (1, 3, 3),
            (3, 3, 3),
            (0, 0, 0),
            (1, 1, 1),
            (2, 2, 2),
            (1, 2, 1),
            (2, 1, 2),
        ] {
            mark(&mut fragments[0], 0xa8 | first);
            mark(&mut fragments[1], 0x54 | last);
            for (i, j) in [(0, 1), (1, 0)] {
                let parts = reassemble_ipv4(&[Some(&fragments[i]), Some(&fragments[j])]).unwrap();
                let [Ipv4Part::Rebuilt(rebuilt), Ipv4Part::Consumed] = parts.as_slice() else {
                    panic!("expected a complete datagram: {parts:?}");
                };
                assert_eq!(rebuilt[1], 0xa8 | expected, "ECN {first} + {last}");
                assert_eq!(internet_checksum(&rebuilt[..HEADER]), 0);
                assert_eq!(&rebuilt[HEADER..], &data[HEADER..]);
            }
        }
    }

    #[test]
    fn conflicting_ecn_keeps_all_pieces_unresolved_without_affecting_other_groups() {
        let mut mixed = fragment_ipv4(&datagram(24, 1), 8).unwrap();
        let mut valid = fragment_ipv4(&datagram(24, 2), 8).unwrap();
        for part in &mut valid {
            mark(part, 2);
        }
        mark(&mut valid[1], 3);
        let mut expected = datagram(24, 2);
        mark(&mut expected, 3);
        for marked in [1, 2, 3] {
            mark(&mut mixed[1], marked);
            let input = [
                &mixed[2], &valid[1], &mixed[1], &valid[0], &mixed[0], &valid[2],
            ];
            let result = reassemble_ipv4(&input.map(|p| Some(p.as_slice()))).unwrap();
            assert_eq!(
                result,
                [
                    Ipv4Part::Unresolved,
                    Ipv4Part::Rebuilt(expected.clone()),
                    Ipv4Part::Unresolved,
                    Ipv4Part::Consumed,
                    Ipv4Part::Unresolved,
                    Ipv4Part::Consumed
                ]
            );
        }
    }

    #[test]
    fn sizes_offsets_checksums_and_capacity() {
        for length in [0, 1, 8, 9, 15, 16, 17, 255, 256, MAX_PAYLOAD] {
            let data = datagram(length, 44);
            let size = if length == MAX_PAYLOAD { 2048 } else { 8 };
            let mut fragments = fragment_ipv4(&data, size).unwrap();
            assert_eq!(fragments.len(), length.div_ceil(size).max(1));
            for (i, fragment) in fragments.iter().enumerate() {
                assert_eq!(internet_checksum(&fragment[..HEADER]), 0);
                assert_eq!(
                    usize::from(u16::from_be_bytes([fragment[2], fragment[3]])),
                    fragment.len()
                );
                let field = u16::from_be_bytes([fragment[6], fragment[7]]);
                assert_eq!(usize::from(field & 0x1fff) * 8, i * size);
                assert_eq!(field & 0x2000 != 0, i + 1 < fragments.len());
            }
            fragments.reverse();
            let items: Vec<_> = fragments.iter().map(|f| Some(f.as_slice())).collect();
            let parts = reassemble_ipv4(&items).unwrap();
            if length <= size {
                assert_eq!(parts, [Ipv4Part::Unfragmented]);
                assert_eq!(fragments[0], data);
            } else {
                assert_eq!(parts[0], Ipv4Part::Rebuilt(data));
                assert!(parts[1..].iter().all(|v| *v == Ipv4Part::Consumed));
            }
        }
        assert!(fragment_ipv4(&datagram(257, 1), 8).is_err());
        assert!(reassemble_ipv4(&[None; 33]).is_err());
    }

    #[test]
    fn reject_invalid_headers_without_panicking() {
        let input = datagram(22, 9);
        for len in 0..input.len() {
            assert!(fragment_ipv4(&input[..len], 8).is_err());
            assert!(reassemble_ipv4(&[Some(&input[..len])]).is_err());
        }
        for (index, value) in [(0, 0x46), (0, 0x65), (6, 0x80), (6, 0x60), (6, 0x41)] {
            let mut bad = input.clone();
            bad[index] = value;
            assert!(fragment_ipv4(&bad, 8).is_err());
            assert!(reassemble_ipv4(&[Some(&bad)]).is_err());
        }
    }
    #[test]
    fn independent_groups_duplicate_and_missing_fragments() {
        let a = datagram(15, 1);
        let b = datagram(15, 2);
        let x = fragment_ipv4(&a, 8).unwrap();
        let y = fragment_ipv4(&b, 8).unwrap();
        assert_eq!(
            reassemble_ipv4(&[Some(&x[1]), Some(&y[0]), None, Some(&x[1]), Some(&x[0])]).unwrap(),
            [
                Ipv4Part::Rebuilt(a),
                Ipv4Part::Unresolved,
                Ipv4Part::Unfragmented,
                Ipv4Part::Consumed,
                Ipv4Part::Consumed
            ]
        );
    }
    #[test]
    fn conflicting_lengths_and_overlaps_do_not_consume_data() {
        let data = datagram(25, 1);
        let x = fragment_ipv4(&data, 16).unwrap();
        let y = fragment_ipv4(&data, 8).unwrap();
        let malformed = packet(&data, &[0; 7], 0x2000).unwrap();
        for items in [
            vec![Some(&x[0][..]), Some(&y[1]), Some(&x[1])],
            vec![Some(&x[0]), Some(&x[1]), Some(&y[3])],
            vec![Some(&malformed), Some(&x[1])],
        ] {
            assert!(
                reassemble_ipv4(&items)
                    .unwrap()
                    .iter()
                    .all(|v| *v == Ipv4Part::Unresolved)
            );
        }
    }
}

#[cfg(test)]
mod options_tests {
    use super::*;
    #[test]
    fn only_copy_flagged_options_and_preserve_original_header() {
        let mut h = vec![0; 28];
        h[0] = 0x47;
        h[20..].copy_from_slice(&[0x82, 4, 0, 1, 7, 4, 0, 2]);
        let data = packet(&h, &[7; 25], 0).unwrap();
        let mut f = fragment_ipv4(&data, 16).unwrap();
        assert_eq!(f[1][0], 0x46);
        assert_eq!(&f[1][20..24], &h[20..24]);
        assert_eq!(
            reassemble_ipv4(&[Some(&f[1]), Some(&f[0])]).unwrap(),
            [Ipv4Part::Rebuilt(data), Ipv4Part::Consumed]
        );
        f[1][23] = 9;
        assert_eq!(
            reassemble_ipv4(&[Some(&f[1]), Some(&f[0])]).unwrap(),
            [Ipv4Part::Unresolved, Ipv4Part::Unresolved]
        );
        for size in [0, 1, 5, 255] {
            f[1][21] = size;
            assert!(reassemble_ipv4(&[Some(&f[1])]).is_err());
        }
    }
}
