//! Model-based checks for bounded, protocol-independent packet editing.
use rscapy::prelude::*;

#[test]
fn history_matches_a_revision_cursor_across_long_edit_sequences() {
    const LIMIT: usize = 64;
    const ORIGINAL: &[u8] = b"offline";
    for seed in 1u64..=64 {
        let mut state = seed;
        let mut doc =
            PacketDocument::from_capture(ORIGINAL.to_vec(), LIMIT, 123, 456, 25, 147).unwrap();
        let metadata = doc.metadata();
        // Unlike the live implementation's two stacks, the model uses a timeline.
        let mut timeline = vec![ORIGINAL.to_vec()];
        let mut cursor = 0;
        for step in 0..1024 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let [op, start, remove, count, a, b, c, d] = state.to_be_bytes();
            let current = &timeline[cursor];
            match op % 12 {
                0 | 1 => {
                    assert_eq!(doc.undo(), cursor != 0, "seed {seed}, step {step}");
                    cursor = cursor.saturating_sub(1);
                }
                2 => {
                    let can_redo = cursor + 1 < timeline.len();
                    assert_eq!(doc.redo(), can_redo, "seed {seed}, step {step}");
                    cursor += usize::from(can_redo);
                }
                operation => {
                    let mut candidate = current.clone();
                    if operation == 3 {
                        doc.reset().unwrap();
                        candidate = ORIGINAL.to_vec();
                    } else {
                        let offset = usize::from(start) % (current.len() + 1);
                        let length = usize::from(remove % 4);
                        let replacement = [a, b, c, d];
                        let insert = &replacement[..usize::from(count % 5)];
                        let valid = offset + length <= current.len()
                            && current.len() - length + insert.len() <= LIMIT;
                        assert_eq!(
                            doc.replace(offset, length, insert).is_ok(),
                            valid,
                            "seed {seed}, step {step}"
                        );
                        if valid {
                            candidate.splice(offset..offset + length, insert.iter().copied());
                        }
                    }
                    if &candidate != current {
                        timeline.truncate(cursor + 1);
                        timeline.push(candidate);
                        if timeline.len() > 17 {
                            timeline.remove(0);
                        } else {
                            cursor += 1;
                        }
                    }
                }
            }
            assert_eq!(doc.bytes(), timeline[cursor], "seed {seed}, step {step}");
            assert_eq!(doc.metadata(), metadata);
            assert_eq!(doc.original(), ORIGINAL);
            assert_eq!(doc.is_modified(), doc.bytes() != ORIGINAL);
        }
    }
}

#[test]
fn rejected_and_noop_changes_preserve_redo_at_the_size_limit() {
    let mut doc = PacketDocument::new(vec![1; MAX_PACKET_BYTES], MAX_PACKET_BYTES).unwrap();
    doc.replace(0, 1, &[2]).unwrap();
    assert!(doc.undo());
    assert!(doc.insert(MAX_PACKET_BYTES, &[0]).is_err());
    assert!(doc.remove(usize::MAX, 1).is_err());
    assert!(doc.remove(1, usize::MAX).is_err());
    doc.replace(0, 1, &[1]).unwrap();
    assert!(doc.redo());
    assert_eq!(doc.bytes()[0], 2);
    assert_eq!(doc.differences(0).omitted, 1);
    assert_eq!(doc.differences(1).differences[0].offset, 0);
}
