//! Candidate-consuming, offline request/reply matching. The positional
//! PacketList overloads retain their original independent-query semantics.
use super::{Flow, ScriptResult, validate_request};
use crate::packet_list::{MAX_PACKETS, NativePacketList, check_options, take};
use rhai::{Array, Dynamic, Engine, INT, Map};

struct Requests<'a> {
    packets: &'a NativePacketList,
    flows: Vec<Flow<'a>>,
}

impl<'a> Requests<'a> {
    fn new(packets: &'a NativePacketList, ethernet: bool) -> ScriptResult<Self> {
        if packets.is_empty() {
            return Err("Expected a non-empty request batch".into());
        }
        let mut flows = Vec::with_capacity(packets.len());
        for packet in packets.iter() {
            validate_request(packet, ethernet)?;
            flows.push(Flow::parse(packet)?);
        }
        Ok(Self { packets, flows })
    }

    fn pair(&self, candidates: NativePacketList, multi: bool) -> ScriptResult<Map> {
        let mut answered = Array::new();
        let mut seen = [false; MAX_PACKETS];
        let mut unmatched = NativePacketList::default();
        let mut invalid = NativePacketList::default();
        for reply in candidates {
            let Ok(flow) = candidate(&reply) else {
                invalid.push(reply)?;
                continue;
            };
            // FIFO for duplicate requests. A second answer is eligible only
            // when no matching request is still waiting for its first one.
            let index = self
                .flows
                .iter()
                .enumerate()
                .filter(|(i, request)| (multi || !seen[*i]) && request.accepts(&flow))
                .min_by_key(|(i, _)| seen[*i])
                .map(|(i, _)| i);
            if let Some(i) = index {
                seen[i] = true;
                let pair = vec![Dynamic::from(self.packets.get(i)?), Dynamic::from(reply)];
                answered.push(Dynamic::from_array(pair));
            } else {
                unmatched.push(reply)?;
            }
        }
        let mut unanswered = NativePacketList::default();
        for (request, matched) in self.packets.iter().zip(seen) {
            if !matched {
                unanswered.push(request.clone())?;
            }
        }
        Ok(Map::from_iter([
            ("answered".into(), Dynamic::from_array(answered)),
            ("unanswered".into(), Dynamic::from(unanswered)),
            ("unmatched".into(), Dynamic::from(unmatched)),
            ("invalid".into(), Dynamic::from(invalid)),
        ]))
    }
}

fn candidate(packet: &crate::native_packet::NativePacket) -> Result<Flow<'_>, String> {
    crate::network_api::check_capture(packet)?;
    Flow::parse(packet)
}

fn source(options: &mut Map) -> ScriptResult<Dynamic> {
    options
        .remove("offline")
        .ok_or_else(|| "Expected an explicit offline reply source".into())
}

fn rounds(input: Dynamic, mut options: Map, ethernet: bool) -> ScriptResult<Array> {
    let packets = NativePacketList::from_input(input)?;
    let multi = take::<bool>(&mut options, "multi")?.unwrap_or(false);
    let offline = source(&mut options)?;
    // Keep a repeated source once. Explicit arrays supply one source per round.
    let (sources, repeats) = if offline.is::<Array>() {
        (offline.cast::<Array>(), 1)
    } else {
        let count = take::<INT>(&mut options, "count")?.unwrap_or(1);
        (
            vec![offline],
            usize::try_from(count).map_err(|_| "Invalid round count")?,
        )
    };
    check_options(options)?;
    let count = sources
        .len()
        .checked_mul(repeats)
        .ok_or("Invalid round count")?;
    if !(1..=MAX_PACKETS).contains(&count) || packets.len() > MAX_PACKETS / count {
        return Err("Expected 1..32 rounds and at most 32 total requests".into());
    }
    let requests = Requests::new(&packets, ethernet)?;
    let mut remaining = MAX_PACKETS;
    let mut results = Vec::with_capacity(count);
    for source in sources {
        let candidates = NativePacketList::from_input(source)?;
        if candidates.len() > remaining / repeats {
            return Err("Too many reply candidates across rounds".into());
        }
        remaining -= candidates.len() * repeats;
        let result = Dynamic::from_map(requests.pair(candidates, multi)?);
        results.extend(std::iter::repeat_n(result, repeats));
    }
    Ok(results)
}

pub(super) fn register(engine: &mut Engine, all: &str, first: &str, name: &str, ethernet: bool) {
    engine.register_fn(
        all,
        move |request: Dynamic, mut options: Map| -> ScriptResult<Map> {
            let multi = take::<bool>(&mut options, "multi")?.unwrap_or(false);
            let replies = NativePacketList::from_input(source(&mut options)?)?;
            check_options(options)?;
            let packets = NativePacketList::from_input(request)?;
            Requests::new(&packets, ethernet)?.pair(replies, multi)
        },
    );
    engine.register_fn(
        first,
        move |request: Dynamic, mut options: Map| -> ScriptResult<Dynamic> {
            let replies = NativePacketList::from_input(source(&mut options)?)?;
            check_options(options)?;
            let packets = NativePacketList::from_input(request)?;
            if packets.len() != 1 {
                return Err("Expected exactly one request".into());
            }
            let requests = Requests::new(&packets, ethernet)?;
            Ok(replies
                .into_iter()
                .find(|p| candidate(p).is_ok_and(|f| requests.flows[0].accepts(&f)))
                .map(Dynamic::from)
                .unwrap_or(Dynamic::UNIT))
        },
    );
    engine.register_fn(name, move |request: Dynamic, options: Map| {
        rounds(request, options, ethernet)
    });
}
