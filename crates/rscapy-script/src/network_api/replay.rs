//! Offline Ethernet operations. Virtual timestamps make replay deterministic
//! without sleeping in the script engine or opening a network interface.
use super::{ScriptResult, WireKind, ethernet_queue, memory_round_trip, validate_packet};
use crate::{
    native_packet::NativePacket,
    packet_list::{MAX_PACKETS, NativePacketList, check_options, take},
};
use rhai::{Dynamic, FnPtr, INT, Map, NativeCallContext};
use rscapy_packet::standard::catalog::Catalog;
use rscapy_pcap::collection::CaptureCollection;

enum Clock {
    Immediate,
    Packets(INT),
    Megabits(INT),
    Recorded,
}

impl Clock {
    fn parse(options: &mut Map) -> ScriptResult<Self> {
        let pps = take::<INT>(options, "pps")?;
        let mbps = take::<INT>(options, "mbps")?;
        let realtime = take::<bool>(options, "realtime")?.unwrap_or(false);
        match (pps, mbps, realtime) {
            (None, None, false) => Ok(Self::Immediate),
            (None, None, true) => Ok(Self::Recorded),
            (Some(rate @ 1..=1_000_000), None, false) => Ok(Self::Packets(rate)),
            (None, Some(rate @ 1..), false) => Ok(Self::Megabits(rate)),
            _ => Err("Choose one of pps (1..1000000), positive mbps or realtime:true".into()),
        }
    }

    fn offset(
        &self,
        output: &CaptureCollection,
        packet: &NativePacket,
        start: INT,
    ) -> ScriptResult<INT> {
        // Compute from cumulative units to avoid per-frame rounding drift.
        // Collections hold at most 32 frames of at most 65535 bytes each.
        Ok(match self {
            Self::Immediate => 0,
            Self::Packets(rate) => output.len() as INT * 1_000_000 / rate,
            Self::Megabits(rate) => output.bytes() as INT * 8 / rate,
            Self::Recorded => packet
                .metadata()
                .time_micros
                .checked_sub(start)
                .ok_or("Replay timestamp overflow")?,
        })
    }
}

fn count(options: &mut Map, default: usize) -> ScriptResult<usize> {
    let n = take::<INT>(options, "count")?.unwrap_or(default as INT);
    if !(1..=MAX_PACKETS as INT).contains(&n) {
        return Err("Expected count between 1 and 32".into());
    }
    Ok(n as usize)
}

pub(super) fn scheduled(input: Dynamic, mut options: Map) -> ScriptResult<Dynamic> {
    let clock = Clock::parse(&mut options)?;
    let passes = count(&mut options, 1)?;
    let report = take::<bool>(&mut options, "parse_results")?.unwrap_or(false);
    check_options(options)?;
    let frames = NativePacketList::from_input(input)?;
    if frames.len() > MAX_PACKETS / passes {
        return Err("Replay exceeds 32 total frames".into());
    }
    if matches!(clock, Clock::Recorded) && passes != 1 {
        return Err("Recorded timing requires a single pass".into());
    }
    let start = frames
        .iter()
        .next()
        .ok_or("Expected at least one replay frame")?
        .metadata()
        .time_micros;
    let catalog = Catalog::current()?;
    let mut queue = ethernet_queue();
    let mut capture = CaptureCollection::default();
    let mut last = 0;
    for _ in 0..passes {
        for packet in frames.iter() {
            validate_packet(packet, WireKind::Ethernet)?;
            let offset = clock.offset(&capture, packet, start)?;
            if offset < last {
                return Err("Replay timestamps must be nondecreasing".into());
            }
            memory_round_trip(&mut queue, WireKind::Ethernet, packet.bytes())?;
            let mut record = crate::capture_api::record(packet, &catalog)?;
            record.seconds = offset / 1_000_000;
            record.microseconds = offset % 1_000_000;
            capture.push(record)?;
            last = offset;
        }
    }
    if !report {
        return Ok(Dynamic::from(capture));
    }
    Ok(Dynamic::from_map(Map::from_iter([
        ("count".into(), Dynamic::from_int(capture.len() as INT)),
        ("bytes".into(), Dynamic::from_int(capture.bytes() as INT)),
        ("duration_us".into(), Dynamic::from_int(last)),
        ("capture".into(), Dynamic::from(capture)),
    ])))
}

fn transform(
    ctx: &NativeCallContext,
    callback: Option<&FnPtr>,
    original: &NativePacket,
) -> ScriptResult<Option<NativePacket>> {
    let Some(callback) = callback else {
        return Ok(Some(original.clone()));
    };
    let result = callback.call_within_context::<Dynamic>(ctx, (original.clone(),))?;
    if result.is_unit() {
        return Ok(None);
    }
    if let Ok(keep) = result.as_bool() {
        return Ok(keep.then(|| original.clone()));
    }
    let packet = result
        .try_cast::<NativePacket>()
        .ok_or("Bridge transform must return a packet, bool or ()")?;
    validate_packet(&packet, WireKind::Ethernet)?;
    Ok(Some(packet))
}

pub(super) fn bridge(
    ctx: NativeCallContext,
    left: Dynamic,
    right: Dynamic,
    mut options: Map,
) -> ScriptResult<Map> {
    let limit = count(&mut options, MAX_PACKETS)?;
    let store = take::<bool>(&mut options, "store")?.unwrap_or(true);
    let filter = take::<FnPtr>(&mut options, "lfilter")?;
    let stop = take::<FnPtr>(&mut options, "stop_filter")?;
    let prn = take::<FnPtr>(&mut options, "prn")?;
    let transforms = [
        take::<FnPtr>(&mut options, "xfrm12")?,
        take::<FnPtr>(&mut options, "xfrm21")?,
    ];
    check_options(options)?;
    let left = NativePacketList::from_input(left)?;
    let right = NativePacketList::from_input(right)?;
    if left.len() + right.len() > MAX_PACKETS {
        return Err("Bridge exceeds PacketList capacity".into());
    }
    // Validate the entire input before any user callback can observe a frame.
    for frame in left.iter().chain(right.iter()) {
        validate_packet(frame, WireKind::Ethernet)?;
    }
    let mut queues = [ethernet_queue(), ethernet_queue()];
    let mut output = [NativePacketList::default(), NativePacketList::default()];
    let mut captured = NativePacketList::default();
    let (mut accepted, mut dropped, mut filtered) = (0, 0, 0);
    let mut inputs = [left.into_iter(), right.into_iter()];
    'bridge: while inputs.iter().any(|input| input.len() > 0) {
        for (side, input) in inputs.iter_mut().enumerate() {
            let Some(frame) = input.next() else { continue };
            if let Some(predicate) = &filter
                && !predicate.call_within_context::<bool>(&ctx, (frame.clone(),))?
            {
                filtered += 1;
                continue;
            }
            accepted += 1;
            if let Some(sent) = transform(&ctx, transforms[side].as_ref(), &frame)? {
                memory_round_trip(&mut queues[side], WireKind::Ethernet, sent.bytes())?;
                output[side].push(sent)?;
            } else {
                dropped += 1;
            }
            if store {
                captured.push(frame.clone())?;
            }
            if let Some(callback) = &prn {
                let value = callback.call_within_context::<Dynamic>(&ctx, (frame.clone(),))?;
                if !value.is_unit() {
                    ctx.call_fn::<()>("print", (value,))?;
                }
            }
            if let Some(predicate) = &stop
                && predicate.call_within_context::<bool>(&ctx, (frame,))?
            {
                break 'bridge;
            }
            if accepted == limit {
                break 'bridge;
            }
        }
    }
    let [to_right, to_left] = output;
    Ok(Map::from_iter([
        ("captured".into(), Dynamic::from(captured)),
        ("to_left".into(), Dynamic::from(to_left)),
        ("to_right".into(), Dynamic::from(to_right)),
        ("count".into(), Dynamic::from_int(accepted as INT)),
        ("dropped".into(), Dynamic::from_int(dropped)),
        ("filtered".into(), Dynamic::from_int(filtered)),
    ]))
}
