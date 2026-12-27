use super::{CaptureRecord, Catalog, NativePacket, ScriptResult, error, record};
use rhai::{Dynamic, Engine, INT};
use rscapy_packet::byte_engine::MAX_PACKET_BYTES;
use rscapy_pcap::stream::{CaptureStream, PcapWriter};
use std::{
    cell::{Cell, RefCell},
    path::Path,
    rc::Rc,
};

const MAX_HANDLES: usize = 8;
const MAX_PACKETS: usize = 65_536;
const MAX_BYTES: usize = 64 * 1024 * 1024;

// The permit belongs to the open file, not to each Rhai alias.
struct Permit(Rc<Cell<usize>>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

type Handle<T> = Rc<RefCell<Option<(T, Permit)>>>;

fn open<T>(
    count: &Rc<Cell<usize>>,
    create: impl FnOnce() -> Result<T, String>,
) -> ScriptResult<Handle<T>> {
    if count.get() >= MAX_HANDLES {
        return Err(error("Open PCAP handle limit exceeded"));
    }
    let file = create().map_err(error)?;
    count.set(count.get() + 1);
    Ok(Rc::new(RefCell::new(Some((file, Permit(count.clone()))))))
}

fn bounded(value: INT, max: usize) -> ScriptResult<usize> {
    usize::try_from(value)
        .ok()
        .filter(|n| (1..=max).contains(n))
        .ok_or_else(|| error(format!("Expected PCAP limit in 1..={max}")))
}

struct Reader {
    stream: CaptureStream,
    pending: Option<CaptureRecord>,
}

fn read(handle: &mut Handle<Reader>, raw: bool) -> ScriptResult<Dynamic> {
    let mut slot = handle.borrow_mut();
    let (reader, _) = slot.as_mut().ok_or_else(|| error("PcapReader is closed"))?;
    if reader.pending.is_none() {
        reader.pending = reader.stream.next().transpose().map_err(error)?;
    }
    if raw {
        return Ok(reader
            .pending
            .take()
            .map_or(Dynamic::UNIT, |r| Dynamic::from(Rc::new(r))));
    }
    let Some(frame) = &reader.pending else {
        return Ok(Dynamic::UNIT);
    };
    let packet = NativePacket::from_capture(frame)
        .map_err(|e| error(format!("{e}; use read_record() to retrieve this frame")))?;
    reader.pending = None;
    Ok(Dynamic::from(packet))
}

struct Writer {
    file: PcapWriter,
    packets: usize,
    bytes: usize,
}

fn append(handle: &mut Handle<Writer>, frame: &CaptureRecord) -> ScriptResult<()> {
    let mut slot = handle.borrow_mut();
    let (writer, _) = slot.as_mut().ok_or_else(|| error("PcapWriter is closed"))?;
    if writer.packets == MAX_PACKETS || frame.data.len() > MAX_BYTES - writer.bytes {
        return Err(error("PCAP writer limit exceeded"));
    }
    writer.file.append(frame).map_err(error)?;
    writer.packets += 1;
    writer.bytes += frame.data.len();
    Ok(())
}

pub(super) fn register(engine: &mut Engine) {
    let count = Rc::new(Cell::new(0));
    let readers = count.clone();
    let reader = move |path: &str, packets: INT, bytes: INT| {
        let packets = bounded(packets, MAX_PACKETS)?;
        let bytes = bounded(bytes, MAX_BYTES)?;
        open(&readers, || {
            Ok(Reader {
                stream: CaptureStream::open(Path::new(path), packets, bytes)?,
                pending: None,
            })
        })
    };
    engine.register_type_with_name::<Handle<Reader>>("PcapReader");
    engine.register_fn("PcapReader", reader.clone());
    engine.register_fn("PcapReader", move |path: &str| {
        reader(path, MAX_PACKETS as INT, MAX_BYTES as INT)
    });
    engine.register_get("link_type", |h: &mut Handle<Reader>| {
        h.borrow()
            .as_ref()
            .map(|(r, _)| INT::from(r.stream.link_type()))
            .ok_or_else(|| error("PcapReader is closed"))
    });
    engine.register_fn("read_packet", |h: &mut Handle<Reader>| read(h, false));
    engine.register_fn("read_record", |h: &mut Handle<Reader>| read(h, true));
    engine.register_fn("close", |h: &mut Handle<Reader>| {
        h.borrow_mut().take();
    });

    type Raw = Rc<CaptureRecord>;
    engine.register_type_with_name::<Raw>("CaptureRecord");
    engine.register_get("data", |r: &mut Raw| r.data.clone());
    engine.register_get("seconds", |r: &mut Raw| r.seconds);
    engine.register_get("microseconds", |r: &mut Raw| r.microseconds);
    engine.register_get("caplen", |r: &mut Raw| INT::from(r.captured_length));
    engine.register_get("wirelen", |r: &mut Raw| INT::from(r.original_length));
    engine.register_get("link_type", |r: &mut Raw| INT::from(r.link_type));

    let writer = move |path: &str, link: INT, snaplen: INT| {
        let link = i32::try_from(link).map_err(|_| error("Invalid PCAP link type"))?;
        let snaplen = bounded(snaplen, MAX_PACKET_BYTES)? as u32;
        open(&count, || {
            Ok(Writer {
                file: PcapWriter::create_with_links(
                    Path::new(path),
                    link,
                    snaplen,
                    Catalog::current()?.link_types(),
                )?,
                packets: 0,
                bytes: 0,
            })
        })
    };
    engine.register_type_with_name::<Handle<Writer>>("PcapWriter");
    engine.register_fn("PcapWriter", writer.clone());
    let default_snap = writer.clone();
    engine.register_fn("PcapWriter", move |path: &str, link: INT| {
        default_snap(path, link, MAX_PACKET_BYTES as INT)
    });
    engine.register_fn("PcapWriter", move |path: &str| {
        writer(path, 1, MAX_PACKET_BYTES as INT)
    });
    engine.register_fn("write", |h: &mut Handle<Writer>, r: Raw| append(h, &r));
    engine.register_fn("write", |h: &mut Handle<Writer>, packet: NativePacket| {
        let catalog = Catalog::current().map_err(error)?;
        let frame = record(&packet, &catalog).map_err(error)?;
        append(h, &frame)
    });
    engine.register_fn("close", |h: &mut Handle<Writer>| -> ScriptResult<()> {
        if let Some((writer, _permit)) = h.borrow_mut().take() {
            writer.file.finish().map_err(error)?;
        }
        Ok(())
    });
}
