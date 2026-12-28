use std::{
    cell::RefCell,
    path::Path,
    rc::Rc,
    thread,
    time::{Duration, Instant},
};

use rhai::{AST, Dynamic, Engine, EvalAltResult, FnPtr, FuncArgs, INT, Map, NativeCallContext};
use rscapy_pcap::{
    collection::{CaptureCollection, MAX_RECORDS},
    live::MAX_TIMEOUT_MS,
};

use crate::{
    capture_api::get_packet, capture_jobs_api::CaptureController, native_packet::NativePacket,
    network_api::LivePermission,
};

type Result<T> = std::result::Result<T, Box<EvalAltResult>>;

enum Source {
    Path(String),
    Capture(CaptureCollection),
    Live {
        iface: String,
        filter: Option<String>,
        timeout_ms: INT,
    },
}

struct Options {
    source: Source,
    interval_ms: Option<u64>,
    count: INT,
    store: bool,
    functions: Option<AST>,
    started: Option<FnPtr>,
    lfilter: Option<FnPtr>,
    prn: Option<FnPtr>,
    stop_filter: Option<FnPtr>,
}

fn option<T: Clone + 'static>(map: &mut Map, key: &str) -> Result<Option<T>> {
    map.remove(key)
        .map(|value| {
            value
                .try_cast::<T>()
                .ok_or_else(|| format!("Invalid AsyncSniffer option: {key}").into())
        })
        .transpose()
}

impl Options {
    fn parse(ctx: &NativeCallContext, mut map: Map) -> Result<Self> {
        let count = option(&mut map, "count")?.unwrap_or(MAX_RECORDS as INT);
        let mut lfilter = option(&mut map, "lfilter")?;
        let source = if let Some(input) = map.remove("offline") {
            if !(1..=MAX_RECORDS as INT).contains(&count) {
                return Err(format!("Offline count must be between 1 and {MAX_RECORDS}").into());
            }
            if lfilter.is_none() {
                lfilter = option(&mut map, "filter")?;
            }
            if input.is::<crate::packet_list::NativePacketList>()
                || input.is::<NativePacket>()
                || input.is::<rhai::Array>()
            {
                let catalog = rscapy_packet::standard::catalog::Catalog::current()?;
                let mut records = CaptureCollection::default();
                let mut push = |packet: &NativePacket| -> Result<()> {
                    records.push(crate::capture_api::record(packet, &catalog)?)?;
                    Ok(())
                };
                if input.is::<NativePacket>() {
                    push(&input.cast())?;
                } else if input.is::<rhai::Array>() {
                    let items = input.cast::<rhai::Array>();
                    if items.len() > MAX_RECORDS {
                        return Err("Too many input packets".into());
                    }
                    for item in items {
                        push(
                            &item
                                .try_cast::<NativePacket>()
                                .ok_or("Expected packet array")?,
                        )?;
                    }
                } else {
                    for packet in input.cast::<crate::packet_list::NativePacketList>().iter() {
                        push(packet)?;
                    }
                }
                Source::Capture(records)
            } else if input.is::<CaptureCollection>() {
                Source::Capture(input.cast())
            } else {
                Source::Path(input.into_string().map_err(
                    |_| "offline requires a path, packet, packet list, array or CaptureCollection",
                )?)
            }
        } else {
            Source::Live {
                iface: option(&mut map, "iface")?.unwrap_or_default(),
                filter: option(&mut map, "filter")?,
                timeout_ms: option(&mut map, "timeout_ms")?
                    .ok_or("Live capture requires timeout_ms")?,
            }
        };
        // A later REPL submission has a different function namespace. Keep only
        // definitions, never executable top-level statements or an authorization.
        let functions = if lfilter.is_some()
            || ["started_callback", "prn", "stop_filter"]
                .iter()
                .any(|key| map.contains_key(*key))
        {
            ctx.iter_namespaces()
                .next()
                .cloned()
                .map(AST::new_from_module)
        } else {
            None
        };
        let interval_ms = if matches!(source, Source::Live { .. }) {
            None
        } else {
            option::<INT>(&mut map, "interval_ms")?
                .map(|ms| {
                    if !(0..=MAX_TIMEOUT_MS as INT).contains(&ms) {
                        return Err("Invalid replay interval_ms");
                    }
                    Ok(ms as u64)
                })
                .transpose()?
        };
        let options = Self {
            interval_ms,
            functions,
            source,
            count,
            lfilter,
            store: option(&mut map, "store")?.unwrap_or(true),
            started: option(&mut map, "started_callback")?,
            prn: option(&mut map, "prn")?,
            stop_filter: option(&mut map, "stop_filter")?,
        };
        if let Some(key) = map.keys().next() {
            return Err(format!("Unsupported or conflicting AsyncSniffer option: {key}").into());
        }
        Ok(options)
    }

    fn call<T: Clone + 'static>(
        &self,
        ctx: &NativeCallContext,
        callback: &FnPtr,
        args: impl FuncArgs,
    ) -> Result<T> {
        let Some(functions) = &self.functions else {
            return callback.call_within_context(ctx, args);
        };
        // FnPtr::call creates a fresh Rhai call stack. Do not allow nested
        // sniffers to bypass the engine's recursion limit through that boundary.
        thread_local! { static IN_CALLBACK: RefCell<()> = const { RefCell::new(()) }; }
        IN_CALLBACK.with(|guard| {
            let _guard = guard
                .try_borrow_mut()
                .map_err(|_| "Nested sniffer callbacks are not supported")?;
            callback.call(ctx.engine(), functions, args)
        })
    }

    fn started(&self, ctx: &NativeCallContext) -> Result<()> {
        if let Some(callback) = &self.started {
            let _ = self.call::<Dynamic>(ctx, callback, ())?;
        }
        Ok(())
    }

    fn process(
        &self,
        ctx: &NativeCallContext,
        input: &CaptureCollection,
        on_accept: impl Fn(INT),
    ) -> Result<(CaptureCollection, INT)> {
        let mut output = CaptureCollection::default();
        let mut accepted = 0;
        let needs_packet =
            self.lfilter.is_some() || self.prn.is_some() || self.stop_filter.is_some();
        for (index, record) in input.records().iter().enumerate() {
            // Preserve even undecodable records when no script needs a packet.
            let packet = if needs_packet {
                let packet = get_packet(input, index)?;
                if let Some(predicate) = &self.lfilter
                    && !self.call::<bool>(ctx, predicate, (packet.clone(),))?
                {
                    continue;
                }
                Some(packet)
            } else {
                None
            };
            accepted += 1;
            on_accept(accepted);
            if self.store {
                output.push(record.clone())?;
            }
            if let Some(packet) = packet {
                if let Some(callback) = &self.prn {
                    let value = self.call::<Dynamic>(ctx, callback, (packet.clone(),))?;
                    if !value.is_unit() {
                        ctx.call_fn::<()>("print", (value,))?;
                    }
                }
                if let Some(predicate) = &self.stop_filter
                    && self.call::<bool>(ctx, predicate, (packet,))?
                {
                    break;
                }
            }
            if accepted == self.count {
                break;
            }
        }
        Ok((output, accepted))
    }
}

enum State {
    Idle,
    Processing(INT),
    Worker(CaptureController, Rc<()>),
    Done(CaptureCollection, INT),
    Failed,
}

#[derive(Clone)]
struct Sniffer {
    options: Rc<Options>,
    state: Rc<RefCell<State>>,
}

impl Sniffer {
    fn new(ctx: &NativeCallContext, map: Map) -> Result<Self> {
        Ok(Self {
            options: Rc::new(Options::parse(ctx, map)?),
            state: Rc::new(RefCell::new(State::Idle)),
        })
    }

    fn status(&self) -> String {
        match &*self.state.borrow() {
            State::Idle => "Idle",
            State::Processing(_) => "Running",
            State::Worker(jobs, token) if jobs.owns(token) => return jobs.status(),
            State::Worker(..) => "Collected",
            State::Done(..) => "Completed",
            State::Failed => "Failed",
        }
        .into()
    }

    fn start(
        &mut self,
        ctx: NativeCallContext,
        permission: &LivePermission,
        jobs: &CaptureController,
    ) -> Result<()> {
        match &*self.state.borrow() {
            State::Processing(_) => return Err("Sniffer is processing callbacks".into()),
            State::Worker(controller, token) if controller.owns(token) => {
                return Err("Join the existing capture first".into());
            }
            _ => (),
        }
        let options = &self.options;
        let limit = if options.lfilter.is_some() {
            MAX_RECORDS
        } else {
            options.count as usize
        };
        let token = match &options.source {
            Source::Live {
                iface,
                filter,
                timeout_ms,
            } => jobs.start(
                permission,
                iface,
                filter.as_deref(),
                options.count,
                *timeout_ms,
            )?,
            Source::Path(path) => {
                self.state.replace(State::Failed);
                let batch = CaptureCollection::read_prefix(Path::new(path), limit)?;
                let Some(interval) = options.interval_ms else {
                    return self.finish(&ctx, &batch);
                };
                jobs.start_replay(batch, interval)?
            }
            Source::Capture(input) => {
                let Some(interval) = options.interval_ms else {
                    return self.finish(&ctx, input);
                };
                let mut batch = CaptureCollection::default();
                for record in input.records().iter().take(limit) {
                    batch.push(record.clone())?;
                }
                jobs.start_replay(batch, interval)?
            }
        };
        self.state.replace(State::Processing(0));
        let result = options.started(&ctx);
        if result.is_err() && jobs.owns(&token) {
            jobs.cancel();
        }
        self.state.replace(State::Worker(jobs.clone(), token));
        result
    }

    // Never hold a RefCell borrow while calling back into Rhai (aliases share state).
    fn finish(&self, ctx: &NativeCallContext, input: &CaptureCollection) -> Result<()> {
        self.state.replace(State::Processing(0));
        // Worker jobs already ran started_callback on submission. Both paths publish
        // the accepted count to aliases before prn, never a partial collection.
        let started = if matches!(self.options.source, Source::Live { .. })
            || self.options.interval_ms.is_some()
        {
            Ok(())
        } else {
            self.options.started(ctx)
        };
        let result = started.and_then(|()| {
            self.options.process(ctx, input, |count| {
                self.state.replace(State::Processing(count));
            })
        });
        match result {
            Ok((output, count)) => {
                self.state.replace(State::Done(output, count));
                Ok(())
            }
            Err(err) => {
                self.state.replace(State::Failed);
                Err(err)
            }
        }
    }

    fn results(&self) -> Dynamic {
        match &*self.state.borrow() {
            State::Done(output, _) => Dynamic::from(output.clone()),
            _ => Dynamic::UNIT,
        }
    }

    fn join(&mut self, ctx: NativeCallContext, cancel: bool, wait_ms: INT) -> Result<Dynamic> {
        if !(0..=MAX_TIMEOUT_MS as INT).contains(&wait_ms) {
            return Err("Invalid join timeout_ms".into());
        }
        let jobs = match &*self.state.borrow() {
            State::Done(..) => return Ok(self.results()),
            State::Worker(jobs, token) if jobs.owns(token) => jobs.clone(),
            State::Worker(..) => return Err("Capture already collected elsewhere".into()),
            _ => return Err("No joinable capture".into()),
        };
        if cancel {
            jobs.cancel();
        }
        let deadline = Instant::now() + Duration::from_millis(wait_ms as u64);
        loop {
            match jobs.collect() {
                Ok(Some(input)) => {
                    self.finish(&ctx, &input)?;
                    return Ok(self.results());
                }
                Ok(None) if Instant::now() >= deadline => return Ok(Dynamic::UNIT),
                Ok(None) => thread::sleep(Duration::from_millis(1)),
                Err(err) => {
                    self.state.replace(State::Failed);
                    return Err(err);
                }
            }
        }
    }
}

// Only native code can construct the lookup key. Standalone packet engines
// have no job controller and retain offline-only start support.
#[derive(Clone)]
struct JobLookup;

pub(crate) fn register_context(
    engine: &mut Engine,
    permission: LivePermission,
    jobs: CaptureController,
) {
    engine.register_fn("__capture_jobs", move |_: JobLookup| {
        (permission.clone(), jobs.clone())
    });
}

pub(crate) fn offline(ctx: NativeCallContext, options: Map) -> Result<CaptureCollection> {
    if !options.contains_key("offline") {
        return Err("Map sniff requires an offline source".into());
    }
    if options.contains_key("interval_ms") {
        return Err("Use AsyncSniffer for paced replay".into());
    }
    let mut sniffer = Sniffer::new(&ctx, options)?;
    sniffer.start(
        ctx,
        &LivePermission::default(),
        &CaptureController::default(),
    )?;
    sniffer
        .results()
        .try_cast()
        .ok_or_else(|| "No offline results".into())
}

fn register_source<T: Clone + 'static>(engine: &mut Engine) {
    engine.register_fn("sniff", |ctx: NativeCallContext, source: T| {
        offline(
            ctx,
            Map::from_iter([("offline".into(), Dynamic::from(source))]),
        )
    });
    engine.register_fn("sniff", |ctx: NativeCallContext, source: T, count: INT| {
        offline(
            ctx,
            Map::from_iter([
                ("offline".into(), Dynamic::from(source)),
                ("count".into(), count.into()),
            ]),
        )
    });
}

pub(crate) fn register(engine: &mut Engine) {
    engine.register_type_with_name::<Sniffer>("AsyncSniffer");
    engine.register_fn("sniff", offline);
    register_source::<CaptureCollection>(engine);
    register_source::<crate::packet_list::NativePacketList>(engine);
    register_source::<NativePacket>(engine);
    engine.register_fn("AsyncSniffer", |ctx: NativeCallContext, map: Map| {
        Sniffer::new(&ctx, map)
    });
    engine.register_fn(
        "AsyncSniffer",
        |ctx: NativeCallContext, iface: String, filter: String, count: INT, timeout_ms: INT| {
            Sniffer::new(
                &ctx,
                Map::from_iter([
                    ("iface".into(), iface.into()),
                    ("filter".into(), filter.into()),
                    ("count".into(), count.into()),
                    ("timeout_ms".into(), timeout_ms.into()),
                ]),
            )
        },
    );
    engine.register_fn("start", |ctx: NativeCallContext, s: &mut Sniffer| {
        let (permission, jobs) = match ctx
            .call_native_fn::<(LivePermission, CaptureController)>("__capture_jobs", (JobLookup,))
        {
            Ok(context) => context,
            Err(e) if matches!(*e, EvalAltResult::ErrorFunctionNotFound(..)) => Default::default(),
            Err(e) => return Err(e),
        };
        s.start(ctx, &permission, &jobs)
    });
    engine.register_get("running", |s: &mut Sniffer| {
        matches!(s.status().as_str(), "Running" | "Cancelling")
    });
    engine.register_get("results", |s: &mut Sniffer| s.results());
    engine.register_get("count", |s: &mut Sniffer| match &*s.state.borrow() {
        State::Processing(count) | State::Done(_, count) => *count,
        _ => 0,
    });
    engine.register_fn("status", |s: &mut Sniffer| s.status());
    engine.register_fn("join", |ctx: NativeCallContext, s: &mut Sniffer| {
        s.join(ctx, false, MAX_TIMEOUT_MS as INT)
    });
    engine.register_fn(
        "join",
        |ctx: NativeCallContext, s: &mut Sniffer, ms: INT| s.join(ctx, false, ms),
    );
    engine.register_fn("stop", |ctx: NativeCallContext, s: &mut Sniffer| {
        s.join(ctx, true, MAX_TIMEOUT_MS as INT)
    });
    engine.register_fn(
        "stop",
        |ctx: NativeCallContext, s: &mut Sniffer, wait: bool| {
            s.join(ctx, true, if wait { MAX_TIMEOUT_MS as INT } else { 0 })
        },
    );
}
