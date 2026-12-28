use std::{cell::RefCell, rc::Rc};

use rhai::{Dynamic, Engine, EvalAltResult, INT};

use rscapy_pcap::{collection::CaptureCollection, jobs::CaptureJobs};

use crate::network_api::LivePermission;

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

fn error(message: impl Into<String>) -> Box<EvalAltResult> {
    let message: String = message.into();

    message.into()
}

#[derive(Clone, Default)]
pub struct CaptureController {
    config: crate::config::Config,
    jobs: Rc<RefCell<CaptureJobs>>,
    offline: Rc<RefCell<Option<CaptureCollection>>>,
    processing: Rc<std::cell::Cell<bool>>,
    // Legacy sniff_collect can drain a handle's job before it joins.
    owner: Rc<RefCell<Option<Rc<()>>>>,
}

impl CaptureController {
    pub fn with_config(config: crate::config::Config) -> Self {
        Self {
            config,
            ..Default::default()
        }
    }

    pub(crate) fn start(
        &self,
        permission: &LivePermission,
        interface: &str,
        filter: Option<&str>,
        count: INT,
        timeout_ms: INT,
    ) -> ScriptResult<Rc<()>> {
        if !permission.consume() {
            return Err(error("Live capture disabled. Use F12 in TUI."));
        }
        self.ensure_idle()?;
        let count = usize::try_from(count).map_err(|_| error("Invalid count"))?;
        let timeout_ms = u64::try_from(timeout_ms).map_err(|_| error("Invalid timeout"))?;
        let settings = self.live_settings(interface, filter);
        self.jobs
            .borrow_mut()
            .start_configured(
                settings.iface,
                settings.filter,
                count,
                timeout_ms,
                settings.snaplen,
                settings.monitor,
            )
            .map_err(error)?;
        Ok(self.claim())
    }

    fn live_settings(&self, interface: &str, filter: Option<&str>) -> crate::config::Settings {
        let mut settings = self.config.snapshot();
        if !interface.is_empty() {
            interface.clone_into(&mut settings.iface);
        }
        if let Some(filter) = filter {
            filter.clone_into(&mut settings.filter);
        }
        settings
    }

    pub(crate) fn start_replay(
        &self,
        input: CaptureCollection,
        interval_ms: u64,
    ) -> ScriptResult<Rc<()>> {
        self.ensure_idle()?;
        self.jobs
            .borrow_mut()
            .start_replay(input, interval_ms)
            .map_err(error)?;
        Ok(self.claim())
    }

    fn claim(&self) -> Rc<()> {
        let token = Rc::new(());
        self.owner.replace(Some(token.clone()));
        token
    }

    fn ensure_idle(&self) -> ScriptResult<()> {
        if self.status() != "Idle" {
            return Err(error("Collect or finish the existing capture first"));
        }
        Ok(())
    }

    fn replay(&self, ctx: rhai::NativeCallContext, options: rhai::Map) -> ScriptResult<()> {
        self.ensure_idle()?;
        // Callbacks can re-enter the controller. Never borrow a result across them.
        self.processing.set(true);
        let result = crate::async_sniffer::offline(ctx, options);
        self.processing.set(false);
        self.offline.replace(Some(result?));
        Ok(())
    }

    pub(crate) fn owns(&self, token: &Rc<()>) -> bool {
        self.owner
            .borrow()
            .as_ref()
            .is_some_and(|active| Rc::ptr_eq(active, token))
    }

    pub(crate) fn collect(&self) -> ScriptResult<Option<CaptureCollection>> {
        if self.processing.get() {
            return Err(error("Cannot collect during replay callbacks"));
        }
        if let Some(result) = self.offline.take() {
            return Ok(Some(result));
        }
        let result = self.jobs.borrow_mut().collect();
        if !matches!(result, Ok(None)) {
            self.owner.take();
        }
        result.map_err(error)
    }

    pub fn status(&self) -> String {
        if self.processing.get() {
            return "Running".into();
        }
        if self.offline.borrow().is_some() {
            return "Completed".into();
        }
        self.jobs.borrow_mut().status()
    }

    pub fn cancel(&self) -> bool {
        self.jobs.borrow().cancel()
    }
}

pub fn register(engine: &mut Engine, permission: LivePermission, controller: CaptureController) {
    crate::async_sniffer::register_context(engine, permission.clone(), controller.clone());
    let paced = controller.clone();
    engine.register_fn(
        "sniff_start",
        move |input: CaptureCollection, interval_ms: INT| -> ScriptResult<()> {
            let interval =
                u64::try_from(interval_ms).map_err(|_| error("Invalid replay interval_ms"))?;
            paced.start_replay(input, interval).map(|_| ())
        },
    );
    let replay = controller.clone();
    engine.register_fn(
        "sniff_start",
        move |ctx: rhai::NativeCallContext, options: rhai::Map| replay.replay(ctx, options),
    );
    let jobs = controller.clone();

    engine.register_fn(
        "sniff_start",
        move |interface: &str, filter: &str, count: INT, timeout_ms: INT| -> ScriptResult<()> {
            jobs.start(&permission, interface, Some(filter), count, timeout_ms)
                .map(|_| ())
        },
    );

    let jobs = controller.clone();

    engine.register_fn("sniff_status", move || -> String { jobs.status() });

    let jobs = controller.clone();

    engine.register_fn("sniff_cancel", move || -> bool { jobs.cancel() });

    let jobs = controller.clone();
    engine.register_fn(
        "sniff_collect",
        move |timeout_ms: INT| -> ScriptResult<Dynamic> {
            use std::time::{Duration, Instant};
            if !(0..=rscapy_pcap::live::MAX_TIMEOUT_MS as INT).contains(&timeout_ms) {
                return Err(error("Invalid collection timeout_ms"));
            }
            let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
            loop {
                if let Some(result) = jobs.collect()? {
                    return Ok(Dynamic::from(result));
                }
                if Instant::now() >= deadline {
                    return Ok(Dynamic::UNIT);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        },
    );
    engine.register_fn("sniff_collect", move || -> ScriptResult<Dynamic> {
        let result = controller.collect()?;

        Ok(result.map_or(Dynamic::UNIT, Dynamic::from))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_defaults_are_snapshotted_per_start_and_explicit_empty_bpf_is_preserved() {
        let config = crate::config::Config::default();
        let jobs = CaptureController::with_config(config.clone());
        config.set("iface", "mon0").unwrap();
        config.set("filter", "udp").unwrap();
        config.set("monitor", "true").unwrap();
        config.set("snaplen", "256").unwrap();
        let first = jobs.live_settings("", None);
        config.set("monitor", "false").unwrap();
        config.set("snaplen", "128").unwrap();
        let next = jobs.live_settings("eth0", Some(""));
        assert_eq!(
            (
                first.iface.as_str(),
                first.filter.as_str(),
                first.snaplen,
                first.monitor
            ),
            ("mon0", "udp", 256, true)
        );
        assert_eq!(
            (
                next.iface.as_str(),
                next.filter.as_str(),
                next.snaplen,
                next.monitor
            ),
            ("eth0", "", 128, false)
        );
        assert_eq!(config.snapshot().filter, "udp");
    }
}
