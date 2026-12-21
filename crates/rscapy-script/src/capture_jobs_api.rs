use std::{cell::RefCell, rc::Rc};

use rhai::{Dynamic, Engine, EvalAltResult, INT};

use rscapy_pcap::jobs::CaptureJobs;

use crate::network_api::LivePermission;

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

fn error(message: impl Into<String>) -> Box<EvalAltResult> {
    let message: String = message.into();

    message.into()
}

#[derive(Clone, Default)]
pub struct CaptureController {
    jobs: Rc<RefCell<CaptureJobs>>,
    // Legacy sniff_collect can drain a handle's job before it joins.
    owner: Rc<RefCell<Option<Rc<()>>>>,
}

impl CaptureController {
    pub(crate) fn start(
        &self,
        permission: &LivePermission,
        interface: &str,
        filter: &str,
        count: INT,
        timeout_ms: INT,
    ) -> ScriptResult<Rc<()>> {
        if !permission.consume() {
            return Err(error("Live capture disabled. Use F12 in TUI."));
        }
        let count = usize::try_from(count).map_err(|_| error("Invalid count"))?;
        let timeout_ms = u64::try_from(timeout_ms).map_err(|_| error("Invalid timeout"))?;
        self.jobs
            .borrow_mut()
            .start(interface.into(), filter.into(), count, timeout_ms)
            .map_err(error)?;
        let token = Rc::new(());
        self.owner.replace(Some(token.clone()));
        Ok(token)
    }

    pub(crate) fn owns(&self, token: &Rc<()>) -> bool {
        self.owner
            .borrow()
            .as_ref()
            .is_some_and(|active| Rc::ptr_eq(active, token))
    }

    pub(crate) fn collect(
        &self,
    ) -> ScriptResult<Option<rscapy_pcap::collection::CaptureCollection>> {
        let result = self.jobs.borrow_mut().collect();
        if !matches!(result, Ok(None)) {
            self.owner.take();
        }
        result.map_err(error)
    }

    pub fn status(&self) -> String {
        self.jobs.borrow_mut().status()
    }

    pub fn cancel(&self) -> bool {
        self.jobs.borrow().cancel()
    }
}

pub fn register(engine: &mut Engine, permission: LivePermission, controller: CaptureController) {
    crate::async_sniffer::register_start(engine, permission.clone(), controller.clone());
    let jobs = controller.clone();

    engine.register_fn(
        "sniff_start",
        move |interface: &str, filter: &str, count: INT, timeout_ms: INT| -> ScriptResult<()> {
            jobs.start(&permission, interface, filter, count, timeout_ms)
                .map(|_| ())
        },
    );

    let jobs = controller.clone();

    engine.register_fn("sniff_status", move || -> String { jobs.status() });

    let jobs = controller.clone();

    engine.register_fn("sniff_cancel", move || -> bool { jobs.cancel() });

    engine.register_fn("sniff_collect", move || -> ScriptResult<Dynamic> {
        let result = controller.collect()?;

        Ok(result.map_or(Dynamic::UNIT, Dynamic::from))
    });
}
