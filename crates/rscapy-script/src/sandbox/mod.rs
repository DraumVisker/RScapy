//! Execution limits shared by the standalone and interactive runtimes.

use std::{cell::Cell, rc::Rc};

const MAX_OPERATIONS: u64 = 100_000;

pub(crate) struct SubmissionBudget(Rc<Cell<u64>>);

impl SubmissionBudget {
    pub(crate) fn install(engine: &mut rhai::Engine) -> Self {
        engine.set_max_operations(MAX_OPERATIONS);
        // FnPtr::call creates fresh evaluation state for stored callbacks. The
        // engine progress hook still runs once per operation across all states.
        let remaining = Rc::new(Cell::new(MAX_OPERATIONS));
        let counter = remaining.clone();
        engine.on_progress(move |_| {
            let Some(left) = counter.get().checked_sub(1) else {
                return Some("Submission operation limit exceeded".into());
            };
            counter.set(left);
            None
        });
        Self(remaining)
    }

    pub(crate) fn reset(&self) {
        self.0.set(MAX_OPERATIONS);
    }
}
