//! Immutable application configuration. Build a catalog before sharing it.
use std::{
    cell::RefCell,
    sync::{Arc, OnceLock},
};

use super::catalog::Catalog;

/// Shared catalog and limits for one application. Clones share a snapshot.
#[derive(Clone)]
pub struct Framework(Arc<Catalog>);

thread_local! {
    // Compatibility bridge for synchronous entry points without a catalog parameter.
    static ACTIVE: RefCell<Option<Framework>> = const { RefCell::new(None) };
}

struct Restore(Option<Framework>);

impl Drop for Restore {
    fn drop(&mut self) {
        ACTIVE.replace(self.0.take());
    }
}

impl Framework {
    pub fn new(catalog: Catalog) -> Result<Self, String> {
        catalog.validate_configuration()?;
        Ok(Self(Arc::new(catalog)))
    }

    /// The unmodified built-in configuration, even within a custom scope.
    pub fn standard() -> Result<Self, String> {
        static STANDARD: OnceLock<Result<Framework, String>> = OnceLock::new();
        STANDARD
            .get_or_init(|| Self::new(Catalog::standard()?))
            .clone()
    }

    pub fn current() -> Result<Self, String> {
        Self::active().map_or_else(Self::standard, Ok)
    }

    pub(crate) fn active() -> Option<Self> {
        ACTIVE.with_borrow(Clone::clone)
    }

    pub fn catalog(&self) -> &Catalog {
        &self.0
    }

    /// Run synchronous legacy APIs with this configuration. Scopes nest and unwind
    /// safely. Pass a clone explicitly to a worker; scopes do not follow futures.
    pub fn run<T>(&self, operation: impl FnOnce() -> T) -> T {
        let _restore = Restore(ACTIVE.replace(Some(self.clone())));
        operation()
    }
}

impl Catalog {
    /// Immutable snapshot used by the current synchronous application scope.
    pub fn current() -> Result<Arc<Self>, String> {
        Ok(Framework::current()?.0)
    }
}
