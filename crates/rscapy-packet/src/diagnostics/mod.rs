use crate::wire::ValidationPolicy;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Information,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: Severity,
    pub field: Option<String>,
    pub offset: Option<usize>,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
pub struct ValidationReport {
    diagnostics: Vec<Diagnostic>,
}

impl ValidationReport {
    pub fn push(&mut self, diagnostic: Diagnostic) {
        self.diagnostics.push(diagnostic);
    }

    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    pub fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|entry| entry.severity == Severity::Error)
    }

    pub fn allows_encoding(&self, policy: ValidationPolicy) -> bool {
        match policy {
            ValidationPolicy::Strict => !self.has_errors(),
            ValidationPolicy::Permissive | ValidationPolicy::Disabled => true,
        }
    }
}
