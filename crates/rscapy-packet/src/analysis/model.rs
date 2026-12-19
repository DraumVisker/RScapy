use rscapy_fields::value::FieldValue;
use rscapy_registry::inspection::FieldSpan;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub severity: Severity,
    pub code: String,
    pub message: String,
    pub suggestion: Option<String>,
    pub offset: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct InspectedField {
    pub name: String,
    pub value: FieldValue,
    pub description: String,
    pub span: Option<FieldSpan>,
}

#[derive(Debug, Clone)]
pub struct InspectedLayer {
    pub protocol: String,
    pub name: String,
    pub description: String,
    pub offset: usize,
    pub length: usize,
    pub fields: Vec<InspectedField>,
}

#[derive(Debug, Clone, Default)]
pub struct AnalysisReport {
    pub captured_length: usize,
    pub layers: Vec<InspectedLayer>,
    pub payload_length: usize,
    pub findings: Vec<Finding>,
}

impl AnalysisReport {
    pub fn errors(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity == Severity::Error)
            .count()
    }

    pub fn warnings(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity == Severity::Warning)
            .count()
    }

    pub fn is_consistent(&self) -> bool {
        self.errors() == 0
    }

    pub fn field(&self, layer: usize, name: &str) -> Option<&InspectedField> {
        self.layers
            .get(layer)?
            .fields
            .iter()
            .find(|field| field.name == name)
    }
}
