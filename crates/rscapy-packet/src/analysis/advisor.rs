use super::model::{AnalysisReport, Finding, Severity};

pub fn analyze(report: &mut AnalysisReport) {
    let mut findings = Vec::new();
    let mut previous_end = 0usize;

    for layer in &report.layers {
        let end = layer.offset.checked_add(layer.length);

        if layer.length == 0 {
            findings.push(Finding {
                severity: Severity::Error,
                code: "EMPTY_LAYER".into(),
                message: format!("{} has an empty layer", layer.name,),
                suggestion: Some("Review the decoder consumed length".into()),
                offset: Some(layer.offset),
            });
        }

        if end.is_none_or(|end| end > report.captured_length) {
            findings.push(Finding {
                severity: Severity::Error,
                code: "LAYER_OUT_OF_BOUNDS".into(),
                message: format!("{} exceeds captured data", layer.name,),
                suggestion: Some("Check capture truncation and decoder offsets".into()),
                offset: Some(layer.offset),
            });
        }

        if layer.offset < previous_end {
            findings.push(Finding {
                severity: Severity::Warning,
                code: "LAYER_OVERLAP".into(),
                message: format!("{} overlaps a preceding layer", layer.name,),
                suggestion: Some("Check encapsulation and layer boundaries".into()),
                offset: Some(layer.offset),
            });
        }

        if layer.offset > previous_end {
            findings.push(Finding {
                severity: Severity::Warning,
                code: "UNEXPLAINED_GAP".into(),
                message: format!("Unexplained bytes before {}", layer.name,),
                suggestion: Some("Check padding or unsupported headers".into()),
                offset: Some(previous_end),
            });
        }

        if let Some(end) = end {
            previous_end = previous_end.max(end);
        }
    }

    if report.payload_length > 0 {
        findings.push(Finding {
            severity: Severity::Info,
            code: "RAW_PAYLOAD".into(),
            message: format!("{} bytes remain as raw payload", report.payload_length,),
            suggestion: Some("Inspect the payload or select an appropriate decoder".into()),
            offset: Some(previous_end),
        });
    }

    let accounted = previous_end.checked_add(report.payload_length);

    if accounted != Some(report.captured_length) {
        findings.push(Finding {
            severity: Severity::Warning,
            code: "LENGTH_ACCOUNTING".into(),
            message: "Layer and payload lengths differ from capture length".into(),
            suggestion: Some("Review padding, truncation and decoder boundaries".into()),
            offset: None,
        });
    }

    if report.layers.is_empty() && report.captured_length > 0 {
        findings.push(Finding {
            severity: Severity::Info,
            code: "UNDECODED_PACKET".into(),
            message: "No protocol layers have been decoded".into(),
            suggestion: Some("Select the correct starting protocol or inspect raw bytes".into()),
            offset: Some(0),
        });
    }

    report.findings.extend(findings);
}
