use crate::value::{FieldValue, Fields};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FieldUsage {
    pub nodes: usize,
    pub bytes: usize,
    pub depth: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct FieldBudget {
    pub max_nodes: usize,
    pub max_bytes: usize,
    pub max_depth: usize,
}

impl Default for FieldBudget {
    fn default() -> Self {
        Self {
            max_nodes: 4096,
            max_bytes: 16 * 1024 * 1024,
            max_depth: 64,
        }
    }
}

/// The first attempted count beyond the supplied field budget, or counter overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeasurementError {
    Nodes { limit: usize, actual: usize },
    Bytes { limit: usize, actual: usize },
    Depth { limit: usize, actual: usize },
    ArithmeticOverflow,
}

fn sum(current: usize, amount: usize) -> Result<usize, MeasurementError> {
    current
        .checked_add(amount)
        .ok_or(MeasurementError::ArithmeticOverflow)
}

impl FieldUsage {
    fn add_bytes(&mut self, amount: usize, limit: usize) -> Result<(), MeasurementError> {
        let actual = sum(self.bytes, amount)?;
        if actual > limit {
            return Err(MeasurementError::Bytes { limit, actual });
        }
        self.bytes = actual;
        Ok(())
    }
}

pub fn measure(fields: &Fields, budget: FieldBudget) -> Result<FieldUsage, String> {
    measure_checked(fields, budget).map_err(|error| match error {
        MeasurementError::ArithmeticOverflow => "Resource counter overflow".into(),
        MeasurementError::Depth { .. } => "Field nesting limit exceeded".into(),
        MeasurementError::Nodes { .. } | MeasurementError::Bytes { .. } => {
            "Field resource budget exceeded".into()
        }
    })
}

/// Counts nested values and name, text, and byte lengths in one traversal.
/// Root values have depth one. Counts are relative to this call.
pub fn measure_checked(
    fields: &Fields,
    budget: FieldBudget,
) -> Result<FieldUsage, MeasurementError> {
    let mut usage = FieldUsage::default();

    for (name, value) in fields {
        usage.add_bytes(name.len(), budget.max_bytes)?;

        visit(value, 1, &budget, &mut usage)?;
    }

    Ok(usage)
}

fn visit(
    value: &FieldValue,
    depth: usize,
    budget: &FieldBudget,
    usage: &mut FieldUsage,
) -> Result<(), MeasurementError> {
    if depth > budget.max_depth {
        return Err(MeasurementError::Depth {
            limit: budget.max_depth,
            actual: depth,
        });
    }

    usage.depth = usage.depth.max(depth);

    usage.nodes = sum(usage.nodes, 1)?;
    if usage.nodes > budget.max_nodes {
        return Err(MeasurementError::Nodes {
            limit: budget.max_nodes,
            actual: usage.nodes,
        });
    }

    match value {
        FieldValue::Bytes(bytes) => {
            usage.add_bytes(bytes.len(), budget.max_bytes)?;
        }

        FieldValue::Text(text) => {
            usage.add_bytes(text.len(), budget.max_bytes)?;
        }

        FieldValue::Sequence(values) if !values.is_empty() => {
            let child_depth = sum(depth, 1)?;
            for value in values {
                visit(value, child_depth, budget, usage)?;
            }
        }

        FieldValue::Structure(fields) if !fields.is_empty() => {
            let child_depth = sum(depth, 1)?;
            for (name, value) in fields {
                usage.add_bytes(name.len(), budget.max_bytes)?;

                visit(value, child_depth, budget, usage)?;
            }
        }

        _ => {}
    }

    Ok(())
}
