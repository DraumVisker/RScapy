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

fn add(current: &mut usize, amount: usize, limit: usize) -> Result<(), String> {
    let next = current
        .checked_add(amount)
        .ok_or("Resource counter overflow")?;

    if next > limit {
        return Err("Field resource budget exceeded".into());
    }

    *current = next;

    Ok(())
}

pub fn measure(fields: &Fields, budget: FieldBudget) -> Result<FieldUsage, String> {
    let mut usage = FieldUsage::default();

    for (name, value) in fields {
        add(&mut usage.bytes, name.len(), budget.max_bytes)?;

        visit(value, 1, &budget, &mut usage)?;
    }

    Ok(usage)
}

fn visit(
    value: &FieldValue,
    depth: usize,
    budget: &FieldBudget,
    usage: &mut FieldUsage,
) -> Result<(), String> {
    if depth > budget.max_depth {
        return Err("Field nesting limit exceeded".into());
    }

    usage.depth = usage.depth.max(depth);

    add(&mut usage.nodes, 1, budget.max_nodes)?;

    match value {
        FieldValue::Bytes(bytes) => {
            add(&mut usage.bytes, bytes.len(), budget.max_bytes)?;
        }

        FieldValue::Text(text) => {
            add(&mut usage.bytes, text.len(), budget.max_bytes)?;
        }

        FieldValue::Sequence(values) => {
            for value in values {
                visit(value, depth + 1, budget, usage)?;
            }
        }

        FieldValue::Structure(fields) => {
            for (name, value) in fields {
                add(&mut usage.bytes, name.len(), budget.max_bytes)?;

                visit(value, depth + 1, budget, usage)?;
            }
        }

        _ => {}
    }

    Ok(())
}
