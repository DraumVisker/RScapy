//! Generate the Markdown command inventory from the runtime registry.
use rscapy_core::api_registry::ApiStatus;

fn main() -> Result<(), String> {
    let registry = rscapy_script::api_inventory::registry()?;
    let counts = registry.counts();
    println!("# RScapy {} command inventory\n", env!("CARGO_PKG_VERSION"));
    println!(
        "{} registered entries: {} implemented, {} partial, {} planned.\n",
        counts.total(),
        counts.implemented,
        counts.partial,
        counts.planned
    );
    println!(
        "Generated with `cargo run --locked -q -p rscapy-script --example command_inventory`. These are local registry declarations, not a count of upstream Scapy features. Runtime availability depends on the interface, platform and permissions. Planned entries are not callable. See [feature inventory](FEATURES.md).\n"
    );
    for status in [
        ApiStatus::Implemented,
        ApiStatus::Partial,
        ApiStatus::Planned,
    ] {
        println!("## {}\n", status.as_str());
        println!("| Entry | Category | Effect | Interface |\n|---|---|---|---|");
        for entry in registry.list().into_iter().filter(|e| e.status == status) {
            let signature = if status == ApiStatus::Planned {
                "—".to_string()
            } else {
                format!("`{}`", entry.signature.replace('|', "\\|"))
            };
            println!(
                "| `{}` | {} | {} | {} |",
                entry.name,
                entry.category.as_str(),
                entry.effect.as_str(),
                signature
            );
        }
        if status != ApiStatus::Planned {
            println!();
        }
    }
    Ok(())
}
