mod wiki;

use std::{env, fs, io, path::Path, process::Command};

fn protocol_name(name: &str) -> io::Result<String> {
    const RESERVED: &str = "as break const continue crate else enum extern false fn for if impl in let loop match mod move mut pub ref return self static struct super trait true type unsafe use where while async await dyn gen abstract become box do final macro override priv try typeof unsized virtual yield";
    if !(1..=64).contains(&name.len())
        || !name.as_bytes()[0].is_ascii_lowercase()
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        || RESERVED.split_whitespace().any(|keyword| keyword == name)
    {
        return Err(io::Error::other(
            "Expected a lowercase Rust identifier (1–64 bytes), not a keyword",
        ));
    }
    let mut ty = String::new();
    for part in name.split('_').filter(|part| !part.is_empty()) {
        ty.push_str(&part[..1].to_ascii_uppercase());
        ty.push_str(&part[1..]);
    }
    if !ty.ends_with("Protocol") {
        ty.push_str("Protocol");
    }
    Ok(ty)
}

fn scaffold(name: &str, output: &Path) -> io::Result<()> {
    let ty = protocol_name(name)?;
    fs::create_dir_all(output)?;
    let dir = output.join(name);
    fs::create_dir(&dir)?;
    let source = include_str!("../../scripts/templates/protocol.rs.in")
        .replace("TYPE_NAME", &ty)
        .replace("PROTOCOL_NAME", name);
    fs::write(dir.join(format!("{name}.rs")), source)?;
    fs::write(
        dir.join(format!("{name}_tests.rs")),
        include_str!("../../scripts/templates/protocol_tests.rs.in"),
    )?;
    fs::write(
        dir.join("README.md"),
        format!(
            "# {name}\n\nImplement protocol metadata, encoding and decoding.\nComplete the acceptance tests before registration.\n"
        ),
    )?;
    println!("Created draft: {} (registry unchanged)", dir.display());
    Ok(())
}

fn downstream() -> io::Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let target = root.join("target");
    fs::create_dir_all(&target)?;
    let dir = target.join(format!("consumer-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let result = (|| {
        fs::create_dir(dir.join("src"))?;
        fs::copy(
            root.join("crates/rscapy/examples/custom_protocol.rs"),
            dir.join("src/main.rs"),
        )?;
        fs::create_dir(dir.join("tests"))?;
        fs::copy(
            root.join("crates/rscapy/tests/extension_system.rs"),
            dir.join("tests/extension_system.rs"),
        )?;
        fs::copy(root.join("Cargo.lock"), dir.join("Cargo.lock"))?;
        fs::write(
            dir.join("Cargo.toml"),
            r#"[workspace]
[package]
name = "rscapy-consumer"
version = "0.0.0"
edition = "2024"
publish = false
[dependencies]
rscapy-sdk = { path = "../../crates/rscapy", default-features = false }
[features]
scripting = ["rscapy-sdk/scripting"]
"#,
        )?;
        for scripting in [false, true] {
            for action in ["run", "test"] {
                let mut cargo = Command::new(env!("CARGO"));
                cargo
                    .current_dir(&dir)
                    .args([action, "--offline", "--target-dir"])
                    .arg(&target);
                if scripting {
                    cargo.args(["--features", "scripting"]);
                }
                if !cargo.status()?.success() {
                    return Err(io::Error::other(format!(
                        "Independent SDK consumer failed: {action}, scripting={scripting}"
                    )));
                }
            }
        }
        Ok(())
    })();
    let cleanup = fs::remove_dir_all(dir);
    result.and(cleanup)
}

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [cmd] if cmd == "wiki" => wiki::build(),
        [cmd] if cmd == "check-downstream" => downstream(),
        [cmd, name] if cmd == "new-protocol" => scaffold(name, Path::new(".local/protocol-drafts")),
        [cmd, name, flag, path] if cmd == "new-protocol" && flag == "--output" => {
            scaffold(name, Path::new(path))
        }
        _ => Err(io::Error::other(
            "Usage: cargo xtask wiki | check-downstream | new-protocol NAME [--output DIR]",
        )),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn validates_names_before_creating_drafts() {
        for name in ["", "../a", "2bad", "gen", "self", "Bad", &"a".repeat(65)] {
            assert!(super::protocol_name(name).is_err());
        }
        assert_eq!(
            super::protocol_name("a_b2_protocol").unwrap(),
            "AB2Protocol"
        );
        assert_eq!(super::protocol_name("example").unwrap(), "ExampleProtocol");
    }
}
