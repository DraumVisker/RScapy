//! Build a flat GitHub Wiki from repository Markdown without network or Git access.
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

const REPO: &str = "https://github.com/DraumVisker/RScapy";
const WIKI: &str = "https://github.com/DraumVisker/RScapy/wiki";

fn slug(path: &Path) -> String {
    path.file_stem()
        .unwrap()
        .to_str()
        .unwrap()
        .replace('_', "-")
}

fn collect(dir: &Path, sources: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect(&path, sources)?;
        } else if kind.is_file() && path.extension().is_some_and(|x| x == "md" || x == "txt") {
            sources.push(path);
        }
    }
    Ok(())
}

// Repository docs use inline Markdown links. Keep external URLs, fragments and code samples intact.
fn rewrite(
    root: &Path,
    source: &Path,
    text: &str,
    pages: &BTreeMap<PathBuf, String>,
) -> io::Result<String> {
    let mut out = String::new();
    let mut fenced = false;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
        }
        let mut rest = line;
        if !fenced && !line.starts_with("    ") {
            while let Some((before, tail)) = rest.split_once("](") {
                let Some((url, after)) = tail.split_once(')') else {
                    break;
                };
                out.push_str(before);
                out.push_str("](");
                if url.contains(':') || url.starts_with('#') {
                    out.push_str(url);
                } else {
                    let (file, fragment) = url.split_at(url.find('#').unwrap_or(url.len()));
                    let path = source
                        .parent()
                        .unwrap()
                        .join(file)
                        .canonicalize()
                        .map_err(|e| {
                            io::Error::other(format!("{}: {url}: {e}", source.display()))
                        })?;
                    let relative = path
                        .strip_prefix(root)
                        .map_err(io::Error::other)?
                        .to_string_lossy();
                    let link = if let Some(page) = pages.get(&path) {
                        format!("{WIKI}/{page}")
                    } else if relative.starts_with("assets/") {
                        format!(
                            "https://raw.githubusercontent.com/DraumVisker/RScapy/main/{relative}"
                        )
                    } else {
                        format!("{REPO}/blob/main/{relative}")
                    };
                    out.push_str(&link);
                    out.push_str(fragment);
                }
                out.push(')');
                rest = after;
            }
        }
        out.push_str(rest);
        out.push('\n');
    }
    Ok(out)
}

fn generate(root: &Path) -> io::Result<BTreeMap<String, String>> {
    let mut sources = vec![root.join("crates/rscapy-tui/LIVE_DASHBOARD.md")];
    for entry in fs::read_dir(root.join("crates"))? {
        let entry = entry?;
        let readme = entry.path().join("README.md");
        if entry.file_type()?.is_dir()
            && readme.try_exists()?
            && readme.symlink_metadata()?.is_file()
        {
            sources.push(readme);
        }
    }
    collect(&root.join("docs"), &mut sources)?;
    let mut pages = BTreeMap::new();
    let mut names = std::collections::BTreeSet::from([
        // Maintained only in the Wiki repository, never in the generated tree.
        "support-rscapy".to_owned(),
        "contents".to_owned(),
        "sidebar".to_owned(),
        "footer".to_owned(),
    ]);
    for source in sources {
        let name = if source.starts_with(root.join("crates")) && slug(&source) == "README" {
            format!(
                "Package-{}",
                source
                    .parent()
                    .unwrap()
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
            )
        } else {
            slug(&source)
        };
        if !names.insert(name.to_ascii_lowercase()) {
            return Err(io::Error::other(format!("Duplicate Wiki page: {name}")));
        }
        pages.insert(source, name);
    }
    let mut output = BTreeMap::new();
    let mut groups = BTreeMap::<&str, Vec<String>>::new();
    for (path, name) in &pages {
        let raw = fs::read_to_string(path)?;
        let group = if path.starts_with(root.join("docs/architecture")) {
            "Architecture and design notes"
        } else if path.starts_with(root.join("docs/development")) {
            "Development and release reference"
        } else if matches!(
            name.as_str(),
            "README" | "CHANGELOG" | "CONTRIBUTING" | "SECURITY"
        ) {
            "Project and policies"
        } else {
            "Guides and tutorials"
        };
        let title = raw
            .lines()
            .find_map(|s| s.strip_prefix("# "))
            .unwrap_or(name);
        groups
            .entry(group)
            .or_default()
            .push(format!("- [{title}]({WIKI}/{name})\n"));
        let body = if path.extension().is_some_and(|e| e == "txt") {
            format!("# Historical validation report\n\n```text\n{raw}\n```\n")
        } else {
            rewrite(root, path, &raw, &pages)?
        };
        output.insert(name.clone(), body);
    }
    let mut contents = String::from(
        "# Documentation index\n\nStart with [[Packet course|Packet-Course]] or look up a task in [[Cookbook]]. Earlier design notes may describe historical interfaces.\n",
    );
    for group in [
        "Guides and tutorials",
        "Development and release reference",
        "Architecture and design notes",
        "Project and policies",
    ] {
        contents.push_str(&format!("\n## {group}\n\n"));
        let rows = groups.get_mut(group).unwrap();
        rows.sort();
        contents.extend(rows.iter().map(String::as_str));
    }
    output.insert("Contents".into(), contents);
    output.insert("_Sidebar".into(),format!("**[[Home]] · [[Contents]]**\n\n### Learn\n- [[Packet course|Packet-Course]]\n- [Installation]({WIKI}/RSCAPY-HANDBOOK#install-and-run)\n- [[Cookbook]]\n- [[User guide|USER-GUIDE]]\n- [[Keyboard map|KEYBOARD-SHORTCUTS]]\n\n### Analyze\n- [[Capture dashboard|LIVE-DASHBOARD]]\n- [[AsyncSniffer|ASYNC-SNIFFER]]\n- [[Visualization|VISUALIZATION]]\n\n### Reference\n- [RScapy vs Scapy]({WIKI}/BENCHMARKS#scapy-comparison)\n- [[Benchmarks|BENCHMARKS]]\n- [[Live qualification|STABLE-RELEASE-GATES]]\n- [[API|COMMANDS]]\n- [[Protocols|PROTOCOL-DEVELOPMENT]]\n- [[Rust SDK|SDK-RELEASE-GUIDE]]\n- [[Scapy differences|SCAPY-COMPATIBILITY]]\n- [[Feedback policy|CONTRIBUTING]]\n\n### Independent development\n- [☕ Buy Me a Coffee]({WIKI}/Support-RScapy)\n"));
    output.insert(
        "_Footer".into(),
        format!(
            "[[Home]] · [[Contents]] · [[Cookbook]] · [Source]({REPO}) · [[Security|SECURITY]]\n"
        ),
    );
    Ok(output)
}

pub fn build() -> io::Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let pages = generate(root)?;
    let dir = root.join("target/wiki");
    fs::create_dir_all(&dir)?;
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file()
            || !pages
                .keys()
                .any(|name| entry.file_name() == format!("{name}.md").as_str())
        {
            return Err(io::Error::other(format!(
                "Review stale Wiki output before rebuilding: {}",
                entry.path().display()
            )));
        }
    }
    for (name, body) in &pages {
        fs::write(dir.join(format!("{name}.md")), body)?;
    }
    println!(
        "Prepared {} Wiki pages plus sidebar and footer in {}",
        pages.len() - 2,
        dir.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_development_and_wiki_only_support() {
        let pages = generate(Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()).unwrap();
        let support = format!("[☕ Buy Me a Coffee]({WIKI}/Support-RScapy)");
        assert!(!pages.contains_key("Support-RScapy"));
        assert!(!pages["README"].contains("Buy Me a Coffee"));
        assert!(!pages["README"].contains("contributions-welcome"));
        for name in ["_Sidebar", "Package-rscapy-cli", "Package-rscapy"] {
            assert_eq!(pages[name].matches(&support).count(), 1, "{name}");
        }
        for name in [
            "README",
            "Home",
            "CONTRIBUTING",
            "Package-rscapy-cli",
            "Package-rscapy",
        ] {
            assert!(
                pages[name]
                    .contains("RScapy is independently developed and maintained by DraumVisker."),
                "{name}"
            );
        }
    }

    #[test]
    fn navigation_resolves() {
        let pages = generate(Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()).unwrap();
        for (name, body) in &pages {
            for link in body.split("[[").skip(1).filter_map(|s| s.split_once("]]")) {
                let dest = link.0.rsplit('|').next().unwrap();
                assert!(pages.contains_key(dest), "{name}: {dest}");
            }
            if !matches!(name.as_str(), "Contents" | "_Sidebar" | "_Footer") {
                assert!(pages["Contents"].contains(&format!("/{name})")));
            }
        }
        assert!(pages["Home"].contains("/RSCAPY-HANDBOOK#install-and-run"));
        assert!(pages["README"].contains("raw.githubusercontent.com/"));
        assert!(pages["_Sidebar"].contains("/BENCHMARKS#scapy-comparison"));
        assert!(pages["BENCHMARKS"].contains("# Scapy comparison"));
        for package in ["rscapy", "rscapy-cli", "rscapy-shell", "rscapy-tui"] {
            assert!(pages.contains_key(&format!("Package-{package}")));
        }
        assert!(pages["Home"].contains(&format!("{WIKI}/Packet-Course")));
        for name in [
            "README",
            "CHANGELOG",
            "SECURITY",
            "CONTRIBUTING",
            "Packet-Course",
        ] {
            assert!(pages.contains_key(name), "missing page: {name}");
        }
    }
}
