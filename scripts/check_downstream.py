"""Compile the public extension example outside the workspace without network access."""

import json
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SDK = ROOT / "crates" / "rscapy"


def main():
    with tempfile.TemporaryDirectory(prefix="rscapy-consumer-") as temp:
        project = Path(temp)
        (project / "src").mkdir()
        shutil.copyfile(SDK / "examples/custom_protocol.rs", project / "src/main.rs")
        # Seed the consumer with the workspace versions, without editing the real lockfile.
        shutil.copyfile(ROOT / "Cargo.lock", project / "Cargo.lock")
        (project / "Cargo.toml").write_text(
            f'''[workspace]

[package]
name = "rscapy-consumer"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
rscapy = {{ path = {json.dumps(str(SDK), ensure_ascii=False)}, default-features = false }}

[features]
scripting = ["rscapy/scripting"]
''', encoding="utf-8")
        for features in ([], ["--features", "scripting"]):
            subprocess.run(
                ["cargo", "run", "--offline", "--target-dir", str(ROOT / "target"), *features],
                cwd=project, check=True, timeout=180,
            )


if __name__ == "__main__":
    main()
