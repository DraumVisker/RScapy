
from pathlib import Path
import argparse
import re

parser = argparse.ArgumentParser(
    description="Generate an offline RScapy protocol draft"
)

parser.add_argument("name")

parser.add_argument(
    "--output",
    type=Path,
    default=Path(".local/protocol-drafts"),
)

args = parser.parse_args()

if not re.fullmatch(
    "[a-z][a-z0-9_]{0,63}",
    args.name,
):

    parser.error(
        "Use a lowercase Rust-compatible identifier"
    )

reserved = {
    "as","break","const","continue","crate",
    "else","enum","extern","false","fn","for",
    "if","impl","in","let","loop","match","mod",
    "move","mut","pub","ref","return","self",
    "static","struct","super","trait","true",
    "type","unsafe","use","where","while",
    "async","await","dyn","gen","abstract",
    "become","box","do","final","macro",
    "override","priv","try","typeof",
    "unsized","virtual","yield",
}

if args.name in reserved:

    parser.error(
        "Reserved Rust identifier"
    )

directory = args.output/args.name

directory.mkdir(
    parents=True,
    exist_ok=False,
)

templates = (
    Path(__file__).resolve().parent
    /"templates"
)

name = args.name

type_name = "".join(
    part.capitalize()
    for part in name.split("_")
)

if not type_name.endswith("Protocol"):

    type_name += "Protocol"

source = (
    templates/"protocol.rs.in"
).read_text()

source = source.replace(
    "TYPE_NAME",
    type_name,
).replace(
    "PROTOCOL_NAME",
    name,
)

(directory/(name+".rs")).write_text(
    source
)

tests = (
    templates/"protocol_tests.rs.in"
).read_text()

(directory/(name+"_tests.rs")).write_text(
    tests
)

(directory/"README.md").write_text(
    "# "+name+chr(10)*2
    +"Implement protocol metadata, encoding and decoding."
    +chr(10)
    +"Complete the acceptance tests before registration."
    +chr(10)
)

print("Created:",directory)
print("Draft only; production registry unchanged.")
