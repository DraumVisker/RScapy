"""List Scapy's installed Python declarations for compatibility review, without importing Scapy."""

import argparse
import ast
import csv
import sys
from importlib.metadata import distribution


DEFINITIONS = (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)


def declarations(nodes, prefix=""):
    for node in nodes:
        if not isinstance(node, DEFINITIONS):
            continue
        name = prefix + node.name
        if isinstance(node, ast.ClassDef):
            if not node.name.startswith("_"):
                yield "class", name
            # Public methods can be inherited from private bases such as _PacketList.
            yield from declarations(node.body, name + ".")
        elif not node.name.startswith("_"):
            yield ("method" if prefix else "function"), name


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--module", help="Limit output to a module or package, e.g. scapy.plist")
    args = parser.parse_args()
    package = distribution("scapy")
    if not package.files:
        parser.error("The installed Scapy distribution lacks a file manifest")
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["version", "module", "kind", "name"])
    for path in sorted(package.files):
        if path.parts[0] != "scapy" or path.suffix != ".py":
            continue
        module = ".".join(path.with_suffix("").parts).removesuffix(".__init__")
        if args.module and module != args.module and not module.startswith(args.module + "."):
            continue
        tree = ast.parse(path.locate().read_bytes(), filename=str(path))
        writer.writerow([package.version, module, "module", ""])
        for kind, name in declarations(tree.body):
            writer.writerow([package.version, module, kind, name])


if __name__ == "__main__":
    main()
