#!/usr/bin/env python3
"""Fail if the domain crate takes third-party deps or host IO, or if
production crate source implements Rng."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CRATES = ROOT / "crates"
DOMAIN = ("chuchotez-domain",)
FORBIDDEN_SOURCE = re.compile(
    r"\bstd::(fs|net|os|process|thread|env)\b|\bSystemTime\b|\bInstant\b"
)
IMPL_RNG = re.compile(r"\bimpl\s+(?:[\w:]+::)?Rng\s+for\b")
LINE_COMMENT = re.compile(r"//.*?$", re.MULTILINE)
BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)


def cargo_toml_deps(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    deps: list[str] = []
    in_deps = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            in_deps = line in (
                "[dependencies]",
                "[dev-dependencies]",
                "[build-dependencies]",
            )
            continue
        if in_deps:
            name = line.split("=", 1)[0].strip()
            if name:
                deps.append(name)
    return deps


def main() -> int:
    failed = False
    for name in DOMAIN:
        crate = CRATES / name
        toml_path = crate / "Cargo.toml"
        if not toml_path.is_file():
            print(f"{toml_path} is missing", file=sys.stderr)
            failed = True
            continue
        deps = cargo_toml_deps(toml_path)
        if deps:
            print(f"{name} has dependencies: {', '.join(deps)}", file=sys.stderr)
            failed = True
        src = crate / "src"
        for rs in sorted(src.rglob("*.rs")):
            text = rs.read_text(encoding="utf-8")
            if FORBIDDEN_SOURCE.search(text):
                print(f"{rs.relative_to(ROOT)} uses host IO", file=sys.stderr)
                failed = True
    for rs in sorted(CRATES.rglob("*.rs")):
        if rng_impl_in_production(rs):
            print(f"{rs.relative_to(ROOT)} implements Rng", file=sys.stderr)
            failed = True
    if failed:
        return 1
    return 0


def rng_impl_in_production(path: Path) -> bool:
    if path.name == "fixtures.rs" or "tests" in path.parts:
        return False
    text = path.read_text(encoding="utf-8")
    text = BLOCK_COMMENT.sub("", text)
    text = LINE_COMMENT.sub("", text)
    production = text.split("#[cfg(test)]", 1)[0]
    return IMPL_RNG.search(production) is not None


if __name__ == "__main__":
    raise SystemExit(main())
