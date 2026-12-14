#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roberto Chiofalo
# SPDX-License-Identifier: AGPL-3.0-only
"""check-fuzz-lock.py — fuzz with the dependency versions the workspace ships.

`fuzz/` is its own workspace with its own `Cargo.lock`. A dependency
both locks share must be locked at a version the workspace lock also
holds: otherwise fuzzing exercises a different release from the one
rustgate ships, for example one an advisory bump in `Cargo.lock` has
already replaced. `cargo metadata --locked` alone does not catch that,
because an older version still satisfies the requirement.

Packages only the fuzz workspace uses (`libfuzzer-sys`, the fuzz crate
itself) are not compared.

Regenerate a stale lock from the workspace lock:

    cp Cargo.lock fuzz/Cargo.lock
    cargo metadata --manifest-path fuzz/Cargo.toml --format-version 1 > /dev/null

CI's fuzz jobs rebuild `fuzz/Cargo.lock` this way before they run, so
CI runs this with `--warn`: drift is reported as warnings and the exit
status is 0. Without `--warn`, drift exits 1.

Exit status: 0 when the locks agree (or with `--warn`), 1 when they do not.
"""

import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def versions(path: Path) -> dict[str, set[str]]:
    """Map each package name in a Cargo.lock to the versions it holds."""
    with path.open("rb") as f:
        lock = tomllib.load(f)
    out: dict[str, set[str]] = {}
    for package in lock.get("package", []):
        out.setdefault(package["name"], set()).add(package["version"])
    return out


def main() -> int:
    warn_only = "--warn" in sys.argv[1:]
    level = "warning" if warn_only else "error"
    workspace = versions(ROOT / "Cargo.lock")
    fuzz = versions(ROOT / "fuzz" / "Cargo.lock")
    problems = [
        f"{name}: fuzz/Cargo.lock has {', '.join(sorted(held - workspace[name]))}; "
        f"Cargo.lock has {', '.join(sorted(workspace[name]))}"
        for name, held in sorted(fuzz.items())
        if name in workspace and not held <= workspace[name]
    ]
    for problem in problems:
        print(f"::{level} file=fuzz/Cargo.lock::{problem}")
    if problems:
        print(
            "fuzz/Cargo.lock is stale; regenerate it with "
            "`cp Cargo.lock fuzz/Cargo.lock && cargo metadata "
            "--manifest-path fuzz/Cargo.toml --format-version 1 > /dev/null`",
            file=sys.stderr,
        )
        return 0 if warn_only else 1
    print(f"fuzz/Cargo.lock agrees with Cargo.lock ({len(fuzz)} packages)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
