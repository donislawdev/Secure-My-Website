#!/usr/bin/env python3
"""Checks that each ceiling in clippy.toml is a measurement, and measures them.

clippy.toml holds the length of the longest function in the workspace, the
highest complexity and the deepest nesting. The clippy step of CI fails when
code grows past one of them. It cannot see the other direction: when the
longest function gets shorter, its ceiling stays above everything, and the next
function can grow into that room without anyone deciding so.

`check` runs clippy with every ceiling one lower and fails when a lint then
finds nothing, because its ceiling is no longer the measurement. Findings stay
warnings: under `-D warnings` the first crate that fails keeps the crates built
on it from being checked, and one lint would answer for all of them.

`measure` prints the highest functions of each kind, for lowering a ceiling or
choosing what to split. excessive_nesting reports no number, so its depth is
found by trying thresholds.

Test code counts too, because CI lints every target. Both commands reuse
target/, so after a first build only the workspace itself is checked again.

Usage:
    python .github/scripts/shape_ceilings.py check
    python .github/scripts/shape_ceilings.py measure --top 12
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONFIGURATION = "clippy.toml"
SUFFIX = "-threshold"
NUMBERED = ["too_many_lines", "cognitive_complexity"]
NESTING = "excessive_nesting"
# At a threshold of 1 nearly every function is over it. Fewer than this many means
# clippy measured nothing.
FEWEST_FUNCTIONS = 50
DEEPEST_NESTING = 16


@dataclass(frozen=True, order=True)
class Finding:
    """What one lint said about one place."""
    lint: str
    file: str
    line: int
    message: str

    @property
    def measured(self) -> int | None:
        """The function's own number, out of a message such as `(143/1)`."""
        match = re.search(r"\((\d+)/\d+\)", self.message)
        return int(match.group(1)) if match else None


def ceilings(text: str) -> dict[str, int]:
    """The lints a clippy.toml sets a threshold for, and their values."""
    values = {key: value for key, value in tomllib.loads(text).items() if key.endswith(SUFFIX)}
    return {key.removesuffix(SUFFIX).replace("-", "_"): value for key, value in values.items()}


def configuration(thresholds: dict[str, int]) -> str:
    """The clippy.toml that sets these thresholds."""
    return "".join(f"{lint.replace('_', '-')}{SUFFIX} = {value}\n" for lint, value in thresholds.items())


def findings(output: str, lints: list[str]) -> list[Finding]:
    """What the given lints found, out of the JSON lines Cargo prints.

    A file is linted once for the library and once for its tests, so the same
    place counts once.
    """
    found = set()
    for line in output.splitlines():
        if not line.startswith("{"):
            continue
        record = json.loads(line)
        if record.get("reason") != "compiler-message":
            continue
        message = record["message"]
        lint = ((message.get("code") or {}).get("code") or "").removeprefix("clippy::")
        span = next((span for span in message["spans"] if span["is_primary"]), None)
        if lint in lints and span:
            found.add(Finding(lint, span["file_name"].replace("\\", "/"), span["line_start"], message["message"]))
    return sorted(found)


def run_clippy(thresholds: dict[str, int]) -> list[Finding]:
    """Checks the workspace with these thresholds. Ends the program when it does not compile."""
    with tempfile.TemporaryDirectory() as folder:
        Path(folder, CONFIGURATION).write_text(configuration(thresholds), encoding="utf-8")
        command = ["cargo", "clippy", "--locked", "--workspace", "--all-targets", "--message-format=json", "--"]
        for lint in thresholds:
            command += ["-W", f"clippy::{lint}"]
        environment = dict(os.environ, CLIPPY_CONF_DIR=folder)
        result = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True, check=False)
    if result.returncode != 0:
        sys.exit("shape: clippy did not finish, so nothing was measured\n"
                 + result.stderr.decode("utf-8", "replace")[-4000:])
    return findings(result.stdout.decode("utf-8", "replace"), list(thresholds))


def with_room(limits: dict[str, int], found: list[Finding]) -> list[str]:
    """The lints that found nothing one below their ceiling."""
    return [lint for lint in limits if not any(finding.lint == lint for finding in found)]


def check() -> int:
    limits = ceilings((ROOT / CONFIGURATION).read_text(encoding="utf-8"))
    if not limits:
        print("shape: clippy.toml sets no threshold, so there is nothing to check")
        return 1
    found = run_clippy({lint: value - 1 for lint, value in limits.items()})
    room = with_room(limits, found)
    for lint in room:
        print(f"shape: nothing in the workspace reaches the {lint} ceiling of {limits[lint]} any more. "
              "Lower it in clippy.toml to the highest value `measure` prints.")
    for finding in found:
        print(f"  {finding.lint} {limits[finding.lint]}: {finding.file}:{finding.line}")
    if room:
        return 1
    print("shape: every ceiling is reached, so each is a measurement")
    return 0


def function_name(finding: Finding) -> str:
    lines = (ROOT / finding.file).read_text(encoding="utf-8").splitlines()
    for text in lines[finding.line - 1:finding.line + 3]:
        match = re.search(r"\bfn\s+(\w+)", text)
        if match:
            return match.group(1)
    return ""


def measure(top: int) -> int:
    found = run_clippy({lint: 1 for lint in NUMBERED})
    for lint in NUMBERED:
        rows = sorted((f for f in found if f.lint == lint and f.measured), key=lambda f: -f.measured)
        if len(rows) < FEWEST_FUNCTIONS:
            sys.exit(f"shape: {lint} reported only {len(rows)} functions at a threshold of 1, "
                     "so the run measured nothing")
        print(f"\n{lint}")
        for row in rows[:top]:
            print(f"  {row.measured:>4}  {row.file}:{row.line}  {function_name(row)}")
    print(f"\n{NESTING}")
    today = ceilings((ROOT / CONFIGURATION).read_text(encoding="utf-8")).get(NESTING, DEEPEST_NESTING)
    depth, holders = deepest(today, lambda threshold: run_clippy({NESTING: threshold}))
    for holder in holders[:top]:
        print(f"  {depth:>4}  {holder.file}:{holder.line}")
    return 0


def deepest(guess: int, deeper_than) -> tuple[int, list[Finding]]:
    """The depth of the deepest block, and the blocks that reach it.

    Goes up or down from the guess one step at a time, so a tree that did not
    change takes two runs.
    """
    depth = guess
    while deeper_than(depth):
        depth += 1
        if depth > DEEPEST_NESTING:
            sys.exit(f"shape: something is nested deeper than {DEEPEST_NESTING}")
    while depth > 1:
        holders = deeper_than(depth - 1)
        if holders:
            return depth, holders
        depth -= 1
    sys.exit("shape: no block is nested at all, so the run measured nothing")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check", help="fail when a ceiling stands above everything it limits")
    measuring = commands.add_parser("measure", help="print the highest functions of each kind")
    measuring.add_argument("--top", type=int, default=12, help="how many to print of each kind")
    args = parser.parse_args(argv)
    return check() if args.command == "check" else measure(args.top)


if __name__ == "__main__":
    sys.exit(main())
