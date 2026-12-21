#!/usr/bin/env python3
"""Decides a change from the report Semgrep wrote.

    semgrep scan --config p/default --json --output semgrep.json .
    python .github/scripts/semgrep_gate.py semgrep.json

The verdict is made here because the exit code and the flags of Semgrep do not
say what they seem to. `--severity` knows INFO, WARNING and ERROR, while a rule
may declare HIGH or CRITICAL, and `--severity ERROR --error` then ignores the
rules it was meant to block on. A scan pointed at rules that do not exist exits
with zero and writes a report with nothing in it.

What blocks: a finding whose severity is not in PASSING, so ERROR, HIGH,
CRITICAL and any word a later Semgrep invents, and a rule that could not run.

What passes and is printed: everything of a severity in PASSING. Those are
mostly rules meeting a shape they cannot resolve, and a gate that stops on them
is a gate nobody reads.

What is no verdict at all: a report that is missing, is not JSON, is not a
report, or read no file. "The scan was green" must never mean "the scan did not
happen".

With `--canary` the report was made from a file that is bad on purpose, and the
gate has to block it. `plant` writes that file. It is made during the run and is
not kept in the repository, where every scanner would report it for good.

Exit codes: 0 passes, 1 blocks, 2 the report cannot be used.

Usage:
    python .github/scripts/semgrep_gate.py semgrep.json
    python .github/scripts/semgrep_gate.py --plant FOLDER
    python .github/scripts/semgrep_gate.py --canary canary.json
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

PASSING = ("INFO", "WARNING", "LOW", "MEDIUM", "EXPERIMENT", "INVENTORY")
PASSES, BLOCKS, UNUSABLE = 0, 1, 2
# A command from outside, handed to a shell: p/default reports it as an ERROR.
PLANTED = "import subprocess\n\n\ndef run(command):\n    subprocess.call(command, shell=True)\n"


class Unusable(Exception):
    """The report cannot be trusted to say that a scan happened."""


def load(path: Path) -> dict:
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise Unusable(f"cannot read {path}: {error}") from error
    if not isinstance(report, dict) or not isinstance(report.get("results"), list):
        raise Unusable(f"{path} is not a Semgrep report")
    if not all(isinstance(result, dict) for result in report["results"]):
        raise Unusable(f"{path} holds a finding of another shape")
    if not scanned(report):
        raise Unusable(f"{path} lists no file that was read, so nothing was checked")
    return report


def scanned(report: dict) -> list:
    paths = report.get("paths")
    files = paths.get("scanned") if isinstance(paths, dict) else None
    return files if isinstance(files, list) else []


def part(result: dict, name: str) -> dict:
    value = result.get(name)
    return value if isinstance(value, dict) else {}


def severity(result: dict) -> str:
    return str(part(result, "extra").get("severity") or "NONE").upper()


def failed_rules(report: dict) -> list[dict]:
    """The rules that could not run. Lower levels are notes, such as a template
    whose language no rule can read."""
    return [error for error in report.get("errors") or []
            if isinstance(error, dict) and str(error.get("level", "")).lower() == "error"]


def one_line(text: object, most: int) -> str:
    return " ".join(str(text).split())[:most]


def described(result: dict) -> str:
    return (f"{result.get('path', '?')}:{part(result, 'start').get('line', '?')}  "
            f"[{severity(result)}] {result.get('check_id', '?')}\n"
            f"      {one_line(part(result, 'extra').get('message', ''), 300)}")


def judged(report: dict) -> tuple[list[str], bool]:
    """What to print, and whether the change is blocked."""
    blocking = [result for result in report["results"] if severity(result) not in PASSING]
    passing = [result for result in report["results"] if severity(result) in PASSING]
    failed = failed_rules(report)
    lines = []
    if failed:
        lines.append("rules that could not run, which is not the same as finding nothing:")
        lines += [f"  {one_line(error.get('type', '?'), 80)}: {one_line(error.get('message', ''), 200)}"
                  for error in failed]
    if blocking:
        lines.append("findings that block. Change the code, or add a `nosemgrep` comment that says why"
                     " the finding does not apply:")
        lines += ["  " + described(result) for result in blocking]
    if passing:
        lines.append("findings that do not block:")
        counted = collections.Counter((severity(r), str(r.get("check_id", "?"))) for r in passing)
        lines += [f"  {count} x [{level}] {rule}" for (level, rule), count in counted.most_common()]
    lines.append(f"semgrep: {len(blocking)} blocking, {len(passing)} other, {len(failed)} failed rule(s), "
                 f"{len(scanned(report))} file(s) read")
    return lines, bool(blocking or failed)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Decide a change from a Semgrep report.")
    parser.add_argument("report", nargs="?", type=Path, help="the file `semgrep scan --json --output` wrote")
    parser.add_argument("--canary", action="store_true", help="the report is of a planted file and has to block")
    parser.add_argument("--plant", type=Path, metavar="FOLDER", help="write the file that has to be blocked")
    args = parser.parse_args(argv)
    if bool(args.report) == bool(args.plant):
        parser.error("name a report or --plant FOLDER, one of them")
    if args.plant:
        args.plant.mkdir(parents=True, exist_ok=True)
        (args.plant / "bad.py").write_text(PLANTED, encoding="utf-8")
        return PASSES
    try:
        lines, blocked = judged(load(args.report))
    except Unusable as reason:
        print(f"semgrep gate: {reason}", file=sys.stderr)
        return UNUSABLE
    print("\n".join(lines))
    if not args.canary:
        return BLOCKS if blocked else PASSES
    print("semgrep gate: the planted file was " + ("blocked" if blocked else "NOT blocked, so this gate is broken"))
    return PASSES if blocked else BLOCKS


if __name__ == "__main__":
    raise SystemExit(main())
