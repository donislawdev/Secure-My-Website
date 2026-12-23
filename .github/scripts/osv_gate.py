#!/usr/bin/env python3
"""Asks OSV about every package in the lock files, and decides from its report.

    python .github/scripts/osv_gate.py install FOLDER
    python .github/scripts/osv_gate.py change --scanner FOLDER/osv-scanner --base FOLDER
    python .github/scripts/osv_gate.py tree --scanner FOLDER/osv-scanner --sarif osv.sarif

`change` blocks on a vulnerability this tree has and the tree in --base does not.
One that is on main already does not stop a change that did not bring it, and a
gate that stops every change until somebody fixes something else is a gate that
gets switched off. `tree` blocks on all of them, and runs every week, because an
advisory is published with no commit for a check to run on.

A vulnerability is the same one on both sides when one of its names, the OSV id
or an alias such as a CVE, is reported for the same package. A new version that
is still vulnerable brings nothing in.

A clean scan and a scan that read nothing write the same empty list. So every
run first scans a planted lock file with a known vulnerability, and then counts
the packages it read of each kind against FLOORS.

The scanner runs with --no-resolve, which keeps it to what the lock files say.
Without it, it guesses what would be installed and reports packages nobody uses.
What it leaves out is in an osv-scanner.toml beside the lock file it is about,
with the reason. There is one, for Semgrep, and a test keeps it the only one.

Exit codes: 0 passes, 1 blocks, 2 the scan did not happen.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import urllib.request
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PASSES, BLOCKS, UNUSABLE = 0, 1, 2

# The published program, held to its checksum from the release's own
# osv-scanner_SHA256SUMS. .github/scripts/tool_versions.py says every week when a
# newer one is out. A new version is a new checksum, set by hand.
VERSION = "2.7.1"
SHA256 = "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8"
URL = f"https://github.com/google/osv-scanner/releases/download/v{VERSION}/osv-scanner_linux_amd64"

ARGUMENTS = ["scan", "source", "--no-resolve", "--all-packages", "-r", "./"]
# About half of what the scanner read on 2026-12-21: 472 crates, 112 npm packages and
# 70 of Python. A lock file it stops reading falls below, and a project that drops a
# few packages does not.
FLOORS = {"crates.io": 230, "npm": 50, "PyPI": 35}

# smallvec 1.6.0 has a buffer overflow that is known since 2021.
PLANTED = """version = 3

[[package]]
name = "smallvec"
version = "1.6.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""
PLANTED_ID = "RUSTSEC-2021-0003"


class Unusable(Exception):
    """The scan cannot be trusted to have happened."""


@dataclass(frozen=True)
class Finding:
    """One vulnerability of one package, with every name it goes by."""
    ecosystem: str
    package: str
    version: str
    source: str
    names: frozenset[str]
    summary: str

    def __str__(self) -> str:
        return (f"{self.ecosystem} {self.package} {self.version}: {', '.join(sorted(self.names))}\n"
                f"      {self.summary or 'no summary'}\n      in {self.source}")


@dataclass(frozen=True)
class Scan:
    read: Counter
    findings: list[Finding]

    @classmethod
    def of(cls, report: dict) -> Scan:
        """Out of the scanner's JSON. A report of another shape raises, and must
        never read as an empty one."""
        read: Counter = Counter()
        findings = []
        for result in report["results"] or []:
            source = result["source"]["path"]
            for entry in result["packages"] or []:
                package = entry["package"]
                ecosystem, name = package["ecosystem"], package["name"].lower()
                read[ecosystem] += 1
                for found in entry.get("vulnerabilities") or []:
                    names = frozenset([found["id"], *(found.get("aliases") or [])])
                    findings.append(Finding(ecosystem, name, package.get("version", "?"), source, names,
                                            " ".join(found.get("summary", "").split())[:200]))
        return cls(read, findings)

    def new_since(self, base: Scan) -> list[Finding]:
        known: dict[tuple[str, str], set[str]] = {}
        for old in base.findings:
            known.setdefault((old.ecosystem, old.package), set()).update(old.names)
        return [f for f in self.findings if not f.names & known.get((f.ecosystem, f.package), set())]


def scan(scanner: Path, folder: Path, output: Path, form: str = "json") -> None:
    command = [str(scanner), *ARGUMENTS, "--format", form, "--output-file", str(output)]
    done = subprocess.run(command, cwd=folder, capture_output=True, text=True, encoding="utf-8", check=False)
    # Zero is clean and one is "found something". Anything else is a scan that failed.
    if done.returncode not in (0, 1) or not output.is_file():
        raise Unusable(f"osv-scanner exited with {done.returncode} in {folder}:\n{done.stderr.strip()[-2000:]}")


def scanned(scanner: Path, folder: Path) -> Scan:
    with tempfile.TemporaryDirectory() as scratch:
        output = Path(scratch) / "osv.json"
        scan(scanner, folder, output)
        try:
            return Scan.of(json.loads(output.read_text(encoding="utf-8")))
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise Unusable(f"the report of {folder} is not one osv-scanner {VERSION} writes: {error!r}") from error


def prove(scanner: Path) -> None:
    """The scanner still finds a vulnerability that is there."""
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / "Cargo.lock").write_text(PLANTED, encoding="utf-8")
        found = scanned(scanner, Path(folder)).findings
    if not any(PLANTED_ID in finding.names for finding in found):
        raise Unusable(f"the scanner did not report {PLANTED_ID} in the planted lock file, so its silence means nothing")


def require_read(read: Counter) -> None:
    short = [f"{name}: {read[name]}, and at least {floor} expected" for name, floor in FLOORS.items()
             if read[name] < floor]
    if short:
        raise Unusable("the scan did not read the lock files of this project. Packages read of "
                       + "; ".join(short))


def judged(now: Scan, base: Scan | None) -> int:
    """Print the verdict on this tree, against the base when there is one."""
    require_read(now.read)
    blocking = now.findings if base is None else now.new_since(base)
    for finding in blocking:
        print(f"  {finding}")
    if base is not None:
        for finding in now.findings:
            if finding not in blocking:
                print(f"  already on main, reported by the weekly check: {finding}")
    print(f"osv-scanner {VERSION}: {len(blocking)} {'in this tree' if base is None else 'brought in by this change'}, "
          f"{len(now.findings) - len(blocking)} already there, read "
          + ", ".join(f"{name} {count}" for name, count in sorted(now.read.items())))
    return BLOCKS if blocking else PASSES


def install(folder: Path) -> None:
    with urllib.request.urlopen(URL, timeout=120) as answer:
        data = answer.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256:
        raise Unusable(f"{URL} has the SHA-256 {digest}, and {SHA256} is pinned")
    folder.mkdir(parents=True, exist_ok=True)
    program = folder / "osv-scanner"
    program.write_bytes(data)
    os.chmod(program, 0o700)
    print(program)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ask OSV about every package in the lock files.")
    commands = parser.add_subparsers(dest="command", required=True)
    fetch = commands.add_parser("install", help="fetch the pinned scanner for Linux, its checksum checked")
    fetch.add_argument("folder", type=Path)
    change = commands.add_parser("change", help="block on what this tree adds to the one in --base")
    change.add_argument("--base", type=Path, required=True, help="a checkout of the commit the change starts from")
    tree = commands.add_parser("tree", help="block on everything in this tree")
    tree.add_argument("--sarif", type=Path, help="also write the findings for the Security tab of GitHub")
    for command in (change, tree):
        command.add_argument("--scanner", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "install":
            install(args.folder)
            return PASSES
        scanner = args.scanner.resolve()
        prove(scanner)
        if args.command == "change":
            return judged(scanned(scanner, ROOT), scanned(scanner, args.base.resolve()))
        if args.sarif:
            scan(scanner, ROOT, args.sarif.resolve(), "sarif")
        return judged(scanned(scanner, ROOT), None)
    except (Unusable, OSError) as reason:
        print(f"osv gate: {reason}", file=sys.stderr)
        return UNUSABLE


if __name__ == "__main__":
    raise SystemExit(main())
