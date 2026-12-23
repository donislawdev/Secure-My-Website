"""The gate over OSV-Scanner: what a change brings in, and a scan that did not happen."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import re
import subprocess
import tempfile
import tomllib
import unittest
import unittest.mock
from collections import Counter
from pathlib import Path

import osv_gate as gate

SEMGREP = gate.ROOT / ".github" / "semgrep"


def found(names: str, package: str = "smallvec", version: str = "1.0.0") -> gate.Finding:
    return gate.Finding("crates.io", package, version, "Cargo.lock", frozenset(names.split()), "Why.")


def scan(*findings: gate.Finding, read: dict | None = None) -> gate.Scan:
    return gate.Scan(Counter(gate.FLOORS if read is None else read), list(findings))


class Verdict(unittest.TestCase):
    def judged(self, now: gate.Scan, base: gate.Scan | None) -> tuple[int, str]:
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            code = gate.judged(now, base)
        return code, said.getvalue()

    def test_a_change_answers_for_what_it_brings_in(self):
        old = scan(found("RUSTSEC-1 CVE-1"))
        for name, now, code in [
            ("nothing", scan(), 0),
            ("the same one", scan(found("RUSTSEC-1 CVE-1")), 0),
            ("the same one under another name", scan(found("GHSA-1 CVE-1")), 0),
            ("the same one in a newer version", scan(found("RUSTSEC-1", version="1.1.0")), 0),
            ("another one of the same package", scan(found("RUSTSEC-2")), 1),
            ("the same one in another package", scan(found("RUSTSEC-1", package="other")), 1),
        ]:
            with self.subTest(brings=name):
                self.assertEqual(self.judged(now, old)[0], code)

    def test_the_weekly_scan_answers_for_everything(self):
        self.assertEqual(self.judged(scan(found("RUSTSEC-1")), None)[0], 1)
        self.assertEqual(self.judged(scan(), None)[0], 0)

    def test_what_was_there_already_is_still_named(self):
        said = self.judged(scan(found("RUSTSEC-1")), scan(found("RUSTSEC-1")))[1]
        self.assertIn("already on main, reported by the weekly check: crates.io smallvec 1.0.0: RUSTSEC-1", said)
        self.assertIn("0 brought in by this change, 1 already there", said)

    def test_a_lock_file_the_scan_stopped_reading_is_no_verdict(self):
        for name in gate.FLOORS:
            with self.subTest(ecosystem=name), self.assertRaisesRegex(gate.Unusable, re.escape(name)):
                self.judged(scan(read={**gate.FLOORS, name: gate.FLOORS[name] - 1}), None)


class Scanner(unittest.TestCase):
    """The scanner is played by a function that writes the report it is given."""

    def run_with(self, report: object, code: int = 1, *arguments: str) -> tuple[int, str]:
        def scanner(command, **_):
            output = Path(command[command.index("--output-file") + 1])
            if report is not None:
                output.write_text(report if isinstance(report, str) else json.dumps(report), encoding="utf-8")
            return subprocess.CompletedProcess(command, code, "", "what the scanner said")

        said = io.StringIO()
        with unittest.mock.patch.object(gate.subprocess, "run", scanner), \
                contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            answer = gate.main([*(arguments or ("tree",)), "--scanner", "osv-scanner"])
        return answer, said.getvalue()

    def report(self, *names: str) -> dict:
        vulnerabilities = [{"id": name, "aliases": None, "summary": "Why."} for name in names]
        return {"results": [
            {"source": {"path": "Cargo.lock"}, "packages": [
                {"package": {"ecosystem": ecosystem, "name": f"p{n}", "version": "1"},
                 "vulnerabilities": vulnerabilities if n == 0 else None}
                for n in range(floor)]}
            for ecosystem, floor in gate.FLOORS.items()]}

    def test_a_scanner_that_misses_the_planted_vulnerability_is_no_verdict(self):
        code, said = self.run_with(self.report())
        self.assertEqual(code, gate.UNUSABLE)
        self.assertIn(gate.PLANTED_ID, said)

    def test_a_scan_that_failed_is_no_verdict(self):
        for name, report, code in [("an exit code of its own", self.report(gate.PLANTED_ID), 127),
                                   ("no report", None, 0), ("a cut report", '{"results": [', 0),
                                   ("another shape", {"results": [{"packages": []}]}, 0),
                                   ("a list", [], 0), ("no results", {}, 0)]:
            with self.subTest(scan=name):
                self.assertEqual(self.run_with(report, code)[0], gate.UNUSABLE)

    def test_the_planted_vulnerability_in_the_real_tree_blocks(self):
        code, said = self.run_with(self.report(gate.PLANTED_ID))
        self.assertEqual(code, gate.BLOCKS)
        self.assertIn("3 in this tree", said)

    def test_a_change_is_compared_with_its_base(self):
        self.assertEqual(self.run_with(self.report(gate.PLANTED_ID), 1, "change", "--base", ".")[0], gate.PASSES)

    def test_a_download_with_another_checksum_is_not_kept(self):
        with tempfile.TemporaryDirectory() as folder:
            for data, kept in [(b"swapped", False), (b"the one", True)]:
                with self.subTest(kept=kept), \
                        unittest.mock.patch.object(gate, "SHA256", hashlib.sha256(b"the one").hexdigest()), \
                        unittest.mock.patch.object(gate.urllib.request, "urlopen",
                                                   lambda *_, data=data, **__: io.BytesIO(data)), \
                        contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(gate.main(["install", folder]), gate.PASSES if kept else gate.UNUSABLE)
                    self.assertEqual((Path(folder) / "osv-scanner").exists(), kept)


class Exceptions(unittest.TestCase):
    """Vulnerabilities are left out for Semgrep, which no user gets, and for nothing else."""

    def test_only_the_folder_of_semgrep_is_left_out(self):
        listed = subprocess.run(["git", "ls-files", "*osv-scanner.toml"], cwd=gate.ROOT, capture_output=True,
                                text=True, check=True).stdout.split()
        self.assertEqual(listed, [".github/semgrep/osv-scanner.toml"])
        self.assertNotIn("--config", gate.ARGUMENTS)

    def test_the_packages_left_out_are_still_read(self):
        settings = tomllib.loads((SEMGREP / "osv-scanner.toml").read_text(encoding="utf-8"))
        self.assertEqual(list(settings), ["PackageOverrides"])
        [override] = settings["PackageOverrides"]
        self.assertTrue(override.pop("reason").strip())
        self.assertEqual(override, {"vulnerability": {"ignore": True}})

    def test_the_folder_holds_semgrep_and_nothing_else(self):
        wanted = (SEMGREP / "requirements.in").read_text(encoding="utf-8").splitlines()
        [only] = [line for line in wanted if line and not line.startswith("#")]
        self.assertRegex(only, r"^semgrep==[\d.]+$")


if __name__ == "__main__":
    unittest.main()
