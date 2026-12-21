"""The gate over Semgrep's report: what blocks, what passes and what is no verdict."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import semgrep_gate as gate


def finding(severity: str | None) -> dict:
    return {"check_id": "a.rule", "path": "a.py", "start": {"line": 3},
            "extra": {"message": "Why it matters.", **({"severity": severity} if severity else {})}}


def report(*severities: str | None, errors: list | None = None, read: tuple[str, ...] = ("a.py",)) -> dict:
    return {"results": [finding(s) for s in severities], "errors": errors or [], "paths": {"scanned": list(read)}}


class Gate(unittest.TestCase):
    def run_on(self, text: str, *options: str) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "report.json"
            path.write_text(text, encoding="utf-8")
            said = io.StringIO()
            with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
                code = gate.main([str(path), *options])
        return code, said.getvalue()

    def test_every_severity_is_decided(self):
        for severity, code in [("ERROR", 1), ("HIGH", 1), ("CRITICAL", 1), ("error", 1),
                               ("A word of a later version", 1), (None, 1),
                               ("WARNING", 0), ("INFO", 0), ("LOW", 0), ("medium", 0)]:
            with self.subTest(severity=severity):
                self.assertEqual(self.run_on(json.dumps(report("INFO", severity)))[0], code)

    def test_a_rule_that_could_not_run_blocks_and_a_note_does_not(self):
        for level, code in [("error", 1), ("warn", 0)]:
            with self.subTest(level=level):
                said = report(errors=[{"level": level, "type": "Timeout", "message": "a.rule on a.py"}])
                self.assertEqual(self.run_on(json.dumps(said))[0], code)

    def test_a_report_that_read_nothing_is_no_verdict(self):
        for text in ("", "{", "[]", "{}", '{"results": {}}', '{"results": ["x"], "paths": {"scanned": ["a"]}}',
                     json.dumps(report(read=())), '{"results": []}'):
            with self.subTest(report=text):
                self.assertEqual(self.run_on(text)[0], gate.UNUSABLE)
        self.assertEqual(self.run_on("{", "--canary")[0], gate.UNUSABLE)

    def test_the_planted_file_has_to_be_blocked(self):
        self.assertEqual(self.run_on(json.dumps(report("ERROR")), "--canary")[0], 0)
        self.assertEqual(self.run_on(json.dumps(report("INFO")), "--canary")[0], 1)
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(gate.main(["--plant", str(Path(folder) / "new")]), 0)
            self.assertIn("shell=True", (Path(folder) / "new" / "bad.py").read_text(encoding="utf-8"))

    def test_a_blocking_finding_says_where_it_is_and_what_to_do(self):
        said = self.run_on(json.dumps(report("ERROR", "INFO", "INFO")))[1]
        for text in ("a.py:3", "[ERROR] a.rule", "Why it matters.", "nosemgrep", "2 x [INFO] a.rule",
                     "1 blocking, 2 other, 0 failed rule(s), 1 file(s) read"):
            self.assertIn(text, said)


if __name__ == "__main__":
    unittest.main()
