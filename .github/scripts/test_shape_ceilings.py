"""The check of the shape ceilings, fed made-up clippy output.

None of these runs Cargo. What clippy says about the real workspace is asked by
`shape_ceilings.py check`, which CI runs after the ordinary clippy step.
"""
from __future__ import annotations

import contextlib
import io
import json
import unittest
from unittest import mock

import shape_ceilings
from shape_ceilings import Finding


def message(lint: str, file: str, line: int, text: str = "this is long (143/1)") -> str:
    span = {"is_primary": True, "file_name": file, "line_start": line}
    return json.dumps({"reason": "compiler-message",
                       "message": {"code": {"code": f"clippy::{lint}"}, "spans": [span], "message": text}})


class Reading(unittest.TestCase):
    def test_a_configuration_survives_reading_and_writing(self) -> None:
        limits = {"too_many_lines": 143, "excessive_nesting": 7}
        text = "# A note.\nmsrv = \"1.90\"\n" + shape_ceilings.configuration(limits)
        self.assertEqual(shape_ceilings.ceilings(text), limits)

    def test_findings_count_a_place_once_and_only_for_the_lints_asked(self) -> None:
        output = "\n".join([
            "   Compiling something",
            message("too_many_lines", "src\\a.rs", 5),
            message("too_many_lines", "src/a.rs", 5),
            message("needless_return", "src/a.rs", 9),
            json.dumps({"reason": "build-finished", "success": True}),
            json.dumps({"reason": "compiler-message", "message": {"code": None, "spans": [], "message": "1 warning"}}),
        ])
        found = shape_ceilings.findings(output, ["too_many_lines"])
        self.assertEqual([(f.file, f.line, f.measured) for f in found], [("src/a.rs", 5, 143)])


class Checking(unittest.TestCase):
    def check(self, found: list[Finding]) -> tuple[int, str]:
        output = io.StringIO()
        with mock.patch.object(shape_ceilings, "run_clippy", return_value=found) as run, \
                contextlib.redirect_stdout(output):
            code = shape_ceilings.check()
        limits = shape_ceilings.ceilings((shape_ceilings.ROOT / "clippy.toml").read_text(encoding="utf-8"))
        run.assert_called_once_with({lint: value - 1 for lint, value in limits.items()})
        return code, output.getvalue()

    def test_every_ceiling_of_the_real_file_has_to_be_reached(self) -> None:
        lints = ["too_many_lines", "cognitive_complexity", "excessive_nesting"]
        everything = [Finding(lint, "src/a.rs", 1, "") for lint in lints]
        self.assertEqual(self.check(everything)[0], 0)
        for lint in lints:
            code, output = self.check([finding for finding in everything if finding.lint != lint])
            self.assertEqual(code, 1, lint)
            self.assertIn(f"the {lint} ceiling", output)


class Measuring(unittest.TestCase):
    def depth(self, guess: int, real: int) -> tuple[int, int]:
        runs = []

        def deeper_than(threshold: int) -> list[Finding]:
            runs.append(threshold)
            return [Finding("excessive_nesting", "src/a.rs", 1, "")] if threshold < real else []

        depth, holders = shape_ceilings.deepest(guess, deeper_than)
        self.assertEqual(len(holders), 1)
        return depth, len(runs)

    def test_the_depth_is_found_from_any_guess(self) -> None:
        for guess in (1, 4, 7, 12):
            self.assertEqual(self.depth(guess, 7)[0], 7, guess)
        self.assertEqual(self.depth(7, 7), (7, 2))

    def test_a_run_that_finds_no_block_measured_nothing(self) -> None:
        with self.assertRaises(SystemExit):
            shape_ceilings.deepest(3, lambda threshold: [])


if __name__ == "__main__":
    unittest.main()
