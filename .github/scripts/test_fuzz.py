"""The run of the fuzz targets: a fault that is reported, and a silence that means nothing."""
from __future__ import annotations

import contextlib
import io
import re
import tempfile
import unittest
import unittest.mock
from pathlib import Path

import fuzz

# How libFuzzer reads a line of a dictionary.
WORD = re.compile(r'"(?:[ !#-\[\]-~]|\\x[0-9A-F]{2})+"')


def answer(code: int = 0, runs: int = 1000, reached: int = 50, broken: tuple[str, ...] = (), log: str = "") -> fuzz.Answer:
    return fuzz.Answer("dns", code, log, runs, reached, tuple(Path(name) for name in broken))


class Verdict(unittest.TestCase):
    def judged(self, *answers: fuzz.Answer) -> tuple[int, str]:
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            code = fuzz.judged(list(answers))
        return code, said.getvalue()

    def test_a_broken_promise_blocks_and_says_what_to_do_with_the_input(self):
        code, said = self.judged(answer(), answer(77, broken=("crash-1",), log="the saved report does not open"))
        self.assertEqual(code, fuzz.BREAKS)
        for part in ["1 of 2 targets", "crash-1", "fuzz/seeds/dns", "the saved report does not open"]:
            self.assertIn(part, said)

    def test_a_quiet_run_passes(self):
        self.assertEqual(self.judged(answer(), answer())[0], fuzz.HOLDS)

    def test_a_run_that_did_not_happen_is_no_verdict(self):
        for name, silent in [("no input", answer(runs=0)), ("no code", answer(reached=0)), ("no file", answer(1))]:
            with self.subTest(name), self.assertRaises(fuzz.Unusable):
                self.judged(answer(), silent)

    def test_silence_counts_only_after_the_canary_was_found(self):
        found = answer(77, broken=("crash-1",), log=f"panicked at canary.rs:\n{fuzz.CANARY_SAYS}\n")
        fuzz.prove(found)
        for name, missed in [("quiet", answer()), ("another fault", answer(77, broken=("crash-1",), log="out of memory")),
                             ("no input", answer(77, log=fuzz.CANARY_SAYS))]:
            with self.subTest(name), self.assertRaises(fuzz.Unusable):
                fuzz.prove(missed)

    def test_the_canary_says_what_this_script_waits_for(self):
        canary = (fuzz.FUZZ / "fuzz_targets" / "canary.rs").read_text(encoding="utf-8")
        self.assertIn(f'panic!("{fuzz.CANARY_SAYS}")', canary)


class Runs(unittest.TestCase):
    """One target, with a stand-in for the program libFuzzer makes."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.commands: list[list[str]] = []
        patched = unittest.mock.patch.object(fuzz, "FUZZ", self.folder / "fuzz")
        patched.start()
        self.addCleanup(patched.stop)

    def run_target(self, code: int, leaves: tuple[str, ...] = (), corpus: Path | None = None,
                   learn: bool = False) -> fuzz.Answer:
        def started(command: list[str], seconds: int) -> tuple[int, str]:
            self.commands.append(command)
            if "-merge=1" in command:
                kept = next(Path(part) for part in command[1:] if not part.startswith("-"))
                (kept / "kept").write_bytes(b"x")
                return 0, ""
            prefix = next(part.split("=", 1)[1] for part in command if part.startswith("-artifact_prefix="))
            for name in leaves:
                Path(prefix + name).write_bytes(b"x")
            return code, "#9 DONE cov: 40 ft: 90\n#12 DONE cov: 41 ft: 99\nstat::number_of_executed_units: 12\n"

        with unittest.mock.patch.object(fuzz, "started", started):
            return fuzz.run("dns", 5, corpus, learn)

    def test_the_last_numbers_are_read(self):
        found = self.run_target(0)
        self.assertEqual((found.runs, found.reached), (12, 41))

    def test_a_slow_input_is_no_broken_promise(self):
        found = self.run_target(77, ("crash-1", "slow-unit-1", "timeout-1"))
        self.assertEqual([path.name for path in found.broken], ["crash-1", "timeout-1"])

    def test_an_input_of_the_run_before_is_not_reported_again(self):
        self.run_target(77, ("crash-1",))
        self.assertEqual(self.run_target(0).broken, ())

    def test_a_run_that_does_not_learn_reads_the_corpus_and_leaves_it_alone(self):
        learned = self.folder / "corpus" / "dns"
        learned.mkdir(parents=True)
        (learned / "earlier").write_bytes(b"x")
        self.run_target(0, (), self.folder / "corpus")
        self.assertEqual(len(self.commands), 1)
        self.assertIn(str(learned), self.commands[0])
        self.assertEqual([path.name for path in learned.iterdir()], ["earlier"])

    def test_what_was_learned_is_kept_unless_something_broke(self):
        corpus = self.folder / "corpus"
        self.run_target(77, ("crash-1",), corpus, learn=True)
        self.assertFalse(corpus.exists())
        self.run_target(0, (), corpus, learn=True)
        self.assertEqual([path.name for path in (corpus / "dns").iterdir()], ["kept"])
        self.commands.clear()
        self.run_target(0, (), corpus)
        self.assertIn(str(corpus / "dns"), self.commands[0])


class Words(unittest.TestCase):
    def test_the_strings_of_the_code_are_taken_and_those_of_its_tests_are_not(self):
        code = 'if name == "v=spf1" || end == b"\\r\\n" || quoted == "a\\"b" {}\n#[cfg(test)]\nmod tests { "of a test" }'
        self.assertEqual(fuzz.words([code, 'x("v=spf1"); y("");']), [b"v=spf1", b"\r\n", b'a"b'])

    def test_a_long_text_is_no_word(self):
        self.assertEqual(fuzz.words([f'"{"a" * 65}" "{"b" * 64}"']), [b"b" * 64])

    def test_every_target_has_words_libfuzzer_can_read(self):
        for target in fuzz.targets():
            with self.subTest(target):
                lines = fuzz.dictionary(target).splitlines()
                self.assertGreater(len(lines), 5)
                self.assertEqual([line for line in lines if not WORD.fullmatch(line)], [])

    def test_the_words_a_reader_looks_for_are_among_them(self):
        for target, word in [("dns", "v=spf1"), ("response", "strict-transport-security"), ("security_txt", "expires"),
                             ("sitemaps", "sitemap"), ("exposed_files", "openapi"), ("project", "acceptedWarnings")]:
            with self.subTest(target):
                self.assertIn(word, fuzz.dictionary(target).lower() if word.islower() else fuzz.dictionary(target))


class Packages(unittest.TestCase):
    def test_only_the_fuzzer_may_be_added(self):
        ours = {("http", "1.6.0"), ("tauri", "2.13.1")}
        self.assertEqual(fuzz.added(ours, {("http", "1.6.0"), ("libfuzzer-sys", "0.4.13")}), [])
        self.assertEqual(fuzz.added(ours, {("http", "1.7.0"), ("rand", "0.9.0")}), ["http 1.7.0", "rand 0.9.0"])


class Installs(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tools = Path(folder.name) / "tools"
        there = unittest.mock.patch.object(fuzz, "TOOLS", self.tools)
        there.start()
        self.addCleanup(there.stop)

    def test_a_file_with_another_checksum_is_refused(self):
        with unittest.mock.patch.object(fuzz.urllib.request, "urlopen", return_value=io.BytesIO(b"other")), \
                self.assertRaisesRegex(fuzz.Unusable, "is pinned"):
            fuzz.install()
        self.assertFalse(self.tools.exists())

    def test_a_run_without_the_pinned_version_says_how_to_get_it(self):
        with unittest.mock.patch.object(fuzz.subprocess, "run") as ran, \
                self.assertRaisesRegex(fuzz.Unusable, "fuzz.py install"):
            fuzz.build()
        ran.assert_not_called()


if __name__ == "__main__":
    unittest.main()
