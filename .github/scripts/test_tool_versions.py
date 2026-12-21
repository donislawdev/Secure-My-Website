"""The versions pinned by hand: found where they are written, and compared rightly."""
from __future__ import annotations

import datetime
import json
import unittest
import unittest.mock

import tool_versions as tools

TODAY = datetime.date(2026, 12, 21)


def pin(published: dict[str, str], pinned: str = "1.9.0", within: str = "") -> tuple[int, str]:
    days = {version: tools.day(date) for version, date in published.items()}
    one = tools.Pin("Tool", lambda fetch: days, (("a.yml", "x"),), within, "because")
    with unittest.mock.patch.object(tools.Pin, "pinned", lambda self: pinned):
        return tools.asked(one, TODAY)


class Comparison(unittest.TestCase):
    def test_a_newer_version_fails_once_it_is_a_week_old(self):
        for newer, date, code in [("1.10.0", "2026-12-14", tools.BEHIND), ("1.10.0", "2026-12-15", tools.CURRENT),
                                  ("1.8.9", "2026-12-01", tools.CURRENT), ("1.10.0rc1", "2026-12-01", tools.CURRENT),
                                  ("2.0-alpha.1", "2026-12-01", tools.CURRENT)]:
            with self.subTest(newer=newer, date=date):
                self.assertEqual(pin({"1.9.0": "2026-01-01", newer: date})[0], code)

    def test_a_held_pin_does_not_ask_for_the_next_major_version(self):
        out = {"1.9.0": "2026-01-01", "2.0.0": "2026-02-01"}
        self.assertEqual(pin(out)[0], tools.BEHIND)
        self.assertEqual(pin(out, within="1.")[0], tools.CURRENT)

    def test_an_answer_with_no_version_is_not_current(self):
        for out in ({}, {"rc1": "2026-01-01"}, {"1.9.0": "2026-12-20"}):
            with self.subTest(published=out):
                self.assertEqual(pin(out)[0], tools.UNASKED)


class Sources(unittest.TestCase):
    def test_each_source_is_read(self):
        releases = [{"tag_name": "v1.2.3", "published_at": "2026-12-01T10:00:00Z", "prerelease": False, "draft": False},
                    {"tag_name": "v2.0.0", "published_at": "2026-12-02T10:00:00Z", "prerelease": True, "draft": False}]
        node = [{"version": "v26.14.0", "date": "2026-12-01"}]
        nasm = ('<a href="../">Up</a><tr><a href="3.02/">3.02/</a></td><td class="last">2025-10-18 02:02 </td></tr>\n'
                '<tr><a href="3.03rc1/">3.03rc1/</a></td><td class="last">2026-10-18 02:02 </td></tr>')
        for source, answer, wanted in [(tools.on_github("a/b"), json.dumps(releases), {"1.2.3"}),
                                       (tools.of_node, json.dumps(node), {"26.14.0"}),
                                       (tools.of_nasm, nasm, {"3.02", "3.03rc1"})]:
            with self.subTest(wanted=wanted):
                self.assertEqual(set(source(lambda url, answer=answer: answer.encode())), wanted)

    def test_a_source_that_fails_does_not_hide_the_others(self):
        def broken(fetch):
            raise OSError("no network")

        pins = (tools.Pin("Broken", broken, tools.PINS[0].places),
                tools.Pin("Behind", lambda fetch: {"999.0": TODAY - tools.WAIT}, tools.PINS[0].places))
        said = [tools.asked(one, TODAY) for one in pins]
        self.assertEqual([code for code, _ in said], [tools.UNASKED, tools.BEHIND])
        self.assertIn("no network", said[0][1])

    def test_the_token_goes_to_github_alone(self):
        for url, sent in [("https://api.github.com/repos/a/b/releases", True), ("https://nodejs.org/dist/index.json", False),
                          ("https://api.github.com.example/x", False)]:
            requests = []

            def answer(request, requests=requests, **_):
                requests.append(request)
                raise OSError

            with self.subTest(url=url), unittest.mock.patch.dict(tools.os.environ, {"GH_TOKEN": "planted"}), \
                    unittest.mock.patch.object(tools.urllib.request, "urlopen", answer):
                self.assertRaises(OSError, tools.fetch, url)
                self.assertEqual(requests[0].get_header("Authorization") == "Bearer planted", sent)
                self.assertNotIn("Authorization", requests[0].headers)


class Places(unittest.TestCase):
    def test_every_pin_is_written_where_the_script_looks_and_says_one_version(self):
        for one in tools.PINS:
            with self.subTest(tool=one.name):
                self.assertRegex(one.pinned(), tools.RELEASED)
                self.assertTrue(one.pinned().startswith(one.within))

    def test_a_pin_that_moved_or_disagrees_is_refused(self):
        rust = tools.PINS[0]
        for name, place in [("moved", ("rust-toolchain.toml", r'^chanel = "(.+)"')),
                            ("disagrees", (".github/workflows/ci.yml", r"^\s+node-version: (\d\S+)"))]:
            with self.subTest(pin=name), self.assertRaisesRegex(ValueError, "Rust"):
                tools.Pin("Rust", rust.published, (*rust.places, place)).pinned()


if __name__ == "__main__":
    unittest.main()
