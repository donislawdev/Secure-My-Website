"""Tests for contents.py, the bill of materials and the licence notices.

Run from the root of the repository:

    python3 -m unittest discover -s .github/scripts -p "test_contents.py"

None of these needs Cargo, npm or the network. The parts that ask Cargo are fed
a made-up answer, and the checks that read the real tree read only files in it,
so CI runs them on every pull request. What Cargo says about the real dependency
tree, and the licence files inside the installed packages, are asked by
`contents.py check`, which CI runs after `cargo fetch` and `npm ci`.
"""
import base64
import dataclasses
import json
import os
import shutil
import tempfile
import textwrap
import unittest
from unittest import mock

import contents

MIT = ("Copyright (c) 2020 Someone\n\nPermission is hereby granted, free of charge, to any person "
       "obtaining a copy of this software\n")
APACHE = "Apache License\nVersion 2.0, January 2004\nhttp://www.apache.org/licenses/\n"
GPL = "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n"
ALLOWED = {"MIT": 0, "Apache-2.0": 1, "Apache-2.0 WITH LLVM-exception": 2, "Unicode-3.0": 3,
           "GPL-3.0-only": 4}
INTEGRITY = "sha512-" + base64.b64encode(bytes(range(64))).decode("ascii")


@dataclasses.dataclass(frozen=True)
class Archive:
    """The three parts of an archive `contents.in_archive` reads."""
    program: str
    os: str
    packaged: tuple


def choices(*sets):
    return [frozenset(s) for s in sets]


class Expressions(unittest.TestCase):
    def test_a_single_licence_is_one_choice(self):
        self.assertEqual(contents.alternatives("MIT"), choices({"MIT"}))

    def test_or_offers_each_side(self):
        self.assertEqual(contents.alternatives("MIT OR Apache-2.0"), choices({"MIT"}, {"Apache-2.0"}))

    def test_the_old_slash_means_or_with_and_without_spaces(self):
        for written in ("MIT/Apache-2.0", "MIT / Apache-2.0", "Apache-2.0 / MIT"):
            self.assertEqual(set(contents.alternatives(written)), {frozenset({"MIT"}), frozenset({"Apache-2.0"})})
        self.assertEqual(contents.normalised("MIT/Apache-2.0"), "MIT OR Apache-2.0")

    def test_and_binds_tighter_than_or(self):
        self.assertEqual(contents.alternatives("MIT OR Apache-2.0 AND Unicode-3.0"),
                         choices({"MIT"}, {"Apache-2.0", "Unicode-3.0"}))

    def test_brackets_group_a_choice_inside_a_requirement(self):
        self.assertEqual(contents.alternatives("(MIT OR Apache-2.0) AND Unicode-3.0"),
                         choices({"MIT", "Unicode-3.0"}, {"Apache-2.0", "Unicode-3.0"}))

    def test_with_makes_one_term_of_a_licence_and_its_exception(self):
        self.assertEqual(contents.alternatives("Apache-2.0 WITH LLVM-exception OR MIT"),
                         choices({"Apache-2.0 WITH LLVM-exception"}, {"MIT"}))
        self.assertEqual(contents.parts_of("Apache-2.0 WITH LLVM-exception"), ["Apache-2.0", "LLVM-exception"])

    def test_operators_are_read_in_lower_case_too(self):
        self.assertEqual(contents.alternatives("MIT or Apache-2.0"), choices({"MIT"}, {"Apache-2.0"}))

    def test_a_licence_reference_is_a_licence(self):
        self.assertEqual(contents.alternatives("GPL-3.0-only OR LicenseRef-Toolkit-1.0"),
                         choices({"GPL-3.0-only"}, {"LicenseRef-Toolkit-1.0"}))

    def test_what_is_not_an_expression_is_refused(self):
        for written in ("", "   ", "MIT OR", "(MIT", "MIT)", "MIT AND AND Apache-2.0", "MIT WITH",
                        "OR MIT", "MIT $ Apache-2.0", "MIT Apache-2.0"):
            with self.subTest(written=written):
                with self.assertRaises(contents.Refused):
                    contents.alternatives(written)


class Choice(unittest.TestCase):
    def test_the_first_allowed_choice_whose_text_the_work_ships(self):
        picked = contents.choose(choices({"MIT"}, {"Apache-2.0"}), ALLOWED, lambda l: l == "Apache-2.0")
        self.assertEqual(picked, frozenset({"Apache-2.0"}))

    def test_with_no_text_shipped_the_first_allowed_choice(self):
        picked = contents.choose(choices({"Apache-2.0"}, {"MIT"}), ALLOWED, lambda l: False)
        self.assertEqual(picked, frozenset({"MIT"}))

    def test_a_choice_outside_the_allowed_list_is_never_taken(self):
        picked = contents.choose(choices({"0BSD"}, {"Apache-2.0"}), ALLOWED, lambda l: l == "0BSD")
        self.assertEqual(picked, frozenset({"Apache-2.0"}))
        self.assertIsNone(contents.choose(choices({"0BSD"}), ALLOWED, lambda l: True))

    def test_an_exception_needs_its_own_text_as_well(self):
        picked = contents.choose(choices({"Apache-2.0 WITH LLVM-exception"}, {"Apache-2.0"}),
                                 {"Apache-2.0": 0, "Apache-2.0 WITH LLVM-exception": 1},
                                 lambda l: l == "Apache-2.0")
        self.assertEqual(picked, frozenset({"Apache-2.0"}))

    def test_a_choice_is_spelled_in_the_allowed_order(self):
        self.assertEqual(contents.spelled(frozenset({"Unicode-3.0", "MIT"}), ALLOWED), "MIT AND Unicode-3.0")


class Recognition(unittest.TestCase):
    def test_each_licence_by_what_it_says(self):
        samples = {
            "MIT": MIT,
            "Apache-2.0": APACHE,
            "BSL-1.0": "Boost Software License - Version 1.0 - August 17th, 2003",
            "Unicode-3.0": "UNICODE LICENSE V3\n\nCOPYRIGHT AND PERMISSION NOTICE",
            "Zlib": "This software is provided 'as-is', without any express or implied warranty. "
                    "Altered source versions must be plainly marked as such.",
            "BSD-3-Clause": "Redistribution and use in source and binary forms, with or without "
                            "modification. Neither the name of the copyright holder",
            "BSD-2-Clause": "Redistribution and use in source and binary forms, with or without modification.",
            "ISC": "Permission to use, copy, modify, and/or distribute this software for any purpose "
                   "with or without fee is hereby granted, provided that the above copyright notice appear",
            "0BSD": "Permission to use, copy, modify, and/or distribute this software for any purpose "
                    "with or without fee is hereby granted.",
            "CC0-1.0": "Creative Commons Legal Code\n\nCC0 1.0 Universal",
            "Unlicense": "This is free and unencumbered software released into the public domain.",
            "GPL-3.0-only": GPL,
            "LLVM-exception": "--- LLVM Exceptions to the Apache 2.0 License ----",
            "MPL-2.0": "Mozilla Public License Version 2.0\n==================================",
        }
        for licence, text in samples.items():
            with self.subTest(licence=licence):
                self.assertEqual(contents.recognised(text), {licence})

    def test_typographic_quotes_and_line_breaks_do_not_hide_a_licence(self):
        text = ("This software is provided " + chr(0x2018) + "as-is" + chr(0x2019) + ", without any\n"
                "express or implied warranty.  Altered source versions must be\nplainly marked.")
        self.assertEqual(contents.recognised(text), {"Zlib"})

    def test_one_file_can_hold_two_licences(self):
        self.assertEqual(contents.recognised(MIT + "\n" + APACHE), {"MIT", "Apache-2.0"})

    def test_a_short_apache_notice_is_not_the_licence(self):
        notice = ('Copyright 2021 someone\n\nLicensed under the Apache License, Version 2.0 (the "License")\n'
                  "you may not use this file except in compliance with the License.")
        self.assertEqual(contents.recognised(notice), set())


class Tree(unittest.TestCase):
    """A directory for one test, removed afterwards."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="contents-test-")
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def put(self, where, text):
        path = self.at(where)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        return path

    def at(self, where):
        return os.path.join(self.root, *where.split("/"))


class ShippedTexts(Tree):
    def test_reuse_files_are_named_by_their_licence(self):
        self.put("LICENSES/LicenseRef-Thing-1.0.md", "the thing licence\n")
        known, unknown = contents.texts_shipped_in(self.root)
        self.assertEqual(known["LicenseRef-Thing-1.0"][0], "LICENSES/LicenseRef-Thing-1.0.md")
        self.assertEqual(unknown, [])

    def test_a_statement_is_kept_aside_as_unknown(self):
        self.put("LICENSE-MIT", MIT)
        self.put("COPYRIGHT", "Copyright 2016 The Authors. Licensed under MIT or Apache-2.0.\n")
        self.put("README.md", "not a licence\n")
        known, unknown = contents.texts_shipped_in(self.root)
        self.assertEqual(sorted(known), ["MIT"])
        self.assertEqual([name for name, _ in unknown], ["COPYRIGHT"])

    def test_text_is_read_with_plain_line_ends(self):
        path = os.path.join(self.root, "LICENSE")
        with open(path, "wb") as handle:
            handle.write(b"line one\r\nline two\r\n\r\n")
        self.assertEqual(contents.read_text(path), "line one\nline two\n")

    def test_a_text_that_is_not_utf8_is_refused(self):
        path = os.path.join(self.root, "LICENSE")
        with open(path, "wb") as handle:
            handle.write(b"Copyright \xe9 1999\n")
        with self.assertRaises(contents.Refused):
            contents.read_text(path)


class CrateParts(Tree):
    def crates(self, name, version, licence, files, source=contents.CRATES_IO,
               checksum="a" * 64, authors=("Ann Author <ann@example.org>",)):
        folder = os.path.join(self.root, "%s-%s" % (name, version))
        os.makedirs(folder, exist_ok=True)
        for file_name, text in files.items():
            with open(os.path.join(folder, file_name), "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
        package = {"name": name, "version": version, "license": licence, "license_file": None,
                   "authors": list(authors), "manifest_path": os.path.join(folder, "Cargo.toml")}
        lock = {"name": name, "version": version, "source": source, "checksum": checksum}
        return contents.Crates({(name, version): package}, set(), {(name, version): lock})

    def part(self, *args, **kwargs):
        crates = self.crates(*args, **kwargs)
        name, version = next(iter(crates.packages))
        return contents.crate_part(name, version, crates, ALLOWED, "GPL-3.0-only")

    def test_a_crate_with_its_own_text_is_given_that_text(self):
        part, problems = self.part("thing", "1.0.0", "MIT OR Apache-2.0", {"LICENSE-MIT": MIT})
        self.assertEqual(problems, [])
        self.assertEqual((part.kind, part.concluded), (contents.CRATE, "MIT"))
        self.assertEqual(part.texts[0][1], "as the crate ships it in LICENSE-MIT")
        self.assertIn("Copyright (c) 2020 Someone", part.texts[0][2])

    def test_a_crate_without_a_text_gets_the_standard_one_and_its_authors(self):
        part, problems = self.part("bare", "0.1.0", "MIT", {})
        self.assertEqual(problems, [])
        self.assertEqual(part.texts[0][1], "the standard text, because the crate ships none of its own")
        self.assertIn("Permission is hereby granted", part.texts[0][2])
        self.assertEqual(part.authors, ("Ann Author",))

    def test_a_copyright_statement_travels_beside_the_licence(self):
        part, _ = self.part("stated", "1.0.0", "MIT/Apache-2.0", {"COPYING": "Copyright 2016 Frank.\n"})
        notices = [t for t in part.texts if t[0] == "Notice"]
        self.assertEqual(len(notices), 1)
        self.assertIn("Copyright 2016 Frank.", notices[0][2])
        self.assertEqual(part.declared, "MIT OR Apache-2.0")

    def test_a_sole_unknown_file_of_a_single_licence_is_its_text_and_not_a_notice(self):
        part, _ = self.part("odd", "1.0.0", "MIT", {"LICENSE": "Odd wording, Copyright 2001 Odd.\n"})
        self.assertEqual([t[0] for t in part.texts], ["MIT"])
        self.assertIn("Odd wording", part.texts[0][2])

    def test_the_program_licence_points_at_license_instead_of_repeating_it(self):
        for name, text in (("GPL-3.0-only.txt", GPL), ("LicenseRef-Toolkit-1.0.md", "toolkit terms\n")):
            self.put("toolkit-1.0.0/LICENSES/" + name, text)
        part, problems = self.part("toolkit", "1.0.0", "GPL-3.0-only OR LicenseRef-Toolkit-1.0", {})
        self.assertEqual(problems, [])
        self.assertEqual(part.texts, [("GPL-3.0-only", "the same licence as LICENSE beside this file", "")])
        self.assertEqual(part.references, {"LicenseRef-Toolkit-1.0": "toolkit terms\n"})

    def test_a_licence_reference_without_its_text_is_refused(self):
        part, problems = self.part("toolkit", "1.0.0", "GPL-3.0-only OR LicenseRef-Toolkit-1.0", {})
        self.assertIsNone(part)
        self.assertTrue(any("LicenseRef-Toolkit-1.0" in p for p in problems), problems)

    def test_what_a_release_must_not_be_built_from_is_refused(self):
        cases = {
            "git": dict(source="git+https://example.org/thing#abc"),
            "no checksum": dict(checksum=""),
        }
        for what, change in cases.items():
            with self.subTest(what=what):
                part, problems = self.part("thing", "1.0.0", "MIT", {"LICENSE-MIT": MIT}, **change)
                self.assertIsNone(part)
                self.assertTrue(problems)

    def test_a_crate_without_a_licence_expression_is_refused(self):
        part, problems = self.part("thing", "1.0.0", None, {"LICENSE-MIT": MIT})
        self.assertIsNone(part)
        self.assertTrue(any("clarify" in p for p in problems), problems)

    def test_a_crate_whose_licences_are_all_forbidden_is_refused(self):
        part, problems = self.part("thing", "1.0.0", "SSPL-1.0", {})
        self.assertIsNone(part)
        self.assertTrue(any("allows none" in p for p in problems), problems)


class TestCode(unittest.TestCase):
    """What the Rust scan leaves out because it is not shipped."""

    RUST = textwrap.dedent('''\
        fn real() {}
        #[cfg(test)]
        mod tests {
            const A: &str = "}";
            const B: char = '}';
            const E: char = '\\'';
            const C: &str = r#"} "quoted" }"#;
            // } in a comment
            /* nested /* } */ } */
            fn borrow<'a>(text: &'a str) -> &'a str { text }
            const D: &[u8] = include_bytes!("fixture.bin");
        }
        static KEPT: &str = include_str!("kept.txt");
        #[cfg(test)]
        #[path = "elsewhere.rs"]
        pub(crate) mod declared_tests;
        ''')

    def test_an_inline_test_module_is_taken_out_whatever_braces_it_holds(self):
        code, declared = contents.without_tests(self.RUST)
        self.assertIn("fn real() {}", code)
        self.assertIn('include_str!("kept.txt")', code)
        self.assertNotIn("fixture.bin", code)
        self.assertEqual(declared, ["declared_tests"])

    def test_the_check_fails_when_the_test_module_is_kept(self):
        # The canary: a scan that kept the module would find its fixture.
        self.assertIn("fixture.bin", contents.INCLUDE.findall(contents.code_lines(self.RUST))[0])

    def test_a_brace_that_never_closes_is_refused(self):
        with self.assertRaises(contents.Refused):
            contents.without_tests("#[cfg(test)]\nmod tests {\n    fn open() {\n")

    def test_a_declared_module_lives_beside_its_parent_or_in_its_folder(self):
        folder = os.path.join("crate", "src")
        self.assertEqual(contents.module_places(os.path.join(folder, "lib.rs"), "tests"),
                         (os.path.join(folder, "tests.rs"), os.path.join(folder, "tests")))
        self.assertEqual(contents.module_places(os.path.join(folder, "rules.rs"), "tests"),
                         (os.path.join(folder, "rules", "tests.rs"), os.path.join(folder, "rules", "tests")))


class RustReferences(Tree):
    def build(self):
        self.put("core/src/lib.rs", textwrap.dedent('''\
            mod render;
            #[cfg(test)]
            mod lib_tests;
            static A: &str = include_str!("../../resources/a.json");
            // static B: &str = include_str!("../../resources/commented.json");
            #[cfg(test)]
            mod tests {
                const C: &str = include_str!("../../resources/test-only.json");
            }
            '''))
        self.put("core/src/render.rs", 'const CSS: &str = include_str!("../../resources/style.css");\n')
        self.put("core/src/lib_tests.rs", 'const D: &str = include_str!("../../resources/test-file.json");\n')
        self.put("core/src/tests/more.rs", 'const E: &str = include_str!("../../../resources/more.json");\n')
        self.put("core/src/table.rs", "//! Generated from the data. Do not edit by hand.\n")
        self.put("app/tauri.conf.json", json.dumps({"bundle": {"icon": ["icons/icon.ico", "icons/icon.png"]}}))
        self.put("app/src/main.rs", "fn main() { tauri::Builder::default().run(tauri::generate_context!()); }\n")
        self.put("app/build.rs", textwrap.dedent('''\
            const ICON: &str = "icons/icon.ico";
            // const OLD: &str = "icons/old.png";
            const TEXTS: &str = "../resources/en.json";
            '''))
        return [self.at("core/src"), self.at("app/src"), self.at("app/build.rs")]

    def test_what_the_programs_compile_in_and_nothing_tests_use(self):
        references, generated = contents.rust_references(self.build(), self.root)
        found = sorted((r.source, r.target) for r in references)
        self.assertEqual(found, [
            ("app/build.rs", "app/icons/icon.ico"),
            ("app/src/main.rs", "app/icons/icon.ico"),
            ("app/src/main.rs", "app/icons/icon.png"),
            ("core/src/lib.rs", "resources/a.json"),
            ("core/src/render.rs", "resources/style.css"),
        ])
        self.assertEqual(generated, ["core/src/table.rs"])

    def test_the_tauri_context_without_its_configuration_is_refused(self):
        folders = self.build()
        os.remove(self.at("app/tauri.conf.json"))
        with self.assertRaises(contents.Refused):
            contents.rust_references(folders, self.root)


class MemberSources(Tree):
    def crates(self):
        def target(kind, where):
            return {"kind": [kind], "src_path": self.at(where)}
        by_id = {
            "cli": {"name": "cli", "targets": [target("bin", "apps/cli/src/main.rs"),
                                               target("custom-build", "apps/cli/build.rs"),
                                               target("test", "apps/cli/tests/run.rs")]},
            "core": {"name": "core", "targets": [target("lib", "core/src/lib.rs"),
                                                 target("bin", "core/src/bin/tool.rs")]},
            "spare": {"name": "spare", "targets": [target("lib", "spare/src/lib.rs")]},
            "dep": {"name": "dep", "targets": [target("lib", "registry/dep/src/lib.rs")]},
        }
        return contents.Crates({}, {"cli", "core", "spare"}, {}, by_id, {"cli", "core", "spare"},
                               {"cli": ["core", "dep"], "core": [], "spare": [], "dep": []})

    def test_the_programs_and_the_workspace_packages_they_depend_on(self):
        archive = contents.Archive("tool", "cli", "s", "linux", "amd64", "t", "tar.gz")
        self.assertEqual(contents.member_sources(self.crates(), [archive]),
                         [self.at("apps/cli/src"), self.at("core/src"), self.at("apps/cli/build.rs")])

    def test_a_program_that_is_no_package_of_the_workspace_is_refused(self):
        archive = contents.Archive("tool", "gone", "s", "linux", "amd64", "t", "tar.gz")
        with self.assertRaises(contents.Refused):
            contents.member_sources(self.crates(), [archive])


class Pages(Tree):
    def build(self):
        self.put("apps/desktop/src/main.tsx", textwrap.dedent('''\
            import "./theme/fonts.css";
            import App from "./App";
            import data from "../../../resources/en.json";
            import extra from "./extra";
            import type { UserConfig } from "vite";
            export type { Plugin } from "vite";
            import { invoke } from "@tauri-apps/api/core";
            import { useState } from "react";
            import { readFileSync } from "node:fs";
            // import "./gone.css";
            /* import "./also-gone.css"; */
            '''))
        self.put("apps/desktop/src/App.tsx", "export default function App() { return null; }\n")
        self.put("apps/desktop/src/extra.json", "{}\n")
        self.put("apps/desktop/src/theme/fonts.css", textwrap.dedent('''\
            @font-face { src: url("./fonts/A.ttf") format("truetype"); }
            /* url(./fonts/commented.ttf) */
            .x { background: url(data:image/png;base64,AAAA); }
            '''))
        self.put("apps/desktop/src/main.test.ts", 'import "./only-tests.css";\nimport { x } from "left-pad";\n')
        return self.at("apps/desktop/src")

    def test_what_the_pages_import_that_is_not_code(self):
        found = sorted((r.source, r.target) for r in contents.page_references(self.build(), self.root))
        self.assertEqual(found, [
            ("apps/desktop/src/main.tsx", "apps/desktop/src/extra.json"),
            ("apps/desktop/src/main.tsx", "apps/desktop/src/theme/fonts.css"),
            ("apps/desktop/src/main.tsx", "resources/en.json"),
            ("apps/desktop/src/theme/fonts.css", "apps/desktop/src/theme/fonts/A.ttf"),
        ])

    def test_the_packages_the_pages_import_without_types_and_node(self):
        self.assertEqual(contents.page_packages(self.build(), self.root),
                         [("apps/desktop/src/main.tsx", "@tauri-apps/api"), ("apps/desktop/src/main.tsx", "react")])

    def test_a_package_the_pages_import_has_to_be_one_the_lock_ships(self):
        npm = contents.Npm({"react": {}, "vite": {"dev": True}}, {}, ["react"], {})
        problems = contents.check_page_packages([("a.tsx", "react"), ("b.tsx", "vite"), ("c.tsx", "left-pad")], npm)
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("development tool", problems[0])
        self.assertIn("does not install", problems[1])


class Register(unittest.TestCase):
    def component(self, name, *paths, derived=(), own=True):
        return contents.Component(name, "", "GPL-3.0-only", "", "here", ("gui",),
                                  tuple((p, None) for p in paths), tuple(derived), own)

    def reference(self, target, source="src/main.rs", written=None):
        return contents.Reference(source, written or target, target)

    def check(self, components, references, allowances=(), generated=(), packaged=()):
        return contents.check_register_against_source(components, list(allowances), references, generated, packaged)

    def test_a_register_that_accounts_for_everything_passes(self):
        components = [self.component("Pages", "src/"), self.component("Data", "src/data/"),
                      self.component("Font", "src/fonts/A.ttf"), self.component("Table", derived=["src/table.rs"])]
        references = [self.reference("src/style.css"), self.reference("src/data/one.json"),
                      self.reference("src/fonts/A.ttf")]
        self.assertEqual(self.check(components, references, generated=["src/table.rs"]), [])

    def test_the_longest_directory_entry_is_the_owner(self):
        # The canary: with only the outer entry used, the inner one is reported unused.
        components = [self.component("Pages", "src/"), self.component("Data", "src/data/")]
        problems = self.check(components, [self.reference("src/data/one.json")])
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("'Pages' lists src/", problems[0])

    def test_a_file_compiled_in_and_not_named_is_refused(self):
        problems = self.check([], [self.reference("elsewhere/blob.bin")])
        self.assertTrue(any("elsewhere/blob.bin" in p for p in problems), problems)

    def test_a_font_under_a_directory_entry_has_to_be_named(self):
        problems = self.check([self.component("Pages", "src/")], [self.reference("src/fonts/B.woff2")])
        self.assertTrue(any("font or a picture" in p for p in problems), problems)

    def test_a_generated_table_nobody_names_is_refused(self):
        problems = self.check([], [], generated=["src/other_table.rs"])
        self.assertTrue(any("other_table.rs" in p for p in problems), problems)

    def test_an_entry_nothing_compiles_in_is_refused(self):
        problems = self.check([self.component("Font", "src/fonts/A.ttf")], [])
        self.assertTrue(any("src/fonts/A.ttf" in p and "nothing" in p for p in problems), problems)

    def test_an_allowance_covers_its_reference_and_one_that_matches_nothing_is_refused(self):
        allowance = ("src/main.rs", "tests.json", "a test reads it")
        self.assertEqual(self.check([], [self.reference("tests.json")], allowances=[allowance]), [])
        problems = self.check([], [], allowances=[allowance])
        self.assertTrue(any("matches nothing" in p for p in problems), problems)

    def test_a_file_packed_beside_a_program_counts_as_its_use(self):
        icon = [self.component("Icon", "assets/icon.icns")]
        self.assertEqual(self.check(icon, [], packaged=["assets/icon.icns"]), [])
        problems = self.check(icon, [])
        self.assertTrue(any("icon.icns" in p and "no archive packs it" in p for p in problems), problems)
        problems = self.check([], [], packaged=["assets/icon.icns"])
        self.assertTrue(any("packs assets/icon.icns" in p for p in problems), problems)

    def test_a_packed_file_puts_its_component_into_that_archive_and_no_other(self):
        component = contents.Component("Icon", "", "MIT", "", "here", ("gui",),
                                       (("assets/icon.icns", None),), (), True)
        archive = contents.Archive("cli", "c", "s", "macos", "arm64", "t", "tar.gz")
        self.assertFalse(contents.in_archive(component, archive))
        self.assertTrue(contents.in_archive(component, dataclasses.replace(archive, packaged=("assets/icon.icns",))))
        self.assertTrue(contents.in_archive(component, dataclasses.replace(archive, program="gui")))


class RegisterFile(Tree):
    REGISTER = textwrap.dedent('''\
        schema = 1

        [[components]]
        name = "Font"
        version = "1"
        licence = "LicenseRef-Font"
        licence-text = "fonts/LICENSE-Font.txt"
        source = "https://example.org/font"
        programs = ["gui"]
        files = [{ path = "fonts/font.ttf", sha256 = "%s" }]

        [[components]]
        name = "Data"
        licence = "CC-BY-4.0"
        source = "https://example.org/data"
        programs = ["gui"]
        files = [{ path = "data/" }]
        own = true
        ''')

    def write(self, digest=None, change=lambda text: text):
        font = self.put("fonts/font.ttf", "font bytes")
        self.put("fonts/LICENSE-Font.txt", "font licence\n")
        self.put("data/one.toml", "x = 1\n")
        return self.put(".github/release/components.toml",
                        change(self.REGISTER % (digest or contents.sha256_of(font))))

    def test_somebody_elses_bytes_that_changed_are_refused(self):
        with self.assertRaises(contents.Refused) as caught:
            contents.load_register(self.write(digest="0" * 64), root=self.root, programs={"gui"})
        self.assertTrue(any("digest" in p for p in caught.exception.problems))

    def test_a_licence_reference_needs_its_text(self):
        register = self.write(change=lambda t: t.replace('licence-text = "fonts/LICENSE-Font.txt"\n', ""))
        with self.assertRaises(contents.Refused):
            contents.load_register(register, root=self.root, programs={"gui"})

    def test_a_component_in_a_program_that_does_not_exist_is_refused(self):
        with self.assertRaises(contents.Refused):
            contents.load_register(self.write(), root=self.root, programs={"cli"})

    def limited(self, line):
        return self.write(change=lambda t: t.replace('files = [{ path = "data/" }]',
                                                     'files = [{ path = "data/" }]\n' + line))

    def test_a_component_limited_to_a_system_no_archive_has_is_refused(self):
        with self.assertRaises(contents.Refused) as caught:
            contents.load_register(self.limited('systems = ["plan9"]'), root=self.root, programs={"gui"},
                                   systems={"windows", "linux"})
        self.assertTrue(any("plan9" in p for p in caught.exception.problems), caught.exception.problems)

    def test_an_empty_list_of_systems_is_refused_rather_than_read_as_every_system(self):
        with self.assertRaises(contents.Refused) as caught:
            contents.load_register(self.limited("systems = []"), root=self.root, programs={"gui"},
                                   systems={"windows"})
        self.assertTrue(any("names no systems" in p for p in caught.exception.problems), caught.exception.problems)

    def test_a_component_limited_to_a_system_is_in_that_systems_archive_only(self):
        components, _ = contents.load_register(self.limited('systems = ["windows"]'), root=self.root,
                                               programs={"gui"}, systems={"windows", "linux"})
        data = next(c for c in components if c.name == "Data")
        font = next(c for c in components if c.name == "Font")

        def on(system):
            return Archive(program="gui", os=system, packaged=())

        self.assertEqual(data.systems, ("windows",))
        self.assertTrue(contents.in_archive(data, on("windows")))
        self.assertFalse(contents.in_archive(data, on("linux")))
        self.assertTrue(contents.in_archive(font, on("linux")), "a component with no systems is on every one")


class BuildCode(Tree):
    def load(self, text):
        return contents.load_build_code(self.put("components.toml", "schema = 1\n" + text))

    def test_an_entry_is_read_whole(self):
        tools = self.load(textwrap.dedent('''\
            [[written-by-build]]
            package = "tool"
            writes = "a helper"
            licence-text = "LICENSE.md"
            ends-before = "# Bundled"
            also = ["THIRD-PARTY"]
            '''))
        self.assertEqual(tools, [contents.BuildCode("tool", "a helper", "LICENSE.md", "# Bundled", ("THIRD-PARTY",))])

    def test_what_an_entry_cannot_be_is_refused(self):
        for text, says in (
                ('[[written-by-build]]\npackage = "tool"\n', "needs a package"),
                ('[[written-by-build]]\npackage = "tool"\nwrites = "x"\nends-before = "#"\n', "no licence-text"),
                ('[[written-by-build]]\npackage = "tool"\nwrites = "x"\nalso = "FILE"\n', "list of file names"),
                ('[[written-by-build]]\npackage = "tool"\nwrites = "x"\n' * 2, "there twice")):
            with self.subTest(says=says):
                with self.assertRaises(contents.Refused) as caught:
                    self.load(text)
                self.assertTrue(any(says in p for p in caught.exception.problems), caught.exception.problems)


class NpmParts(Tree):
    """A package-lock.json and the packages npm installed from it."""

    def entry(self, name, version, **more):
        short = name.rsplit("/", 1)[-1]
        found = {"version": version, "resolved": "%s%s/-/%s-%s.tgz" % (contents.NPM_REGISTRY, name, short, version),
                 "integrity": INTEGRITY, "license": "MIT"}
        found.update(more)
        return found

    def build(self, extra=None, installed=True):
        packages = {
            "": {"name": "app", "version": "0.1.0"},
            "node_modules/@scope/lib": self.entry("@scope/lib", "1.0.0"),
            "node_modules/tool": self.entry("tool", "2.0.0", dev=True),
            "node_modules/helper": self.entry("helper", "1.0.0", dev=True),
            "node_modules/tool/node_modules/helper": self.entry("helper", "0.9.0", dev=True),
        }
        packages.update(extra or {})
        self.put("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": packages}))
        if installed:
            self.put("node_modules/@scope/lib/package.json",
                     json.dumps({"version": "1.0.0", "author": "Ann Author <ann@example.org> (https://x.org)"}))
            self.put("node_modules/@scope/lib/LICENSE", MIT)
            self.put("node_modules/tool/package.json", json.dumps({"version": "2.0.0", "author": {"name": "Tom"}}))
            self.put("node_modules/tool/LICENSE.md", "# Tool\n\n" + MIT + "\n# Bundled\n\n" + APACHE)
            self.put("node_modules/tool/THIRD-PARTY", "Copyright 2020 Evan.\n")

    TOOL = contents.BuildCode("tool", "a helper", "LICENSE.md", "# Bundled", ("THIRD-PARTY",))

    def npm(self, tools=(TOOL,)):
        return contents.load_npm(tools, self.root)

    def part(self, name, npm=None):
        return contents.npm_part(name, npm or self.npm(), ALLOWED, "GPL-3.0-only")

    def test_the_pages_are_built_from_what_is_not_a_development_tool(self):
        self.build()
        npm = self.npm()
        self.assertEqual(npm.shipped, ["@scope/lib"])
        self.assertEqual(list(npm.tools), ["tool"])
        self.assertEqual(npm.paths["helper"], self.at("node_modules/helper"))

    def test_a_package_is_described_from_the_lock_and_its_own_files(self):
        self.build()
        part, problems = self.part("@scope/lib")
        self.assertEqual(problems, [])
        self.assertEqual((part.kind, part.key, part.concluded), (contents.NPM, "npm:@scope/lib@1.0.0", "MIT"))
        self.assertEqual(part.checksum, bytes(range(64)).hex())
        self.assertEqual(part.download, "https://registry.npmjs.org/@scope/lib/-/lib-1.0.0.tgz")
        self.assertEqual(part.authors, ("Ann Author",))
        self.assertEqual(part.texts[0][1], "as the package ships it in LICENSE")
        self.assertEqual(part.comment, "")

    def test_a_tool_gives_the_part_of_its_licence_about_itself_and_what_else_it_names(self):
        self.build()
        part, problems = self.part("tool")
        self.assertEqual(problems, [])
        self.assertEqual([(t[0], t[1]) for t in part.texts],
                         [("MIT", "as the package ships it in LICENSE.md"),
                          ("Notice", "as the package ships it in THIRD-PARTY")])
        self.assertNotIn("Apache License", part.texts[0][2])
        self.assertTrue(part.comment.startswith("Only the code the build writes into the pages: a helper"))
        self.assertEqual(part.authors, ("Tom",))

    def test_a_tool_whose_licence_file_moved_on_is_refused(self):
        self.build()
        moved = dataclasses.replace(self.TOOL, ends_before="# Gone")
        part, problems = self.part("tool", self.npm((moved,)))
        self.assertIsNone(part)
        self.assertTrue(any("# Gone" in p for p in problems), problems)

    def test_what_a_release_must_not_be_built_from_is_refused(self):
        cases = {
            "another registry": self.entry("@scope/lib", "1.0.0", resolved="https://example.org/lib-1.0.0.tgz"),
            "no integrity": self.entry("@scope/lib", "1.0.0", integrity="sha1-abc"),
            "no licence": self.entry("@scope/lib", "1.0.0", license=None),
            "another version installed": self.entry("@scope/lib", "1.0.1"),
            "a link": self.entry("@scope/lib", "1.0.0", link=True),
        }
        for what, entry in cases.items():
            with self.subTest(what=what):
                self.build({"node_modules/@scope/lib": entry})
                part, problems = self.part("@scope/lib")
                self.assertIsNone(part)
                self.assertTrue(problems)

    def test_a_package_npm_did_not_install_asks_for_npm_ci(self):
        self.build(installed=False)
        part, problems = self.part("@scope/lib")
        self.assertIsNone(part)
        self.assertTrue(any("npm ci" in p for p in problems), problems)

    def test_two_copies_of_a_shipped_package_or_a_tool_are_refused(self):
        for key, name in (("node_modules/tool/node_modules/@scope/lib", "@scope/lib"),
                          ("node_modules/helper/node_modules/tool", "tool")):
            with self.subTest(name=name):
                self.build({key: self.entry(name, "0.1.0", dev=name == "tool")})
                with self.assertRaises(contents.Refused) as caught:
                    self.npm()
                self.assertTrue(any("installs %s 2 times" % name in p for p in caught.exception.problems))

    def test_a_tool_the_lock_lacks_or_the_pages_already_use_is_refused(self):
        self.build()
        for tool, says in (("absent", "does not install"), ("@scope/lib", "Remove the entry")):
            with self.subTest(tool=tool):
                with self.assertRaises(contents.Refused) as caught:
                    self.npm((contents.BuildCode(tool, "x"),))
                self.assertTrue(any(says in p for p in caught.exception.problems), caught.exception.problems)

    def test_digests_and_package_urls(self):
        self.assertIsNone(contents.sha512_hex("sha512-notbase64!"))
        self.assertIsNone(contents.sha512_hex("sha512-" + base64.b64encode(b"short").decode()))
        self.assertEqual(contents.npm_purl("@tauri-apps/api", "2.13.0"), "pkg:npm/%40tauri-apps/api@2.13.0")
        self.assertEqual(contents.npm_purl("react", "19.3.1"), "pkg:npm/react@19.3.1")


class VersionCopies(Tree):
    WORKSPACE = contents.Workspace("0.2.0", "https://github.com/x/y", "GPL-3.0-only")

    def build(self, package="0.2.0", lock="0.2.0", root_entry="0.2.0", window=None):
        self.put("package.json", json.dumps({"version": package}))
        self.put("package-lock.json", json.dumps({"version": lock, "packages": {"": {"version": root_entry}}}))
        config = {"productName": "X"}
        if window:
            config["version"] = window
        self.put("apps/desktop/src-tauri/tauri.conf.json", json.dumps(config))

    def test_every_copy_says_the_workspace_version(self):
        self.build()
        self.assertEqual(contents.version_copies(self.WORKSPACE, self.root), [])

    def test_a_copy_left_behind_is_named(self):
        for change, says in ((dict(package="0.1.0"), "package.json says"),
                             (dict(lock="0.1.0"), "package-lock.json says"),
                             (dict(root_entry="0.1.0"), 'under packages[""]'),
                             (dict(window="0.2.0"), "names a version")):
            with self.subTest(says=says):
                self.build(**change)
                problems = contents.version_copies(self.WORKSPACE, self.root)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn(says, problems[0])

    def test_the_window_is_called_by_its_product_name_and_never_by_an_empty_one(self):
        self.build()
        self.assertEqual(contents.window_product_name(self.root), "X")
        for config in ({}, {"productName": " "}, {"productName": 7}):
            with self.subTest(config=config):
                self.put("apps/desktop/src-tauri/tauri.conf.json", json.dumps(config))
                with self.assertRaises(contents.Refused) as refused:
                    contents.window_product_name(self.root)
                self.assertIn("productName", str(refused.exception.problems))


class Archives(Tree):
    ARCHIVES = textwrap.dedent('''\
        schema = 1

        [programs.cli]
        package = "cli-package"
        summary = "the tool"
        macos-bundle-id = "org.example.cli"
        macos-icon = "assets/icon.icns"

        [programs.gui]
        package = "gui-package"
        summary = "the window"
        features = ["custom-protocol"]
        frontend = true
        macos-bundle-id = "org.example.gui"
        macos-icon = "assets/icon.icns"

        [[platforms]]
        os = "windows"
        arch = "amd64"
        target = "x86_64-pc-windows-msvc"
        format = "zip"
        runner = "windows-latest"

        [[platforms]]
        os = "macos"
        arch = "arm64"
        target = "aarch64-apple-darwin"
        format = "tar.gz"
        runner = "macos-latest"
        minimum-os = "11.0"
        ''')

    def load(self, text):
        self.put("assets/icon.icns", "icon bytes")
        return contents.load_archives(self.put(".github/release/archives.toml", text), root=self.root)

    def test_the_bundle_and_its_icon_belong_to_macos_only(self):
        windows, macos = [a for a in self.load(self.ARCHIVES) if a.program == "cli"]
        self.assertEqual((windows.runner, windows.bundle_id, windows.minimum_os, windows.packaged),
                         ("windows-latest", "", "", ()))
        self.assertEqual((macos.runner, macos.bundle_id, macos.minimum_os, macos.packaged),
                         ("macos-latest", "org.example.cli", "11.0", ("assets/icon.icns",)))

    def test_the_window_is_built_with_its_features_after_its_pages(self):
        archives = self.load(self.ARCHIVES)
        gui = [a for a in archives if a.program == "gui"]
        self.assertEqual({(a.features, a.frontend) for a in gui}, {(("custom-protocol",), True)})
        self.assertEqual({(a.features, a.frontend) for a in archives if a.program == "cli"}, {((), False)})

    def test_what_a_platform_or_a_bundle_needs_is_refused_when_missing(self):
        for broken, says in (
                (self.ARCHIVES.replace('runner = "windows-latest"\n', ""), "has no runner"),
                (self.ARCHIVES.replace('minimum-os = "11.0"\n', ""), "minimum-os"),
                (self.ARCHIVES.replace('minimum-os = "11.0"', 'minimum-os = "eleven"'), "minimum-os"),
                (self.ARCHIVES.replace('macos-icon = "assets/icon.icns"\n', "", 1), "has no macos-icon"),
                (self.ARCHIVES.replace('"assets/icon.icns"', '"assets/gone.icns"', 1), "is not there"),
                (self.ARCHIVES.replace('runner = "windows-latest"', 'runner = "windows-latest"\nminimum-os = "10.0"'),
                 "only macOS"),
                (self.ARCHIVES.replace('features = ["custom-protocol"]', 'features = "custom-protocol"'),
                 "list of Cargo feature names"),
                (self.ARCHIVES.replace('features = ["custom-protocol"]', 'features = ["a feature"]'),
                 "list of Cargo feature names"),
                (self.ARCHIVES.replace("frontend = true", 'frontend = "yes"'), "true or false")):
            with self.subTest(says=says):
                with self.assertRaises(contents.Refused) as caught:
                    self.load(broken)
                self.assertTrue(any(says in p for p in caught.exception.problems), caught.exception.problems)

    INSTALLER = textwrap.dedent('''\

        [installer]
        name = "gui-setup"
        os = "windows"
        arch = "amd64"
        product = "The Tool"
        shortcut = "gui"
        ''')

    def installer(self, text):
        self.put("assets/icon.icns", "icon bytes")
        return contents.load_installer(self.put(".github/release/archives.toml", text), root=self.root)

    def test_the_installer_is_named_like_an_archive_and_ends_in_msi(self):
        installer = self.installer(self.ARCHIVES + self.INSTALLER)
        self.assertEqual(installer.file_name("1.2.3"), "gui-setup_1.2.3_windows_amd64.msi")
        self.assertEqual((installer.product, installer.shortcut), ("The Tool", "gui"))

    def test_an_installer_for_no_platform_or_a_shortcut_to_no_program_is_refused(self):
        for broken, says in (
                (self.INSTALLER.replace('os = "windows"', 'os = "plan9"'), "no platform is"),
                (self.INSTALLER.replace('shortcut = "gui"', 'shortcut = "other"'), "is not a program"),
                (self.INSTALLER.replace('name = "gui-setup"', 'name = "Gui Setup"'), "lower case"),
                (self.INSTALLER.replace('product = "The Tool"\n', ""), "has no product"),
                ("", "has no name")):
            with self.subTest(says=says):
                with self.assertRaises(contents.Refused) as caught:
                    self.installer(self.ARCHIVES + broken)
                self.assertTrue(any(says in p for p in caught.exception.problems), caught.exception.problems)


class StandardTexts(Tree):
    def test_an_edited_text_and_an_unlisted_text_are_refused(self):
        self.put("MIT.txt", "the text\n")
        self.put("Extra.txt", "nobody listed me\n")
        self.put("index.toml", 'list = "SPDX License List 3.29.0"\n[sha256]\n"MIT" = "%s"\n' % ("0" * 64))
        problems, listed = contents.check_standard_texts(self.root)
        self.assertEqual(listed, "SPDX License List 3.29.0")
        self.assertEqual(len(problems), 2, problems)

    def test_a_folder_on_another_drive_is_named_whole(self):
        # A Windows runner keeps the checkout on D: and its temporary folder on
        # C:, and no relative path joins two drives.
        self.put("Extra.txt", "nobody listed me\n")
        self.put("index.toml", 'list = "SPDX License List 3.29.0"\n[sha256]\n')
        other_drive = ValueError("path is on mount 'C:', start on mount 'D:'")
        with mock.patch.object(contents.os.path, "relpath", side_effect=other_drive):
            problems, _ = contents.check_standard_texts(self.root)
        self.assertEqual(problems, ["%s/Extra.txt has no digest in index.toml" % self.root.replace(os.sep, "/")])


class Tags(unittest.TestCase):
    WORKSPACE = contents.Workspace("0.1.0", "https://github.com/x/y", "GPL-3.0-only")

    def test_a_release_and_a_candidate(self):
        self.assertEqual(contents.version_of_tag("v0.1.0", self.WORKSPACE), "0.1.0")
        self.assertEqual(contents.version_of_tag("v0.1.0-rc.1", self.WORKSPACE), "0.1.0-rc.1")

    def test_a_tag_that_is_not_a_release_or_another_version_is_refused(self):
        for tag in ("0.1.0", "v0.1", "v0.1.0-", "v0.2.0", "v0.1.0 ", "refs/tags/v0.1.0", None):
            with self.subTest(tag=tag):
                with self.assertRaises(contents.Refused):
                    contents.version_of_tag(tag, self.WORKSPACE)


def crate(name="thing", version="1.0.0+extra", declared="MIT OR LicenseRef-Mine", references=None):
    return contents.Part(
        key="crate:%s@%s" % (name, version), name=name, version=version, declared=declared,
        concluded="MIT", texts=[("MIT", "as the crate ships it in LICENSE", MIT)],
        references={"LicenseRef-Mine": "mine\n"} if references is None else references,
        kind=contents.CRATE, checksum="b" * 64, download="https://crates.io/x")


def package(name="@scope/lib", version="1.0.0", comment=""):
    return contents.Part(
        key="npm:%s@%s" % (name, version), name=name, version=version, declared="MIT", concluded="MIT",
        texts=[("MIT", "as the package ships it in LICENSE", MIT)], references={}, kind=contents.NPM,
        checksum="c" * 128, download="https://registry.npmjs.org/x.tgz", comment=comment)


class Document(unittest.TestCase):
    WORKSPACE = contents.Workspace("0.1.0", "https://github.com/x/y", "GPL-3.0-only")
    ARCHIVE = contents.Archive("tool", "tool-cli", "the tool", "linux", "amd64", "x86_64-unknown-linux-gnu", "tar.gz")

    def document(self, *parts):
        content = contents.Contents(self.ARCHIVE, list(parts))
        return contents.bill_of_materials([content], self.WORKSPACE, "v0.1.0", "0.1.0",
                                          "2026-12-08T00:00:00Z", "abc", "SPDX License List 3.29.0")

    def test_the_document_holds_what_spdx_23_json_names(self):
        document = self.document(crate())
        self.assertEqual(document["spdxVersion"], "SPDX-2.3")
        self.assertEqual(document["name"], "secure-my-website-0.1.0")
        self.assertIn("hasExtractedLicensingInfos", document)
        self.assertNotIn("hasExtractedLicensingInfo", document)
        self.assertEqual(document["creationInfo"]["licenseListVersion"], "3.29")
        names = {p["name"] for p in document["packages"]}
        self.assertEqual(names, {"tool_0.1.0_linux_amd64.tar.gz", "thing"})
        found = next(p for p in document["packages"] if p["name"] == "thing")
        self.assertEqual(found["externalRefs"][0]["referenceLocator"], "pkg:cargo/thing@1.0.0%2Bextra")
        self.assertEqual(found["SPDXID"], "SPDXRef-Crate-thing-1.0.0-extra")
        json.dumps(document)

    def test_an_npm_package_has_its_sha512_its_package_url_and_what_of_it_is_shipped(self):
        document = self.document(package(comment="Only the code the build writes into the pages: x."))
        found = next(p for p in document["packages"] if p["name"] == "@scope/lib")
        self.assertEqual(found["SPDXID"], "SPDXRef-Npm-scope-lib-1.0.0")
        self.assertEqual(found["checksums"], [{"algorithm": "SHA512", "checksumValue": "c" * 128}])
        self.assertEqual(found["externalRefs"][0]["referenceLocator"], "pkg:npm/%40scope/lib@1.0.0")
        self.assertEqual(found["comment"], "Only the code the build writes into the pages: x.")
        self.assertNotIn("comment", next(p for p in self.document(package())["packages"] if p["name"] == "@scope/lib"))

    def test_two_names_that_become_one_identifier_are_refused(self):
        with self.assertRaises(contents.Refused):
            self.document(crate(name="a_b", references={}, declared="MIT"),
                          crate(name="a-b", references={}, declared="MIT"))

    def test_a_licence_reference_without_a_definition_is_refused(self):
        with self.assertRaises(contents.Refused):
            self.document(crate(references={}))

    def test_the_singular_key_would_be_dropped_and_is_refused(self):
        # Asked of the key itself. Moving the definitions under the singular key also
        # leaves the LicenseRef undefined, and a check of that alone would stay green
        # with the key check gone.
        document = self.document(crate())
        document["hasExtractedLicensingInfo"] = document.pop("hasExtractedLicensingInfos")
        problems = contents.validate(document)
        self.assertTrue(any(p.startswith("the document carries hasExtractedLicensingInfo,") for p in problems),
                        problems)

    def test_two_runs_on_one_commit_write_the_same_document(self):
        self.assertEqual(json.dumps(self.document(crate())), json.dumps(self.document(crate())))


class Notices(unittest.TestCase):
    def test_the_notices_name_every_work_and_say_where_each_text_came_from(self):
        workspace = contents.Workspace("0.1.0", "https://github.com/x/y", "GPL-3.0-only")
        archive = contents.Archive("a-program-with-a-long-name", "cli", "the tool", "linux", "amd64", "t", "tar.gz")
        own = contents.Part("component:Data", "Data", "", "CC-BY-4.0", "CC-BY-4.0", [], {}, contents.COMPONENT,
                            own=True)
        bare = contents.Part("crate:bare@1", "bare", "1", "MIT", "MIT",
                             [("MIT", "the standard text, because the crate ships none of its own", MIT)],
                             {}, contents.CRATE, authors=("Ann Author",))
        toolkit = contents.Part("crate:toolkit@2", "toolkit", "2", "GPL-3.0-only", "GPL-3.0-only",
                                [("GPL-3.0-only", "the same licence as LICENSE beside this file", "")], {},
                                contents.CRATE)
        tool = package("tool", "2", comment="Only the code the build writes into the pages: a helper.")
        text = contents.notices(contents.Contents(archive, [bare, toolkit, tool, own]), workspace, "v0.1.0",
                                "0.1.0", "SPDX License List 3.29.0")
        self.assertTrue(text.startswith("Third-party notices for a-program-with-a-long-name 0.1.0 (linux, amd64)\n"))
        self.assertIn("https://github.com/x/y/tree/v0.1.0", text)
        self.assertIn("bare 1: Ann Author", text)
        self.assertIn("GPL-3.0-only, the same licence as LICENSE beside this file", text)
        self.assertIn("Data: CC-BY-4.0", text)
        self.assertIn("  tool 2 (npm)", text)
        self.assertIn("Works the program carries only a part of", text)
        self.assertIn("tool 2 (npm): Only the code the build writes into the pages: a helper.", text)
        self.assertNotIn("GNU GENERAL PUBLIC LICENSE", text)
        self.assertTrue(text.endswith("\n") and not text.endswith("\n\n"))
        prose = text.split("Contents")[0]
        self.assertTrue(all(len(line) <= 78 for line in prose.splitlines()), prose)


class RealTree(unittest.TestCase):
    """The checks that need nothing but the files of this repository."""

    def test_the_archives_are_both_programs_on_three_systems(self):
        archives = contents.load_archives()
        names = sorted(a.name("0.1.0") for a in archives)
        self.assertEqual(names, [
            "secure-my-website-desktop_0.1.0_linux_amd64.tar.gz",
            "secure-my-website-desktop_0.1.0_macos_arm64.tar.gz",
            "secure-my-website-desktop_0.1.0_windows_amd64.zip",
            "secure-my-website_0.1.0_linux_amd64.tar.gz",
            "secure-my-website_0.1.0_macos_arm64.tar.gz",
            "secure-my-website_0.1.0_windows_amd64.zip",
        ])

    def test_only_the_window_carries_the_pages_and_its_production_feature(self):
        for archive in contents.load_archives():
            with self.subTest(archive=archive.name("0.1.0")):
                window = archive.package == "secure-my-website-desktop"
                self.assertEqual(archive.frontend, window)
                self.assertEqual(archive.features, ("custom-protocol",) if window else ())

    def test_every_macos_archive_packs_the_bundle_icon_and_no_other_archive_packs_anything(self):
        for archive in contents.load_archives():
            with self.subTest(archive=archive.name("0.1.0")):
                if archive.os == contents.MACOS:
                    self.assertEqual(archive.packaged, ("apps/desktop/src-tauri/icons/icon.icns",))
                    self.assertTrue(archive.bundle_id.startswith("dev.donislaw.securemywebsite"))
                    self.assertEqual(archive.minimum_os, "11.0")
                else:
                    self.assertEqual((archive.packaged, archive.bundle_id, archive.minimum_os), ((), "", ""))
                self.assertTrue(archive.runner)

    def test_the_window_bundle_has_the_identifier_tauri_gives_the_window(self):
        identifier = contents.read_json(os.path.join(contents.ROOT, contents.WINDOW_CONFIG))["identifier"]
        bundles = {a.bundle_id for a in contents.load_archives()
                   if a.os == contents.MACOS and a.package == "secure-my-website-desktop"}
        self.assertEqual(bundles, {identifier})

    def test_the_icon_is_in_every_window_archive_and_in_the_command_line_on_macos_only(self):
        archives = contents.load_archives()
        components, _ = contents.load_register(programs={a.program for a in archives})
        icon = next(c for c in components if c.name == "Secure My Website icon")
        holding = sorted(a.name("0.1.0") for a in archives if contents.in_archive(icon, a))
        self.assertEqual(holding, ["secure-my-website-desktop_0.1.0_linux_amd64.tar.gz",
                                   "secure-my-website-desktop_0.1.0_macos_arm64.tar.gz",
                                   "secure-my-website-desktop_0.1.0_windows_amd64.zip",
                                   "secure-my-website_0.1.0_macos_arm64.tar.gz"])

    def test_the_command_lines_compiled_icon_is_in_its_windows_archive_only(self):
        # secure-my-website.exe wears the window's icon through a resource
        # script, which is compiled on Windows alone. On macOS the bundle's .icns
        # is the other component, and on Linux the command line has no icon.
        archives = contents.load_archives()
        components, _ = contents.load_register(programs={a.program for a in archives},
                                               systems={a.os for a in archives})
        icon = next(c for c in components if c.name == "Secure My Website icon, in the command line")
        holding = sorted(a.name("0.1.0") for a in archives if contents.in_archive(icon, a))
        self.assertEqual(holding, ["secure-my-website_0.1.0_windows_amd64.zip"])

    def test_the_installer_carries_both_windows_programs_and_starts_the_window(self):
        installer = contents.load_installer()
        self.assertEqual(installer.file_name("0.1.0"), "secure-my-website-setup_0.1.0_windows_amd64.msi")
        on_its_platform = sorted(a.program for a in contents.load_archives()
                                 if (a.os, a.arch) == (installer.os, installer.arch))
        self.assertEqual(on_its_platform, ["secure-my-website", "secure-my-website-desktop"])
        self.assertEqual(installer.shortcut, "secure-my-website-desktop")

    def test_the_installer_names_the_product_the_programs_name_themselves(self):
        # Both programs put the product name of tauri.conf.json into their file
        # details, the window through Tauri and the command line through its
        # build script. Two copies, held together here.
        config = contents.read_json(os.path.join(contents.ROOT, contents.WINDOW_CONFIG))
        self.assertEqual(contents.load_installer().product, config["productName"])

    def test_every_copy_of_the_version_says_the_workspace_version(self):
        self.assertEqual(contents.version_copies(contents.load_workspace()), [])

    def test_the_pages_import_only_packages_the_lock_ships(self):
        npm = contents.load_npm(contents.load_build_code())
        imports = contents.page_packages(os.path.join(contents.ROOT, contents.PAGES))
        self.assertTrue(imports)
        self.assertEqual(contents.check_page_packages(imports, npm), [])

    def test_the_standard_texts_are_the_published_bytes(self):
        problems, listed = contents.check_standard_texts()
        self.assertEqual(problems, [])
        self.assertTrue(listed.startswith("SPDX License List"))

    def test_every_licence_deny_toml_allows_has_a_standard_text(self):
        # GPL-3.0-only is LICENSE itself. The one MPL-2.0 crate ships its own
        # text, as licence-texts/index.toml says, and a crate that stopped doing
        # so would be refused by `contents.py check` rather than given a guess.
        without = {contents.load_workspace().licence, "MPL-2.0"}
        for licence in contents.allowed_licences():
            for part in contents.parts_of(licence):
                with self.subTest(licence=part):
                    if part not in without:
                        self.assertIsNotNone(contents.standard_text(part))


if __name__ == "__main__":
    unittest.main()
