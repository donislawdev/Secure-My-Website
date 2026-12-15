"""Tests for feeds.py, which renders the WinGet manifests and Chocolatey packages.

Run from the root of the repository:

    python3 -m unittest discover -s .github/scripts -p "test_feeds.py"

None of these needs Windows, PowerShell, git or the network. The release is a
folder of made-up files with real checksums, and what a Windows machine would
say about a signature, a version or an installer database is made up too. Each
test is about a way a package could go out wrong while rendering looks fine.
"""
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import unittest
import zipfile

import contents
import feeds
import release
from contents import Refused

# A version the changelog dates, so these tests do not depend on the version
# the workspace carries today: the packages are made for a published release.
with open(feeds.CHANGELOG, encoding="utf-8") as _handle:
    VERSION, DATE = re.search(r"(?m)^## \[(\d+\.\d+\.\d+)\] - (\d{4}-\d{2}-\d{2})\s*$", _handle.read()).groups()
TAG = "v" + VERSION
INSTALLER = contents.load_installer()
ARCHIVES = release.archives_for(INSTALLER.os)


def answering(code=0):
    """A stand-in for subprocess.run, here only for git cat-file."""
    def run(command, **kw):
        return subprocess.CompletedProcess(command, code, "", "")
    return run


def windows(signature=None, version=VERSION, installer=None):
    """What a Windows machine would say: per file, so one test can make one
    file wrong and keep the rest right."""
    return (lambda path: list((signature or {}).get(os.path.basename(path).split("-", 1)[-1], [])),
            lambda path: version,
            lambda path, tag: list(installer or []))


class Release:
    """A downloaded release: the installer, both archives and the checksums."""

    def __init__(self, folder, programs=None, sums_of=None):
        self.folder = folder
        files = {INSTALLER.file_name(VERSION): b"an installer"}
        for archive in ARCHIVES:
            path = os.path.join(folder, archive.name(VERSION))
            with zipfile.ZipFile(path, "w") as packed:
                for name in (programs or {}).get(archive.program, [archive.program + ".exe", "LICENSE"]):
                    packed.writestr(name, b"the program " + name.encode())
        with open(os.path.join(folder, INSTALLER.file_name(VERSION)), "wb") as handle:
            handle.write(files[INSTALLER.file_name(VERSION)])
        names = [INSTALLER.file_name(VERSION)] + [a.name(VERSION) for a in ARCHIVES]
        self.digests = {name: contents.sha256_of(os.path.join(folder, name)) for name in names}
        listed = dict(self.digests, **(sums_of or {}))
        with open(os.path.join(folder, release.SUMS), "w", encoding="utf-8", newline="\n") as handle:
            handle.write("".join("%s  %s\n" % (digest, name) for name, digest in sorted(listed.items())))


class FeedsTest(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.mkdtemp(prefix="smw-feeds-test-")
        self.addCleanup(shutil.rmtree, self.temp, True)
        self.folder = os.path.join(self.temp, "published")
        os.mkdir(self.folder)
        self.out = os.path.join(self.temp, "feeds")

    def render(self, checks=None, tag=TAG, run=None):
        return feeds.render(tag, self.folder, self.out, checks or windows(), run or answering())

    def read(self, name):
        with open(os.path.join(self.out, *name.split("/")), encoding="utf-8", newline="") as handle:
            return handle.read()

    def assertNothingWritten(self):
        self.assertFalse(os.path.exists(self.out))
        self.assertEqual(os.listdir(self.temp), ["published"])

    # ----------------------------------------------------------------------- #

    def test_a_release_renders_four_packages_from_its_own_files(self):
        made = Release(self.folder)
        written = self.render()
        window = "winget/manifests/d/DonislawDev/SecureMyWebsite/%s/DonislawDev.SecureMyWebsite" % VERSION
        cli = "winget/manifests/d/DonislawDev/SecureMyWebsite/CLI/%s/DonislawDev.SecureMyWebsite.CLI" % VERSION
        self.assertEqual(sorted(written), sorted([
            window + ".yaml", window + ".locale.en-US.yaml", window + ".installer.yaml",
            cli + ".yaml", cli + ".locale.en-US.yaml", cli + ".installer.yaml",
            "chocolatey/secure-my-website/secure-my-website.nuspec",
            "chocolatey/secure-my-website/tools/chocolateyinstall.ps1",
            "chocolatey/secure-my-website/tools/chocolateyuninstall.ps1",
            "chocolatey/secure-my-website-cli/secure-my-website-cli.nuspec",
            "chocolatey/secure-my-website-cli/tools/chocolateyinstall.ps1"]))
        for name in written:
            text = self.read(name)
            self.assertTrue(text.isascii(), name)
            self.assertNotIn("\r", text, name)
            self.assertNotIn("{{", text, name)
        self.assertEqual(os.listdir(self.temp), sorted(["feeds", "published"]))

        msi = INSTALLER.file_name(VERSION)
        window_zip = next(a for a in ARCHIVES if a.program == INSTALLER.shortcut).name(VERSION)
        cli_zip = next(a for a in ARCHIVES if a.program != INSTALLER.shortcut).name(VERSION)
        installer = self.read(window + ".installer.yaml")
        # The installer comes first, so WinGet picks it unless asked for --scope user.
        self.assertLess(installer.index("InstallerType: wix"), installer.index("InstallerType: zip"))
        self.assertIn("InstallerSha256: " + made.digests[msi].upper(), installer)
        self.assertIn("InstallerSha256: " + made.digests[window_zip].upper(), installer)
        self.assertIn("UpgradeCode: '{%s}'" % feeds.build_msi.UPGRADE_CODE, installer)
        self.assertIn("ReleaseDate: " + DATE, installer)
        self.assertIn("InstallerSha256: " + made.digests[cli_zip].upper(), self.read(cli + ".installer.yaml"))
        self.assertIn("/releases/download/%s/%s" % (TAG, msi), self.read("chocolatey/secure-my-website/tools/chocolateyinstall.ps1"))
        self.assertIn("@%s/%s</iconUrl>" % (TAG, feeds.ICON), self.read("chocolatey/secure-my-website/secure-my-website.nuspec"))
        # Each feed says how to start the program in its own words.
        self.assertIn("--scope user", self.read(window + ".locale.en-US.yaml"))
        self.assertNotIn("--scope user", self.read("chocolatey/secure-my-website/secure-my-website.nuspec"))

    def test_a_file_that_does_not_hash_to_its_line_is_refused_and_nothing_is_written(self):
        Release(self.folder, sums_of={INSTALLER.file_name(VERSION): hashlib.sha256(b"another").hexdigest()})
        with self.assertRaises(Refused) as refused:
            self.render()
        self.assertIn(INSTALLER.file_name(VERSION), refused.exception.problems[0])
        self.assertNothingWritten()

    def test_every_answer_from_windows_that_is_wrong_is_named_in_one_refusal(self):
        Release(self.folder)
        checks = windows(signature={ARCHIVES[0].program + ".exe": ["not signed by the pinned certificate"]},
                         version="0.0.1", installer=["the installer carries version 0.0.1"])
        with self.assertRaises(Refused) as refused:
            self.render(checks)
        said = "\n".join(refused.exception.problems)
        self.assertIn("not signed by the pinned certificate", said)
        self.assertIn("the installer carries version 0.0.1", said)
        self.assertEqual(said.count("is version '0.0.1'"), len(ARCHIVES))
        self.assertNothingWritten()

    def test_an_archive_without_the_program_a_package_starts_is_refused(self):
        program = ARCHIVES[0].program
        Release(self.folder, programs={program: ["bin/" + program + ".exe", "LICENSE"]})
        with self.assertRaises(Refused) as refused:
            self.render()
        self.assertIn("holds no %s.exe" % program, refused.exception.problems[0])
        self.assertNothingWritten()

    def test_a_release_candidate_or_a_tag_that_is_not_one_gets_no_packages(self):
        Release(self.folder)
        for tag in (TAG + "-rc.1", VERSION, "v1.2", "latest", ""):
            with self.subTest(tag=tag), self.assertRaises(Refused):
                self.render(tag=tag)
        self.assertNothingWritten()

    def test_an_icon_the_tag_does_not_hold_is_refused(self):
        Release(self.folder)
        with self.assertRaises(Refused) as refused:
            self.render(run=answering(128))
        self.assertIn(feeds.ICON, refused.exception.problems[0])
        self.assertNothingWritten()

    def test_the_packages_go_to_a_new_folder_outside_the_repository(self):
        Release(self.folder)
        with self.assertRaises(Refused):
            feeds.render(TAG, self.folder, os.path.join(contents.ROOT, "feeds-out"), windows(), answering())
        self.assertFalse(os.path.exists(os.path.join(contents.ROOT, "feeds-out")))
        os.mkdir(self.out)
        with self.assertRaises(Refused):
            self.render()
        self.assertEqual(os.listdir(self.out), [])

    def test_a_folder_made_while_rendering_is_not_mixed_into(self):
        files = {"chocolatey/x/x.nuspec": "<package/>\n"}
        os.mkdir(self.out)
        with open(os.path.join(self.out, "theirs.txt"), "w", encoding="utf-8") as handle:
            handle.write("written by another run\n")
        with self.assertRaises(Refused):
            feeds.write_all(self.out, files)
        self.assertEqual(os.listdir(self.out), ["theirs.txt"])
        self.assertEqual(sorted(os.listdir(self.temp)), ["feeds", "published"])

    # ----------------------------------------------------------------------- #

    def test_a_value_that_would_break_a_file_is_refused(self):
        for value in ("it's", 'a "quote"', "a `tick`", "$env:PATH", "<b>", "a & b", "{{X}}", "two\nlines", "caf" + chr(0xE9), ""):
            with self.subTest(value=value), self.assertRaises(Refused):
                feeds.checked({"TITLE": value}, "window")
        feeds.checked({"DESCRIPTION": "one\n\nthree", "TITLE": "Secure My Website"}, "window")

    def test_a_value_of_several_lines_takes_the_indentation_of_its_line(self):
        used = set()
        out = feeds.expand("t", "Description: |-\n  {{D}}\nTags:\n{{T}}\nName: '{{N}}'\n",
                           {"D": "one\n\nthree", "T": "- a\n- b", "N": "x"}, used)
        self.assertEqual(out, "Description: |-\n  one\n\n  three\nTags:\n- a\n- b\nName: 'x'\n")
        self.assertEqual(used, {"D", "T", "N"})

    def test_a_template_that_asks_for_an_unknown_value_is_refused(self):
        with self.assertRaises(Refused) as refused:
            feeds.expand("winget/x.yaml.in", "A: {{KNOWN}}\nB: {{MISSING}}\n", {"KNOWN": "k"}, set())
        self.assertIn("MISSING", refused.exception.problems[0])

    def test_a_template_that_lost_a_line_is_refused(self):
        # Canary: the real templates render, then the same templates with one
        # placeholder removed have to be refused, or the check would not see
        # a value no template asks for.
        made = Release(self.folder)
        copy = os.path.join(self.temp, "templates")
        shutil.copytree(feeds.FEEDS, copy)
        package = feeds.packages(INSTALLER.product, "A sentence", VERSION, TAG, made.digests, ARCHIVES, INSTALLER,
                                 "https://example.invalid/download")[1]
        shared = {key: "x" for key in ("VERSION", "RELEASE_DATE", "WINGET_SCHEMA", "PUBLISHER", "REPO_URL",
                                       "ISSUES_URL", "PROJECT_URL", "LICENSE", "LICENSE_URL", "COPYRIGHT",
                                       "RELEASE_NOTES_URL", "PACKAGE_SOURCE_URL", "ICON_URL")}
        feeds.rendered_files(package, shared, VERSION, copy)
        path = os.path.join(copy, "chocolatey", "package.nuspec.in")
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(re.sub(r"(?m)^.*\{\{ICON_URL\}\}.*\n", "", text))
        with self.assertRaises(Refused) as refused:
            feeds.rendered_files(package, shared, VERSION, copy)
        self.assertIn("ICON_URL", refused.exception.problems[0])

    def test_what_the_repository_says_about_itself_is_read_once(self):
        self.assertEqual(feeds.release_date("1.2.3", "## [Unreleased]\n\n## [1.2.3] - 2026-01-02\n"), "2026-01-02")
        for text in ("## [1.2.3]\n", "## [1.2.3] - 2026-01-02\n## [1.2.3] - 2026-01-03\n", ""):
            with self.subTest(text=text), self.assertRaises(Refused):
                feeds.release_date("1.2.3", text)
        self.assertEqual(feeds.site_address('baseURL = "https://example.invalid/"\n'), "https://example.invalid/")
        with self.assertRaises(Refused):
            feeds.site_address('baseURL = "http://example.invalid/"\n')
        sign = feeds.COPYRIGHT_SIGN
        self.assertEqual(feeds.copyright_line({"bundle": {"copyright": "Copyright %s 2026 Someone. GPL-3.0-only" % sign}}),
                         "Copyright (c) 2026 Someone")
        with self.assertRaises(Refused):
            feeds.copyright_line({"bundle": {}})
        self.assertEqual(feeds.shortcut_sentence('<Shortcut Id="a" Description="Do it" />'), "Do it")
        with self.assertRaises(Refused):
            feeds.shortcut_sentence('<Shortcut Id="a" />')


if __name__ == "__main__":
    unittest.main()
