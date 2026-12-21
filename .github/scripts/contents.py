#!/usr/bin/env python3
"""What the release archives contain that somebody else wrote: the bill of
materials published beside them, and the licence notices that travel inside.

    python3 .github/scripts/contents.py check
    python3 .github/scripts/contents.py sbom --tag v0.2.0 --out verify-secure-my-website_0.2.0.spdx.json
    python3 .github/scripts/contents.py notices --tag v0.2.0 --program secure-my-website --os windows --out THIRD-PARTY-NOTICES.txt

`check` does everything for every archive and writes nothing. It is what CI
runs, so a change that would make a release unable to describe itself fails on
its pull request rather than on the day of the release. It needs the crates
fetched by Cargo and the npm packages installed by `npm ci`, because the
notices quote the licence files inside them.

Three sources, each for what it knows
-------------------------------------
The crates come from Cargo. `cargo tree` is asked which crates are compiled into
each program for each target, without build scripts and procedural macros,
which run on the build machine and are not shipped. That is the build's own
input list, resolved with the same features as a build of that one program, so
it is neither a guess nor a scan of the finished binary. A scan of a built
artefact misses what packaging stripped and assigns licences by guessing, and a
register written by hand for some 300 crates would be wrong after the first
dependency update. Each crate's licence is read from its manifest, its digest
from Cargo.lock.

The window's pages are built by Vite from apps/desktop and compiled into the
window by Tauri. The npm packages they are built from come from
package-lock.json: every package that is not marked as a development tool. Each
one's licence is read from the lock file, its digest too, and its licence text
from the package npm installed.

Everything else is in .github/release/components.toml: files compiled in
through `include_bytes!`, `include_str!`, the Tauri context or a resource
script, files the window's pages import, and files that
.github/release/archives.toml packs into an archive beside a program, such as
the icon of a macOS bundle. That list is policed, not trusted. The source of the
programs, Rust and pages alike, is searched for every such reference, and one
the register does not account for is refused, and so is an entry that points at
nothing. Test code is left out of that search, because it is not shipped. A
packed file is listed for the archives it is packed into and for no other.

Which licence, and which text
-----------------------------
A crate offered under a choice of licences (`MIT OR Apache-2.0`) is used under
one of them, and the notices give that one. The choice is mechanical: the
licences deny.toml allows, in the order it lists them, and among those the
first whose text the crate ships, so that the notice carries the crate's own
copyright line. A crate that ships no text for any allowed choice gets the
standard text of the first one, from .github/release/licence-texts, and the
notice says so. A crate with no allowed choice at all, or none that can be
given a text, is refused rather than described.

What is refused, and why that is the useful answer
--------------------------------------------------
A bill of materials that leaves out what it could not see is worse than none,
because it reads as complete. So every gap is a refusal, all of them are listed
in one run, and nothing is written when there is one.
"""
import argparse
import base64
import dataclasses
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RELEASE = os.path.join(ROOT, ".github", "release")
TEXTS = os.path.join(RELEASE, "licence-texts")

CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
NPM_REGISTRY = "https://registry.npmjs.org/"
NOTICES_NAME = "THIRD-PARTY-NOTICES.txt"
PROJECT = "secure-my-website"
TOOL = "secure-my-website-contents-1"
EXTRACTED = "hasExtractedLicensingInfos"
# The top-level keys of an SPDX 2.3 JSON document this script may write.
DOCUMENT_KEYS = {"spdxVersion", "dataLicense", "SPDXID", "name", "documentNamespace",
                 "creationInfo", "comment", "packages", "relationships", EXTRACTED}
SUPPLIER = "Organization: DonislawDev"

# Where a crate keeps its licence texts. The REUSE layout, LICENSES/<id>.<ext>,
# names the licence by its file name and is read first. Anything else at the top
# of the crate whose name starts like this is read and recognised by what it says.
LICENCE_FILE = re.compile(r"^(licen[cs]e|copying|unlicense|copyright|notice)", re.IGNORECASE)

# What a licence text says that no other one does. Lower case, with runs of white
# space folded into one and typographic quotes made plain, which is how a text is
# compared. Several may match one file, which is how a file holding two licences
# is recognised as both.
SIGNATURES = (
    ("Apache-2.0", ("apache license", "version 2.0, january 2004")),
    ("MIT", ("permission is hereby granted, free of charge, to any person obtaining a copy",)),
    ("BSL-1.0", ("boost software license",)),
    ("Unicode-3.0", ("unicode license v3",)),
    ("Zlib", ("this software is provided 'as-is', without any express or implied warranty",
              "altered source versions must be plainly marked")),
    ("ISC", ("permission to use, copy, modify, and/or distribute this software for any purpose "
             "with or without fee is hereby granted, provided that the above copyright notice",)),
    ("BSD-3-Clause", ("redistribution and use in source and binary forms", "neither the name")),
    ("BSD-2-Clause", ("redistribution and use in source and binary forms",)),
    ("CC0-1.0", ("cc0 1.0 universal",)),
    ("Unlicense", ("this is free and unencumbered software released into the public domain",)),
    ("GPL-3.0-only", ("gnu general public license", "version 3, 29 june 2007")),
    ("LLVM-exception", ("llvm exceptions to the apache 2.0 license",)),
    ("MPL-2.0", ("mozilla public license version 2.0",)),
)
# Typographic quotes some licence files use, made plain before a text is compared.
# Spelled as code points, so no editor can turn them into the characters they name.
TYPOGRAPHIC_QUOTES = ((chr(0x2019), "'"), (chr(0x2018), "'"), (chr(0x201C), '"'), (chr(0x201D), '"'))
ZERO_BSD = ("permission to use, copy, modify, and/or distribute this software for any purpose "
            "with or without fee is hereby granted")

# Source references that compile a file into a program, and the marker a
# generated table opens with. Read from the source of the programs only: tests,
# examples and benches are not shipped, and neither is a module behind
# #[cfg(test)] or a file named tests.rs or ending in _tests.rs, which is how
# this workspace keeps its unit tests.
INCLUDE = re.compile(r'include_(?:bytes|str)!\(\s*"([^"]+)"\s*\)')
# The Tauri context compiles in the window's pages and the icons tauri.conf.json
# names. The pages are described by their own scan, the icons by this marker.
TAURI_CONTEXT = re.compile(r"\bgenerate_context!\s*\(")
TAURI_CONFIG = "tauri.conf.json"
# A build script compiles a file in when it hands it to a resource compiler:
# the icon of a Windows program. Any string literal naming such a file counts.
BUILD_SCRIPT_FILE = re.compile(r'"([^"]+\.(?:ico|png|icns|bmp|rc|manifest))"')
TEST_MODULE = re.compile(r"#\[cfg\(test\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*([;{])")
GENERATED = "//! Generated from "
NOT_SHIPPED_DIRS = {"tests", "examples", "benches", "target"}

# What the window's pages import that is not code: a style sheet, data, a font
# or a picture. A bare name such as "react" is an npm package, which
# package-lock.json describes, so only a path is a reference here.
PAGE_SOURCES = (".ts", ".tsx", ".css")
PAGE_TESTS = re.compile(r"\.test\.tsx?$")
PAGE_IMPORT = re.compile(r"""(?:\bfrom|\bimport)\s+["']([./][^"']*)["']""")
PAGE_URL = re.compile(r"""url\(\s*["']?([^"')]+?)["']?\s*\)""")
PAGE_CODE = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
# Files whose authorship cannot be read from them. A directory entry in the
# register covers text files only, so each of these has to be named on its own.
OPAQUE = (".ttf", ".otf", ".woff", ".woff2", ".png", ".jpg", ".jpeg", ".gif", ".webp",
          ".ico", ".icns", ".bmp")


class Refused(Exception):
    """Every reason a release cannot be described, collected rather than raised one by one."""

    def __init__(self, problems):
        self.problems = list(problems)
        super().__init__("\n".join(self.problems))


def read_toml(path):
    with open(path, "rb") as handle:
        return tomllib.load(handle)


def relative(path):
    """The path from the root of the repository, for a sentence. A path on
    another drive has none (a Windows runner keeps the checkout on D: and its
    temporary folder on C:), and is named whole."""
    try:
        return os.path.relpath(path, ROOT).replace(os.sep, "/")
    except ValueError:
        return path.replace(os.sep, "/")


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


# --------------------------------------------------------------------------- #
# what the workspace and the release say about themselves
# --------------------------------------------------------------------------- #

@dataclasses.dataclass(frozen=True)
class Workspace:
    version: str
    repository: str
    licence: str


def load_workspace(root=ROOT):
    package = read_toml(os.path.join(root, "Cargo.toml")).get("workspace", {}).get("package", {})
    missing = [key for key in ("version", "repository", "license") if key not in package]
    if missing:
        raise Refused(["the workspace Cargo.toml has no %s under [workspace.package]" % ", ".join(missing)])
    return Workspace(package["version"], package["repository"].rstrip("/"), package["license"])


PACKAGE_JSON = "package.json"
PACKAGE_LOCK = "package-lock.json"
WINDOW_CONFIG = os.path.join("apps", "desktop", "src-tauri", TAURI_CONFIG)
# The window's pages, which Vite builds and the Tauri context compiles in.
PAGES = os.path.join("apps", "desktop", "src")


def read_json(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def version_copies(workspace, root=ROOT):
    """Problems with the other places that carry the version of the programs.

    The window's About screen prints the version of package.json, and npm keeps
    it twice in package-lock.json. tauri.conf.json says none, so Tauri takes the
    one from Cargo. A copy that was not moved with the workspace would put one
    number on the release page and another in the program."""
    problems = []
    package = read_json(os.path.join(root, PACKAGE_JSON))
    lock = read_json(os.path.join(root, PACKAGE_LOCK))
    for where, found in ((PACKAGE_JSON, package.get("version")),
                         (PACKAGE_LOCK, lock.get("version")),
                         (PACKAGE_LOCK + ' under packages[""]', lock.get("packages", {}).get("", {}).get("version"))):
        if found != workspace.version:
            problems.append("%s says version %r, and the workspace Cargo.toml says %s. Move them together."
                            % (where, found, workspace.version))
    if "version" in read_json(os.path.join(root, WINDOW_CONFIG)):
        problems.append("%s names a version. Leave it out, so Tauri takes the one from Cargo and the "
                        "version stays in one place." % WINDOW_CONFIG.replace(os.sep, "/"))
    return problems


def window_product_name(root=ROOT):
    """The name of the window as its tauri.conf.json gives it. Tauri names the
    window's own menus with it, so its macOS bundle carries the same name and
    the menu bar agrees with the menus under it."""
    path = os.path.join(root, WINDOW_CONFIG)
    name = read_json(path).get("productName")
    if not isinstance(name, str) or not name.strip():
        raise Refused(["%s names no productName, and the macOS bundle of the window is called by it"
                       % relative(path)])
    return name


TAG = re.compile(r"^v(\d+\.\d+\.\d+)(-[0-9A-Za-z][0-9A-Za-z.-]*)?$")


def version_of_tag(tag, workspace):
    """The version a tag releases, refused unless its base is the workspace's."""
    found = TAG.match(tag or "")
    if not found:
        raise Refused(["%r is not a release tag: it has to read v<major>.<minor>.<patch>, "
                       "with an optional -suffix for a release candidate" % tag])
    if found.group(1) != workspace.version:
        raise Refused(["the tag %s releases %s, and the workspace Cargo.toml says %s. "
                       "One of them was not moved." % (tag, found.group(1), workspace.version)])
    return tag[1:]


MACOS = "macos"


@dataclasses.dataclass(frozen=True)
class Archive:
    program: str
    package: str
    summary: str
    os: str
    arch: str
    target: str
    format: str
    runner: str = ""
    # The oldest macOS the program promises to start on, and the .app bundle it
    # goes into there. Empty on the other systems, which have no bundle.
    minimum_os: str = ""
    bundle_id: str = ""
    # Files the packaging puts into the archive beside the program, rather than
    # compiled into it, as paths from the root of the repository.
    packaged: tuple = ()
    # The Cargo features the release build turns on, and whether the program
    # carries the window's pages, which are built before Cargo compiles them in.
    features: tuple = ()
    frontend: bool = False

    def name(self, version):
        return "%s_%s_%s_%s.%s" % (self.program, version, self.os, self.arch, self.format)


def load_archives(path=os.path.join(RELEASE, "archives.toml"), root=ROOT):
    data = read_toml(path)
    problems = []
    if data.get("schema") != 1:
        problems.append("%s: schema %r, and this script reads 1" % (relative(path), data.get("schema")))
    programs = data.get("programs") or {}
    platforms = data.get("platforms") or []
    if not programs:
        problems.append("%s names no programs" % relative(path))
    if not platforms:
        problems.append("%s names no platforms" % relative(path))
    bundles = any(platform.get("os") == MACOS for platform in platforms)
    for name, program in programs.items():
        for key in ("package", "summary", "macos-bundle-id") + (("macos-icon",) if bundles else ()):
            if not program.get(key):
                problems.append("program %s has no %s" % (name, key))
        icon = program.get("macos-icon")
        if icon and not os.path.isfile(os.path.join(root, icon)):
            problems.append("program %s: its macos-icon %s is not there" % (name, icon))
        features = program.get("features", [])
        if not isinstance(features, list) or not all(isinstance(f, str) and re.fullmatch(r"[A-Za-z0-9_-]+", f)
                                                     for f in features):
            problems.append("program %s: features has to be a list of Cargo feature names, and is %r"
                            % (name, features))
        if not isinstance(program.get("frontend", False), bool):
            problems.append("program %s: frontend has to be true or false" % name)
    seen = set()
    for platform in platforms:
        for key in ("os", "arch", "target", "format", "runner"):
            if not platform.get(key):
                problems.append("a platform has no %s: %r" % (key, platform))
        if platform.get("format") not in ("zip", "tar.gz"):
            problems.append("platform %s has format %r, and an archive is a zip or a tar.gz"
                            % (platform.get("os"), platform.get("format")))
        if platform.get("os") == MACOS and not re.fullmatch(r"\d+\.\d+", platform.get("minimum-os", "")):
            problems.append("platform macos has minimum-os %r, and macOS is told a version "
                            "such as 11.0" % platform.get("minimum-os"))
        if platform.get("os") != MACOS and platform.get("minimum-os"):
            problems.append("platform %s has a minimum-os, and only macOS is told one" % platform.get("os"))
        key = (platform.get("os"), platform.get("arch"))
        if key in seen:
            problems.append("platform %s %s is listed twice" % key)
        seen.add(key)
    if problems:
        raise Refused(problems)
    return [
        Archive(name, program["package"], program["summary"],
                platform["os"], platform["arch"], platform["target"], platform["format"],
                runner=platform["runner"],
                minimum_os=platform.get("minimum-os", ""),
                bundle_id=program["macos-bundle-id"] if platform["os"] == MACOS else "",
                packaged=(program["macos-icon"],) if platform["os"] == MACOS else (),
                features=tuple(program.get("features", [])),
                frontend=program.get("frontend", False))
        for name, program in sorted(programs.items())
        for platform in platforms
    ]


@dataclasses.dataclass(frozen=True)
class Installer:
    """The Windows installer: the programs of one platform in one .msi."""
    name: str
    os: str
    arch: str
    product: str
    shortcut: str

    def file_name(self, version):
        return "%s_%s_%s_%s.msi" % (self.name, version, self.os, self.arch)


def load_installer(path=os.path.join(RELEASE, "archives.toml"), root=ROOT):
    """The [installer] table of archives.toml, held to the archives it is built
    from: a platform that exists, and a shortcut to a program that is on it."""
    data = read_toml(path)
    table = data.get("installer") or {}
    problems = []
    for key in ("name", "os", "arch", "product", "shortcut"):
        if not isinstance(table.get(key), str) or not table.get(key):
            problems.append("%s: [installer] has no %s" % (relative(path), key))
    if problems:
        raise Refused(problems)
    if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", table["name"]):
        problems.append("%s: [installer] name %r is not lower case words joined by hyphens"
                        % (relative(path), table["name"]))
    archives = [a for a in load_archives(path, root) if (a.os, a.arch) == (table["os"], table["arch"])]
    if not archives:
        problems.append("%s: [installer] is for %s %s, and no platform is" % (relative(path), table["os"], table["arch"]))
    elif table["shortcut"] not in {a.program for a in archives}:
        problems.append("%s: [installer] shortcut %r is not a program" % (relative(path), table["shortcut"]))
    if problems:
        raise Refused(problems)
    return Installer(table["name"], table["os"], table["arch"], table["product"], table["shortcut"])


# --------------------------------------------------------------------------- #
# the register of what Cargo cannot see
# --------------------------------------------------------------------------- #

@dataclasses.dataclass(frozen=True)
class Component:
    name: str
    version: str
    licence: str
    licence_text: str
    source: str
    programs: tuple
    files: tuple       # (path, sha256 or None)
    derived: tuple
    own: bool
    # The systems on which it is compiled into its programs - empty for all of
    # them. A resource script is compiled on Windows only.
    systems: tuple = ()


def load_register(path=os.path.join(RELEASE, "components.toml"), root=ROOT, programs=None, systems=None):
    data = read_toml(path)
    problems = []
    if data.get("schema") != 1:
        problems.append("%s: schema %r, and this script reads 1" % (relative(path), data.get("schema")))
    components = []
    for entry in data.get("components", []):
        name = entry.get("name", "")
        for key in ("name", "licence", "source", "programs"):
            if not entry.get(key):
                problems.append("component %r has no %s" % (name, key))
        licence = entry.get("licence", "")
        try:
            alternatives(licence)
        except Refused as refusal:
            problems.extend("component %r: %s" % (name, p) for p in refusal.problems)
        text = entry.get("licence-text", "")
        if "LicenseRef-" in licence and not text:
            problems.append("component %r declares %s and names no licence-text to define it" % (name, licence))
        if text and not os.path.isfile(os.path.join(root, text)):
            problems.append("component %r: its licence-text %s is not there" % (name, text))
        for program in entry.get("programs", []):
            if programs is not None and program not in programs:
                problems.append("component %r is in program %r, which archives.toml does not list" % (name, program))
        if "systems" in entry and not entry["systems"]:
            problems.append("component %r names no systems - leave the field out to mean every system" % name)
        for system in entry.get("systems", []):
            if systems is not None and system not in systems:
                problems.append("component %r is limited to system %r, which archives.toml does not list" % (name, system))
        files = []
        for item in entry.get("files", []):
            where = item.get("path", "")
            full = os.path.join(root, where)
            if where.endswith("/"):
                if not os.path.isdir(full):
                    problems.append("component %r: the directory %s is not there" % (name, where))
            elif not os.path.isfile(full):
                problems.append("component %r: the file %s is not there" % (name, where))
            elif item.get("sha256") and sha256_of(full) != item["sha256"]:
                problems.append("component %r: %s no longer has the digest the register pins, "
                                "%s. Somebody else's bytes changed - read what changed, then "
                                "move the version and the digest together" % (name, where, item["sha256"]))
            files.append((where, item.get("sha256")))
        for where in entry.get("derived", []):
            if not os.path.isfile(os.path.join(root, where)):
                problems.append("component %r: the generated file %s is not there" % (name, where))
        components.append(Component(
            name, entry.get("version", ""), licence, text, entry.get("source", ""),
            tuple(entry.get("programs", [])), tuple(files), tuple(entry.get("derived", [])),
            bool(entry.get("own", False)), tuple(entry.get("systems", []))))
    allowances = [(a.get("file", ""), a.get("reference", ""), a.get("reason", ""))
                  for a in data.get("not-compiled-in", [])]
    for file, reference, reason in allowances:
        if not (file and reference and reason):
            problems.append("a not-compiled-in entry needs a file, a reference and a reason: %r"
                            % ((file, reference, reason),))
    if problems:
        raise Refused(problems)
    return components, allowances


@dataclasses.dataclass(frozen=True)
class Reference:
    """A file a program's own source compiles in or imports."""
    source: str          # the file that names it, from the root, with forward slashes
    written: str         # the name as the source writes it
    target: str          # the file it names, from the root, with forward slashes


RAW_STRING = re.compile(r'(?<![A-Za-z0-9_])[bc]?r(#*)"')


def closing_brace(text, opening):
    """Where the brace that closes the one at `opening` is.

    Strings, characters and comments are read past, so a brace inside one is
    not counted. A Rust file with a brace that never closes does not compile,
    and is refused rather than read to its end."""
    depth = 0
    at = opening
    end = len(text)
    while at < end:
        if text.startswith("//", at):
            newline = text.find("\n", at)
            at = end if newline < 0 else newline
            continue
        if text.startswith("/*", at):
            nested, at = 1, at + 2
            while at < end and nested:
                if text.startswith("/*", at):
                    nested, at = nested + 1, at + 2
                elif text.startswith("*/", at):
                    nested, at = nested - 1, at + 2
                else:
                    at += 1
            continue
        raw = RAW_STRING.match(text, at)
        if raw:
            close = text.find('"' + raw.group(1), raw.end())
            if close < 0:
                break
            at = close + 1 + len(raw.group(1))
            continue
        character = text[at]
        if character == '"':
            at += 1
            while at < end and text[at] != '"':
                at += 2 if text[at] == "\\" else 1
            at += 1
            continue
        if character == "'":
            if text.startswith("\\", at + 1):
                close = text.find("'", at + 3)
                at = end if close < 0 else close + 1
            elif at + 2 < end and text[at + 2] == "'":
                at += 3
            else:
                at += 1       # a lifetime
            continue
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return at
        at += 1
    raise Refused(["a brace opened at character %d is never closed" % opening])


def without_tests(text):
    """A Rust file with every inline module behind #[cfg(test)] taken out, and
    the names of the test modules it declares in files of their own."""
    kept = []
    declared = []
    position = 0
    for found in TEST_MODULE.finditer(text):
        if found.start() < position:
            continue
        kept.append(text[position:found.start()])
        if found.group(2) == ";":
            declared.append(found.group(1))
            position = found.end()
        else:
            position = closing_brace(text, found.end() - 1) + 1
    kept.append(text[position:])
    return "".join(kept), declared


def module_places(declaring, name):
    """Where a module declared as `mod name;` lives: its file, and the folder
    that holds its own modules."""
    folder = os.path.dirname(declaring)
    stem = os.path.splitext(os.path.basename(declaring))[0]
    if stem not in ("lib", "main", "mod"):
        folder = os.path.join(folder, stem)
    return os.path.join(folder, name + ".rs"), os.path.join(folder, name)


def code_lines(text, comment="//"):
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith(comment))


def slashed(path, root):
    return os.path.relpath(path, root).replace(os.sep, "/")


def tauri_icons(source, root):
    """The icons tauri.conf.json names, which the Tauri context compiles in. The
    configuration is the one in the package folder above the source file."""
    folder = os.path.dirname(source)
    while not os.path.isfile(os.path.join(folder, TAURI_CONFIG)):
        parent = os.path.dirname(folder)
        if parent == folder or not os.path.abspath(folder).startswith(os.path.abspath(root)):
            raise Refused(["%s builds the Tauri context and no %s is above it" % (slashed(source, root), TAURI_CONFIG)])
        folder = parent
    icons = read_json(os.path.join(folder, TAURI_CONFIG)).get("bundle", {}).get("icon", [])
    return [(icon, os.path.join(folder, icon)) for icon in icons]


def rust_references(folders, root=ROOT):
    """What the Rust source of the programs compiles in: every .rs file under the
    folders, but tests, examples, benches and the modules behind #[cfg(test)].
    A folder may be one file, a build script, which compiles in only what it
    hands to the resource compiler.

    Returns the references and the files that say they were generated."""
    files = []
    for folder in folders:
        if os.path.isfile(folder):
            files.append(folder)
            continue
        for base, dirs, names in os.walk(folder):
            dirs[:] = sorted(d for d in dirs if d not in NOT_SHIPPED_DIRS)
            files += [os.path.join(base, n) for n in sorted(names) if n.endswith(".rs")]
    builds = {f for f in folders if os.path.isfile(f)}
    texts = {}
    tests = set()
    for path in files:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        if path in builds:
            texts[path] = (text, False)
            continue
        code, declared = without_tests(text)
        texts[path] = (code, text.startswith(GENERATED))
        for name in declared:
            tests.update(os.path.normcase(os.path.abspath(p)) for p in module_places(path, name))

    def is_test(path):
        path = os.path.normcase(os.path.abspath(path))
        return any(path == t or path.startswith(t + os.sep) for t in tests)

    references = []
    generated = []
    for path in files:
        if is_test(path):
            continue
        code, made = texts[path]
        source = slashed(path, root)
        if made:
            generated.append(source)
        if path in builds:
            found = [(w, os.path.join(os.path.dirname(path), w)) for w in BUILD_SCRIPT_FILE.findall(code_lines(code))]
        else:
            code = code_lines(code)
            found = [(w, os.path.join(os.path.dirname(path), w)) for w in INCLUDE.findall(code)]
            if TAURI_CONTEXT.search(code):
                found += tauri_icons(path, root)
        references += [Reference(source, w, slashed(os.path.normpath(t), root)) for w, t in found]
    return references, generated


def page_files(folder):
    """Every .ts, .tsx and .css file under the folder but the tests, which Vite
    never builds into the pages, each with its text and block comments taken out."""
    for base, dirs, names in os.walk(folder):
        dirs[:] = sorted(d for d in dirs if d not in NOT_SHIPPED_DIRS)
        for name in sorted(names):
            if not name.endswith(PAGE_SOURCES) or PAGE_TESTS.search(name):
                continue
            path = os.path.join(base, name)
            with open(path, encoding="utf-8") as handle:
                yield path, re.sub(r"/\*.*?\*/", "", handle.read(), flags=re.DOTALL)


# What Vite tries, in this order, for an import written without an extension.
RESOLVED = (".mjs", ".js", ".mts", ".ts", ".jsx", ".tsx", ".json")


def resolved(target):
    """The file an import without an extension names, as Vite finds it, or the
    path as written when nothing is there, so the check names what is missing."""
    if os.path.splitext(target)[1]:
        return target
    for candidate in [target + e for e in RESOLVED] + [os.path.join(target, "index" + e) for e in RESOLVED]:
        if os.path.isfile(candidate):
            return candidate
    return target


def page_references(folder, root=ROOT):
    """What the window's pages import that is not code."""
    references = []
    for path, text in page_files(folder):
        written = PAGE_URL.findall(text) if path.endswith(".css") else PAGE_IMPORT.findall(code_lines(text))
        for reference in written:
            plain = reference.split("?", 1)[0].split("#", 1)[0]
            if not plain or plain.startswith(("data:", "http:", "https:")):
                continue
            target = resolved(os.path.normpath(os.path.join(os.path.dirname(path), plain)))
            if target.endswith(PAGE_CODE):
                continue
            references.append(Reference(slashed(path, root), reference, slashed(target, root)))
    return references


# A bare name in an import is an npm package. An import of types alone is
# erased by TypeScript, and node: is Node's own library, which only tests use.
PAGE_PACKAGE = re.compile(r"""(?:\bfrom|\bimport)\s+["']([^./"'][^"']*)["']""")
PAGE_TYPES = re.compile(r"""\b(?:import|export)\s+type\b[^;]*?\bfrom\s+["'][^"']*["']""", re.DOTALL)


def page_packages(folder, root=ROOT):
    """The npm packages the window's pages import: (source, package) pairs."""
    found = []
    for path, text in page_files(folder):
        if path.endswith(".css"):
            continue
        for written in PAGE_PACKAGE.findall(PAGE_TYPES.sub("", code_lines(text))):
            if written.startswith("node:"):
                continue
            words = written.split("/")
            package = "/".join(words[:2]) if written.startswith("@") else words[0]
            found.append((slashed(path, root), package))
    return sorted(set(found))


def check_page_packages(imports, npm):
    """Every package the pages import is one package-lock.json ships, so the
    bill of materials names everything the pages carry."""
    problems = []
    for source, package in imports:
        if package not in npm.packages:
            problems.append("%s imports %s, which %s does not install" % (source, package, PACKAGE_LOCK))
        elif package not in npm.shipped:
            problems.append("%s imports %s, which %s marks as a development tool, so the bill of "
                            "materials would leave out what the pages carry. Move it to dependencies "
                            "in %s" % (source, package, PACKAGE_LOCK, PACKAGE_JSON))
    return problems


def check_register_against_source(components, allowances, references, generated=(), packaged=()):
    """The source check: every file compiled in or packed beside a program is
    accounted for, both ways. `packaged` is the files archives.toml packs."""
    problems = []
    covered_files = {}
    covered_dirs = {}
    derived = {}
    for component in components:
        for where, _ in component.files:
            (covered_dirs if where.endswith("/") else covered_files)[where] = component.name
        for where in component.derived:
            derived[where] = component.name
    used_allowances = set()
    used_entries = set()
    for source in generated:
        if source in derived:
            used_entries.add(source)
        else:
            problems.append("%s says it was generated from somebody's data, and no component "
                            "in .github/release/components.toml lists it under derived" % source)
    for reference in references:
        allowance = next((a for a in allowances if a[0] == reference.source and a[1] == reference.written), None)
        if allowance:
            used_allowances.add(allowance)
            continue
        target = reference.target
        owner = covered_files.get(target)
        if owner is None:
            folder = next((d for d in sorted(covered_dirs, key=len, reverse=True) if target.startswith(d)), None)
            if folder is not None and target.lower().endswith(OPAQUE):
                problems.append("%s uses %s, a font or a picture, and only the directory entry %s of %r "
                                "covers it. Whose it is cannot be read from it, so name it on its own in "
                                ".github/release/components.toml" % (reference.source, target, folder, covered_dirs[folder]))
                continue
            if folder is not None:
                owner = covered_dirs[folder]
                used_entries.add(folder)
        else:
            used_entries.add(target)
        if owner is None:
            problems.append("%s compiles in %s, and no component in "
                            ".github/release/components.toml names it" % (reference.source, target))
    for where in sorted(set(packaged)):
        if where in covered_files:
            used_entries.add(where)
        else:
            problems.append(".github/release/archives.toml packs %s into an archive, and no "
                            "component in .github/release/components.toml names it" % where)
    for where, name in list(covered_files.items()) + list(covered_dirs.items()) + list(derived.items()):
        if where not in used_entries:
            problems.append("component %r lists %s, and nothing in the source of the programs "
                            "compiles it in and no archive packs it" % (name, where))
    for allowance in allowances:
        if allowance not in used_allowances:
            problems.append("the not-compiled-in entry for %s (%s) matches nothing any more - "
                            "remove it" % (allowance[0], allowance[1]))
    return problems


def check_standard_texts(directory=TEXTS):
    """The standard licence texts are the bytes the SPDX License List published."""
    index = read_toml(os.path.join(directory, "index.toml"))
    pins = index.get("sha256", {})
    problems = []
    for licence, digest in sorted(pins.items()):
        path = os.path.join(directory, licence + ".txt")
        if not os.path.isfile(path):
            problems.append("the standard text of %s is not in %s" % (licence, relative(directory)))
        elif sha256_of(path) != digest:
            problems.append("%s.txt is not the text the SPDX License List published "
                            "(its digest moved), so the notices would quote an edited text" % licence)
    for name in sorted(os.listdir(directory)):
        if name.endswith(".txt") and name[:-4] not in pins:
            problems.append("%s/%s has no digest in index.toml" % (relative(directory), name))
    return problems, index.get("list", "")


# --------------------------------------------------------------------------- #
# licence expressions
# --------------------------------------------------------------------------- #

EXPRESSION_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9][A-Za-z0-9.+:-]*)")


def normalised(expression):
    """The manifest's expression in SPDX syntax. Old manifests wrote `MIT/Apache-2.0`."""
    return re.sub(r"\s*/\s*", " OR ", (expression or "").strip())


def alternatives(expression):
    """The expression as the choices it offers: a list of sets of terms, any one of
    which satisfies it. `(MIT OR Apache-2.0) AND Unicode-3.0` is two choices, each
    of two terms. A term is a licence, or a licence WITH an exception."""
    text = normalised(expression)
    tokens = []
    position = 0
    while position < len(text):
        found = EXPRESSION_TOKEN.match(text, position)
        if not found:
            raise Refused(["%r is not a licence expression this script can read" % expression])
        tokens.append(found.group(1))
        position = found.end()
        while position < len(text) and text[position].isspace():
            position += 1
    if not tokens:
        raise Refused(["an empty licence expression"])

    def operator(token):
        return token.upper() if token.upper() in ("AND", "OR", "WITH") else None

    def parse_or(at):
        choices, at = parse_and(at)
        while at < len(tokens) and operator(tokens[at]) == "OR":
            more, at = parse_and(at + 1)
            choices = choices + [c for c in more if c not in choices]
        return choices, at

    def parse_and(at):
        choices, at = parse_primary(at)
        while at < len(tokens) and operator(tokens[at]) == "AND":
            more, at = parse_primary(at + 1)
            choices = [a | b for a in choices for b in more]
        return choices, at

    def parse_primary(at):
        if at >= len(tokens):
            raise Refused(["%r ends where a licence was expected" % expression])
        token = tokens[at]
        if token == "(":
            choices, at = parse_or(at + 1)
            if at >= len(tokens) or tokens[at] != ")":
                raise Refused(["%r opens a bracket it does not close" % expression])
            return choices, at + 1
        if token == ")" or operator(token):
            raise Refused(["%r has %s where a licence was expected" % (expression, token)])
        if at + 1 < len(tokens) and operator(tokens[at + 1]) == "WITH":
            if at + 2 >= len(tokens) or tokens[at + 2] == "(" or operator(tokens[at + 2]):
                raise Refused(["%r has WITH and no exception after it" % expression])
            return [frozenset(["%s WITH %s" % (token, tokens[at + 2])])], at + 3
        return [frozenset([token])], at + 1

    choices, at = parse_or(0)
    if at != len(tokens):
        raise Refused(["%r has %s where it should have ended" % (expression, tokens[at])])
    return choices


def parts_of(term):
    """The licences a term needs a text for: `Apache-2.0 WITH LLVM-exception` needs two."""
    return term.split(" WITH ")


def allowed_licences(path=os.path.join(ROOT, "deny.toml")):
    """The licences this project may ship under, in the order deny.toml lists them."""
    allow = read_toml(path).get("licenses", {}).get("allow", [])
    if not allow:
        raise Refused(["deny.toml allows no licence, so nothing could be shipped"])
    return {licence: rank for rank, licence in enumerate(allow)}


def choose(choices, allowed, has_text):
    """The choice a work is used under: allowed, and the first whose text it ships."""
    usable = [c for c in choices if all(term in allowed for term in c)]
    if not usable:
        return None
    usable.sort(key=lambda c: (sorted(allowed[t] for t in c), len(c), sorted(c)))
    for choice in usable:
        if all(has_text(part) for term in choice for part in parts_of(term)):
            return choice
    return usable[0]


def spelled(choice, allowed):
    """A choice written as an SPDX expression, in a stable order."""
    return " AND ".join(sorted(choice, key=lambda t: (allowed.get(t, len(allowed)), t)))


# --------------------------------------------------------------------------- #
# licence texts
# --------------------------------------------------------------------------- #

def folded(text):
    for curly, plain in TYPOGRAPHIC_QUOTES:
        text = text.replace(curly, plain)
    return re.sub(r"\s+", " ", text.lower())


def recognised(text):
    """Which licences a text holds, by what it says."""
    plain = folded(text)
    found = set()
    for licence, phrases in SIGNATURES:
        if all(phrase in plain for phrase in phrases):
            found.add(licence)
    if "BSD-3-Clause" in found:
        found.discard("BSD-2-Clause")
    # ISC and 0BSD open with the same grant, and only ISC asks for the notice to be kept.
    if "ISC" not in found and ZERO_BSD in plain:
        found.add("0BSD")
    return found


def read_text(path):
    with open(path, "rb") as handle:
        raw = handle.read()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise Refused(["%s is not UTF-8, and a notice has to quote it exactly" % path]) from None
    return text.replace("\r\n", "\n").replace("\r", "\n").rstrip() + "\n"


def texts_shipped_in(directory, licence_file=None):
    """The licence texts a crate ships, by the licence each one holds.

    Returns {licence: (file name, text)} and the texts nothing recognised."""
    known = {}
    unknown = []
    reuse = os.path.join(directory, "LICENSES")
    if os.path.isdir(reuse):
        for name in sorted(os.listdir(reuse)):
            path = os.path.join(reuse, name)
            if os.path.isfile(path):
                known.setdefault(os.path.splitext(name)[0], ("LICENSES/" + name, read_text(path)))
    candidates = [n for n in sorted(os.listdir(directory))
                  if LICENCE_FILE.match(n) and os.path.isfile(os.path.join(directory, n))]
    if licence_file:
        named = os.path.normpath(licence_file)
        if os.path.isfile(os.path.join(directory, named)) and named not in candidates:
            candidates.append(named)
    for name in candidates:
        text = read_text(os.path.join(directory, name))
        holds = recognised(text)
        if not holds:
            unknown.append((name, text))
        for licence in holds:
            known.setdefault(licence, (name.replace(os.sep, "/"), text))
    return known, unknown


def standard_text(licence, directory=TEXTS):
    path = os.path.join(directory, licence + ".txt")
    return read_text(path) if os.path.isfile(path) else None


# --------------------------------------------------------------------------- #
# what goes into an archive
# --------------------------------------------------------------------------- #

CRATE = "crate"
NPM = "npm"
COMPONENT = "component"


@dataclasses.dataclass
class Part:
    """One thing somebody else wrote, as the bill of materials and the notices see it."""
    key: str
    name: str
    version: str
    declared: str
    concluded: str
    texts: list            # (licence, origin, text)
    references: dict       # LicenseRef id -> text, for the bill of materials
    kind: str              # CRATE, NPM or COMPONENT
    own: bool = False
    checksum: str = ""     # sha256 for a crate, sha512 for an npm package, in hex
    download: str = ""
    authors: tuple = ()
    comment: str = ""      # what of it is shipped, when that is not all of it


def cargo(*args, root=ROOT):
    done = subprocess.run(["cargo", *args], cwd=root, capture_output=True, text=True,
                          encoding="utf-8", check=False)
    if done.returncode != 0:
        raise Refused(["cargo %s failed:\n%s" % (" ".join(args), done.stderr.strip())])
    return done.stdout


TREE_LINE = re.compile(r"^(?P<name>[A-Za-z0-9_-]+) v(?P<version>\S+)(?P<rest>.*)$")


def crates_compiled_into(package, target, members, root=ROOT):
    """The crates `cargo tree` says a program is built from for one target, minus our own."""
    out = cargo("tree", "-p", package, "--target", target, "-e", "normal,no-proc-macro",
                "--prefix", "none", "--format", "{p}", "--locked", root=root)
    found = set()
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        parsed = TREE_LINE.match(line)
        if not parsed:
            raise Refused(["cargo tree printed a line this script cannot read: %r" % line])
        if parsed.group("name") not in members:
            found.add((parsed.group("name"), parsed.group("version")))
    if not found:
        raise Refused(["cargo tree names no crate in %s for %s, which cannot be right" % (package, target)])
    return found


@dataclasses.dataclass
class Crates:
    packages: dict         # (name, version) -> cargo metadata of the package
    members: set           # names of this workspace's own packages
    lock: dict             # (name, version) -> Cargo.lock entry
    by_id: dict = dataclasses.field(default_factory=dict)    # package id -> cargo metadata
    member_ids: set = dataclasses.field(default_factory=set)
    normal: dict = dataclasses.field(default_factory=dict)   # package id -> ids it depends on, not to build or test


def load_crates(root=ROOT):
    data = json.loads(cargo("metadata", "--format-version", "1", "--locked", root=root))
    packages = {(p["name"], p["version"]): p for p in data["packages"]}
    by_id = {p["id"]: p for p in data["packages"]}
    member_ids = set(data["workspace_members"])
    members = {by_id[i]["name"] for i in member_ids}
    normal = {node["id"]: [d["pkg"] for d in node.get("deps", [])
                           if any(k.get("kind") is None for k in d.get("dep_kinds", []))]
              for node in (data.get("resolve") or {}).get("nodes", [])}
    lock = {(p["name"], p["version"]): p for p in read_toml(os.path.join(root, "Cargo.lock")).get("package", [])}
    return Crates(packages, members, lock, by_id, member_ids, normal)


# The kinds of target whose code ends up in a program.
COMPILED_IN = {"lib", "rlib", "dylib", "cdylib", "staticlib", "bin"}


def member_sources(crates, archives):
    """Where the source of this workspace's own code in the programs is: the
    folder of every library and program target of the packages the programs are,
    and of the workspace packages they depend on, and the build script of each,
    which may hand a file to the resource compiler. Taken from cargo metadata,
    so a new package or a moved folder is read without anybody listing it."""
    by_name = {crates.by_id[i]["name"]: i for i in crates.member_ids}
    missing = sorted({a.package for a in archives} - set(by_name))
    if missing:
        raise Refused(["archives.toml names %s, which is not a package of this workspace" % ", ".join(missing)])
    todo = sorted({by_name[a.package] for a in archives})
    seen = set()
    while todo:
        current = todo.pop()
        if current in seen:
            continue
        seen.add(current)
        todo.extend(d for d in crates.normal.get(current, []) if d in crates.member_ids)
    folders = set()
    scripts = set()
    for current in seen:
        for target in crates.by_id[current]["targets"]:
            kinds = set(target["kind"])
            if "custom-build" in kinds:
                scripts.add(target["src_path"])
            elif kinds & COMPILED_IN:
                folders.add(os.path.dirname(target["src_path"]))
    # A folder inside another one is read with it, and only once.
    outer = []
    for folder in sorted(folders, key=len):
        if not any(folder.startswith(o + os.sep) for o in outer):
            outer.append(folder)
    return sorted(outer) + sorted(scripts)


def authors_of(package):
    names = [re.sub(r"\s*<[^>]*>", "", a).strip() for a in package.get("authors") or []]
    return tuple(n for n in names if n)


@dataclasses.dataclass
class Licensing:
    """The licence a work is used under, and the texts its notice gives."""
    concluded: str
    texts: list            # (licence, origin, text)
    references: dict       # LicenseRef id -> text


def licensing(called, what, declared, known, unknown, allowed, root_licence):
    """The choice a work is used under and the texts to give for it, from the
    texts it ships: `known` by the licence each holds, `unknown` the rest.
    `what` names the kind of work in a sentence, "crate" or "package".

    Returns the Licensing, or None and every refusal."""
    problems = []
    try:
        choices = alternatives(declared)
    except Refused as refusal:
        return None, ["%s: %s" % (called, p) for p in refusal.problems]
    known = dict(known)
    unknown = list(unknown)
    # A work under one licence that ships one text nothing recognises: that text is
    # its licence as its authors wrote it, and it is the one to give.
    if len(choices) == 1 and len(choices[0]) == 1 and len(unknown) == 1:
        only = next(iter(choices[0]))
        if only not in known and " WITH " not in only:
            known[only] = unknown.pop()
    choice = choose(choices, allowed, lambda licence: licence in known)
    if choice is None:
        return None, ["%s is offered under %s, and deny.toml allows none of its choices"
                      % (called, declared)]
    texts = []
    for term in sorted(choice, key=lambda t: allowed[t]):
        for licence in parts_of(term):
            if licence == root_licence and (licence not in known or recognised(known[licence][1]) == {licence}):
                # The program's own licence and nothing else in the file: LICENSE is
                # already in the archive, and thirty-five kilobytes of it again, in
                # another layout, would help nobody.
                texts.append((licence, "the same licence as LICENSE beside this file", ""))
            elif licence in known:
                file, text = known[licence]
                texts.append((licence, "as the %s ships it in %s" % (what, file), text))
            else:
                text = standard_text(licence)
                if text is None:
                    problems.append("%s ships no text of %s, and %s has no standard text of it"
                                    % (called, licence, relative(TEXTS)))
                    continue
                texts.append((licence, "the standard text, because the %s ships none of its own" % what, text))
    # Whatever else the work ships about its licence and its authors goes in as it
    # is: a COPYRIGHT or COPYING statement, the short Apache notice some crates keep
    # in place of the licence, a list of third-party code inside the work. These
    # hold the copyright lines a standard text has none of, and leaving one out is
    # the one mistake a notices file must not make.
    for file, text in unknown:
        texts.append(("Notice", "as the %s ships it in %s" % (what, file), text))
    references = {}
    for choice_terms in choices:
        for term in choice_terms:
            for licence in parts_of(term):
                if licence.startswith("LicenseRef-"):
                    if licence in known:
                        references[licence] = known[licence][1]
                    else:
                        problems.append("%s declares %s and ships no LICENSES/%s file, so the bill "
                                        "of materials could not say what it is" % (called, licence, licence))
    if problems:
        return None, problems
    return Licensing(spelled(choice, allowed), texts, references), []


def crate_part(name, version, crates, allowed, root_licence):
    """A crate as the bill of materials and the notices describe it, or its refusals."""
    problems = []
    package = crates.packages.get((name, version))
    entry = crates.lock.get((name, version), {})
    called = "%s %s" % (name, version)
    if package is None:
        return None, ["%s is in the tree and not in cargo metadata" % called]
    if entry.get("source") != CRATES_IO:
        problems.append("%s comes from %r, and a release is built from crates.io alone"
                        % (called, entry.get("source")))
    checksum = entry.get("checksum", "")
    if not re.fullmatch(r"[0-9a-f]{64}", checksum or ""):
        problems.append("%s has no sha256 in Cargo.lock" % called)
    declared = package.get("license")
    if not declared:
        problems.append("%s declares no licence expression, only %r. Teach deny.toml what it is "
                        "with a [[licenses.clarify]] entry, then name it here"
                        % (called, package.get("license_file")))
        return None, problems
    known, unknown = texts_shipped_in(os.path.dirname(package["manifest_path"]), package.get("license_file"))
    chosen, refusals = licensing(called, CRATE, declared, known, unknown, allowed, root_licence)
    problems.extend(refusals)
    if problems:
        return None, problems
    part = Part(
        key="crate:%s@%s" % (name, version), name=name, version=version,
        declared=normalised(declared), concluded=chosen.concluded, texts=chosen.texts,
        references=chosen.references, kind=CRATE, checksum=checksum,
        download="https://crates.io/api/v1/crates/%s/%s/download" % (name, version),
        authors=authors_of(package))
    return part, []


# --------------------------------------------------------------------------- #
# the npm packages of the window's pages
# --------------------------------------------------------------------------- #

@dataclasses.dataclass(frozen=True)
class BuildCode:
    """A development tool whose own code the build writes into the pages."""
    package: str
    writes: str            # what of it the pages carry, in a sentence
    licence_text: str = "" # the file in the package to quote, when not found by name
    ends_before: str = ""  # the line where the part of that file about the tool ends
    also: tuple = ()       # further files of the package the notices quote whole


def load_build_code(path=os.path.join(RELEASE, "components.toml")):
    """The [[written-by-build]] entries of components.toml."""
    problems = []
    tools = []
    for entry in read_toml(path).get("written-by-build", []):
        package = entry.get("package", "")
        if not package or not entry.get("writes"):
            problems.append("a written-by-build entry needs a package and what it writes: %r" % (entry,))
            continue
        if entry.get("ends-before") and not entry.get("licence-text"):
            problems.append("the written-by-build entry for %s has ends-before and no licence-text "
                            "it would apply to" % package)
        also = entry.get("also", [])
        if not isinstance(also, list) or not all(isinstance(a, str) and a for a in also):
            problems.append("the written-by-build entry for %s: also has to be a list of file names" % package)
            also = []
        tools.append(BuildCode(package, entry["writes"], entry.get("licence-text", ""),
                               entry.get("ends-before", ""), tuple(also)))
    names = [t.package for t in tools]
    for name in sorted({n for n in names if names.count(n) > 1}):
        problems.append("the written-by-build entry for %s is there twice" % name)
    if problems:
        raise Refused(problems)
    return tools


@dataclasses.dataclass
class Npm:
    packages: dict         # name -> package-lock.json entry
    paths: dict            # name -> folder npm installed it into
    shipped: list          # names of the packages the pages are built from, sorted
    tools: dict            # name -> BuildCode


def npm_name(key):
    """The package a package-lock.json key installs: the part after the last
    node_modules/, which keeps a scope such as @tauri-apps/api whole."""
    return key.rsplit("node_modules/", 1)[1]


def load_npm(tools=(), root=ROOT):
    """What package-lock.json says the pages are built from: every package not
    marked as a development tool, and the tools components.toml says the build
    writes code of its own from. Two copies of one package are refused, because
    the notices would not know which one to quote."""
    lock = read_json(os.path.join(root, PACKAGE_LOCK))
    problems = []
    if lock.get("lockfileVersion") != 3:
        problems.append("%s is lockfileVersion %r, and this script reads 3" % (PACKAGE_LOCK, lock.get("lockfileVersion")))
    copies = {}
    for key, entry in (lock.get("packages") or {}).items():
        if key.startswith("node_modules/") or "/node_modules/" in key:
            copies.setdefault(npm_name(key), []).append((key, entry))
    wanted = {t.package for t in tools}
    packages = {}
    paths = {}
    shipped = []
    for name, found in sorted(copies.items()):
        used = [key for key, entry in found if not entry.get("dev")]
        if len(found) > 1 and (used or name in wanted):
            # Two copies of a development tool nothing ships do not matter. Two
            # of anything the pages carry would leave the notices guessing.
            problems.append("%s installs %s %d times, at %s, and the notices would not know which "
                            "copy to describe" % (PACKAGE_LOCK, name, len(found), ", ".join(sorted(k for k, _ in found))))
            continue
        key, entry = min(found, key=lambda item: len(item[0]))
        packages[name] = entry
        paths[name] = os.path.join(root, *key.split("/"))
        if used:
            shipped.append(name)
    by_name = {}
    for tool in tools:
        if tool.package not in packages:
            problems.append("components.toml says the build writes code of %s into the pages, and "
                            "%s does not install it" % (tool.package, PACKAGE_LOCK))
        elif tool.package in shipped:
            problems.append("components.toml lists %s under written-by-build, and the pages are already "
                            "built from it, so it is described as a package. Remove the entry" % tool.package)
        by_name[tool.package] = tool
    if problems:
        raise Refused(problems)
    return Npm(packages, paths, sorted(shipped), by_name)


def sha512_hex(integrity):
    """The sha512 of an npm `integrity` value in hex, or None. npm writes it as
    sha512-<base64>, sometimes beside weaker digests."""
    for item in (integrity or "").split():
        if item.startswith("sha512-"):
            try:
                raw = base64.b64decode(item[len("sha512-"):], validate=True)
            except ValueError:
                return None
            return raw.hex() if len(raw) == 64 else None
    return None


def people(manifest):
    """The authors an npm package.json names, without their addresses."""
    found = []
    for person in [manifest.get("author")] + list(manifest.get("contributors") or []):
        if isinstance(person, dict):
            person = person.get("name", "")
        if isinstance(person, str):
            name = re.sub(r"\s*[<(][^>)]*[>)]", "", person).strip()
            if name:
                found.append(name)
    return tuple(found)


def npm_part(name, npm, allowed, root_licence):
    """An npm package as the bill of materials and the notices describe it, or its refusals."""
    entry = npm.packages[name]
    version = entry.get("version", "")
    called = "npm package %s %s" % (name, version)
    folder = npm.paths[name]
    problems = []
    if entry.get("link"):
        return None, ["%s is a link to %s, and a release is built from the npm registry alone"
                      % (called, entry.get("resolved"))]
    expected = "%s%s/-/%s-%s.tgz" % (NPM_REGISTRY, name, name.rsplit("/", 1)[-1], version)
    if entry.get("resolved") != expected:
        problems.append("%s comes from %r, and a release is built from %s alone"
                        % (called, entry.get("resolved"), NPM_REGISTRY))
    checksum = sha512_hex(entry.get("integrity"))
    if checksum is None:
        problems.append("%s has no sha512 integrity in %s" % (called, PACKAGE_LOCK))
    declared = entry.get("license")
    if not isinstance(declared, str) or not declared:
        problems.append("%s declares no licence expression in %s" % (called, PACKAGE_LOCK))
    manifest_path = os.path.join(folder, "package.json")
    if not os.path.isfile(manifest_path):
        return None, problems + ["%s is not installed in %s. Run `npm ci` first: the notices quote "
                                 "the licence files inside it" % (called, relative(folder))]
    manifest = read_json(manifest_path)
    if manifest.get("version") != version:
        problems.append("%s says %s, and the copy npm installed is %s. Run `npm ci`"
                        % (called, PACKAGE_LOCK, manifest.get("version")))
    if problems:
        return None, problems
    tool = npm.tools.get(name)
    if tool and tool.licence_text:
        path = os.path.join(folder, tool.licence_text)
        if not os.path.isfile(path):
            return None, ["%s has no %s, which components.toml says to quote" % (called, tool.licence_text)]
        text = read_text(path)
        if tool.ends_before:
            cut = text.find("\n" + tool.ends_before)
            if cut < 0:
                return None, ["%s no longer has the line %r in %s, where components.toml says the part "
                              "about the tool itself ends. Read the file again and move the entry with it"
                              % (called, tool.ends_before, tool.licence_text)]
            text = text[:cut].rstrip() + "\n"
        known = {licence: (tool.licence_text, text) for licence in recognised(text)}
        unknown = [] if known else [(tool.licence_text, text)]
    else:
        known, unknown = texts_shipped_in(folder)
    chosen, refusals = licensing(called, "package", declared, known, unknown, allowed, root_licence)
    if refusals:
        return None, refusals
    texts = chosen.texts
    for file in tool.also if tool else ():
        path = os.path.join(folder, file)
        if not os.path.isfile(path):
            return None, ["%s has no %s, which components.toml says to quote" % (called, file)]
        texts.append(("Notice", "as the package ships it in %s" % file, read_text(path)))
    part = Part(
        key="npm:%s@%s" % (name, version), name=name, version=version,
        declared=declared, concluded=chosen.concluded, texts=texts,
        references=chosen.references, kind=NPM, checksum=checksum,
        download=entry["resolved"], authors=people(manifest),
        comment="Only the code the build writes into the pages: %s." % tool.writes if tool else "")
    return part, []


def npm_purl(name, version):
    """pkg:npm/%40scope/name@version: the @ of a scope is spelled out, the slash is kept."""
    return "pkg:npm/%s@%s" % (name.replace("@", "%40", 1) if name.startswith("@") else name, version)


def component_part(component, root=ROOT):
    text = read_text(os.path.join(root, component.licence_text)) if component.licence_text else ""
    references = {}
    for choice in alternatives(component.licence):
        for term in choice:
            for licence in parts_of(term):
                if licence.startswith("LicenseRef-"):
                    references[licence] = text
    texts = [(component.licence, "as its authors ship it in %s" % component.licence_text, text)] if text else []
    return Part(
        key="component:%s" % component.name, name=component.name, version=component.version,
        declared=component.licence, concluded=component.licence, texts=texts,
        references=references, kind=COMPONENT, own=component.own, download=component.source)


@dataclasses.dataclass
class Contents:
    archive: Archive
    parts: list            # Part: crates, npm packages, then the register, each sorted by name


def gather(archives, components, crates, allowed, npm=None, root=ROOT):
    """What each archive contains, or every reason it cannot be said. `npm` is
    needed when an archive carries the window's pages."""
    root_licence = load_workspace(root).licence
    if not os.path.isfile(os.path.join(root, "LICENSE")):
        raise Refused(["there is no LICENSE at the root, and the notices point at it"])
    problems = []
    made = {}
    result = []
    for archive in archives:
        parts = []
        try:
            found = crates_compiled_into(archive.package, archive.target, crates.members, root)
        except Refused as refusal:
            problems.extend(refusal.problems)
            continue
        for name, version in sorted(found):
            key = (name, version)
            if key not in made:
                made[key] = crate_part(name, version, crates, allowed, root_licence)
                problems.extend(made[key][1])
            if made[key][0] is not None:
                parts.append(made[key][0])
        if archive.frontend:
            if npm is None:
                raise Refused(["%s carries the window's pages, and nothing read %s"
                               % (archive.program, PACKAGE_LOCK)])
            for name in sorted(npm.shipped + list(npm.tools)):
                key = "npm:" + name
                if key not in made:
                    made[key] = npm_part(name, npm, allowed, root_licence)
                    problems.extend(made[key][1])
                if made[key][0] is not None:
                    parts.append(made[key][0])
        for component in sorted(components, key=lambda c: c.name):
            if in_archive(component, archive):
                parts.append(component_part(component, root))
        result.append(Contents(archive, parts))
    if problems:
        raise Refused(sorted(set(problems)))
    return result


def in_archive(component, archive):
    """Compiled into the program on this archive's system, or packed beside it
    in this one archive."""
    if archive.program in component.programs and (not component.systems or archive.os in component.systems):
        return True
    return any(where in archive.packaged for where, _ in component.files)


# --------------------------------------------------------------------------- #
# the bill of materials
# --------------------------------------------------------------------------- #

def spdx_id(kind, *words):
    return "SPDXRef-%s-%s" % (kind, re.sub(r"[^A-Za-z0-9.-]+", "-", "-".join(words)).strip("-"))


def purl(name, version):
    return "pkg:cargo/%s@%s" % (name, version.replace("+", "%2B"))


def commit_time(root=ROOT):
    """When the commit being described was made, so two runs on one tag agree."""
    done = subprocess.run(["git", "log", "-1", "--format=%cI"], cwd=root, capture_output=True, text=True,
                          check=False)
    if done.returncode != 0 or not done.stdout.strip():
        raise Refused(["git cannot say when HEAD was committed:\n%s" % done.stderr.strip()])
    when = datetime.datetime.fromisoformat(done.stdout.strip()).astimezone(datetime.timezone.utc)
    return when.strftime("%Y-%m-%dT%H:%M:%SZ"), commit_of(root)


def commit_of(root=ROOT):
    done = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, check=False)
    if done.returncode != 0 or not done.stdout.strip():
        raise Refused(["git cannot say which commit HEAD is:\n%s" % done.stderr.strip()])
    return done.stdout.strip()


def bill_of_materials(contents, workspace, tag, version, created, commit, licence_list):
    """One SPDX 2.3 document. Each archive is a package of its own, with what it contains."""
    seen = {}
    packages = {}
    relationships = []
    references = {}

    def claim(identifier, key):
        if seen.setdefault(identifier, key) != key:
            raise Refused(["%s and %s both become %s once their names are made SPDX identifiers"
                           % (seen[identifier], key, identifier)])
        return identifier

    for content in contents:
        archive = content.archive
        name = archive.name(version)
        root_id = claim(spdx_id("Archive", name), "archive:" + name)
        packages[root_id] = {
            "SPDXID": root_id,
            "name": name,
            "versionInfo": version,
            "downloadLocation": "%s/releases/download/%s/%s" % (workspace.repository, tag, name),
            "filesAnalyzed": False,
            "licenseConcluded": workspace.licence,
            "licenseDeclared": workspace.licence,
            "copyrightText": "NOASSERTION",
            "supplier": SUPPLIER,
            "primaryPackagePurpose": "APPLICATION",
            "comment": "%s, %s, for %s on %s, built from %s at %s (%s)" % (
                archive.program, archive.summary, archive.os, archive.arch,
                workspace.repository, tag, commit or "commit unknown"),
        }
        relationships.append({"spdxElementId": "SPDXRef-DOCUMENT",
                              "relationshipType": "DESCRIBES", "relatedSpdxElement": root_id})
        for part in content.parts:
            if part.kind in (CRATE, NPM):
                crate = part.kind == CRATE
                identifier = claim(spdx_id("Crate" if crate else "Npm", part.name, part.version), part.key)
                entry = {
                    "SPDXID": identifier,
                    "name": part.name,
                    "versionInfo": part.version,
                    "downloadLocation": part.download,
                    "filesAnalyzed": False,
                    "checksums": [{"algorithm": "SHA256" if crate else "SHA512",
                                   "checksumValue": part.checksum}],
                    "licenseConcluded": part.concluded,
                    "licenseDeclared": part.declared,
                    "copyrightText": "NOASSERTION",
                    "primaryPackagePurpose": "LIBRARY",
                    "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER",
                                      "referenceType": "purl",
                                      "referenceLocator": (purl if crate else npm_purl)(part.name, part.version)}],
                }
                if part.comment:
                    entry["comment"] = part.comment
                packages.setdefault(identifier, entry)
            else:
                identifier = claim(spdx_id("Component", part.name), part.key)
                entry = {
                    "SPDXID": identifier,
                    "name": part.name,
                    "downloadLocation": part.download or "NOASSERTION",
                    "filesAnalyzed": False,
                    "licenseConcluded": part.concluded,
                    "licenseDeclared": part.declared,
                    "copyrightText": "NOASSERTION",
                }
                if part.version:
                    entry["versionInfo"] = part.version
                if part.own:
                    entry["supplier"] = SUPPLIER
                packages.setdefault(identifier, entry)
            references.update(part.references)
            relationships.append({"spdxElementId": root_id,
                                  "relationshipType": "CONTAINS", "relatedSpdxElement": identifier})

    digest = hashlib.sha256(("%s|%s" % (tag, commit)).encode("utf-8")).hexdigest()[:16]
    document = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "%s-%s" % (PROJECT, version),
        "documentNamespace": "%s/spdx/%s/%s" % (workspace.repository, tag, digest),
        "creationInfo": {
            "created": created,
            "creators": ["Tool: %s" % TOOL, SUPPLIER],
            "licenseListVersion": re.sub(r"^.*?(\d+\.\d+).*$", r"\1", licence_list),
            "comment": "The crates are what cargo tree names for each program and target, with "
                       "licences from their manifests and digests from Cargo.lock. The npm "
                       "packages are what package-lock.json says the window's pages are built "
                       "from, with licences and digests from it. The other components come from "
                       ".github/release/components.toml, which a check holds to the source. "
                       "Written by .github/scripts/contents.py, not by a scanner of the built "
                       "archives.",
        },
        "comment": "Every archive carries %s, with the licence text of everything listed here."
                   % NOTICES_NAME,
        "packages": [packages[k] for k in sorted(packages)],
        "relationships": sorted(relationships, key=lambda r: (r["spdxElementId"], r["relationshipType"],
                                                              r["relatedSpdxElement"])),
    }
    if references:
        # Plural in JSON. SPDX 2.3 spells the key `hasExtractedLicensingInfos` in its
        # JSON schema and `hasExtractedLicensingInfo` only in RDF, and a parser given
        # the singular in JSON drops every definition without a word - measured with
        # spdx-tools 0.8.5 on 2026-10-09, which then called each LicenseRef unknown.
        document[EXTRACTED] = [
            {"licenseId": ref, "name": ref[len("LicenseRef-"):], "extractedText": text}
            for ref, text in sorted(references.items())]
    problems = validate(document)
    if problems:
        raise Refused(problems)
    return document


def validate(document):
    """The checks a malformed document would fail, run before anything is written."""
    problems = []
    ids = [p["SPDXID"] for p in document["packages"]]
    if not ids:
        problems.append("the bill of materials lists no packages")
    if len(set(ids)) != len(ids):
        problems.append("two packages share an SPDX identifier")
    for identifier in ids:
        if not re.fullmatch(r"SPDXRef-[A-Za-z0-9.-]+", identifier):
            problems.append("%s is not an SPDX identifier" % identifier)
    known = set(ids) | {"SPDXRef-DOCUMENT"}
    for relationship in document["relationships"]:
        for end in (relationship["spdxElementId"], relationship["relatedSpdxElement"]):
            if end not in known:
                problems.append("a relationship points at %s, which is in no package" % end)
    unknown_keys = sorted(set(document) - DOCUMENT_KEYS)
    if unknown_keys:
        problems.append("the document carries %s, which SPDX 2.3 JSON does not define, so a "
                        "reader would drop it without a word" % ", ".join(unknown_keys))
    defined = {e["licenseId"] for e in document.get(EXTRACTED, [])}
    for package in document["packages"]:
        for field in ("name", "downloadLocation", "licenseConcluded", "licenseDeclared", "copyrightText"):
            if not package.get(field):
                problems.append("%s has no %s, which SPDX requires" % (package["SPDXID"], field))
        for field in ("licenseConcluded", "licenseDeclared"):
            for ref in re.findall(r"LicenseRef-[A-Za-z0-9.-]+", package.get(field, "")):
                if ref not in defined:
                    problems.append("%s uses %s, which the document does not define" % (package["SPDXID"], ref))
    described = [r for r in document["relationships"] if r["relationshipType"] == "DESCRIBES"]
    if not described:
        problems.append("the document describes nothing")
    return problems


# --------------------------------------------------------------------------- #
# the notices
# --------------------------------------------------------------------------- #

RULE = "=" * 78
THIN = "-" * 78


def notices(content, workspace, tag, version, licence_list):
    """The text that goes into an archive as THIRD-PARTY-NOTICES.txt."""
    archive = content.archive
    lines = [
        "Third-party notices for %s %s (%s, %s)" % (archive.program, version, archive.os, archive.arch),
        "",
        *wrapped("%s is free software under %s. The full text of that licence is in LICENSE "
                 "beside this file, and the source this build was made from is at"
                 % (archive.program, workspace.licence)),
        "%s/tree/%s" % (workspace.repository, tag),
        "",
        "The program also contains the works listed below. Each one is used under",
        "the licence named beside it, and the text of that licence follows, given",
        "once for every work that ships the same text. Where a work ships no licence",
        "text of its own, the standard text from the %s is" % licence_list,
        "given instead, and its entry says so.",
        "",
    ]
    others = [p for p in content.parts if not p.own]
    own = [p for p in content.parts if p.own and p.concluded != workspace.licence]
    lines.append("Contents")
    lines.append(THIN)
    width = max(len(label(p)) for p in others) if others else 0
    for part in others:
        lines.append("  %s  %s" % (label(part).ljust(width), part.concluded))
    lines.append("")
    partial = [p for p in others if p.comment]
    if partial:
        lines.append("Works the program carries only a part of")
        lines.append(THIN)
        for part in partial:
            lines.extend("  " + line for line in wrapped("%s: %s" % (label(part), part.comment), 76))
        lines.append("")
    if own:
        lines.append("Parts of this program under another licence than %s" % workspace.licence)
        lines.append(THIN)
        for part in own:
            lines.append("  %s: %s, https://spdx.org/licenses/%s.html"
                         % (part.name, part.concluded, part.concluded))
        lines.append("")

    groups = {}
    order = []
    for part in others:
        for licence, origin, text in part.texts:
            key = (licence, origin.startswith("the standard text"), text)
            if key not in groups:
                groups[key] = []
                order.append(key)
            groups[key].append(part)
    for key in order:
        licence, standard, text = key
        members = groups[key]
        lines.append(RULE)
        lines.extend(wrapped(", ".join(label(p) for p in members)))
        origins = sorted({o for p in members for (l, o, t) in p.texts if l == licence and t == text})
        lines.append("%s, %s" % (licence, origins[0] if len(origins) == 1 else "as each of them ships it"))
        if standard:
            for part in members:
                if part.kind != COMPONENT:
                    who = ", ".join(part.authors) if part.authors else "no authors named in its manifest"
                    lines.extend(wrapped("%s: %s" % (label(part), who)))
        if text:
            lines.append(THIN)
            lines.append(text.rstrip("\n"))
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def label(part):
    """How the notices name a work. An npm package says so, because a crate of
    the same name can be another work by other people."""
    named = "%s %s" % (part.name, part.version) if part.version else part.name
    return named + " (npm)" if part.kind == NPM else named


def wrapped(text, width=78):
    words = text.split(" ")
    lines = []
    current = ""
    for word in words:
        if current and len(current) + 1 + len(word) > width:
            lines.append(current)
            current = word
        else:
            current = word if not current else current + " " + word
    if current:
        lines.append(current)
    return lines


# --------------------------------------------------------------------------- #
# writing, and the command line
# --------------------------------------------------------------------------- #

def write(path, text):
    """Written whole or not at all, with LF line ends on every system."""
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    temporary = path + ".partial"
    with open(temporary, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    os.replace(temporary, path)


@dataclasses.dataclass
class Prepared:
    workspace: Workspace
    archives: list
    components: list
    allowed: dict
    licence_list: str
    crates: Crates
    npm: object            # Npm, or None when no program carries the window's pages


def prepare(root=ROOT):
    """Everything every command needs, with every refusal collected."""
    problems = []
    workspace = load_workspace(root)
    problems.extend(version_copies(workspace, root))
    archives = load_archives()
    # Read here so that a release that could not name its installer fails the
    # check every pull request runs, and not phase B.
    load_installer()
    components, allowances = load_register(programs={a.program for a in archives},
                                           systems={a.os for a in archives}, root=root)
    tools = load_build_code()
    crates = load_crates(root)
    references, generated = rust_references(member_sources(crates, archives), root)
    npm = None
    if any(a.frontend for a in archives):
        pages = os.path.join(root, PAGES)
        references += page_references(pages, root)
        npm = load_npm(tools, root)
        problems.extend(check_page_packages(page_packages(pages, root), npm))
    elif tools:
        problems.append("components.toml lists code the build writes into the window's pages, "
                        "and no program in archives.toml carries them")
    packaged = [where for archive in archives for where in archive.packaged]
    problems.extend(check_register_against_source(components, allowances, references, generated, packaged))
    text_problems, licence_list = check_standard_texts()
    problems.extend(text_problems)
    allowed = allowed_licences(os.path.join(root, "deny.toml"))
    if problems:
        raise Refused(problems)
    return Prepared(workspace, archives, components, allowed, licence_list, crates, npm)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check", help="describe every archive, write nothing")
    sbom = commands.add_parser("sbom", help="write the bill of materials for every archive of a tag")
    sbom.add_argument("--tag", required=True)
    sbom.add_argument("--out", required=True)
    notice = commands.add_parser("notices", help="write the notices for one archive of a tag")
    notice.add_argument("--tag", required=True)
    notice.add_argument("--program", required=True)
    notice.add_argument("--os", required=True)
    notice.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    try:
        ready = prepare()
        workspace, licence_list = ready.workspace, ready.licence_list
        tag = args.tag if args.command != "check" else "v" + workspace.version
        version = version_of_tag(tag, workspace)
        archives = ready.archives
        if args.command == "notices":
            archives = [a for a in archives if a.program == args.program and a.os == args.os]
            if not archives:
                raise Refused(["archives.toml has no archive of %s for %s" % (args.program, args.os)])
        contents = gather(archives, ready.components, ready.crates, ready.allowed, ready.npm)
        if args.command == "notices":
            write(args.out, notices(contents[0], workspace, tag, version, licence_list))
            print("wrote %s for %s" % (args.out, contents[0].archive.name(version)))
            return 0
        created, commit = commit_time() if args.command == "sbom" else ("1970-01-01T00:00:00Z", "")
        document = bill_of_materials(contents, workspace, tag, version, created, commit, licence_list)
        for content in contents:
            text = notices(content, workspace, tag, version, licence_list)
            crates = sum(1 for p in content.parts if p.kind == CRATE)
            packages = sum(1 for p in content.parts if p.kind == NPM)
            standard = sum(1 for p in content.parts
                           if any(o.startswith("the standard text") for _, o, _ in p.texts))
            print("  %-52s %3d crates, %d npm, %d other, notices %4d KB, %d with a standard text"
                  % (content.archive.name(version), crates, packages, len(content.parts) - crates - packages,
                     len(text.encode("utf-8")) // 1024, standard))
        if args.command == "sbom":
            write(args.out, json.dumps(document, indent=2, ensure_ascii=False) + "\n")
            print("wrote %s: %d packages, %d archives" % (args.out, len(document["packages"]), len(contents)))
        else:
            print("every archive can be described: %d packages in the bill of materials" % len(document["packages"]))
        return 0
    except Refused as refusal:
        print("contents: the release cannot be described, and nothing was written:", file=sys.stderr)
        for problem in refusal.problems:
            print("  - " + problem.replace("\n", "\n    "), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
