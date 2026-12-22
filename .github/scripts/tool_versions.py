#!/usr/bin/env python3
"""Says when a tool this project pins by hand has a newer version.

Dependabot proposes new versions of what it can read: crates, npm packages,
actions and the Python tools. The versions below are written where it cannot look,
in a workflow or a script, so this asks for them every week. A newer one fails the
run, which is the notice. It changes nothing, because most of them come with a
checksum a person takes from the release.

A version counts once it has been out for a week, as in .github/dependabot.yml: a
broken or a stolen release is usually found by somebody within days.

Every pin is asked, also after one of them could not be. A pin that is not where
this script looks is a failure, and so are two places that name different versions,
because a check that finds nothing to compare would pass for ever.

Exit codes: 0 all current, 1 a newer version is out, 2 something could not be asked.

Usage:
    python .github/scripts/tool_versions.py
"""
from __future__ import annotations

import datetime
import json
import os
import re
import sys
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CURRENT, BEHIND, UNASKED = 0, 1, 2
WAIT = datetime.timedelta(days=7)
RELEASED = re.compile(r"\d+(\.\d+)+")

Fetch = Callable[[str], bytes]
Published = dict[str, datetime.date]


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "tool-versions"})
    token = os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        # Not kept on a redirect: urllib would hand it to the next host.
        request.add_unredirected_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=60) as answer:
        return answer.read()


def day(text: str) -> datetime.date:
    return datetime.date.fromisoformat(text[:10])


def on_github(repository: str) -> Callable[[Fetch], Published]:
    def published(fetch: Fetch) -> Published:
        releases = json.loads(fetch(f"https://api.github.com/repos/{repository}/releases?per_page=100"))
        return {release["tag_name"].removeprefix("v"): day(release["published_at"])
                for release in releases if not release["prerelease"] and not release["draft"]}
    return published


def of_node(fetch: Fetch) -> Published:
    return {release["version"].removeprefix("v"): day(release["date"])
            for release in json.loads(fetch("https://nodejs.org/dist/index.json"))}


def of_nasm(fetch: Fetch) -> Published:
    listing = fetch("https://www.nasm.us/pub/nasm/releasebuilds/").decode("utf-8", "replace")
    return {version: day(date) for version, date in
            re.findall(r'href="(\d[^"/]*)/">.*?(\d{4}-\d{2}-\d{2})', listing)}


@dataclass(frozen=True)
class Pin:
    """A version written by hand, everywhere it is written."""
    name: str
    published: Callable[[Fetch], Published]
    # A file, and the pattern whose group is the version in it.
    places: tuple[tuple[str, str], ...]
    # The versions this pin stays within, with the reason.
    within: str = ""
    reason: str = ""

    def pinned(self, root: Path = ROOT) -> str:
        found = {}
        for file, pattern in self.places:
            versions = re.findall(pattern, (root / file).read_text(encoding="utf-8"), re.MULTILINE)
            if not versions:
                raise ValueError(f"{file} no longer says a version of {self.name} where this script looks")
            found.update({version: file for version in versions})
        if len(found) > 1:
            raise ValueError(f"{self.name} has more than one version: "
                             + ", ".join(f"{version} in {file}" for version, file in found.items()))
        return next(iter(found))

    def newest(self, published: Published, today: datetime.date) -> str:
        versions = [version for version, out in published.items()
                    if RELEASED.fullmatch(version) and version.startswith(self.within) and out + WAIT <= today]
        if not versions:
            raise ValueError(f"no released version of {self.name} was found")
        return max(versions, key=number)


def number(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


WORKFLOWS = ".github/workflows/"
PINS = (
    Pin("Rust", on_github("rust-lang/rust"),
        (("rust-toolchain.toml", r'^channel = "(.+)"'), (WORKFLOWS + "ci.yml", r"^\s+toolchain: (\S+)"),
         (WORKFLOWS + "fuzz.yml", r"^\s+toolchain: (\S+)"), (WORKFLOWS + "release.yml", r"^\s+toolchain: (\S+)"))),
    Pin("Node.js", of_node,
        ((WORKFLOWS + "ci.yml", r"^\s+node-version: (\d\S+)"), (WORKFLOWS + "release.yml", r'NODE_VERSION: "(.+)"')),
        "26.", "its major version is the one of @types/node, and moving both is a change of its own"),
    Pin("Hugo", on_github("gohugoio/hugo"), ((WORKFLOWS + "site.yml", r'HUGO_VERSION: "(.+)"'),)),
    Pin("NASM", of_nasm, ((WORKFLOWS + "release.yml", r'NASM_VERSION: "(.+)"'),)),
    Pin("WiX", on_github("wixtoolset/wix"),
        ((".github/scripts/build_msi.py", r'^WIX_VERSION = "(.+)"'),
         (WORKFLOWS + "release.yml", r"--global wix --version (\S+)")),
        "5.", "version 6 and later ask for a maintenance fee, so build_msi.py stays with 5"),
    Pin("actionlint", on_github("rhysd/actionlint"), ((WORKFLOWS + "lint.yml", r"cmd/actionlint@v(\S+)"),)),
    Pin("OSV-Scanner", on_github("google/osv-scanner"), ((".github/scripts/osv_gate.py", r'^VERSION = "(.+)"'),)),
    Pin("cargo-fuzz", on_github("rust-fuzz/cargo-fuzz"), ((".github/scripts/fuzz.py", r'^VERSION = "(.+)"'),)),
)


def asked(pin: Pin, today: datetime.date, fetch: Fetch = fetch) -> tuple[int, str]:
    """One pin, compared with what its project has published."""
    try:
        pinned, newest = pin.pinned(), pin.newest(pin.published(fetch), today)
        behind = number(newest) > number(pinned)
    except (OSError, ValueError, KeyError, TypeError) as error:
        return UNASKED, f"{pin.name}: could not be asked. {error}"
    held = f" Held at {pin.within}x: {pin.reason}." if pin.within else ""
    if behind:
        files = ", ".join(dict.fromkeys(file for file, _ in pin.places))
        return BEHIND, f"{pin.name}: {pinned} is pinned and {newest} is out. Change it in {files}.{held}"
    return CURRENT, f"{pin.name}: {pinned} is current.{held}"


def main() -> int:
    today = datetime.datetime.now(datetime.timezone.utc).date()
    answers = [asked(pin, today) for pin in PINS]
    for _, line in answers:
        print(line)
    return max(code for code, _ in answers)


if __name__ == "__main__":
    sys.exit(main())
