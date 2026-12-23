#!/usr/bin/env python3
"""Feeds the readers of the engine with inputs nobody thought of, and says what broke.

The targets are in crates/header-audit/fuzz, and what must hold for each is written in
crates/header-audit/src/fuzzing/promises.rs. This builds them, runs each for a time and
reads the answer of libFuzzer. It is no test of a change alone: a run draws its inputs
anew, so it can find a fault that has been there for months. The inputs that once broke
something are saved in fuzz/seeds, and `cargo test` asks them on every system.

Silence of a fuzzer means nothing by itself, so a run counts only when:

  - the canary, a target with a fault on purpose, was found first,
  - every target says how many inputs it ran and that they reached the code,
  - the packages are the ones the programs ship. The lock file of the fuzzer is made from
    Cargo.lock on every run, and may add nothing but the fuzzer.

Exit codes: 0 nothing broke, 1 an input breaks a promise, 2 the run did not happen.

Usage:
    python .github/scripts/fuzz.py install
    python .github/scripts/fuzz.py run --seconds 60 [--jobs 4] [--found FOLDER] [--corpus FOLDER [--learn]] [TARGET ...]
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib
import urllib.request
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CRATE = ROOT / "crates" / "header-audit"
FUZZ = CRATE / "fuzz"
SHIPPED_LOCK = ROOT / "Cargo.lock"
HOLDS, BREAKS, UNUSABLE = 0, 1, 2

# .github/scripts/tool_versions.py watches the version. The checksum is the one GitHub
# shows next to the file of the release.
VERSION = "0.13.2"
TARGET = "x86_64-unknown-linux-gnu"
URL = ("https://github.com/rust-fuzz/cargo-fuzz/releases/download/"
       f"{VERSION}/cargo-fuzz-{VERSION}-x86_64-unknown-linux-musl.tar.gz")
SHA256 = "b5b704018b63e0f151c17a057ac53b5111e1db545d1b9f72fee79f08a545931c"
# A place of its own for each version, so a run never takes another one that happens to be
# on the computer.
TOOLS = FUZZ / "target" / f"cargo-fuzz-{VERSION}"

CANARY = "canary"
CANARY_SAYS = "the canary was found"
CANARY_SECONDS = 60
# What the fuzzer needs and the programs do not have.
OWN_PACKAGES = {"header-audit-fuzz", "libfuzzer-sys", "arbitrary"}

# No engine code is unsafe, so the checks a sanitizer adds would cost half the speed and
# find what Rust already refuses. Without one the compiler of the project will do, where
# a sanitizer needs a nightly one.
BUILD = ("--sanitizer", "none", "--target", TARGET)
# An input longer than this finds nothing a shorter one does not, and the limits of the
# program are tested on their own. One that takes over 10 seconds is a fault as well.
LIMITS = ("-max_len=16384", "-timeout=10", "-rss_limit_mb=2048")

# Where the words are that a reader compares its input with. A fuzzer cannot guess
# "Strict-Transport-Security" from the outside, so it is handed every string of the code.
# The paths start in the sources of the engine and of the crate its header names are in.
SOURCES = (CRATE / "src", ROOT / "src")
WORDS = {
    "certificate": ("certificate.rs",),
    "dns": ("caa.rs", "mail.rs", "mail/*.rs", "mta_sts.rs", "domain_name.rs"),
    "exposed_files": ("exposed_files/*.rs",),
    "lists": ("scan.rs", "exposed_files/own.rs", "exposed_files/kinds.rs"),
    "pages_file": ("pages/*.rs", "pages.rs"),
    "preload_list": ("preload_list.rs", "domain_name.rs"),
    "project": ("project.rs", "accepted.rs", "checks.rs"),
    "response": ("lib.rs", "page.rs", "page/*.rs", "rules.rs", "rules/*.rs", "rules/*/*.rs", "evidence.rs",
                 "cors_probe/preflight.rs", "headers.rs", "hsts.rs", "hsts/*.rs"),
    "saved_report": ("import.rs", "comparison.rs", "evidence.rs", "rules/*.rs", "exposed_files/*.rs"),
    "security_txt": ("security_txt.rs", "rules/date.rs"),
    "sitemaps": ("pages/*.rs", "pages.rs", "page/links.rs"),
    "typed": ("lib.rs", "auth.rs", "accepted.rs"),
}
# What somebody would write into any of them: characters that a terminal obeys or that turn
# the text around, and the ones HTML, Markdown and JSON give a meaning to.
HOSTILE = ("\x1b[31m", "\u202e", "\u2066", "\u00e9", "\r\n", "<b>", "&lt;", '"', "|", "`", "](")
STRING = re.compile(r'b?"((?:[^"\\\n]|\\["\\nrt0])*)"')
ESCAPED = {'"': '"', "\\": "\\", "n": "\n", "r": "\r", "t": "\t", "0": "\0"}
LONGEST_WORD = 64
# How long a program may take to end once its time is over.
SPARE_SECONDS = 120


class Unusable(Exception):
    """The run cannot be trusted to have happened."""


@dataclass(frozen=True)
class Answer:
    """What one target said."""
    target: str
    code: int
    log: str
    runs: int
    reached: int
    broken: tuple[Path, ...]

    def __str__(self) -> str:
        return f"{self.target}: {self.runs} inputs, {self.reached} branches of the code reached"


def words(files: list[str]) -> list[bytes]:
    """The strings of the code, without the tests that follow it."""
    found: dict[bytes, None] = {}
    for text in files:
        for string in STRING.findall(text.split("#[cfg(test)]\nmod ")[0]):
            word = re.sub(r"\\(.)", lambda escape: ESCAPED[escape[1]], string).encode()
            if 2 <= len(word) <= LONGEST_WORD:
                found[word] = None
    return list(found)


def sources(target: str) -> list[Path]:
    """The code of a target, without the files that hold only tests."""
    files = []
    for pattern in WORDS[target]:
        found = sorted(path for folder in SOURCES for path in folder.glob(pattern))
        if not found:
            raise Unusable(f"the code of {target} is not in {pattern}")
        files += [path for path in found if not path.stem.endswith("tests")]
    return files


def dictionary(target: str) -> str:
    """The words of a target, as libFuzzer reads them."""
    lines = []
    from_code = words([path.read_text(encoding="utf-8") for path in sources(target)])
    for word in [*from_code, *(text.encode() for text in HOSTILE)]:
        quoted = "".join(chr(byte) if 32 <= byte < 127 and byte not in b'"\\' else f"\\x{byte:02X}" for byte in word)
        lines.append(f'"{quoted}"')
    return "\n".join(lines) + "\n"


def targets() -> list[str]:
    names = {path.stem for path in (FUZZ / "fuzz_targets").glob("*.rs")} - {CANARY}
    if names != set(WORDS):
        raise Unusable(f"the targets are {sorted(names)}, and this script has the words of {sorted(WORDS)}")
    return sorted(names)


def packages(lock: Path) -> set[tuple[str, str]]:
    return {(package["name"], package["version"]) for package in tomllib.loads(lock.read_text(encoding="utf-8"))["package"]}


def added(ours: set[tuple[str, str]], theirs: set[tuple[str, str]]) -> list[str]:
    """What a lock file has that the one of the programs does not, the fuzzer aside."""
    return sorted(f"{name} {version}" for name, version in theirs - ours if name not in OWN_PACKAGES)


def cargo(*arguments: str) -> None:
    paths = f"{TOOLS}{os.pathsep}{os.environ.get('PATH', '')}"
    done = subprocess.run(["cargo", *arguments], cwd=CRATE, env={**os.environ, "PATH": paths}, check=False)
    if done.returncode != 0:
        raise Unusable(f"cargo {' '.join(arguments[:2])} exited with {done.returncode}")


def build() -> None:
    if not (TOOLS / "cargo-fuzz").is_file():
        raise Unusable(f"cargo-fuzz {VERSION} is not here yet, run `python .github/scripts/fuzz.py install` first")
    lock = FUZZ / SHIPPED_LOCK.name
    shutil.copyfile(SHIPPED_LOCK, lock)
    # Drops what only the programs need, and adds the fuzzer.
    cargo("update", "--quiet", "--workspace", "--manifest-path", str(FUZZ / "Cargo.toml"))
    extra = added(packages(SHIPPED_LOCK), packages(lock))
    if extra:
        raise Unusable(f"the fuzzer would run packages the programs do not ship: {', '.join(extra)}")
    cargo("fuzz", "build", *BUILD)


def program(target: str) -> Path:
    return FUZZ / "target" / TARGET / "release" / target


def number(pattern: str, log: str) -> int:
    found = re.findall(pattern, log)
    return int(found[-1]) if found else 0


def started(command: list[str], seconds: int) -> tuple[int, str]:
    """The exit code and the words of a program that ends by itself after its time."""
    try:
        done = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=seconds + SPARE_SECONDS, check=False)
    except subprocess.TimeoutExpired as error:
        raise Unusable(f"{Path(command[0]).name} did not end {SPARE_SECONDS} seconds after its time") from error
    return done.returncode, done.stdout + done.stderr


def emptied(folder: Path) -> Path:
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    return folder


def run(target: str, seconds: int, corpus: Path | None = None, learn: bool = False) -> Answer:
    """One target for a time. With a corpus it starts from the inputs an earlier run
    learned from, and with `learn` it leaves there what it learned."""
    learned, broken = emptied(FUZZ / "corpus" / target), emptied(FUZZ / "artifacts" / target)
    options = [*LIMITS, f"-max_total_time={seconds}", f"-artifact_prefix={broken}{os.sep}", "-print_final_stats=1"]
    folders = [learned]
    if target != CANARY:
        word_list = FUZZ / "corpus" / f"{target}.dict"
        word_list.write_text(dictionary(target), encoding="ascii", newline="\n")
        options.append(f"-dict={word_list}")
        folders.append(FUZZ / "seeds" / target)
    if corpus is not None and (corpus / target).is_dir():
        folders.append(corpus / target)
    code, log = started([str(program(target)), *options, *map(str, folders)], seconds)
    if corpus is not None and learn and code == 0:
        tidy(target, folders, corpus / target)
    # It also leaves inputs that were only slow, which break nothing.
    found = sorted(path for path in broken.iterdir() if not path.name.startswith("slow-unit-"))
    return Answer(target, code, log, number(r"stat::number_of_executed_units: (\d+)", log),
                  number(r"\bcov: (\d+)", log), tuple(found))


def tidy(target: str, folders: list[Path], corpus: Path) -> None:
    """Keep the few inputs that together reach all the code the many of this run did."""
    kept = emptied(FUZZ / "corpus" / f"{target}.kept")
    code, log = started([str(program(target)), "-merge=1", *LIMITS, str(kept), *map(str, folders)], SPARE_SECONDS)
    if code != 0:
        raise Unusable(f"the inputs of {target} could not be put together:\n{log[-2000:]}")
    shutil.rmtree(corpus, ignore_errors=True)
    shutil.copytree(kept, corpus)


def prove(answer: Answer) -> None:
    """The fault on purpose was found, so another one would be."""
    if answer.code == 0 or CANARY_SAYS not in answer.log or not answer.broken:
        raise Unusable(f"the canary was not found in {CANARY_SECONDS} seconds, so silence would mean nothing.\n"
                       f"{answer.log[-2000:]}")


def judged(answers: list[Answer]) -> int:
    """Print the verdict on every target."""
    for answer in answers:
        if answer.code == 0 and (answer.runs == 0 or answer.reached == 0):
            raise Unusable(f"{answer.target} ended without a word about what it ran:\n{answer.log[-2000:]}")
    wrong = [answer for answer in answers if answer.code != 0]
    for answer in answers:
        print(f"  {answer}")
    for answer in wrong:
        print(f"\n{answer.target} breaks a promise. The end of what it said:\n{answer.log[-6000:]}")
        for path in answer.broken:
            print(f"The input is {path.name} in the files of this run. Save it in "
                  f"crates/header-audit/fuzz/seeds/{answer.target} under a name that says what it shows, "
                  "and fix the code. Then every test run asks it again.")
        if not answer.broken:
            raise Unusable(f"{answer.target} exited with {answer.code} and left no input")
    print(f"cargo-fuzz {VERSION}: {len(wrong)} of {len(answers)} targets break a promise, "
          f"{sum(answer.runs for answer in answers)} inputs")
    return BREAKS if wrong else HOLDS


def keep(answers: list[Answer], folder: Path) -> None:
    for answer in answers:
        for path in answer.broken:
            place = folder / answer.target
            place.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, place)


def fuzz(chosen: list[str], seconds: int, jobs: int, found: Path | None, corpus: Path | None, learn: bool) -> int:
    known = targets()
    unknown = sorted(set(chosen) - set(known))
    if unknown:
        raise Unusable(f"there is no target {', '.join(unknown)}")
    build()
    prove(run(CANARY, CANARY_SECONDS))
    print("The canary was found, so a fault would be.", flush=True)
    with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        answers = list(pool.map(lambda target: run(target, seconds, corpus, learn), chosen or known))
    if found is not None:
        keep(answers, found)
    return judged(answers)


def install() -> None:
    with urllib.request.urlopen(URL, timeout=120) as answer:
        data = answer.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256:
        raise Unusable(f"{URL} has the SHA-256 {digest}, and {SHA256} is pinned")
    TOOLS.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        inside = next((member for member in archive if Path(member.name).name == "cargo-fuzz"), None)
        content = archive.extractfile(inside) if inside else None
        if content is None:
            raise Unusable(f"{URL} has no cargo-fuzz in it")
        place = TOOLS / "cargo-fuzz"
        place.write_bytes(content.read())
    os.chmod(place, 0o700)
    print(place)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the fuzz targets of the engine and judge what they say.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("install", help="fetch the pinned cargo-fuzz for Linux, its checksum checked")
    start = commands.add_parser("run", help="run the targets, each for its time")
    start.add_argument("--seconds", type=int, required=True, help="the time each target gets")
    start.add_argument("--jobs", type=int, default=os.cpu_count() or 1, help="how many run at once")
    start.add_argument("--found", type=Path, help="where to copy the inputs that broke something")
    start.add_argument("--corpus", type=Path, help="a folder with the inputs earlier runs learned from")
    start.add_argument("--learn", action="store_true",
                       help="leave in the corpus what this run learned, which takes a while of its own")
    start.add_argument("target", nargs="*", help="all of them when none is named")
    args = parser.parse_args(argv)
    try:
        if args.command == "install":
            install()
            return HOLDS
        return fuzz(args.target, args.seconds, args.jobs, args.found, args.corpus, args.learn)
    except (Unusable, OSError) as reason:
        print(f"fuzz: {reason}", file=sys.stderr)
        return UNUSABLE


if __name__ == "__main__":
    raise SystemExit(main())
