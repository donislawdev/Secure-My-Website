#!/usr/bin/env python3
"""Render the WinGet manifests and the Chocolatey packages of one published release.

    python .github/scripts/verify_release.py fetch --tag v0.2.0 --os windows --dir published
    python .github/scripts/feeds.py --tag v0.2.0 --release published --out <a new folder>

Four packages, two per feed:

                  the window                     the command line
    WinGet        DonislawDev.SecureMyWebsite    DonislawDev.SecureMyWebsite.CLI
    Chocolatey    secure-my-website              secure-my-website-cli
    installs      the Windows installer, and     the command line archive
                  in WinGet the window archive
                  second, for --scope user

The window's packages install the Windows installer because only an installer
puts a program in the Start menu: WinGet makes no shortcut for a portable
package, and its manifest has no field for one. The order and the reasons stand
in the templates in .github/release/feeds, beside the lines they are about.

Every value comes from one place. The files are the ones a person downloads
from the release page, and each has to hash to its line in verify-SHA256SUMS.txt.
What ties them to this project is their signature, not the sums: the installer
and both programs have to be signed by the certificate codesign.toml pins, with
a timestamp, the way verify_release.py checks a published release. The installer
has to carry the version of the tag, the UpgradeCode build_msi.py builds with
and the product's name, and each archive the program a package starts, at the
version of the tag. The names come from archives.toml, the shortcut sentence
from the installer's template, the release date from CHANGELOG.md and the
address of the website from web/hugo.toml.

Written to --out, which must not exist yet, under a parent that does, outside
the repository:

    winget/manifests/d/DonislawDev/SecureMyWebsite/<version>/       one WinGet pull request
    winget/manifests/d/DonislawDev/SecureMyWebsite/CLI/<version>/   and the other
    chocolatey/secure-my-website/ and chocolatey/secure-my-website-cli/   one `choco pack` each

Rendered into a folder beside it and renamed at the end, so a refused run
leaves nothing, and a second run given the same --out is refused rather than
mixed into the first.

Nothing here submits anything. A pull request to microsoft/winget-pkgs and a
`choco push` publish under the project's name to feeds somebody else moderates,
so they stay a person's step.

Exit codes: 0 rendered, 1 refused, and the message says which input and why.
"""
import argparse
import dataclasses
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
import zipfile

import build_msi
import contents
import release
import sign_release
import verify_release
from contents import ROOT, Refused

FEEDS = os.path.join(ROOT, ".github", "release", "feeds")
CHANGELOG = os.path.join(ROOT, "CHANGELOG.md")
SITE_CONFIG = os.path.join(ROOT, "web", "hugo.toml")

# The manifest schema. Take it from manifests merged into microsoft/winget-pkgs,
# not from that repository's schema folder: a version can be documented there
# before the validation service accepts it, and a sibling project was refused
# within minutes for it. 1.28.0 is what the merged manifests of a sibling
# project carry since 2026-11-03, and it defines every field the templates use.
WINGET_SCHEMA = "1.28.0"

# The Chocolatey icon, a file of the tag. Moderation takes a CDN address and
# refuses raw.githubusercontent.com and github.com/.../raw alike, and an address
# on a branch would change the icon of an approved package with every commit,
# so it is jsDelivr pinned to the tag.
ICON = "apps/desktop/src-tauri/icons/icon.png"

PUBLISHER = "DonislawDev"

TAGS = ("security", "security-headers", "web-security", "https", "hsts", "csp", "cors",
        "cookies", "tls", "qa", "testing")

# Anything YAML, XML or PowerShell would read as syntax: a quote of either kind,
# a backtick or a dollar for PowerShell, an angle bracket or an ampersand for
# XML, a doubled brace that would read as a placeholder. Prose is written
# without apostrophes for that reason.
UNSAFE = re.compile(r"[\"'`$<>&]|\{\{|\}\}|\r")
PLACEHOLDER = re.compile(r"(?m)(^ +)?\{\{([A-Z0-9_]+)\}\}")
# The values that may run over several lines. The rest are one line each.
MULTI_LINE = ("DESCRIPTION", "WINGET_TAGS")
SHORTCUT = re.compile(r'<Shortcut\b[^>]*?\sDescription="([^"]+)"')


def say(text):
    print(text, flush=True)


@dataclasses.dataclass(frozen=True)
class Package:
    kind: str           # window or cli, the suffix of its own templates
    winget_id: str
    choco_id: str
    moniker: str
    values: dict        # the values only this package has
    chocolatey: tuple   # the Chocolatey scripts it carries


# --------------------------------------------------------------------------- #
# what the release has to be
# --------------------------------------------------------------------------- #

def version_of(tag):
    """The version a published release carries. A release candidate has no
    installer, so it gets no packages."""
    if release.is_candidate(tag or ""):
        raise Refused(["%s is a release candidate. Candidates get no installer, so they get no packages" % tag])
    found = re.fullmatch(r"v(\d+\.\d+\.\d+)", tag or "")
    if not found:
        raise Refused(["%r is not a release tag. Pass it the way the release is tagged, such as v0.2.0" % tag])
    return found.group(1)


def release_date(version, text):
    dates = re.findall(r"(?m)^## \[%s\] - (\d{4}-\d{2}-\d{2})\s*$" % re.escape(version), text)
    if len(dates) != 1:
        raise Refused(["CHANGELOG.md dates %s %d times, and a release is dated once" % (version, len(dates))])
    return dates[0]


def site_address(text):
    found = re.findall(r'(?m)^baseURL\s*=\s*"(https://[^"]+)"\s*$', text)
    if len(found) != 1:
        raise Refused(["web/hugo.toml gives %d addresses of the website, and the packages name one" % len(found)])
    return found[0]


COPYRIGHT_SIGN = chr(0xA9)


def copyright_line(config):
    """The copyright of tauri.conf.json, without the licence after it and with
    (c) for the sign, because every rendered file is ASCII."""
    text = (config.get("bundle") or {}).get("copyright") or ""
    line = text.split(". ")[0].replace(COPYRIGHT_SIGN, "(c)")
    if not line.startswith("Copyright (c) ") or not line.isascii():
        raise Refused(["tauri.conf.json has no copyright of the form Copyright %s <year> <name>: %r"
                       % (COPYRIGHT_SIGN, text)])
    return line


def shortcut_sentence(template_text):
    found = SHORTCUT.findall(template_text)
    if len(found) != 1:
        raise Refused(["the installer template gives %d sentences for its shortcut, and one is needed" % len(found)])
    return found[0]


def read_sums(path):
    if not os.path.isfile(path):
        raise Refused(["%s is not there. Download the release with verify_release.py fetch" % path])
    if os.path.getsize(path) > 1 << 20:
        raise Refused(["%s is over a megabyte, and a release's checksums are a few lines" % path])
    with open(path, encoding="utf-8") as handle:
        return release.listed_digests(handle.read(), release.SUMS)


def hashed(sums, directory, name):
    """The file's SHA-256, computed here, which has to be the one the sums list."""
    path = os.path.join(directory, name)
    if name not in sums:
        raise Refused(["%s has no line for %s" % (release.SUMS, name)])
    if not os.path.isfile(path):
        raise Refused(["%s is not in %s. Download it from the release page" % (name, directory)])
    digest = contents.sha256_of(path)
    if digest != sums[name]:
        raise Refused(["%s hashes to %s, and %s says %s" % (name, digest, release.SUMS, sums[name])])
    return digest


def program_out_of(archive_path, program, scratch):
    """The program a package starts, copied out of its archive, where it has to
    stand at the top, as the archives are packed."""
    name = os.path.basename(archive_path)
    try:
        with zipfile.ZipFile(archive_path) as archive:
            if program not in archive.namelist():
                raise Refused(["%s holds no %s, which a package starts" % (name, program)])
            copy = os.path.join(scratch, uuid.uuid4().hex + "-" + program)
            with archive.open(program) as source, open(copy, "wb") as target:
                shutil.copyfileobj(source, target)
            return copy
    except zipfile.BadZipFile:
        raise Refused(["%s is not a ZIP archive" % name]) from None


VERSION_SCRIPT = "(Get-Item -LiteralPath $env:SMW_PROGRAM).VersionInfo.ProductVersion"


def windows_checks(pin, run=subprocess.run):
    """How a Windows machine answers for a file: its signature, the version a
    program carries and what an installer database says. Tests give their own."""

    def program_version(path):
        return sign_release.powershell(VERSION_SCRIPT, {"SMW_PROGRAM": path}, run).strip()

    return (lambda path: verify_release.windows_problems(path, pin, run),
            program_version,
            lambda path, tag: verify_release.installer_problems(path, tag, pin, run))


def check_release(directory, tag, version, archives, installer, checks, scratch):
    """The SHA-256 of the installer and of each archive. A file that does not
    hash to its line is not the release's at all, so it is refused at once.
    Then every signature, version and installer field is asked before any is
    refused, so one refusal names everything that is wrong."""
    signature_problems, program_version, installer_problems = checks
    sums = read_sums(os.path.join(directory, release.SUMS))
    msi = installer.file_name(version)
    digests = {msi: hashed(sums, directory, msi)}
    problems = installer_problems(os.path.join(directory, msi), tag)
    for archive in archives:
        name = archive.name(version)
        digests[name] = hashed(sums, directory, name)
        program = program_out_of(os.path.join(directory, name), archive.program + ".exe", scratch)
        problems += signature_problems(program)
        found = program_version(program)
        if found != version:
            problems.append("%s in %s is version %r, and the tag is %s" % (archive.program + ".exe", name, found, version))
    if problems:
        raise Refused(["%s is not the release it says it is:" % tag] + problems)
    return digests


def icon_in_tag(tag, run=subprocess.run):
    done = run(["git", "-C", ROOT, "cat-file", "-e", "%s:%s" % (tag, ICON)], capture_output=True)
    if done.returncode != 0:
        raise Refused(["%s is not in %s in this clone, so the icon address would not answer. Fetch the tag" % (ICON, tag)])


# --------------------------------------------------------------------------- #
# what the packages say
# --------------------------------------------------------------------------- #

def packages(product, shortcut, version, digests, archives, installer, download):
    """The two packages and the values each has of its own."""
    window = next(a for a in archives if a.program == installer.shortcut)
    cli = next(a for a in archives if a.program != installer.shortcut)
    cli_command, window_command = cli.program, window.program
    checks = ("HTTPS and HSTS, the Content Security Policy, frame protection, cookies, CORS and the "
              "other headers that tell browsers how to protect your visitors")
    local = ("It runs on your computer, so it reaches a staging server, a site on localhost or one inside "
             "your company network as easily as a public site. It connects only to the sites you check and to the "
             "address where their domain keeps its mail encryption policy, and asks the DNS servers of your "
             "computer about them. Only when you turn it on, it also asks hstspreload.org about the HSTS "
             "preload list.")
    webview = "The window needs the Microsoft Edge WebView2 Runtime, which Windows 11 includes."
    msi_name, window_zip, cli_zip = installer.file_name(version), window.name(version), cli.name(version)
    return [
        Package("window", "%s.SecureMyWebsite" % PUBLISHER, "secure-my-website", "secure-my-website", {
            "TITLE": product,
            "SHORT_DESCRIPTION": shortcut,
            "DESCRIPTION": ("%s checks the security headers of a website and tells you in plain words what to "
                            "fix first. Type the address of a page. It sends a few ordinary requests and reads "
                            "%s. One sentence says whether the page is in order, and up to three problems come "
                            "first, each with what to change and a value to start from.\n\n%s The result can be "
                            "saved as a report in HTML, Markdown or JSON."
                            % (product, checks, local)),
            "WINGET_TAGS": "\n".join("- " + t for t in TAGS + ("gui",)),
            "CHOCO_TAGS": " ".join(TAGS + ("gui",)),
            "WINGET_HOW_TO_START": ("The Windows installer puts %s in the Start menu of every account and the %s "
                                    "command on the machine PATH, and asks for administrator rights. With --scope "
                                    "user you get the portable archive instead: no administrator rights, and no "
                                    "Start menu entry either - start the window by typing %s in a terminal. The "
                                    "command line alone is the package %s.SecureMyWebsite.CLI. %s"
                                    % (product, cli_command, window_command, PUBLISHER, webview)),
            "CHOCO_HOW_TO_START": ("This package runs the Windows installer of the release: %s in the Start menu of "
                                   "every account and the %s command on the machine PATH. The command line alone "
                                   "is the package secure-my-website-cli. %s" % (product, cli_command, webview)),
            "MSI_URL": "%s/%s" % (download, msi_name),
            "MSI_SHA256": digests[msi_name].upper(),
            "MSI_UPGRADE_CODE": "{%s}" % build_msi.UPGRADE_CODE,
            "APP_ZIP_URL": "%s/%s" % (download, window_zip),
            "APP_ZIP_SHA256": digests[window_zip].upper(),
            "APP_ZIP_EXE": window.program + ".exe",
            "CLI_COMMAND": cli_command,
            "WINDOW_COMMAND": window_command,
        }, ("chocolateyinstall", "chocolateyuninstall")),
        Package("cli", "%s.SecureMyWebsite.CLI" % PUBLISHER, "secure-my-website-cli", "secure-my-website-cli", {
            "TITLE": "%s CLI" % product,
            "SHORT_DESCRIPTION": ("Check the security headers of a website from the command line and in CI, and "
                                  "find out what to fix first"),
            "DESCRIPTION": ("%s is the command line of %s. It checks the security headers of one or more "
                            "addresses - %s - and prints in plain words what to fix first. Its exit code tells a "
                            "CI pipeline whether a page has a problem to fix, --baseline compares a scan with an "
                            "earlier report, and the result can be saved as HTML, Markdown or JSON.\n\n%s"
                            % (cli_command, product, checks, local)),
            "WINGET_TAGS": "\n".join("- " + t for t in TAGS + ("cli", "command-line", "ci")),
            "CHOCO_TAGS": " ".join(TAGS + ("cli", "command-line", "ci")),
            "WINGET_HOW_TO_START": ("Type %s --help to see the options. The window, with a Start menu entry and the "
                                    "same command line, is the package %s.SecureMyWebsite." % (cli_command, PUBLISHER)),
            "CHOCO_HOW_TO_START": ("Type %s --help to see the options. The window, with a Start menu entry and the "
                                   "same command line, is the package secure-my-website." % cli_command),
            "CLI_ZIP_URL": "%s/%s" % (download, cli_zip),
            "CLI_ZIP_SHA256": digests[cli_zip].upper(),
            "CLI_ZIP_EXE": cli.program + ".exe",
            "CLI_COMMAND": cli_command,
        }, ("chocolateyinstall",)),
    ]


# --------------------------------------------------------------------------- #
# rendering
# --------------------------------------------------------------------------- #

def checked(values, kind):
    problems = []
    for key, value in values.items():
        value = str(value)
        if not value:
            problems.append("the %s package has no value for %s" % (kind, key))
        elif UNSAFE.search(value) or (key not in MULTI_LINE and "\n" in value):
            problems.append("the value of %s for the %s package would break a file it lands in: %r" % (key, kind, value))
        elif not value.isascii():
            problems.append("the value of %s for the %s package is not ASCII: %r" % (key, kind, value))
    if problems:
        raise Refused(problems)


def expand(template, text, values, used):
    """Every placeholder filled. A value of several lines placed on a line of its
    own gets that line's indentation on each of its lines, which is what a YAML
    block needs, and blank lines stay blank."""
    text = text.replace("\r\n", "\n")
    unknown = sorted({m.group(2) for m in PLACEHOLDER.finditer(text) if m.group(2) not in values})
    if unknown:
        raise Refused(["%s asks for %s, which feeds.py does not give" % (template, ", ".join(unknown))])

    def fill(match):
        used.add(match.group(2))
        indent = match.group(1) or ""
        return "\n".join(indent + line if line else "" for line in str(values[match.group(2)]).split("\n"))

    out = PLACEHOLDER.sub(fill, text)
    if "{{" in out or "}}" in out:
        raise Refused(["%s still holds a doubled brace after rendering" % template])
    # Windows PowerShell 5.1 reads a script without a byte order mark as ANSI,
    # and every file here is read by somebody else's parser, so ASCII is the one
    # encoding nothing can get wrong.
    if re.search(r"[^\x09\x0A\x20-\x7E]", out):
        raise Refused(["%s renders to text that is not ASCII" % template])
    return out


def rendered_files(package, shared, version, feeds=FEEDS):
    """path in the output -> text, for one package."""
    values = dict(shared)
    values.update({"WINGET_ID": package.winget_id, "CHOCO_ID": package.choco_id, "MONIKER": package.moniker})
    values.update(package.values)
    checked(values, package.kind)
    # Each feed says how to start the program in words of its own.
    winget = dict(values, HOW_TO_START=values["WINGET_HOW_TO_START"])
    choco = dict(values, HOW_TO_START=values["CHOCO_HOW_TO_START"])
    parts = package.winget_id.split(".")
    winget_dir = "/".join(["winget", "manifests", parts[0][0].lower()] + parts + [version])
    plan = [
        (winget, "%s/%s.yaml" % (winget_dir, package.winget_id), "winget/version.yaml.in"),
        (winget, "%s/%s.locale.en-US.yaml" % (winget_dir, package.winget_id), "winget/locale.en-US.yaml.in"),
        (winget, "%s/%s.installer.yaml" % (winget_dir, package.winget_id), "winget/installer.%s.yaml.in" % package.kind),
        (choco, "chocolatey/%s/%s.nuspec" % (package.choco_id, package.choco_id), "chocolatey/package.nuspec.in"),
    ] + [(choco, "chocolatey/%s/tools/%s.ps1" % (package.choco_id, script),
          "chocolatey/tools/%s.%s.ps1.in" % (script, package.kind)) for script in package.chocolatey]
    used, files = set(), {}
    for values_of_feed, target, template in plan:
        path = os.path.join(feeds, *template.split("/"))
        if not os.path.isfile(path):
            raise Refused(["there is no template at %s" % contents.relative(path)])
        with open(path, encoding="utf-8") as handle:
            files[target] = expand(template, handle.read(), values_of_feed, used)
    # A value no template asks for is a template that lost a line, which
    # rendering would otherwise not notice. HOW_TO_START stands for both.
    unused = sorted(set(values) - used - {"WINGET_HOW_TO_START", "CHOCO_HOW_TO_START"})
    if unused or "HOW_TO_START" not in used:
        raise Refused(["no template of the %s package asks for %s" % (package.kind, ", ".join(unused or ["HOW_TO_START"]))])
    return files


# --------------------------------------------------------------------------- #
# where the packages go
# --------------------------------------------------------------------------- #

def check_destination(out, root=ROOT):
    real, repository = os.path.realpath(out), os.path.realpath(root)
    if real == repository or real.startswith(repository + os.sep):
        raise Refused(["%s is inside the repository. Render outside it, so nothing rendered can be committed by mistake" % out])
    if os.path.lexists(out):
        raise Refused(["%s exists already. Give a folder that does not, so nothing old is mixed in" % out])
    parent = os.path.dirname(os.path.abspath(out))
    if not os.path.isdir(parent):
        raise Refused(["%s, the folder %s would go in, does not exist" % (parent, out)])


def write_all(out, files):
    """Every file into a folder beside --out, renamed to --out at the end. A
    rename never merges two folders: Windows refuses it when the destination is
    there, other systems when it holds anything. So a second run that got past
    the first check while this one rendered is refused rather than mixed in."""
    parent, leaf = os.path.split(os.path.abspath(out))
    work = os.path.join(parent, ".%s.partial-%s" % (leaf, uuid.uuid4().hex[:8]))
    try:
        for target, text in files.items():
            path = os.path.join(work, *target.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
        try:
            os.rename(work, out)
        except OSError as error:
            raise Refused(["%s could not be made from the rendered folder, so nothing was put there: %s" % (out, error)]) from error
        work = None
    finally:
        if work and os.path.isdir(work):
            shutil.rmtree(work, ignore_errors=True)


# --------------------------------------------------------------------------- #
# the run
# --------------------------------------------------------------------------- #

def render(tag, directory, out, checks=None, run=subprocess.run, root=ROOT):
    version = version_of(tag)
    check_destination(out, root)
    if not os.path.isdir(directory):
        raise Refused(["%s is not a folder. Download the release into one with verify_release.py fetch" % directory])
    workspace = contents.load_workspace(root)
    installer = contents.load_installer()
    archives = release.archives_for(installer.os)
    with open(CHANGELOG, encoding="utf-8") as handle:
        date = release_date(version, handle.read())
    with open(SITE_CONFIG, encoding="utf-8") as handle:
        site = site_address(handle.read())
    with open(build_msi.TEMPLATE, encoding="utf-8") as handle:
        shortcut = shortcut_sentence(handle.read())
    copyright_text = copyright_line(contents.read_json(os.path.join(root, contents.WINDOW_CONFIG)))
    icon_in_tag(tag, run)
    checks = checks or windows_checks(sign_release.load_pins().windows.sha256, run)
    scratch = tempfile.mkdtemp(prefix="smw-feeds-")
    try:
        digests = check_release(directory, tag, version, archives, installer, checks, scratch)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    repository = workspace.repository
    download = "%s/releases/download/%s" % (repository, tag)
    shared = {
        "VERSION": version,
        "RELEASE_DATE": date,
        "WINGET_SCHEMA": WINGET_SCHEMA,
        "PUBLISHER": PUBLISHER,
        "REPO_URL": repository,
        "ISSUES_URL": "%s/issues" % repository,
        "PROJECT_URL": site,
        "LICENSE": workspace.licence,
        "LICENSE_URL": "%s/blob/%s/LICENSE" % (repository, tag),
        "COPYRIGHT": copyright_text,
        "RELEASE_NOTES_URL": "%s/releases/tag/%s" % (repository, tag),
        "PACKAGE_SOURCE_URL": "%s/tree/main/.github/release/feeds/chocolatey" % repository,
        "ICON_URL": "https://cdn.jsdelivr.net/gh/%s@%s/%s" % (release.repository_name(workspace), tag, ICON),
    }
    files = {}
    for package in packages(installer.product, shortcut, version, digests, archives, installer, download):
        files.update(rendered_files(package, shared, version))
    write_all(out, files)
    return sorted(files)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tag", required=True, help="the published release, such as v0.2.0")
    parser.add_argument("--release", required=True, help="the folder verify_release.py fetch downloaded it into")
    parser.add_argument("--out", required=True, help="a folder that does not exist yet, outside the repository")
    args = parser.parse_args(argv)
    try:
        written = render(args.tag, os.path.abspath(args.release), os.path.abspath(args.out))
    except Refused as refusal:
        print("feeds: refused:", file=sys.stderr)
        for problem in refusal.problems:
            print("  - " + problem.replace("\n", "\n    "), file=sys.stderr)
        return 1
    say("feeds: %s rendered into %s" % (args.tag, args.out))
    for name in written:
        say("  " + name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
