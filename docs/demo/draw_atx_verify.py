#!/usr/bin/env python3
"""Draws docs/demo/atx-verify-run.svg, the picture README.md shows, from a real run of atx-verify.

    python3 docs/demo/draw_atx_verify.py            # run at the newest version tag; write the capture, the picture, the record
    python3 docs/demo/draw_atx_verify.py --check    # exit 1 unless the committed picture is the capture drawn again
    python3 docs/demo/draw_atx_verify.py --help     # print this usage

The run. The script reads the repository's tags and takes the newest one that names a version. It
clones that tag into a new temporary directory, from this repository's own files, and runs there the
three commands of COMMANDS: it builds atx-verify, asks it for its version line, and runs it over
fixtures/. A build in a clone of a tagged commit names the tag in its version line under Go 1.24 or
later (docs/running-the-verifiers.md, "Which commit a run verified"). The build runs with GOPROXY=off
and GOTOOLCHAIN=local, so it fetches nothing. The run writes nothing unless each command exits 0, the
version line names the tag and the last line is the summary line.

The capture, atx-verify-run.txt, is what a terminal shows of the run: each command after `$ `, then
the lines it wrote to standard output, all of them.

The picture is drawn from the capture alone, by draw(). It is one still SVG file: text on a card of
its own, 720 units wide with text of 24, which is 12 points when the picture is 360 points wide. It
shows each command, the whole version line, a note of how many lines it leaves out, and the summary
line, which gives the count of fixtures and the verdict. An output line longer than WIDTH characters
is broken at a space, and one that has no space to break at stops the drawing. The file holds no
script, no style sheet, no link, no font or image, no time, no random value and no path of this
machine, so the same capture gives the same bytes.

The record, atx-verify-run.json, has the form of atx-verify.json beside it (demo-sidecar/2). It names
the version the run reported, the commit the tag names, the commands, the Go release, the time of the
run, and the bytes and SHA-256 of the capture and the picture.

problems() is what --check and the tests in test_record_atx_verify.py hold: the picture is the
capture drawn again, each output line the picture shows is a whole line of the capture, and the
record describes both. stale() holds the record's version to the newest version tag the repository
carries, and says so when the tags cannot be read.

Needs python3, git and go. No container service, browser, terminal recorder or network is used.
"""

import datetime
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from xml.etree import ElementTree
from xml.sax.saxutils import escape

USAGE = """\
Usage:
    python3 docs/demo/draw_atx_verify.py            # run at the newest version tag; write the capture, the picture, the record
    python3 docs/demo/draw_atx_verify.py --check    # exit 1 unless the committed picture is the capture drawn again
    python3 docs/demo/draw_atx_verify.py --help     # print this usage
"""

ROOT = pathlib.Path(__file__).resolve().parents[2]
NAME = "atx-verify"
SCRIPT = "docs/demo/draw_atx_verify.py"
CAPTURE = f"docs/demo/{NAME}-run.txt"
PICTURE = f"docs/demo/{NAME}-run.svg"
RECORD = f"docs/demo/{NAME}-run.json"
MODULE = "github.com/opena2a-standards/atx-conformance"
# The commands of the run, in a clone of the tag, as docs/running-the-verifiers.md gives them.
COMMANDS = (f"go build -o {NAME} ./cmd/{NAME}", f"./{NAME} --version", f"./{NAME} fixtures/")
VERSION_TAG = re.compile(r"v(\d+)\.(\d+)\.(\d+)")
VERSION_LINE = re.compile(rf"{NAME}: {re.escape(MODULE)} (\S+?),? .*built with (go\S+)")
SUMMARY = re.compile(r"summary: (\d+) pass, 0 fail \((\d+) fixtures\)")
PROMPT = "$ "

# The picture. 12 points at 360 points wide is a text size of one thirtieth of the width.
PICTURE_WIDTH = 720
TEXT_SIZE = 24
ROW = 34
PAD = 28
WIDTH = 44  # characters to a row: 44 of them at 0.62 of the text size, the widest font named, fit the card
FONT = "Menlo,Consolas,DejaVu Sans Mono,Liberation Mono,ui-monospace,monospace"
CARD, TEXT, COMMAND, NOTE = "#0d1117", "#e6edf3", "#7ee787", "#9da7b3"
# The class of each row of text: a command, an output line, the row that continues the one above
# it, and a note the drawing adds.
ROW_CLASSES = ("command", "output", "more", "note")


class Stop(Exception):
    """The run or the drawing cannot go on; the text says why."""


def git(root, *args):
    """git in root with no GIT_* variable of the caller; its standard output, or None when it fails."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_CEILING_DIRECTORIES"] = str(pathlib.Path(root).resolve().parent)
    try:
        proc = subprocess.run(["git", *args], cwd=root, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout if proc.returncode == 0 else None


def newest_version_tag(root):
    """(tag, None): the newest tag of the repository at root that names a version, or None when it
    carries none. (None, why) when the tags cannot be read: no git, no repository, or a shallow clone,
    whose tags are not a reading of the repository's."""
    shallow = git(root, "rev-parse", "--is-shallow-repository")
    if shallow is None:
        return None, "git reads no repository here"
    if shallow.strip() != "false":
        return None, "the clone is shallow, so its tags are not all of the repository's"
    listed = git(root, "for-each-ref", "--format=%(refname)", "refs/tags/")
    if listed is None:
        return None, "git cannot list the tags"
    names = [ref[len("refs/tags/"):] for ref in listed.split()]
    versions = sorted((tuple(int(n) for n in m.groups()), name)
                      for name in names for m in [VERSION_TAG.fullmatch(name)] if m)
    return (versions[-1][1] if versions else None), None


def run_at(root, tag, offline=True):
    """Clone tag of the repository at root into a new temporary directory, run COMMANDS there, and
    return the capture's text, the exit codes, and what the record says of the run."""
    commit = git(root, "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}")
    if commit is None:
        raise Stop(f"the repository carries no tag {tag}")
    work = pathlib.Path(tempfile.mkdtemp(prefix="atx-verify-run-"))
    try:
        clone = work / "atx-conformance"
        made = git(work, "-c", "advice.detachedHead=false", "clone", "--quiet", "--no-hardlinks", "--depth", "1",
                   "--branch", tag, pathlib.Path(root).resolve().as_uri(), str(clone))
        if made is None:
            raise Stop(f"git cannot clone the tag {tag} of this repository")
        changed = git(clone, "status", "--porcelain")
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and k != "GOFLAGS"}
        if offline:
            env.update(GOPROXY="off", GOTOOLCHAIN="local")
        lines, codes = [], []
        for command in COMMANDS:
            proc = subprocess.run(command.split(), cwd=clone, env=env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
            codes.append(proc.returncode)
            if proc.returncode != 0:
                tail = proc.stderr.decode("utf-8", "replace").strip().splitlines()[-3:]
                raise Stop(f"`{command}` exited {proc.returncode} in a clone of {tag}: {' | '.join(tail)}")
            lines.append(PROMPT + command)
            lines += proc.stdout.decode("utf-8").splitlines()
        go = subprocess.run(["go", "version"], cwd=clone, env=env, stdout=subprocess.PIPE, text=True, timeout=60)
        manifest = hashlib.sha256((clone / "MANIFEST.sha256").read_bytes()).hexdigest()
    finally:
        shutil.rmtree(work, ignore_errors=True)
    facts = {"commit": commit.strip(), "exitCodes": codes, "go": go.stdout.strip(), "fixtureSha": manifest,
             "fixtureUncommittedChanges": len((changed or "").splitlines())}
    return "\n".join(lines) + "\n", facts


def read_capture(text):
    """The capture as a list of (command, the lines it printed)."""
    runs = []
    for line in text.splitlines():
        if line.startswith(PROMPT):
            runs.append((line[len(PROMPT):], []))
        elif not runs:
            raise Stop(f"the capture opens with {line!r}, not with a command after {PROMPT!r}")
        else:
            runs[-1][1].append(line)
    if [command for command, _ in runs] != list(COMMANDS):
        raise Stop(f"the capture holds the commands {[c for c, _ in runs]}, not {list(COMMANDS)}")
    return runs


def version_of(capture):
    """The version line of the capture, the version it names and the Go release it names."""
    printed = read_capture(capture)[1][1]
    found = VERSION_LINE.fullmatch(printed[0]) if len(printed) == 1 else None
    if found is None:
        raise Stop(f"`{COMMANDS[1]}` printed {printed}, not one version line")
    return printed[0], found.group(1), found.group(2)


def summary_of(capture):
    """The summary line of the capture: the last line of the run over fixtures/, every fixture passing."""
    printed = read_capture(capture)[2][1]
    if not printed or not SUMMARY.fullmatch(printed[-1]):
        raise Stop(f"`{COMMANDS[2]}` did not end with the summary line of a run in which every fixture passed")
    return printed[-1]


def broken(line, first=WIDTH):
    """line as rows of at most WIDTH characters (the first at most `first`), each break at one space."""
    rows, room = [], first
    while len(line) > room:
        at = line.rfind(" ", 0, room + 1)
        if at <= 0:
            raise Stop(f"no space to break at in the first {room} characters of {line!r}")
        rows.append(line[:at])
        line, room = line[at + 1:], WIDTH
    return rows + [line]


def rows_of(capture):
    """The rows the picture shows, as (class, text): each command, the version line, a note of the
    lines left out of the run over fixtures/, and its summary line."""
    runs = read_capture(capture)
    line, _, _ = version_of(capture)
    summary = summary_of(capture)
    rows = []

    def add(kind, text, first=WIDTH):
        parts = broken(text, first)
        rows.append((kind, parts[0]))
        rows.extend(("more", part) for part in parts[1:])

    for command, printed in runs:
        add("command", command, WIDTH - len(PROMPT))
        if command == COMMANDS[1]:
            add("output", line)
        elif command == COMMANDS[2]:
            left_out = len(printed) - 1
            if left_out:
                add("note", f"[{left_out} lines above the last are not shown]")
            add("output", summary)
        elif printed:
            raise Stop(f"`{command}` printed {len(printed)} lines; the drawing expects none")
    return rows


def draw(capture):
    """The picture of the capture, as the bytes of an SVG file."""
    rows = rows_of(capture)
    _, version, _ = version_of(capture)
    height = 2 * PAD + ROW * len(rows)
    title = f"{NAME} at {version}: {summary_of(capture)}"
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {PICTURE_WIDTH} {height}" '
           f'width="{PICTURE_WIDTH}" height="{height}" role="img" aria-label="{escape(title, {chr(34): "&quot;"})}">',
           f"<title>{escape(title)}</title>",
           f'<rect width="{PICTURE_WIDTH}" height="{height}" rx="12" fill="{CARD}"/>',
           f'<g font-family="{FONT}" font-size="{TEXT_SIZE}" fill="{TEXT}" xml:space="preserve">']
    command = False
    for index, (kind, text) in enumerate(rows):
        y = PAD + ROW * index + TEXT_SIZE
        if kind != "more":
            command = kind == "command"
        indent = PAD + (len(PROMPT) * TEXT_SIZE * 0.6 if command else 0)
        fill = f' fill="{NOTE}"' if kind == "note" else ""
        if kind == "command":
            out.append(f'<text class="prompt" x="{PAD}" y="{y}" fill="{COMMAND}">{escape(PROMPT.strip())}</text>')
        out.append(f'<text class="{kind}" x="{indent:g}" y="{y}"{fill}>{escape(text)}</text>')
    out += ["</g>", "</svg>", ""]
    return "\n".join(out).encode("utf-8")


def shown(picture):
    """What the bytes of a picture show: (commands, output lines, notes), each row that continues
    the one above it joined to it by the space it was broken at."""
    space = "{http://www.w3.org/2000/svg}"
    found = {"command": [], "output": [], "note": []}
    last = None
    for element in ElementTree.fromstring(picture).iter(f"{space}text"):
        kind, text = element.get("class"), "".join(element.itertext())
        if kind == "prompt":
            continue
        if kind == "more" and last is not None:
            last[-1] += " " + text
        elif kind in found:
            last = found[kind]
            last.append(text)
        else:
            raise Stop(f"the picture holds a row of text of class {kind!r}, which the drawing does not write")
    return found["command"], found["output"], found["note"]


def text_size_at_360(picture):
    """The smallest text size of the picture, in points, when it is 360 points wide."""
    root = ElementTree.fromstring(picture)
    width = float(root.get("viewBox").split()[2])
    sizes = [float(e.get("font-size")) for e in root.iter() if e.get("font-size")]
    return min(sizes) * 360 / width


# What a picture may not hold: a script, a style sheet, something fetched, or an animation.
FORBIDDEN = re.compile(rb"<script|<style|<image|<use|<foreignObject|<animate|<set\b|href|url\(|@import|"
                       rb"<!DOCTYPE|<!ENTITY|<\?xml-stylesheet|\bon[a-z]+=", re.I)


def described(path, data, **more):
    return {"path": path, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(), **more}


def record_of(capture, picture, tag, facts, ran_at):
    """The record of a run, in the form of docs/demo/atx-verify.json."""
    line, version, go = version_of(capture)
    height = int(ElementTree.fromstring(picture).get("height"))
    return {
        "schema": "demo-sidecar/2",
        "surfaceClass": "terminal",
        "tool": NAME,
        "version": version,
        "commit": facts["commit"],
        "prerelease": version != tag,
        "script": SCRIPT,
        "recorder": {"name": SCRIPT, "container": None},
        "commands": list(COMMANDS),
        "fixture": f"fixtures/*.json of a clone of this repository at the tag {tag}, read by `{COMMANDS[2]}` there",
        "fixtureSha": facts["fixtureSha"],
        "fixtureShaOf": f"MANIFEST.sha256 at the tag {tag}",
        "fixtureUncommittedChanges": facts["fixtureUncommittedChanges"],
        "ranAtUtc": ran_at,
        "outputs": {
            "svg": described(PICTURE, picture, width=PICTURE_WIDTH, height=height, textSize=TEXT_SIZE,
                             animated=False),
            "capture": described(CAPTURE, capture.encode("utf-8"), lines=len(capture.splitlines())),
        },
        "capture": CAPTURE,
        "exitCodes": facts["exitCodes"],
        "meteredCostUsd": 0,
        "summary": summary_of(capture),
        "module": {"path": MODULE, "version": version, "versionLine": line},
        "environment": {"os": f"{platform.system()} {platform.machine()}", "go": facts["go"], "goRelease": go,
                        "goproxy": "off", "gotoolchain": "local"},
    }


def problems(root=ROOT, capture=None, picture=None, record=None):
    """What is wrong with the committed capture, picture and record, as a list of sentences. An
    argument stands in for the file of that name, which is how a test plants a fault."""
    root = pathlib.Path(root)
    try:
        capture = (root / CAPTURE).read_text(encoding="utf-8") if capture is None else capture
        picture = (root / PICTURE).read_bytes() if picture is None else picture
        record = json.loads((root / RECORD).read_text(encoding="utf-8")) if record is None else record
    except (OSError, ValueError) as exc:
        return [f"cannot read the capture, the picture and the record: {exc}"]
    found = []
    try:
        line, version, _ = version_of(capture)
        summary = summary_of(capture)
        if draw(capture) != picture:
            found.append(f"{PICTURE} is not the bytes {SCRIPT} draws from {CAPTURE}")
        printed = {text for _, lines in read_capture(capture) for text in lines}
        commands, outputs, _ = shown(picture)
        found += [f"{PICTURE} shows the output line {text!r}, which is no whole line of {CAPTURE}"
                  for text in outputs if text not in printed]
        found += [f"{PICTURE} shows the command {text!r}, which {CAPTURE} does not hold"
                  for text in commands if text not in COMMANDS]
        for wanted in (line, summary):
            if wanted not in outputs:
                found.append(f"{PICTURE} does not show the line {wanted!r} of {CAPTURE}")
        if FORBIDDEN.search(picture):
            found.append(f"{PICTURE} holds {FORBIDDEN.search(picture).group(0).decode()!r}: a script, a style "
                         "sheet, an animation or something fetched")
        if text_size_at_360(picture) < 12:
            found.append(f"{PICTURE} has text of {text_size_at_360(picture):g} points at 360 points wide, under 12")
    except (Stop, ElementTree.ParseError, AttributeError, IndexError, TypeError, ValueError) as exc:
        return found + [f"{CAPTURE} or {PICTURE} cannot be read as the drawing writes them: {exc}"]
    outputs = record.get("outputs") if isinstance(record.get("outputs"), dict) else {}
    held = (("version", version), ("summary", summary), ("commands", list(COMMANDS)), ("capture", CAPTURE),
            ("prerelease", False), ("module", {"path": MODULE, "version": version, "versionLine": line}))
    found += [f"{RECORD} gives {name} as {record.get(name)!r}, the capture gives {value!r}"
              for name, value in held if record.get(name) != value]
    for name, path, data in (("svg", PICTURE, picture), ("capture", CAPTURE, capture.encode("utf-8"))):
        told = outputs.get(name) if isinstance(outputs.get(name), dict) else {}
        want = described(path, data)
        if {key: told.get(key) for key in want} != want:
            found.append(f"{RECORD} does not give the path, bytes and SHA-256 of {path}")
    if not re.fullmatch(r"[0-9a-f]{40}", str(record.get("commit"))):
        found.append(f"{RECORD} names no commit")
    return found


def stale(root, record):
    """(failure, not held): whether record names the newest version tag of the repository at root and
    the commit that tag names. failure is a sentence when it does not, and not held says why the
    tags cannot be read; both are None when it does."""
    tag, why = newest_version_tag(root)
    if why is not None:
        return None, f"the record's version was NOT HELD to the newest version tag: {why}"
    if tag is None:
        return f"{RECORD} names the version {record.get('version')!r}; the repository carries no version tag", None
    if record.get("version") != tag:
        return (f"{RECORD} names the version {record.get('version')!r}; the newest version tag the repository "
                f"carries is {tag}: run {SCRIPT} to make the picture again"), None
    commit = (git(root, "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}") or "").strip()
    if record.get("commit") != commit:
        return f"{RECORD} names the commit {record.get('commit')!r}; the tag {tag} names {commit}", None
    return None, None


def make(root=ROOT):
    tag, why = newest_version_tag(root)
    if tag is None:
        raise Stop(why or "the repository carries no tag that names a version")
    capture, facts = run_at(root, tag)
    _, version, _ = version_of(capture)
    if version != tag:
        raise Stop(f"the run reported the version {version}, not the tag {tag} it was built at; Go 1.24 or later "
                   "names the tag")
    picture = draw(capture)
    ran_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    record = record_of(capture, picture, tag, facts, ran_at)
    (root / CAPTURE).write_text(capture, encoding="utf-8")
    (root / PICTURE).write_bytes(picture)
    (root / RECORD).write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(f"{PICTURE}: {len(picture)} bytes, {NAME} at {version} ({facts['commit'][:7]}), {summary_of(capture)}")


def main(argv):
    if argv in (["-h"], ["--help"]):
        print(USAGE, end="")
        return 0
    if argv not in ([], ["--check"]):
        print(f"draw_atx_verify.py: unknown argument {' '.join(argv)!r}\n{USAGE}", end="", file=sys.stderr)
        return 2
    try:
        if not argv:
            make()
            return 0
        found = problems()
    except Stop as exc:
        print(f"draw_atx_verify.py: {exc}", file=sys.stderr)
        return 1
    for sentence in found:
        print(f"draw_atx_verify.py: {sentence}", file=sys.stderr)
    if not found:
        print(f"{PICTURE} is {CAPTURE} drawn again, and {RECORD} describes both")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
