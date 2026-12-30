#!/usr/bin/env python3
"""capture_go_verifier.py writes the standard output of README.md's first
command to the capture the README links, byte for byte, with a sidecar beside
it, and exits 0; writes nothing and exits 1 when the command fails, prints no
summary line last or prints bytes that are not UTF-8; and with --check exits
1 naming each way the capture, the sidecar, the README excerpt and the inputs
disagree.

No case runs the Go verifier, reads the network, or reads this repository's
README.md or docs/captures/. Each builds a git repository in a temporary
directory with a README.md, a go.mod and the files the command reads, all
written here, and removes it. The command is replaced in one of two ways:
write() is given a stub in place of the function that runs it, or the README
names `sh verifier.sh`, a script the case writes, and a `go` the case writes
stands first on PATH to answer `go env`. So the cases hold what the script
does with an output, and not the fixture count or the text of the published
capture.

The script's --self-test alters copies of the published README.md and
capture, and scripts/test_script_options.py holds -h, --help and one unknown
argument; neither is repeated here. `--check` runs that self-test first; the
cases that read main's `--check` put a stub in its place and hold the order
and the exit status.

TheLayout reads the repository layout of CONTRIBUTING.md, as
check_readme_counts.py reads it, and holds its entry for this module to
saying what the module runs. Run from the repository root:

    python3 scripts/test_capture_go_verifier.py
"""

import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
# Discovery with -t scripts puts scripts/ on sys.path; a run by path does too.
# This is for a run that does neither (python3 -I).
sys.path.insert(0, str(SCRIPTS))

import capture_go_verifier as cgv  # noqa: E402
import check_readme_counts  # noqa: E402

SCRIPT = "capture_go_verifier.py"
CONTRIBUTING = ROOT / "CONTRIBUTING.md"
THIS = "scripts/test_capture_go_verifier.py"
# What the layout's entry for this module must say.
LAYOUT_SAYS = (SCRIPT, "exit status", "--check", "temporary directory")

CAPTURE = "docs/captures/out.txt"
SIDECAR = "docs/captures/out.json"
# What the stub verifier prints. One line holds letters outside ASCII, so the
# capture's byte count is not its character count.
LINES = [
    "PASS  fixtures/alpha.json",
    "       expected: ACCEPT",
    "       observed: ACCEPT",
    "PASS  fixtures/beta.json",
    "       expected: REJECT [EXPIRED]",
    "       observed: REJECT[EXPIRED: the credential expired \u2014 na\u00efve clock]",
    "PASS  fixtures/gamma.json",
    "       expected: ACCEPT",
    "       observed: ACCEPT",
    "",
    "summary: 3 pass, 0 fail (3 fixtures)",
]
SUMMARY = LINES[-1]
OUTPUT = ("\n".join(LINES) + "\n").encode("utf-8")
STDERR = b"go: downloading a module\ngo: downloading another\n"
ELISION = "..."
EXCERPT = [*LINES[:3], ELISION, *LINES[6:]]
# README.md line numbers in the text readme() writes.
COMMAND_LINE, LABEL_LINE, EXCERPT_LINE = 6, 8, 10

# A command naming a package of the module the tree's go.mod declares, and
# the paths such a command reads in the tree go_tree() writes.
MODULE = "example.com/m"
GO_COMMAND = f"go run {MODULE}/cmd/tool@v1.2.3"
GO_INPUTS = ["cmd/tool", "lib", "go.mod", "go.sum", "data.go", "fixtures", "profile.json"]
GO_FILES = {
    "go.mod": f"module {MODULE}\n\ngo 1.22\n",
    "go.sum": "example.com/dep v1.0.0 h1:test\n",
    "data.go": 'package m\n\nimport "embed"\n\n//go:embed fixtures profile.json\nvar FS embed.FS\n',
    "data_test.go": 'package m\n\nimport _ "embed"\n\n//go:embed notes.txt\nvar notes string\n',
    "profile.json": "{}\n",
    "fixtures/alpha.json": "{}\n",
    "cmd/tool/main.go": ('package main\n\nimport (\n\t"fmt"\n\n'
                         f'\t"{MODULE}"\n\t"{MODULE}/lib"\n\t"example.com/dep"\n)\n'),
    "cmd/tool/main_test.go": f'package main\n\nimport "{MODULE}/onlytests"\n',
    "lib/lib.go": "package lib\n",
    "onlytests/t.go": "package onlytests\n",
    "notes.txt": "read by no command\n",
}

# A command that runs as written: a shell script of the tree, in tool/.
SH_COMMAND = "sh verifier.sh"
SH_DIR = "tool"
GO_VERSION = "go9.9.9"
PLATFORM = "testos/testarch"
RAN_AT = "2001-02-03T04:05:06Z"


def readme(command: str = GO_COMMAND, directory: str | None = None,
           excerpt: list[str] | None = EXCERPT, trimmed: bool = True,
           capture: str = CAPTURE, label: str | None = None,
           block: list[str] | None = None) -> str:
    """A README.md whose first fenced block holds `command` (run in
    `directory`), on line 6, then the label on line 8 and the excerpt from
    line 10. `label` and `block` replace the label line and the lines of the
    first block; `excerpt` None leaves the excerpt out."""
    first = [f"cd {directory} && {command}" if directory else command]
    said = f"What `{command}` prints ([full output]({capture}){', trimmed' if trimmed else ''}):"
    fenced = [] if excerpt is None else ["```text", *excerpt, "```"]
    return "\n".join(["# A suite", "", "An opening paragraph.", "",
                      "```bash", *(block or first), "```", label or said,
                      *fenced, "", "More text.", ""])


def git(root: Path, *args: str) -> list[str]:
    """The output lines of a git command run in `root`, with no GIT_* variable
    of this process and no repository looked for above `root`."""
    env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    env["GIT_CEILING_DIRECTORIES"] = str(root.parent)
    done = subprocess.run(
        ["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid",
         "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
         "-c", "init.defaultBranch=main", *args],
        cwd=root, env=env, capture_output=True, text=True, check=True)
    return done.stdout.splitlines()


def call(function, *args, **kwargs) -> tuple[int, str, str]:
    """What `function` returns, and what it wrote to standard output and to
    standard error."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = function(*args, **kwargs)
    return code, out.getvalue(), err.getvalue()


def describer(root: Path, start: cgv.Start) -> dict:
    """describe() with the Go release, the platform and the time fixed; the
    git members are read from the tree by the script's own git_inputs()."""
    return {"goVersion": GO_VERSION, "platform": PLATFORM,
            **cgv.git_inputs(root, start), "ranAtUtc": RAN_AT}


class Runner:
    """Stands in for run_command(): records the argv and the working
    directory it is given and returns the run it was made with, or raises."""

    def __init__(self, stdout: bytes = OUTPUT, stderr: bytes = STDERR, returncode: int = 0,
                 raises: Exception | None = None):
        self.run = cgv.Run(stdout, stderr, returncode)
        self.raises = raises
        self.calls: list[tuple[list[str], Path]] = []

    def __call__(self, argv: list[str], cwd: Path) -> cgv.Run:
        self.calls.append((argv, cwd))
        if self.raises is not None:
            raise self.raises
        return self.run


class TreeCase(unittest.TestCase):
    """A case with a temporary directory holding the tree it builds. HOME
    names an empty directory there, so the git commands the script runs read
    no configuration of the account the test runs under."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.root = self.tmp / "tree"
        self.root.mkdir()
        home = self.tmp / "home"
        home.mkdir()
        environ = mock.patch.dict(os.environ, {"HOME": str(home),
                                               "XDG_CONFIG_HOME": str(home / "xdg")})
        environ.start()
        self.addCleanup(environ.stop)

    def put(self, files: dict[str, str]) -> None:
        for rel, text in files.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")

    def commit(self) -> None:
        if not (self.root / ".git").exists():
            git(self.root, "init", "-q")
        git(self.root, "add", "--all")
        git(self.root, "commit", "-q", "--allow-empty", "-m", "a commit")

    def go_tree(self, **readme_args) -> None:
        """A committed tree whose README.md runs GO_COMMAND."""
        self.put({**GO_FILES, "README.md": readme(**readme_args)})
        self.commit()

    def sh_tree(self, exit_code: int = 0, output: bytes = OUTPUT) -> None:
        """A committed tree whose README.md runs `cd tool && sh verifier.sh`.
        The script prints tool/output.bin, which it finds only when run in
        tool/, writes two lines to standard error and exits `exit_code`."""
        self.put({"README.md": readme(SH_COMMAND, SH_DIR),
                  f"{SH_DIR}/verifier.sh": ("cat output.bin || exit 90\n"
                                            "echo 'a note on standard error' >&2\n"
                                            "echo 'another' >&2\n"
                                            f"exit {exit_code}\n")})
        (self.root / SH_DIR / "output.bin").write_bytes(output)
        self.commit()

    def fake_go(self, exit_code: int = 0) -> str:
        """A PATH whose first directory holds a `go` that answers
        `go env GOVERSION GOOS GOARCH` and nothing else, or exits `exit_code`
        when that is not 0."""
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir(exist_ok=True)
        go = bin_dir / "go"
        go.write_text("#!/bin/sh\n"
                      f"[ {exit_code} -eq 0 ] || {{ echo 'go: broken' >&2; exit {exit_code}; }}\n"
                      "[ \"$*\" = 'env GOVERSION GOOS GOARCH' ] || "
                      "{ echo \"go: unexpected $*\" >&2; exit 97; }\n"
                      f"printf '%s\\n' {GO_VERSION} testos testarch\n", encoding="utf-8")
        go.chmod(0o755)
        return str(bin_dir) + os.pathsep + os.environ.get("PATH", "")

    def written(self, **runner_args) -> tuple[int, str, Runner]:
        """write() on the tree through a Runner and describer()."""
        runner = Runner(**runner_args)
        code, out, _ = call(cgv.write, self.root, runner, describer)
        return code, out, runner

    def files(self) -> dict[str, bytes]:
        """Every file of the tree outside .git, with its bytes."""
        return {path.relative_to(self.root).as_posix(): path.read_bytes()
                for path in sorted(self.root.rglob("*"))
                if path.is_file() and ".git" not in path.relative_to(self.root).parts}

    def sidecar(self) -> dict:
        return json.loads((self.root / SIDECAR).read_text(encoding="utf-8"))

    def set_sidecar(self, **members) -> None:
        doc = self.sidecar()
        doc.update(members)
        (self.root / SIDECAR).write_text(json.dumps(doc), encoding="utf-8")

    def assertOneFailure(self, failures: list[str], *phrases: str) -> None:
        self.assertEqual(len(failures), 1, failures)
        for phrase in phrases:
            self.assertIn(phrase, failures[0])


class ReadTheReadme(TreeCase):
    """read_start(): the command, where it runs, the capture the label links
    and the excerpt, read from README.md's first fenced block and the lines
    after it; and the one failure it gives for a README it cannot read so."""

    def start(self, *readme_args, **more) -> cgv.Start:
        self.put({**GO_FILES, "README.md": readme(*readme_args, **more)})
        start, failures = cgv.read_start(self.root)
        self.assertEqual(failures, [])
        return start

    def failure(self, *phrases: str, **readme_args) -> None:
        self.put({"README.md": readme(**readme_args)})
        start, failures = cgv.read_start(self.root)
        self.assertIsNone(start)
        self.assertOneFailure(failures, *phrases)

    def test_a_command_with_no_cd_runs_in_the_repository_root(self):
        start = self.start(SH_COMMAND)
        self.assertEqual((start.working_directory, start.command, start.package),
                         (".", SH_COMMAND, None))
        self.assertEqual((start.capture, start.sidecar, start.trimmed), (CAPTURE, SIDECAR, True))
        self.assertEqual((start.excerpt, start.excerpt_line), (EXCERPT, EXCERPT_LINE))

    def test_cd_names_the_working_directory_and_is_no_part_of_the_command(self):
        start = self.start("go run . ../../fixtures", "verifiers/go")
        self.assertEqual((start.working_directory, start.command, start.package),
                         ("verifiers/go", "go run . ../../fixtures", None))

    def test_a_label_without_trimmed_is_read_as_the_whole_output(self):
        self.assertFalse(self.start(SH_COMMAND, excerpt=LINES, trimmed=False).trimmed)

    def test_go_run_of_an_import_path_names_the_package_directory_in_the_tree(self):
        self.assertEqual(self.start(GO_COMMAND).package, "cmd/tool")
        self.assertEqual(self.start(f"go run {MODULE}@v1.2.3 fixtures/").package, ".")
        self.assertIsNone(self.start("go run ./cmd/tool").package)

    def test_no_readme(self):
        start, failures = cgv.read_start(self.root)
        self.assertIsNone(start)
        self.assertOneFailure(failures, "README.md: cannot be read")

    def test_no_fenced_block(self):
        self.put({"README.md": "# A suite\n\nNo command here.\n"})
        self.assertEqual(cgv.read_start(self.root),
                         (None, ["README.md: no fenced block holds the first command"]))

    def test_a_first_block_of_two_lines(self):
        self.failure(f"README.md:{COMMAND_LINE}:", "is not one line",
                     block=[SH_COMMAND, "echo done"])

    def test_a_first_block_joining_two_commands(self):
        self.failure(f"README.md:{COMMAND_LINE}:", "is not one line",
                     block=[f"{SH_COMMAND} | tail -1"])

    def test_no_label_after_the_first_block(self):
        self.failure(f"README.md:{LABEL_LINE}:", "the line after the first command is not",
                     command=SH_COMMAND, label="The output:")

    def test_a_label_linking_a_capture_outside_docs_captures(self):
        self.failure(f"README.md:{LABEL_LINE}:", "the line after the first command is not",
                     command=SH_COMMAND, capture="docs/out.txt")

    def test_a_label_naming_another_command(self):
        label = f"What `{SH_COMMAND} -v` prints ([full output]({CAPTURE}), trimmed):"
        self.failure(f"README.md:{LABEL_LINE}:", f"the label names `{SH_COMMAND} -v`",
                     f"the first command runs `{SH_COMMAND}`", command=SH_COMMAND, label=label)

    def test_no_excerpt_after_the_label(self):
        self.failure(f"README.md:{LABEL_LINE + 1}:", "no fenced excerpt follows the label",
                     command=SH_COMMAND, excerpt=None)

    def test_go_run_of_a_package_of_another_module(self):
        self.put({"go.mod": GO_FILES["go.mod"]})
        self.failure(f"README.md:{COMMAND_LINE}:", "`example.com/other/cmd/tool`",
                     f"is not a package of this repository's module `{MODULE}`",
                     command="go run example.com/other/cmd/tool@v1.2.3")

    def test_go_run_of_an_import_path_with_no_module_declared(self):
        for go_mod in (None, "go 1.22\n"):
            with self.subTest(go_mod=go_mod):
                if go_mod is not None:
                    self.put({"go.mod": go_mod})
                self.failure(f"README.md:{COMMAND_LINE}:", "declares no module")


class TheCommandRun(TreeCase):
    """run_argv() and inputs(): what write() runs for README.md's command,
    and the paths the sidecar says the command reads."""

    def start(self, command: str, directory: str | None = None) -> cgv.Start:
        self.put({**GO_FILES, "README.md": readme(command, directory)})
        start, failures = cgv.read_start(self.root)
        self.assertEqual(failures, [])
        return start

    def test_a_package_of_this_module_runs_from_the_tree(self):
        for command, directory, argv in (
                (GO_COMMAND, None, ["go", "run", "./cmd/tool"]),
                (f"{GO_COMMAND} fixtures/ -v", None,
                 ["go", "run", "./cmd/tool", "fixtures/", "-v"]),
                (GO_COMMAND, "cmd", ["go", "run", "./tool"]),
                (GO_COMMAND, "cmd/tool", ["go", "run", "."]),
                (GO_COMMAND, "lib", ["go", "run", "../cmd/tool"]),
                (f"go run {MODULE}@v1.2.3", None, ["go", "run", "."])):
            with self.subTest(command=command, directory=directory):
                self.assertEqual(cgv.run_argv(self.start(command, directory)), argv)

    def test_any_other_command_runs_as_written(self):
        for command, argv in (
                ("go run . ../../fixtures", ["go", "run", ".", "../../fixtures"]),
                ("go run ./cmd/tool", ["go", "run", "./cmd/tool"]),
                ("sh verifier.sh 'two words'", ["sh", "verifier.sh", "two words"])):
            with self.subTest(command=command):
                self.assertEqual(cgv.run_argv(self.start(command, "lib")), argv)

    def test_go_run_of_an_import_path_reads_the_package_what_it_imports_and_the_module_root(self):
        # Not the package only its test file imports, the other module's
        # package, or a file no Go file embeds.
        self.assertEqual(cgv.inputs(self.root, self.start(GO_COMMAND)), GO_INPUTS)

    def test_an_argument_naming_a_path_of_the_tree_is_read_once(self):
        start = self.start(f"{GO_COMMAND} fixtures/ notes.txt missing.txt")
        self.assertEqual(cgv.inputs(self.root, start), [*GO_INPUTS, "notes.txt"])

    def test_any_other_command_reads_its_working_directory_and_its_path_arguments(self):
        self.assertEqual(cgv.inputs(self.root, self.start("go run . ../fixtures", "lib")),
                         ["lib", "fixtures"])
        self.assertEqual(cgv.inputs(self.root, self.start("go run ./cmd/tool")), [".", "cmd/tool"])


class WriteTheCapture(TreeCase):
    """write() with a stub in place of the command: the capture is the
    command's standard output byte for byte, the sidecar describes that
    capture and the tree, and a run that cannot be a capture writes
    nothing."""

    def setUp(self):
        super().setUp()
        self.go_tree()

    def assertNothingWritten(self, before: dict[str, bytes]) -> None:
        self.assertEqual(self.files(), before)

    def test_the_command_run_is_run_argv_in_the_working_directory(self):
        _, _, runner = self.written()
        self.assertEqual(runner.calls, [(["go", "run", "./cmd/tool"], self.root)])
        self.put({"README.md": readme(SH_COMMAND, "lib")})
        _, _, runner = self.written()
        self.assertEqual(runner.calls, [(["sh", "verifier.sh"], self.root / "lib")])

    def test_the_capture_is_standard_output_byte_for_byte(self):
        before = self.files()
        code, out, _ = self.written()
        self.assertEqual(code, 0)
        self.assertEqual(out, f"wrote {CAPTURE} ({len(LINES)} lines) and {SIDECAR}: {SUMMARY}\n")
        self.assertEqual((self.root / CAPTURE).read_bytes(), OUTPUT)
        # Standard error is counted in the sidecar and written to no file.
        self.assertEqual(set(self.files()) - set(before), {CAPTURE, SIDECAR})
        self.assertNotIn(b"downloading", (self.root / CAPTURE).read_bytes())

    def test_the_sidecar_describes_the_capture_and_the_tree(self):
        self.written()
        text = (self.root / SIDECAR).read_text(encoding="utf-8")
        doc = json.loads(text)
        expected = {
            "command": GO_COMMAND,
            "ranAs": "go run ./cmd/tool",
            "workingDirectory": ".",
            "stream": "stdout",
            "goVersion": GO_VERSION,
            "platform": PLATFORM,
            "inputs": GO_INPUTS,
            "inputTrees": {path: git(self.root, "rev-parse", f"HEAD:{path}")[0]
                           for path in GO_INPUTS},
            "inputsUncommitted": [],
            "ranAtUtc": RAN_AT,
            "exitCode": 0,
            "stderrLines": 2,
            "summary": SUMMARY,
            "outputs": {"capture": {"path": CAPTURE,
                                    "sha256": hashlib.sha256(OUTPUT).hexdigest(),
                                    "bytes": len(OUTPUT),
                                    "lines": len(LINES)}},
        }
        self.assertEqual(doc, expected)
        self.assertEqual(list(doc), list(expected))
        self.assertEqual(text, json.dumps(expected, indent=2, ensure_ascii=False) + "\n")
        self.assertGreater(doc["outputs"]["capture"]["bytes"], len(OUTPUT.decode("utf-8")))

    def test_output_with_no_newline_at_its_end_is_kept_as_it_is(self):
        output = OUTPUT.rstrip(b"\n")
        code, out, _ = self.written(stdout=output, stderr=b"")
        self.assertEqual(code, 0)
        self.assertIn(f"({len(LINES)} lines)", out)
        self.assertEqual((self.root / CAPTURE).read_bytes(), output)
        doc = self.sidecar()
        self.assertEqual((doc["outputs"]["capture"]["bytes"], doc["outputs"]["capture"]["lines"],
                          doc["stderrLines"], doc["summary"]),
                         (len(output), len(LINES), 0, SUMMARY))

    def test_a_second_run_replaces_the_capture_and_the_sidecar(self):
        self.written()
        other = b"PASS  fixtures/only.json\n\nsummary: 1 pass, 0 fail (1 fixtures)\n"
        code, out, _ = self.written(stdout=other)
        self.assertEqual(code, 0)
        self.assertEqual((self.root / CAPTURE).read_bytes(), other)
        self.assertEqual(self.sidecar()["outputs"]["capture"]["sha256"],
                         hashlib.sha256(other).hexdigest())
        self.assertTrue(out.endswith(": summary: 1 pass, 0 fail (1 fixtures)\n"), out)

    def test_a_command_that_exits_non_zero_writes_nothing(self):
        before = self.files()
        code, out, _ = self.written(returncode=3)
        self.assertEqual(code, 1)
        self.assertNothingWritten(before)
        # What the command printed on both streams, then the reason.
        self.assertEqual(out, OUTPUT.decode("utf-8") + STDERR.decode("utf-8")
                         + f"`{GO_COMMAND}` in .: it exited 3; nothing written\n")

    def test_a_failed_run_leaves_the_capture_of_an_earlier_run(self):
        self.written()
        before = self.files()
        for bad in ({"returncode": 1}, {"stdout": b"panic\n"}, {"stdout": b"\xff\n"},
                    {"raises": FileNotFoundError(2, "No such file or directory", "go")}):
            with self.subTest(bad=bad):
                self.assertEqual(self.written(**bad)[0], 1)
                self.assertNothingWritten(before)

    def test_output_whose_last_line_is_no_summary_line_writes_nothing(self):
        before = self.files()
        for output in (OUTPUT.replace(SUMMARY.encode(), b"done"), OUTPUT + b"exit status 0\n",
                       OUTPUT.replace(b"summary: ", b"Summary: "), b"", b"\n"):
            with self.subTest(output=output[-40:]):
                code, out, _ = self.written(stdout=output)
                self.assertEqual(code, 1)
                self.assertNothingWritten(before)
                self.assertEqual(out.splitlines()[-1],
                                 f"`{GO_COMMAND}` in .: its last line is not a `summary: ` line; "
                                 "nothing written")

    def test_output_that_is_not_utf8_writes_nothing(self):
        before = self.files()
        code, out, _ = self.written(stdout=b"PASS \xff\n" + SUMMARY.encode() + b"\n")
        self.assertEqual(code, 1)
        self.assertNothingWritten(before)
        self.assertEqual(out.splitlines()[-1],
                         f"`{GO_COMMAND}` in .: its output is not UTF-8; nothing written")

    def test_a_command_that_does_not_start_writes_nothing(self):
        before = self.files()
        code, out, _ = self.written(
            raises=FileNotFoundError(2, "No such file or directory", "go"))
        self.assertEqual(code, 1)
        self.assertNothingWritten(before)
        self.assertTrue(out.startswith(f"`{GO_COMMAND}` in . did not start ("), out)
        self.assertTrue(out.endswith("; nothing written\n"), out)

    def test_a_readme_with_no_command_runs_nothing(self):
        self.put({"README.md": "# A suite\n"})
        before = self.files()
        code, out, runner = self.written()
        self.assertEqual((code, out, runner.calls),
                         (1, "FAIL README.md: no fenced block holds the first command\n", []))
        self.assertNothingWritten(before)

    def test_a_tree_whose_inputs_cannot_be_described_writes_nothing(self):
        before = self.files()

        def failing(root, start):
            raise subprocess.CalledProcessError(128, ["git", "write-tree"])

        code, out, _ = call(cgv.write, self.root, Runner(), failing)
        self.assertEqual(code, 1)
        self.assertNothingWritten(before)
        self.assertTrue(out.startswith("cannot read the Go release or the inputs' git tree ids ("),
                        out)
        self.assertTrue(out.endswith("; nothing written\n"), out)

    def test_an_uncommitted_change_to_an_input_is_listed_and_named_on_the_last_line(self):
        self.put({"cmd/tool/main.go": GO_FILES["cmd/tool/main.go"] + "\n// changed\n",
                  "fixtures/added.json": "{}\n",
                  "notes.txt": "changed, and no input\n"})
        code, out, _ = self.written()
        self.assertEqual(code, 0)
        changed = ["cmd/tool/main.go", "fixtures/added.json"]
        self.assertEqual(self.sidecar()["inputsUncommitted"], changed)
        lines = out.splitlines()
        self.assertEqual(len(lines), 2, out)
        self.assertTrue(lines[0].startswith(f"wrote {CAPTURE} "), out)
        self.assertIn(f"{SIDECAR} lists {', '.join(changed)} in `inputsUncommitted`", lines[1])
        self.assertIn("--check fails on it", lines[1])
        # The capture is of the tree as the run read it: --check holds the
        # tree ids, and fails on the list alone.
        self.assertOneFailure(cgv.check(self.root),
                              f"`inputsUncommitted` is {json.dumps(changed)}")


class RunTheCommand(TreeCase):
    """The script with nothing put in place of its own functions: README.md
    names a shell script of the tree, and a `go` written here answers
    `go env`. main with no argument runs the command in its working
    directory and writes the capture; a copy of the script run as its own
    process exits with that status."""

    def run_main(self, path: str | None = None) -> tuple[int, str, str]:
        with mock.patch.dict(os.environ, {"PATH": path or self.fake_go()}):
            return call(cgv.main, [], self.root)

    def test_main_with_no_argument_writes_the_capture_of_the_command(self):
        self.sh_tree()
        code, out, err = self.run_main()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, f"wrote {CAPTURE} ({len(LINES)} lines) and {SIDECAR}: {SUMMARY}\n")
        self.assertEqual((self.root / CAPTURE).read_bytes(), OUTPUT)
        doc = self.sidecar()
        self.assertEqual(
            {name: doc[name] for name in ("command", "ranAs", "workingDirectory", "goVersion",
                                          "platform", "inputs", "exitCode", "stderrLines")},
            {"command": SH_COMMAND, "ranAs": SH_COMMAND, "workingDirectory": SH_DIR,
             "goVersion": GO_VERSION, "platform": PLATFORM,
             "inputs": [SH_DIR, f"{SH_DIR}/verifier.sh"], "exitCode": 0, "stderrLines": 2})
        self.assertRegex(doc["ranAtUtc"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(call(cgv.check_tree, self.root),
                         (0, "capture, sidecar and README.md excerpt agree\n", ""))

    def test_a_verifier_that_fails_exits_1_and_prints_both_streams(self):
        self.sh_tree(exit_code=1)
        before = self.files()
        code, out, err = self.run_main()
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out, OUTPUT.decode("utf-8") + "a note on standard error\nanother\n"
                         + f"`{SH_COMMAND}` in {SH_DIR}: it exited 1; nothing written\n")
        self.assertEqual(self.files(), before)

    def test_a_go_that_fails_writes_nothing(self):
        self.sh_tree()
        before = self.files()
        code, out, _ = self.run_main(self.fake_go(exit_code=1))
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("cannot read the Go release or the inputs' git tree ids ("),
                        out)
        self.assertEqual(self.files(), before)

    def test_a_tree_that_is_no_git_work_tree_writes_nothing(self):
        self.sh_tree()
        shutil.rmtree(self.root / ".git")
        before = self.files()
        code, out, _ = self.run_main()
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("cannot read the Go release or the inputs' git tree ids ("),
                        out)
        self.assertEqual(self.files(), before)

    def run_copy(self) -> subprocess.CompletedProcess:
        """A copy of the script under the tree's scripts/, which reads that
        tree as its repository, run as its own process."""
        copy = self.root / "scripts" / SCRIPT
        copy.parent.mkdir(exist_ok=True)
        shutil.copyfile(SCRIPTS / SCRIPT, copy)
        env = {**os.environ, "PATH": self.fake_go(), "PYTHONDONTWRITEBYTECODE": "1"}
        return subprocess.run([sys.executable, str(copy)], cwd=self.tmp, env=env,
                              capture_output=True, text=True, encoding="utf-8", timeout=120)

    def test_the_script_as_a_process_exits_0_and_writes_the_capture(self):
        self.sh_tree()
        done = self.run_copy()
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        self.assertEqual(done.stdout,
                         f"wrote {CAPTURE} ({len(LINES)} lines) and {SIDECAR}: {SUMMARY}\n")
        self.assertEqual((self.root / CAPTURE).read_bytes(), OUTPUT)
        self.assertEqual(self.sidecar()["outputs"]["capture"]["sha256"],
                         hashlib.sha256(OUTPUT).hexdigest())

    def test_the_script_as_a_process_exits_1_when_the_verifier_fails(self):
        self.sh_tree(exit_code=2)
        done = self.run_copy()
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertEqual(done.stdout.splitlines()[-1],
                         f"`{SH_COMMAND}` in {SH_DIR}: it exited 2; nothing written")
        self.assertFalse((self.root / "docs").exists())


class CheckTheCapture(TreeCase):
    """check() and check_tree() on a capture and sidecar write() wrote: they
    pass as written, and each change to the capture, the sidecar, the inputs
    or README.md's excerpt after that is one named failure."""

    def setUp(self):
        super().setUp()
        self.go_tree()
        code, _, _ = self.written()
        self.assertEqual(code, 0)

    def test_what_write_wrote_passes_and_check_writes_nothing(self):
        before = self.files()
        self.assertEqual(cgv.check(self.root), [])
        self.assertEqual(call(cgv.check_tree, self.root),
                         (0, "capture, sidecar and README.md excerpt agree\n", ""))
        self.assertEqual(self.files(), before)
        # Committing the capture and its sidecar changes no input.
        self.commit()
        self.assertEqual(cgv.check(self.root), [])

    def test_check_tree_exits_1_with_a_line_for_each_failure(self):
        # A changed first line is in the excerpt too: two failures.
        (self.root / CAPTURE).write_bytes(OUTPUT.replace(b"PASS  fixtures/alpha",
                                                         b"FAIL  fixtures/alpha"))
        failures = cgv.check(self.root)
        self.assertEqual(len(failures), 2, failures)
        self.assertIn(f"{SIDECAR}: `outputs` is ", failures[0])
        self.assertIn(f"README.md:{EXCERPT_LINE}: the excerpt's lines from "
                      f"`{LINES[0]}` are not the next run of lines in {CAPTURE}", failures[1])
        code, out, err = call(cgv.check_tree, self.root)
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out.splitlines(), [f"FAIL {failure}" for failure in failures])

    def test_a_capture_with_a_line_left_out_of_the_excerpt_changed(self):
        (self.root / CAPTURE).write_bytes(OUTPUT.replace(b"beta", b"delta"))
        self.assertOneFailure(cgv.check(self.root), f"{SIDECAR}: `outputs` is ",
                              hashlib.sha256(OUTPUT).hexdigest())

    def test_a_capture_with_a_line_appended(self):
        (self.root / CAPTURE).write_bytes(OUTPUT + b"extra\n")
        failures = cgv.check(self.root)
        self.assertEqual(len(failures), 2, failures)
        self.assertIn("`summary` is ", failures[0])
        self.assertIn("`outputs` is ", failures[1])

    def test_a_capture_cut_short(self):
        (self.root / CAPTURE).write_bytes(("\n".join(LINES[:6]) + "\n").encode("utf-8"))
        failures = cgv.check(self.root)
        self.assertEqual(len(failures), 3, failures)
        self.assertIn(f"README.md:{EXCERPT_LINE + 4}: the excerpt's lines from `{LINES[6]}`",
                      failures[2])

    def test_a_missing_capture(self):
        (self.root / CAPTURE).unlink()
        self.assertEqual(cgv.check(self.root),
                         [f"{CAPTURE} missing; run scripts/capture_go_verifier.py"])

    def test_a_missing_sidecar(self):
        (self.root / SIDECAR).unlink()
        self.assertEqual(cgv.check(self.root),
                         [f"{SIDECAR} missing; run scripts/capture_go_verifier.py"])
        self.assertEqual(call(cgv.check_tree, self.root)[:2],
                         (1, f"FAIL {SIDECAR} missing; run scripts/capture_go_verifier.py\n"))

    def test_a_sidecar_that_is_no_json_object(self):
        for text, phrase in (("{", "not JSON ("), ("[]", "not a JSON object"),
                             ('"text"', "not a JSON object")):
            with self.subTest(text=text):
                (self.root / SIDECAR).write_text(text, encoding="utf-8")
                self.assertOneFailure(cgv.check(self.root), f"{SIDECAR}: {phrase}")

    def test_a_sidecar_without_a_member(self):
        written = self.sidecar()
        for name in written:
            with self.subTest(name=name):
                doc = {key: value for key, value in written.items() if key != name}
                (self.root / SIDECAR).write_text(json.dumps(doc), encoding="utf-8")
                self.assertEqual(cgv.check(self.root), [f"{SIDECAR}: no `{name}` member"])

    def test_a_sidecar_member_of_another_type(self):
        written = self.sidecar()
        for name, value, kind in (("exitCode", True, "int"), ("exitCode", "0", "int"),
                                  ("stderrLines", 0.5, "int"), ("summary", None, "str"),
                                  ("inputs", "cmd/tool", "list"), ("inputTrees", [], "dict"),
                                  ("outputs", CAPTURE, "dict")):
            with self.subTest(name=name, value=value):
                (self.root / SIDECAR).write_text(json.dumps({**written, name: value}),
                                                 encoding="utf-8")
                self.assertEqual(cgv.check(self.root),
                                 [f"{SIDECAR}: `{name}` is not a JSON {kind}"])

    def test_a_sidecar_member_that_does_not_describe_the_run(self):
        written = self.sidecar()
        capture = written["outputs"]["capture"]
        for name, value in (
                ("command", GO_COMMAND + " -v"),
                ("ranAs", GO_COMMAND),
                ("workingDirectory", "cmd"),
                ("inputs", GO_INPUTS[:1]),
                ("exitCode", 1),
                ("summary", SUMMARY.replace("3 pass", "2 pass")),
                ("outputs", {"capture": {**capture, "path": "docs/captures/other.txt"}}),
                ("outputs", {"capture": {**capture, "sha256": "0" * 64}}),
                ("outputs", {"capture": {**capture, "bytes": capture["bytes"] + 1}}),
                ("outputs", {"capture": {**capture, "lines": capture["lines"] - 1}})):
            with self.subTest(name=name, value=value):
                (self.root / SIDECAR).write_text(json.dumps({**written, name: value}),
                                                 encoding="utf-8")
                self.assertOneFailure(cgv.check(self.root),
                                      f"{SIDECAR}: `{name}` is {json.dumps(value)}, "
                                      f"{CAPTURE} and README.md give ")

    def test_a_sidecar_recording_another_tree_for_an_input(self):
        trees = {**self.sidecar()["inputTrees"], "lib": "0" * 40}
        self.set_sidecar(inputTrees=trees)
        self.assertOneFailure(cgv.check(self.root), f"`inputTrees` is {json.dumps(trees)}",
                              "the capture was taken on other inputs")

    def test_an_input_changed_after_the_capture(self):
        written = self.files()
        for rel, text in (("lib/lib.go", "package lib\n\n// changed\n"),
                          ("fixtures/added.json", "{}\n"),
                          ("go.mod", GO_FILES["go.mod"] + "\n// changed\n")):
            with self.subTest(rel=rel):
                self.put({rel: text})
                self.assertOneFailure(cgv.check(self.root), "`inputTrees` is ",
                                      "the capture was taken on other inputs")
                if rel in written:
                    (self.root / rel).write_bytes(written[rel])
                else:
                    (self.root / rel).unlink()
                self.assertEqual(cgv.check(self.root), [])

    def test_a_change_to_a_file_the_command_does_not_read_passes(self):
        self.put({"notes.txt": "changed\n", "data_test.go": "package m\n",
                  "cmd/tool/main_test.go": "package main\n",
                  "onlytests/t.go": "package onlytests\n\n// changed\n"})
        failures = cgv.check(self.root)
        # The test file is under cmd/tool, a directory the command reads.
        self.assertOneFailure(failures, "`inputTrees` is ")
        self.put({"cmd/tool/main_test.go": GO_FILES["cmd/tool/main_test.go"]})
        self.assertEqual(cgv.check(self.root), [])

    def test_a_sidecar_listing_an_uncommitted_input(self):
        self.set_sidecar(inputsUncommitted=["lib/lib.go"])
        self.assertOneFailure(cgv.check(self.root), '`inputsUncommitted` is ["lib/lib.go"]',
                              "commit the changes")

    def test_a_time_that_is_not_utc(self):
        for value in ("2001-02-03 04:05:06", "2001-02-03T04:05:06+00:00", ""):
            with self.subTest(value=value):
                self.set_sidecar(ranAtUtc=value)
                self.assertOneFailure(cgv.check(self.root), "`ranAtUtc` is not a UTC time")

    def test_a_tree_that_is_no_git_work_tree(self):
        shutil.rmtree(self.root / ".git")
        self.assertOneFailure(cgv.check(self.root), "cannot read the git tree ids of ",
                              "to compare with `inputTrees`")

    def excerpt_failures(self, excerpt: list[str], trimmed: bool = True) -> list[str]:
        self.put({"README.md": readme(excerpt=excerpt, trimmed=trimmed)})
        return cgv.check(self.root)

    def test_an_excerpt_of_runs_of_the_capture_in_order_passes(self):
        for excerpt in ([LINES[0]], [SUMMARY], LINES, [LINES[0], ELISION, SUMMARY],
                        [*LINES[:2], ELISION, *LINES[4:6], ELISION, *LINES[9:]],
                        # Lines 2 and 8 of the capture read the same.
                        [LINES[1], ELISION, LINES[7]]):
            with self.subTest(excerpt=excerpt):
                self.assertEqual(self.excerpt_failures(excerpt), [])

    def test_an_excerpt_line_that_is_no_line_of_the_capture(self):
        for excerpt, line, opening in (
                ([LINES[0].replace("PASS", "FAIL"), *EXCERPT[1:]], EXCERPT_LINE, "FAIL  fixtures"),
                ([*EXCERPT[:-1], SUMMARY.replace("3 pass", "4 pass")], EXCERPT_LINE + 4, LINES[6]),
                ([*EXCERPT[:-1], SUMMARY + " "], EXCERPT_LINE + 4, LINES[6]),
                ([LINES[0].strip()[:4]], EXCERPT_LINE, "PASS")):
            with self.subTest(excerpt=excerpt):
                self.assertOneFailure(
                    self.excerpt_failures(excerpt),
                    f"README.md:{line}: the excerpt's lines from `{opening}",
                    f"are not the next run of lines in {CAPTURE}")

    def test_an_excerpt_whose_runs_are_out_of_order_or_joined(self):
        for excerpt, line in (([*LINES[6:], ELISION, *LINES[:3]], EXCERPT_LINE + 6),
                              ([*LINES[:3], *LINES[6:]], EXCERPT_LINE),
                              ([LINES[3], ELISION, LINES[3]], EXCERPT_LINE + 2),
                              ([LINES[0], LINES[2]], EXCERPT_LINE)):
            with self.subTest(excerpt=excerpt):
                self.assertOneFailure(self.excerpt_failures(excerpt), f"README.md:{line}: ",
                                      "are not the next run of lines")

    def test_an_elision_line_with_no_run_on_one_side(self):
        for excerpt in ([ELISION, *LINES[6:]], [*LINES[:3], ELISION],
                        [*LINES[:3], ELISION, ELISION, *LINES[6:]], [ELISION], []):
            with self.subTest(excerpt=excerpt):
                self.assertOneFailure(self.excerpt_failures(excerpt),
                                      f"README.md:{EXCERPT_LINE}: an elision line `...` "
                                      "opens or closes the excerpt, or follows another")

    def test_a_label_that_does_not_say_trimmed(self):
        self.assertEqual(self.excerpt_failures(LINES, trimmed=False), [])
        self.assertOneFailure(self.excerpt_failures(EXCERPT, trimmed=False),
                              f"README.md:{LABEL_LINE}: the excerpt elides lines and the label "
                              "does not say trimmed")
        self.assertOneFailure(self.excerpt_failures(LINES[:-1], trimmed=False),
                              f"README.md:{LABEL_LINE}: the label does not say trimmed and the "
                              f"excerpt is not the whole of {CAPTURE}")

    def test_a_readme_that_names_another_command_or_capture(self):
        self.put({"README.md": readme(f"{GO_COMMAND} fixtures/")})
        failures = cgv.check(self.root)
        self.assertEqual(len(failures), 2, failures)
        self.assertIn(f"`command` is {json.dumps(GO_COMMAND)}", failures[0])
        self.assertIn('`ranAs` is "go run ./cmd/tool"', failures[1])
        self.put({"README.md": readme(capture="docs/captures/other.txt")})
        self.assertEqual(cgv.check(self.root),
                         ["docs/captures/other.txt missing; run scripts/capture_go_verifier.py"])
        self.put({"README.md": "# A suite\n"})
        self.assertEqual(call(cgv.check_tree, self.root)[:2],
                         (1, "FAIL README.md: no fenced block holds the first command\n"))


class TheCheckOption(TreeCase):
    """main's --check: the self-test first, then the tree; and the arguments
    it refuses. The self-test reads the published capture, so a stub stands
    in for it here."""

    def setUp(self):
        super().setUp()
        self.go_tree()
        self.written()

    def check(self, self_test: int) -> tuple[int, str, str]:
        with mock.patch.object(cgv, "self_test", return_value=self_test) as stub:
            result = call(cgv.main, ["--check"], self.root)
        stub.assert_called_once_with()
        return result

    def test_a_green_self_test_and_a_capture_that_agrees_exit_0(self):
        before = self.files()
        self.assertEqual(self.check(0), (0, "capture, sidecar and README.md excerpt agree\n", ""))
        self.assertEqual(self.files(), before)

    def test_a_capture_that_differs_exits_1_and_is_left_as_it_is(self):
        (self.root / CAPTURE).write_bytes(OUTPUT.replace(b"beta", b"delta"))
        before = self.files()
        code, out, err = self.check(0)
        self.assertEqual((code, err), (1, ""))
        self.assertTrue(out.startswith(f"FAIL {SIDECAR}: `outputs` is "), out)
        self.assertEqual(self.files(), before)

    def test_a_red_self_test_exits_1_before_the_tree_is_read(self):
        (self.root / CAPTURE).unlink()
        self.assertEqual(self.check(1), (1, "", ""))

    def test_check_runs_no_command(self):
        with mock.patch.object(cgv, "run_command", side_effect=AssertionError("ran")) as ran, \
                mock.patch.object(cgv, "describe", side_effect=AssertionError("described")):
            self.assertEqual(self.check(0)[0], 0)
        ran.assert_not_called()

    def test_two_options_or_an_unknown_one_exit_2_and_read_no_tree(self):
        before = self.files()
        for argv, named in ((["--check", "--self-test"], ""),
                            (["--check", "--bogus", "-x"], "unknown argument(s): --bogus -x\n"),
                            (["--help", "--check"], ""),
                            ([""], "unknown argument(s): \n")):
            with self.subTest(argv=argv), \
                    mock.patch.object(cgv, "self_test", side_effect=AssertionError("ran")):
                self.assertEqual(call(cgv.main, argv, self.root), (2, "", named + cgv.USAGE))
        self.assertEqual(self.files(), before)


def plain(text: str) -> str:
    """`text` with each run of white space as one blank."""
    return " ".join(text.split())


class TheLayout(unittest.TestCase):
    """The repository layout of CONTRIBUTING.md gives this module a line of
    its own, as check_readme_counts.py requires of each test module the
    workflow's unittest discovery runs, and the line says what the module
    runs."""

    def test_the_layouts_entry_for_this_module_says_what_it_runs(self):
        entries = check_readme_counts.layout_entries(CONTRIBUTING.read_text(encoding="utf-8"))
        self.assertIsNotNone(entries, "CONTRIBUTING.md has no repository layout")
        self.assertTrue(THIS in entries,
                        f"CONTRIBUTING.md's repository layout has no {THIS} entry")
        words = plain(entries[THIS])
        missing = [phrase for phrase in LAYOUT_SAYS if plain(phrase) not in words]
        self.assertEqual(missing, [],
                         f"the {THIS} entry of CONTRIBUTING.md's layout does not say {missing}")


if __name__ == "__main__":
    unittest.main()
