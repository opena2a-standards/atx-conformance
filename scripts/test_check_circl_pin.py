#!/usr/bin/env python3
"""check_circl_pin.sh exits 0 on a tree whose go.mod files all require one
github.com/cloudflare/circl version, and 1 on a tree whose go.mod files
require different versions or where none requires it.

The script takes the tree to read as its one argument, and with no argument
reads the tree it sits in. Each case here runs the script as it is, as its
own process under bash, the way the workflow step does, and reads the exit
status and what the run wrote to standard output and standard error. The
first cases run it on this repository. Every other case writes the go.mod
files it needs into a temporary directory and names that directory as the
argument, or copies the script into scripts/ of that directory and runs the
copy with no argument, so the copy reads the directory as its own tree. No
case changes a file of this repository, and each removes its temporary
directory. Because the script can be pointed at a temporary tree both ways,
no case was left out for want of a way to build it.

The cases need bash and what the script itself runs (awk, find, sort, wc,
tr, basename, dirname), no Go toolchain and no network: the script reads
go.mod as text and resolves no module.

scripts/test_script_options.py holds -h, --help and an argument that opens
with a dash. Those are not repeated here. What these cases add is the run a
contributor sees: the exit status, a PIN line for each go.mod with the
version it requires, a SKIP line for one that does not require the module,
the PASS line with the version and the count, each FAIL line as it reads,
and the refusal of a second <root>.

TheLayout reads the repository layout of CONTRIBUTING.md, as
check_readme_counts.py reads it, and holds its entry for this module to
saying what the module runs. Run from the repository root:

    python3 scripts/test_check_circl_pin.py
"""

import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
# Discovery with -t scripts puts scripts/ on sys.path; a run by path does too.
# This is for a run that does neither (python3 -I).
sys.path.insert(0, str(SCRIPTS))

import check_readme_counts  # noqa: E402

SCRIPT = SCRIPTS / "check_circl_pin.sh"
CONTRIBUTING = ROOT / "CONTRIBUTING.md"
THIS = "scripts/test_check_circl_pin.py"

# The module whose version the script holds to one.
MODULE = "github.com/cloudflare/circl"
# What a run prints when no go.mod it read requires the module.
NONE_REQUIRES = f"FAIL  no go.mod requires {MODULE}"
# A line of the script's output: the word it opens with, the go.mod it is
# about, and the rest.
LINE = re.compile(r"^(PIN|SKIP)  +(\S+): (.*)$")
# What the layout's entry for this module says, read by plain().
LAYOUT_SAYS = ("check_circl_pin.sh", "exit status", "temporary directory")


def run(*args, script=SCRIPT, cwd=None):
    """The script run under bash with args, as the workflow step runs it."""
    return subprocess.run(["bash", str(script), *(str(arg) for arg in args)], cwd=cwd,
                          capture_output=True, text=True, timeout=120)


def plain(text):
    """text as one line of words in lower case, Markdown's backticks dropped."""
    return " ".join(text.replace("`", "").split()).lower()


def gomod(version=None, form="block", module=MODULE):
    """The text of a go.mod that requires `module` at `version`: in a require
    block beside another requirement (form "block"), on a require line of its
    own ("line"), or in a block as an indirect requirement ("indirect").
    version None gives a go.mod that requires another module only."""
    head = "module example.invalid/m\n\ngo 1.22\n\n"
    other = "\tgolang.org/x/sys v0.10.0 // indirect\n"
    if version is None:
        return f"{head}require (\n{other})\n"
    if form == "line":
        return f"{head}require {module} {version}\n"
    note = " // indirect" if form == "indirect" else ""
    return f"{head}require (\n\t{module} {version}{note}\n{other})\n"


def pin(rel, version):
    return f"PIN   {rel}: {MODULE} {version}"


def skip(rel):
    return f"SKIP  {rel}: does not require {MODULE}"


def passes(version, count):
    return f"PASS  one {MODULE} version ({version}) across {count} modules"


def differ(distinct, count):
    return f"FAIL  {distinct} distinct {MODULE} versions across {count} modules; pin one"


def lines(*expected):
    """Standard output holding the lines given and no other."""
    return "".join(line + "\n" for line in expected)


class TreeCase(unittest.TestCase):
    """A case that writes go.mod files into a temporary directory of its own,
    removed when the case ends."""

    def tree(self, files=None):
        """A new temporary directory holding `files`, the text of each by its
        path under the directory."""
        made = tempfile.TemporaryDirectory(prefix="circl-pin-")
        self.addCleanup(made.cleanup)
        root = pathlib.Path(made.name)
        for rel, text in (files or {}).items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return root

    def ran(self, done, status, stdout):
        """The run exited `status`, printed `stdout` and wrote no error."""
        self.assertEqual((done.returncode, done.stdout, done.stderr), (status, stdout, ""))


def repository_pins(case):
    """What a run on this repository named: the version by go.mod path for
    each PIN line, the paths of the SKIP lines, and the line the run ended
    with. The run is held to exit 0 with nothing on standard error."""
    done = run(ROOT)
    case.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
    *named, last = done.stdout.splitlines()
    pins, skipped = {}, []
    for line in named:
        found = LINE.match(line)
        case.assertIsNotNone(found, f"a line that is neither PIN nor SKIP: {line!r}")
        word, rel, rest = found.groups()
        if word == "SKIP":
            skipped.append(rel)
            continue
        module, _, version = rest.partition(" ")
        case.assertEqual(module, MODULE, line)
        pins[rel] = version
    return pins, skipped, last


class ThisRepository(unittest.TestCase):
    """The script passes on the tree as it stands."""

    def test_the_tree_as_it_stands_passes_with_one_version(self):
        pins, _, last = repository_pins(self)
        self.assertTrue(pins, "the run named no go.mod that requires the module")
        versions = sorted(set(pins.values()))
        self.assertEqual(len(versions), 1, pins)
        self.assertEqual(last, passes(versions[0], len(pins)))

    def test_the_version_named_is_the_one_the_go_mod_at_the_root_requires(self):
        pins, _, _ = repository_pins(self)
        self.assertIn("go.mod", pins, "the run named no go.mod at the root")
        text = (ROOT / "go.mod").read_text(encoding="utf-8")
        required = re.search(rf"^(?:require)?\s*{re.escape(MODULE)}\s+(\S+)", text, re.M)
        self.assertIsNotNone(required, f"go.mod at the root does not require {MODULE}")
        self.assertEqual(pins["go.mod"], required.group(1))

    def test_each_go_mod_named_is_a_file_of_the_tree(self):
        pins, skipped, _ = repository_pins(self)
        for rel in [*pins, *skipped]:
            with self.subTest(rel=rel):
                self.assertEqual(pathlib.PurePosixPath(rel).name, "go.mod")
                self.assertTrue((ROOT / rel).is_file(), rel)

    def test_no_argument_reads_the_tree_the_script_sits_in(self):
        with tempfile.TemporaryDirectory(prefix="circl-pin-") as elsewhere:
            unnamed = run(cwd=elsewhere)
        named = run(ROOT)
        self.assertEqual((unnamed.returncode, unnamed.stdout, unnamed.stderr),
                         (0, named.stdout, ""))


class OneVersion(TreeCase):
    """A tree whose go.mod files require one version exits 0."""

    def test_two_modules_on_one_version_pass_in_path_order(self):
        root = self.tree({"b/go.mod": gomod("v1.6.2"), "a/go.mod": gomod("v1.6.2")})
        self.ran(run(root), 0, lines(pin("a/go.mod", "v1.6.2"), pin("b/go.mod", "v1.6.2"),
                                     passes("v1.6.2", 2)))

    def test_a_go_mod_at_the_root_is_named_without_a_directory(self):
        root = self.tree({"go.mod": gomod("v1.6.2")})
        self.ran(run(root), 0, lines(pin("go.mod", "v1.6.2"), passes("v1.6.2", 1)))

    def test_a_require_line_a_require_block_and_an_indirect_requirement_are_each_read(self):
        root = self.tree({"a/go.mod": gomod("v1.3.7", form="line"),
                          "b/go.mod": gomod("v1.3.7", form="block"),
                          "c/go.mod": gomod("v1.3.7", form="indirect")})
        self.ran(run(root), 0, lines(pin("a/go.mod", "v1.3.7"), pin("b/go.mod", "v1.3.7"),
                                     pin("c/go.mod", "v1.3.7"), passes("v1.3.7", 3)))

    def test_a_go_mod_that_does_not_require_the_module_is_skipped_and_not_counted(self):
        root = self.tree({"a/go.mod": gomod("v1.6.2"), "b/go.mod": gomod(None),
                          "c/d/go.mod": gomod("v1.6.2")})
        self.ran(run(root), 0, lines(pin("a/go.mod", "v1.6.2"), skip("b/go.mod"),
                                     pin("c/d/go.mod", "v1.6.2"), passes("v1.6.2", 2)))

    def test_a_go_mod_under_node_modules_or_git_is_not_read(self):
        root = self.tree({"go.mod": gomod("v1.6.2"),
                          "node_modules/dep/go.mod": gomod("v1.0.0"),
                          "web/node_modules/dep/go.mod": gomod("v1.1.0"),
                          ".git/modules/sub/go.mod": gomod("v1.2.0")})
        self.ran(run(root), 0, lines(pin("go.mod", "v1.6.2"), passes("v1.6.2", 1)))

    def test_a_file_that_is_not_named_go_mod_is_not_read(self):
        root = self.tree({"go.mod": gomod("v1.6.2"), "go.mod.orig": gomod("v1.0.0"),
                          "old/go.mod.bak": gomod("v1.1.0"), "go.sum": f"{MODULE} v1.2.0 h1:x=\n"})
        self.ran(run(root), 0, lines(pin("go.mod", "v1.6.2"), passes("v1.6.2", 1)))

    def test_a_copy_of_this_repositorys_go_mod_files_passes_as_the_repository_does(self):
        pins, skipped, last = repository_pins(self)
        root = self.tree({rel: (ROOT / rel).read_text(encoding="utf-8")
                          for rel in [*pins, *skipped]})
        done = run(root)
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        self.assertEqual(done.stdout.splitlines()[-1], last)
        self.assertEqual(done.stdout, run(ROOT).stdout)


class AWrongPin(TreeCase):
    """A tree whose go.mod files require different versions exits 1, names
    each go.mod with its version, and says how many versions there are."""

    def test_two_modules_on_two_versions_fail(self):
        root = self.tree({"a/go.mod": gomod("v1.6.2"), "b/go.mod": gomod("v1.6.1")})
        self.ran(run(root), 1, lines(pin("a/go.mod", "v1.6.2"), pin("b/go.mod", "v1.6.1"),
                                     differ(2, 2)))

    def test_one_module_of_three_on_another_version_fails(self):
        root = self.tree({"go.mod": gomod("v1.6.2"), "jcs/go.mod": gomod("v1.6.2"),
                          "gen/go.mod": gomod("v1.5.0", form="line")})
        self.ran(run(root), 1, lines(pin("gen/go.mod", "v1.5.0"), pin("go.mod", "v1.6.2"),
                                     pin("jcs/go.mod", "v1.6.2"), differ(2, 3)))

    def test_three_versions_are_counted_as_three(self):
        root = self.tree({"a/go.mod": gomod("v1.6.2"), "b/go.mod": gomod("v1.6.1"),
                          "c/go.mod": gomod("v1.6.0"), "d/go.mod": gomod(None)})
        self.ran(run(root), 1, lines(pin("a/go.mod", "v1.6.2"), pin("b/go.mod", "v1.6.1"),
                                     pin("c/go.mod", "v1.6.0"), skip("d/go.mod"),
                                     differ(3, 3)))

    def test_a_pseudo_version_beside_the_tag_it_follows_fails(self):
        pseudo = "v1.6.3-0.20260101000000-0123456789ab"
        root = self.tree({"a/go.mod": gomod("v1.6.2"), "b/go.mod": gomod(pseudo)})
        self.ran(run(root), 1, lines(pin("a/go.mod", "v1.6.2"), pin("b/go.mod", pseudo),
                                     differ(2, 2)))

    def test_a_copy_of_this_repositorys_go_mod_files_with_one_pin_changed_fails(self):
        pins, skipped, _ = repository_pins(self)
        self.assertGreater(len(pins), 1, "this repository has one go.mod requiring the module")
        files = {rel: (ROOT / rel).read_text(encoding="utf-8") for rel in [*pins, *skipped]}
        for moved in sorted(pins):
            with self.subTest(moved=moved):
                held = pins[moved]
                self.assertEqual(files[moved].count(f"{MODULE} {held}"), 1, moved)
                changed = dict(files)
                changed[moved] = files[moved].replace(f"{MODULE} {held}", f"{MODULE} v0.0.1")
                done = run(self.tree(changed))
                self.assertEqual((done.returncode, done.stderr), (1, ""), done.stdout)
                printed = done.stdout.splitlines()
                self.assertIn(pin(moved, "v0.0.1"), printed)
                for rel in pins:
                    if rel != moved:
                        self.assertIn(pin(rel, pins[rel]), printed)
                self.assertEqual(printed[-1], differ(2, len(pins)))


class AMissingPin(TreeCase):
    """A tree where no go.mod requires the module exits 1 and says so."""

    def test_a_tree_whose_go_mod_files_require_other_modules_only_fails(self):
        root = self.tree({"a/go.mod": gomod(None), "b/go.mod": gomod(None)})
        self.ran(run(root), 1, lines(skip("a/go.mod"), skip("b/go.mod"), NONE_REQUIRES))

    def test_a_tree_with_no_go_mod_fails(self):
        root = self.tree({"README.md": "no module here\n"})
        self.ran(run(root), 1, lines(NONE_REQUIRES))

    def test_an_empty_go_mod_fails(self):
        root = self.tree({"go.mod": ""})
        self.ran(run(root), 1, lines(skip("go.mod"), NONE_REQUIRES))

    def test_a_module_whose_path_only_opens_with_the_modules_path_is_not_the_pin(self):
        root = self.tree({"a/go.mod": gomod("v2.0.0", module=MODULE + "/v2"),
                          "b/go.mod": gomod("v1.6.2", form="line", module=MODULE + "-extras")})
        self.ran(run(root), 1, lines(skip("a/go.mod"), skip("b/go.mod"), NONE_REQUIRES))

    def test_the_module_named_in_a_comment_or_a_replace_line_is_not_a_requirement(self):
        text = (gomod(None) + f"\n// {MODULE} v1.6.2\n"
                f"replace {MODULE} => ../circl\n")
        root = self.tree({"go.mod": text})
        self.ran(run(root), 1, lines(skip("go.mod"), NONE_REQUIRES))

    def test_one_go_mod_that_lost_its_requirement_leaves_the_rest_passing(self):
        """The script holds the versions it finds to one, not each go.mod to
        having one: a go.mod without the requirement is a SKIP line."""
        root = self.tree({"a/go.mod": gomod("v1.6.2"), "b/go.mod": gomod(None)})
        self.ran(run(root), 0, lines(pin("a/go.mod", "v1.6.2"), skip("b/go.mod"),
                                     passes("v1.6.2", 1)))

    def test_a_root_that_is_no_directory_fails(self):
        gone = self.tree() / "gone"
        done = run(gone)
        self.assertEqual((done.returncode, done.stdout), (1, lines(NONE_REQUIRES)), done.stderr)
        self.assertIn(str(gone), done.stderr)


class TheTreeRead(TreeCase):
    """Which tree a run reads: the one named, or with none named the one the
    script sits in, and never the working directory for being it."""

    def copy(self, files):
        """A tree holding `files` and a copy of the script under scripts/."""
        root = self.tree(files)
        (root / "scripts").mkdir()
        shutil.copy2(SCRIPT, root / "scripts" / SCRIPT.name)
        return root, root / "scripts" / SCRIPT.name

    def test_a_copy_of_the_script_reads_the_tree_it_was_copied_into(self):
        root, script = self.copy({"go.mod": gomod("v1.4.0"), "sub/go.mod": gomod("v1.4.0")})
        elsewhere = self.tree({"go.mod": gomod("v1.0.0")})
        self.ran(run(script=script, cwd=elsewhere), 0,
                 lines(pin("go.mod", "v1.4.0"), pin("sub/go.mod", "v1.4.0"),
                       passes("v1.4.0", 2)))

    def test_a_copy_of_the_script_fails_on_a_wrong_pin_in_its_own_tree(self):
        root, script = self.copy({"go.mod": gomod("v1.4.0"), "sub/go.mod": gomod("v1.4.1")})
        self.ran(run(script=script, cwd=root / "sub"), 1,
                 lines(pin("go.mod", "v1.4.0"), pin("sub/go.mod", "v1.4.1"), differ(2, 2)))

    def test_a_named_tree_is_read_in_place_of_the_working_directory(self):
        named = self.tree({"go.mod": gomod("v1.6.2")})
        cwd = self.tree({"go.mod": gomod("v1.0.0"), "x/go.mod": gomod("v1.1.0")})
        self.ran(run(named, cwd=cwd), 0, lines(pin("go.mod", "v1.6.2"), passes("v1.6.2", 1)))

    def test_a_tree_named_from_the_working_directory_is_read(self):
        root = self.tree({"mods/a/go.mod": gomod("v1.6.2"), "mods/b/go.mod": gomod("v1.6.0"),
                          "go.mod": gomod("v1.6.2")})
        self.ran(run("mods", cwd=root), 1,
                 lines(pin("a/go.mod", "v1.6.2"), pin("b/go.mod", "v1.6.0"), differ(2, 2)))

    def test_a_second_root_is_refused_and_no_go_mod_is_read(self):
        first = self.tree({"go.mod": gomod("v1.6.2")})
        second = self.tree({"go.mod": gomod("v1.6.2")})
        done = run(first, second)
        self.assertEqual((done.returncode, done.stdout), (2, ""), done.stderr)
        named, _, usage = done.stderr.partition("\n")
        self.assertEqual(named, f"unknown argument(s): {second}")
        self.assertEqual(usage, run("--help").stdout)

    def test_a_run_leaves_the_tree_as_it_was(self):
        files = {"a/go.mod": gomod("v1.6.2"), "b/go.mod": gomod("v1.6.1"), "c/go.mod": gomod(None)}
        root = self.tree(files)
        run(root)
        after = {path.relative_to(root).as_posix(): path.read_text(encoding="utf-8")
                 for path in root.rglob("*") if path.is_file()}
        self.assertEqual(after, files)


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
