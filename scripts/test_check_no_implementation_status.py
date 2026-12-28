#!/usr/bin/env python3
"""check_no_implementation_status.py exits 0 on a tree whose generated
artifacts name no other codebase, and 1, naming the file and the identifier,
on a tree where one does.

The script reads the tree its own file sits in: the directory above scripts/.
Each case builds a tree in a temporary directory, with the files the case
writes and a copy of the script under scripts/, so the copy reads that tree as
its own. The case runs the copy as its own process, as a contributor or a
workflow step does, and reads the exit status and what the run wrote to
standard output and standard error. Two cases run the script where it is, on
this repository, and only read it. No case writes outside its own temporary
directory, which it removes, and none reads the network.

The script's --self-test holds check() to each identifier, each place and
three ways of no longer looking, and the workflow runs it as a step of its
own; scripts/test_script_options.py holds -h, --help and an unknown argument.
Neither is repeated here. What these cases add is the run a contributor sees:
the exit status, the line counting the artifacts read, each failure as its
line reads, and what the run leaves alone, which is every file outside the
four places a generator writes to and every name the script does not list.

The identifiers and the places are written out below and not read from the
script, so a list or a pattern dropped from the script fails a case here.

TheLayout reads the repository layout of CONTRIBUTING.md, as
check_readme_counts.py reads it, and holds its entry for this module to
saying what the module runs. Run from the repository root:

    python3 scripts/test_check_no_implementation_status.py
"""

import importlib.util
import json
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

SCRIPT = SCRIPTS / "check_no_implementation_status.py"
CONTRIBUTING = ROOT / "CONTRIBUTING.md"
THIS = "scripts/test_check_no_implementation_status.py"

# The script as a module, for the list it holds. Loading it runs no check.
_SPEC = importlib.util.spec_from_file_location(SCRIPT.stem, SCRIPT)
status = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(status)

# The identifiers of other codebases this repository published and retracted.
# The script may list more; it must not list fewer.
NAMES = (
    "opena2a-registry",
    "atcverify",
    "agent-identity-management",
    "atc_issuer",
    "RealATCIssuer",
    "atc_service",
    "did:opena2a:registry:opena2a.org",
)
# A file in each place a generator writes to, by the pattern that reaches it.
PLACES = {
    "fixtures/*.json": "fixtures/planted.json",
    "conformance.json": "conformance.json",
    "jcs-vectors/vectors/*.json": "jcs-vectors/vectors/planted.json",
    "vectors/*.json": "vectors/planted.json",
}
# What a tree holds before a case plants anything: one clean artifact in each
# place, so a failure names the planted file among files that pass.
CLEAN = {
    "fixtures/valid.json": {"name": "valid", "description": "A credential that verifies."},
    "conformance.json": {"suite": "atx-conformance", "fixtures": ["valid"]},
    "jcs-vectors/vectors/integers.json": {"input": {"b": 2, "a": 1}},
    "vectors/ed25519.json": {"alg": "Ed25519", "seedHex": "00"},
}

# The line a passing run opens with, less the count, and the one a failing run
# opens with.
PASSES = "no other codebase is named in the {} generated artifacts"
FAILED = "implementation-status check failed:"
# What a failure tells the contributor to do.
REMEDY = "Fix the generator string and regenerate"
# What the layout's entry for this module says, read by plain().
LAYOUT_SAYS = ("check_no_implementation_status.py", "exit status",
               "tree built in a temporary directory")


def plain(text):
    """text as one line of words in lower case, Markdown's backticks dropped."""
    return " ".join(text.replace("`", "").split()).lower()


def naming(name):
    """An artifact whose description names `name`, as the text of its file."""
    return json.dumps({"description": f"NOTE: the {name} verifier checks Ed25519 only."})


def finding(rel, name):
    """The first line of the failure for `name` in the file `rel`."""
    return f"  - {rel}: names '{name}', which belongs to another codebase."


class Tree:
    """A tree in a temporary directory, removed when the case ends: a copy of
    the script under scripts/ and the files given, by path. A value that is
    not text is written as JSON."""

    def __init__(self, case, files=None):
        self.root = pathlib.Path(tempfile.mkdtemp(prefix="status-test-"))
        case.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        (self.root / "scripts").mkdir()
        shutil.copy(SCRIPT, self.root / "scripts" / SCRIPT.name)
        self.write(CLEAN if files is None else files)

    def write(self, files):
        for rel, body in files.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body if isinstance(body, str) else json.dumps(body) + "\n",
                            encoding="utf-8")

    def run(self, *args):
        return subprocess.run([sys.executable, str(self.root / "scripts" / SCRIPT.name), *args],
                              cwd=self.root, capture_output=True, text=True, timeout=120)


class TreeCase(unittest.TestCase):
    def tree(self, files=None):
        return Tree(self, files)

    def passes(self, tree, count):
        """The run exits 0, counts `count` artifacts read and writes nothing
        to standard error. Returns what it wrote to standard output."""
        done = tree.run()
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        self.assertEqual(done.stdout.splitlines()[0], PASSES.format(count))
        return done.stdout

    def fails(self, tree):
        """The run exits 1 and writes nothing to standard output. Returns the
        first line of each failure, in the order the run wrote them."""
        done = tree.run()
        self.assertEqual((done.returncode, done.stdout), (1, ""), done.stderr)
        self.assertEqual(done.stderr.splitlines()[0], FAILED)
        self.found = done.stderr
        return [line for line in done.stderr.splitlines() if line.startswith("  - ")]


class ATreeThatNamesNoOtherCodebase(TreeCase):
    """Exit 0, with the number of artifacts read and what the check is not."""

    def test_a_clean_artifact_in_each_place_passes_and_is_counted(self):
        tree = self.tree()
        self.passes(tree, 4)
        tree.write({"fixtures/second.json": {"name": "second"}})
        self.passes(tree, 5)

    def test_a_passing_run_says_what_it_does_not_check(self):
        said = plain(self.passes(self.tree(), 4))
        for phrase in ("the recurrence of a known claim, not the invention of a new one",
                       "does not govern hand-maintained source or prose"):
            self.assertIn(phrase, said)

    def test_this_repository_passes_and_every_artifact_of_the_four_places_is_read(self):
        # The script where it is, on this repository: it reads and writes nothing.
        done = subprocess.run([sys.executable, str(SCRIPT)], cwd=ROOT, capture_output=True,
                              text=True, timeout=120)
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        held = {path for pattern in PLACES for path in ROOT.glob(pattern) if path.is_file()}
        self.assertGreater(len(held), len(PLACES))
        self.assertEqual(done.stdout.splitlines()[0], PASSES.format(len(held)))

    def test_the_self_test_passes_on_this_repository(self):
        done = subprocess.run([sys.executable, str(SCRIPT), "--self-test"], cwd=ROOT,
                              capture_output=True, text=True, timeout=120)
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        self.assertNotIn("RED", done.stdout)
        for name in NAMES:
            self.assertIn(f"[GREEN] '{name}' fires", done.stdout)


class AnArtifactThatNamesAnotherCodebase(TreeCase):
    """Exit 1, with a failure naming the file and the identifier."""

    def test_each_name_fails_in_each_place_a_generator_writes_to(self):
        for name in NAMES:
            for pattern, rel in PLACES.items():
                with self.subTest(name=name, place=pattern):
                    tree = self.tree()
                    tree.write({rel: naming(name)})
                    self.assertEqual(self.fails(tree), [finding(rel, name)])

    def test_the_script_lists_each_of_those_names_with_its_reason(self):
        listed = dict(status.DENIED)
        self.assertEqual([name for name in NAMES if name not in listed], [])
        self.assertEqual([name for name, why in listed.items() if not why.strip()], [])

    def test_a_name_the_script_lists_beyond_those_fails_too(self):
        for name, _why in status.DENIED:
            with self.subTest(name=name):
                tree = self.tree()
                tree.write({"fixtures/planted.json": naming(name)})
                self.assertEqual(self.fails(tree), [finding("fixtures/planted.json", name)])

    def test_a_name_fails_in_any_letter_case(self):
        for written, name in (("OpenA2A-Registry", "opena2a-registry"),
                              ("ATCVERIFY", "atcverify"),
                              ("realatcissuer", "RealATCIssuer"),
                              ("DID:OpenA2A:Registry:OpenA2A.org",
                               "did:opena2a:registry:opena2a.org")):
            with self.subTest(written=written):
                tree = self.tree()
                tree.write({"vectors/planted.json": naming(written)})
                self.assertEqual(self.fails(tree), [finding("vectors/planted.json", name)])

    def test_a_name_fails_inside_a_longer_word(self):
        tree = self.tree()
        tree.write({"conformance.json": {"notes": "mirrors pkg/atcverifyx, see xatc_service.go"}})
        self.assertEqual(self.fails(tree), [finding("conformance.json", "atcverify"),
                                            finding("conformance.json", "atc_service")])

    def test_a_name_fails_wherever_in_the_file_it_is(self):
        # In a member's name, deep in an array, and in a file that is not JSON.
        for body in ('{"atc_issuer": true}',
                     '{"a": [1, {"b": ["x", "see atc_issuer.go"]}]}',
                     "not JSON at all: atc_issuer\n"):
            with self.subTest(body=body):
                tree = self.tree()
                tree.write({"fixtures/planted.json": body})
                self.assertEqual(self.fails(tree), [finding("fixtures/planted.json", "atc_issuer")])

    def test_a_failure_quotes_the_text_around_the_name_and_says_what_to_do(self):
        body = naming("opena2a-registry")
        tree = self.tree()
        tree.write({"fixtures/planted.json": body})
        self.assertEqual(self.fails(tree), [finding("fixtures/planted.json", "opena2a-registry")])
        self.assertIn(f"      ...{body.lower()}...\n", self.found)
        self.assertIn(REMEDY, self.found)

    def test_the_quoted_text_is_the_sixty_characters_either_side_of_the_name(self):
        before, after = "b" * 59, "a" * 59
        body = f"FAR-BEFORE {before} atcverify {after} FAR-AFTER"
        tree = self.tree()
        tree.write({"fixtures/planted.json": json.dumps({"description": body})})
        self.fails(tree)
        self.assertIn(f"      ...{before} atcverify {after}...\n", self.found)
        self.assertNotIn("far-", self.found.lower())

    def test_two_names_in_one_file_are_two_failures_and_one_name_twice_is_one(self):
        tree = self.tree()
        tree.write({"fixtures/planted.json": {
            "description": "atc_service calls RealATCIssuer; atc_service signs."}})
        self.assertEqual(self.fails(tree), [finding("fixtures/planted.json", "RealATCIssuer"),
                                            finding("fixtures/planted.json", "atc_service")])

    def test_each_file_that_names_one_has_its_own_failure_and_clean_files_have_none(self):
        tree = self.tree()
        tree.write({"vectors/planted.json": naming("atcverify"),
                    "fixtures/planted.json": naming("agent-identity-management"),
                    "fixtures/also-clean.json": {"name": "also-clean"}})
        self.assertEqual(self.fails(tree),
                         [finding("fixtures/planted.json", "agent-identity-management"),
                          finding("vectors/planted.json", "atcverify")])
        self.assertNotIn("valid.json", self.found)
        self.assertNotIn("also-clean.json", self.found)

    def test_the_self_test_of_a_script_in_such_a_tree_fails_on_the_tree(self):
        tree = self.tree()
        clean = tree.run("--self-test")
        self.assertEqual((clean.returncode, clean.stderr), (0, ""), clean.stdout)
        self.assertIn("[GREEN] the current tree is clean (4 generated artifacts)", clean.stdout)
        tree.write({"fixtures/planted.json": naming("atcverify")})
        done = tree.run("--self-test")
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("self-test FAILED: 1 case(s)", done.stderr)
        self.assertEqual(re.findall(r"\[RED *\] (.*)", done.stdout),
                         ["the current tree is clean (5 generated artifacts)"])


class WhatTheCheckLeavesAlone(TreeCase):
    """The script's limits L1 and L2: a name it does not list, and a file no
    generator writes. Each case first sees the same text fail in an artifact,
    so a pass is the place or the wording and not a check that sees nothing."""

    CITES = "canonicalPayload mirrors opena2a-registry/pkg/atcverify.\n"

    def left_alone(self, files, count=4):
        tree = self.tree()
        tree.write({"fixtures/planted.json": self.CITES})
        self.assertEqual(len(self.fails(tree)), 2)
        (tree.root / "fixtures/planted.json").unlink()
        tree.write(files)
        self.passes(tree, count)

    def test_hand_maintained_source_and_prose_may_name_another_codebase(self):
        self.left_alone({rel: self.CITES for rel in (
            "README.md", "CHANGELOG.md", "docs/versioning.md",
            "verifiers/go/verifier/verify.go", "verifiers/python/verify.py",
            "scripts/generate-fixtures/main.go", "scripts/parity/parity.py")})

    def test_json_outside_the_four_places_is_not_read(self):
        self.left_alone({rel: self.CITES for rel in (
            "package.json", "schemas/fixture-v1.schema.json", "wall/verifiers.json",
            "docs/conformance.json", "interop/fixtures/planted.json",
            "jcs-vectors/planted.json", "jcs-vectors/expected/planted.json")})

    def test_a_file_in_a_directory_under_a_place_is_not_read(self):
        self.left_alone({rel: self.CITES for rel in (
            "fixtures/load-errors/planted.json", "vectors/old/planted.json",
            "jcs-vectors/vectors/more/planted.json")})

    def test_a_file_in_a_place_whose_name_does_not_end_in_json_is_not_read(self):
        self.left_alone({rel: self.CITES for rel in (
            "fixtures/README.md", "fixtures/planted.json.orig", "fixtures/planted.jsonl",
            "vectors/planted.txt", "jcs-vectors/vectors/planted.hex", "conformance.json.bak")})

    def test_a_directory_named_as_an_artifact_is_not_read(self):
        self.left_alone({"fixtures/planted.json/notes.md": self.CITES})

    def test_an_artifact_may_name_what_the_script_does_not_list(self):
        # This repository and its own verifiers, part of a listed name, and a
        # codebase nobody has listed yet (limit L1).
        self.left_alone({"fixtures/own.json": {
            "description": "opena2a-standards/atx-conformance: the Go and Python reference "
                           "verifiers under verifiers/ and cmd/atx-verify agree on this."},
            "vectors/parts.json": {
                "description": "A registry lists the issuer of an agent identity; opena2a "
                               "names the organisation, did:opena2a:agent:1 an agent."},
            "conformance.json": {
                "description": "NOTE: the some-other-codebase verifier checks Ed25519 only."},
        }, count=6)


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
