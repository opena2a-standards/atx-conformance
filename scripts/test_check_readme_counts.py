#!/usr/bin/env python3
"""check_readme_counts.py exits 0 saying the counts match on a tree whose
README and COSIGNERS.md state the counts its fixtures/ and jcs-vectors/ hold,
and exits 1 naming each count that does not match.

No case reads this repository's README.md, its fixtures, its JCS vectors or
its tags. Each runs on a tree built in a temporary directory: a copy of the
script under scripts/, so the script reads that tree as its own, a small
README.md, COSIGNERS.md and CHANGELOG.md, four fixtures, one JCS vector, a
generator source, and a git repository of one commit that the tag cases tag.
git runs there with the machine's and the user's configuration and every
GIT_ variable of this process set aside. No case writes outside that
directory, which the class removes, and none reads the network.

A case calls the copy's main() and reads the exit status and what it printed.
Two parts of main() are set aside, and the docstring of Counts says how: the
self-test, which alters the sites of this repository's published README and
so needs that text, and each entry of CHECKS but `count` and `release tag`,
which hold claims a small README does not make (the Scope table, the
dependency lists, the layout, the kit section). What runs is the script's own
reading of the tree (load_fixtures(), read_readme(), count_vectors(),
generator_signing(), repository_tags()), its check() and
release_tag_failures() over that reading, and main()'s verdict.

scripts/test_script_options.py holds -h, --help and an unknown argument;
they are not repeated here.

TheLayout reads the repository layout of CONTRIBUTING.md, as
check_readme_counts.py reads it, and holds its entry for this module to
saying what the module runs. Run from the repository root:

    python3 scripts/test_check_readme_counts.py
"""

import contextlib
import importlib.util
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS = pathlib.Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
# Discovery with -t scripts puts scripts/ on sys.path; a run by path does too.
# This is for a run that does neither (python3 -I).
sys.path.insert(0, str(SCRIPTS))

import check_readme_counts  # noqa: E402

SCRIPT = "check_readme_counts.py"
CONTRIBUTING = ROOT / "CONTRIBUTING.md"
THIS = "scripts/test_check_readme_counts.py"
# What the layout's entry for this module must say.
LAYOUT_SAYS = (SCRIPT, "exit status", "temporary directory")
# The entries of CHECKS a case runs.
RUN = ("count", "release tag")

HEADER = "Counts and claims stated in the README and the files it describes do not match the tree:"
MATCH = ("README and COSIGNERS counts match the tree: 4 fixtures (each with one "
         "fixture-table row), 1 JCS vectors, all stated as passing;")
SITE = "README or CHANGELOG.md opening-paragraph sentence on this repository's tags"
ROW = "README sibling-repositories row for this repo"

# The tree: two v1.0 fixtures and two v1.1, one of those with a
# declaredPurpose, and one JCS vector whose bytes the generator cross-checks.
FIXTURES = {
    "alpha.json": {"atx": {"agentId": "a"}},
    "beta.json": {"atx": {"agentId": "b"}},
    "v1_1-gamma.json": {"atx": {"agentId": "c", "declaredPurpose": "billing"}},
    "v1_1-delta.json": {"atx": {"agentId": "d"}},
}
VECTOR = "jcs-vectors/vectors/one.json"
CANONICAL_HEX = "7b7d"
GENERATOR = f"""package main

const jcsOneCanonicalHex = "{CANONICAL_HEX}"

func canonicalPayloadV10() string {{ return "" }}
"""
PINNED = "https://github.com/opena2a-standards/atx-spec/blob/" + "0123456789abcdef" * 2 + "01234567"
TRACKER = "https://github.com/opena2a-standards/atx-conformance/issues"

README = f"""# A small suite

Each run of the verifiers must report `4 pass, 0 fail`.

### Expected output

Both verifiers report `summary: 4 pass, 0 fail (4 fixtures)`. They check
verdicts; `shasum -a 256 -c MANIFEST.sha256` checks the bytes.

### Trust scoring: 9-factor reference

Each trustScore is an illustrative value.

## Fixtures

| Fixture | Expected |
|---|---|
| `fixtures/alpha.json` | ACCEPT |
| `fixtures/beta.json` | REJECT |
| `fixtures/v1_1-gamma.json` | ACCEPT |
| `fixtures/v1_1-delta.json` | REJECT |

## Implementations that validate against this suite

| Implementation | Result |
|---|---|
| Go reference verifier | 4 / 4 PASS |

Report another at {TRACKER}.

## Version pinning

| Component | Version |
|---|---|
| ATX schema | [core.md]({PINNED}/core.md) |

## Reproducing the fixtures

The generator signs over `canonicalPayloadV10` and stops unless its bytes
equal those of {VECTOR}.

## Sibling repositories

| Repository | Holds |
|---|---|
| `atx-conformance` (this repo) | 4 fixtures (2 v1.0, 2 v1.1 JCS incl. 1 declaredPurpose), JCS byte agreement (1 vectors, Go/Python/TS) |

## Repository layout

```
fixtures/   the 4 conformance fixtures
```
"""

COSIGNERS = """# Cosigners

A cosigner runs both verifiers and observes `summary: 4 pass, 0 fail (4 fixtures)`.

## Cosignature registry

| Cosigner | Result |
|---|---|
| opena2a (self-cosigned) | recorded |
"""

CHANGELOG = """# Changelog

Changes to the suite, by release.

## Unreleased

- Nothing yet.
"""


def plain(text):
    """text as one line of words in lower case, Markdown's backticks dropped."""
    return " ".join(text.replace("`", "").split()).lower()


def git(cwd, *args):
    """What git printed, run in cwd with the machine's and the user's git
    configuration and every GIT_ variable of this process set aside, so a case
    run from a git hook cannot write to the repository the hook runs in."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_AUTHOR_NAME="counts test", GIT_AUTHOR_EMAIL="counts-test@example.invalid",
               GIT_COMMITTER_NAME="counts test",
               GIT_COMMITTER_EMAIL="counts-test@example.invalid")
    done = subprocess.run(
        ["git", "-c", "protocol.allow=never", "-c", "init.defaultBranch=main", *args],
        cwd=cwd, env=env, capture_output=True, text=True, timeout=60)
    if done.returncode:
        raise AssertionError(f"git {' '.join(args)} exited {done.returncode}: {done.stderr}")
    return done.stdout.strip()


class Counts(unittest.TestCase):
    """main() of a copy of the script, on the tree the copy stands in.

    The class builds the directory and its git repository once and loads the
    copy from it, so the copy's ROOT is that directory. Each case starts from
    the files above, which agree, and from a repository with no tag; it
    alters one file or adds one tag and calls main(). self_test() is replaced
    by one that runs no case, and CHECKS is cut to the entries named in RUN;
    load_fixtures(), check(), release_tag_failures() and main() are the
    copy's own."""

    @classmethod
    def setUpClass(cls):
        cls.root = pathlib.Path(tempfile.mkdtemp(prefix="readme-counts-")).resolve()
        cls.addClassCleanup(shutil.rmtree, cls.root, ignore_errors=True)
        (cls.root / "scripts").mkdir()
        shutil.copyfile(SCRIPTS / SCRIPT, cls.root / "scripts" / SCRIPT)
        spec = importlib.util.spec_from_file_location(
            "check_readme_counts_on_a_small_tree", cls.root / "scripts" / SCRIPT)
        cls.script = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.script)
        cls.checks = tuple(entry for entry in cls.script.CHECKS if entry.name in RUN)
        git(cls.root, "init", "-q")
        cls.write_tree()
        git(cls.root, "add", "--", "README.md", "fixtures")
        git(cls.root, "commit", "-q", "-m", "suite")

    @classmethod
    def write_tree(cls):
        """Put back every file a case may alter, and leave the repository
        with no tag."""
        for name in ("fixtures", "jcs-vectors"):
            shutil.rmtree(cls.root / name, ignore_errors=True)
        cls.put("README.md", README)
        cls.put("COSIGNERS.md", COSIGNERS)
        cls.put("CHANGELOG.md", CHANGELOG)
        cls.put("scripts/generate-fixtures/main.go", GENERATOR)
        cls.put(VECTOR, json.dumps({"expected": {"canonicalHex": CANONICAL_HEX}}) + "\n")
        for name, doc in FIXTURES.items():
            cls.put(f"fixtures/{name}", json.dumps(doc) + "\n")
        for tag in git(cls.root, "tag", "--list").split():
            git(cls.root, "tag", "-d", tag)

    @classmethod
    def put(cls, name, text):
        path = cls.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def setUp(self):
        self.write_tree()

    def readme(self, old, new, text=README):
        """Write README.md with its one `old` replaced by `new`."""
        self.assertEqual(text.count(old), 1, f"the README holds {old!r} other than once")
        self.put("README.md", text.replace(old, new))

    def cosigners(self, old, new):
        self.assertEqual(COSIGNERS.count(old), 1, f"COSIGNERS.md holds {old!r} other than once")
        self.put("COSIGNERS.md", COSIGNERS.replace(old, new))

    def run_main(self):
        """(exit status, standard output, standard error) of the copy's
        main(), given no argument."""
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(self.script, "self_test", lambda tree, verbose: (0, 0, [])), \
                mock.patch.object(self.script, "CHECKS", self.checks), \
                mock.patch.object(sys, "argv", [SCRIPT]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = self.script.main()
        return status, out.getvalue(), err.getvalue()

    def passes(self):
        """main() exits 0 and says the counts match; its standard output."""
        status, out, err = self.run_main()
        self.assertEqual((status, err), (0, ""), out)
        self.assertIn(MATCH, out)
        return out

    def fails(self, *expected):
        """main() exits 1, says no count matches, and lists `expected`, each
        failure as its line reads, and no other."""
        status, out, err = self.run_main()
        self.assertEqual(status, 1, out + err)
        self.assertNotIn("counts match the tree", out)
        lines = err.split("\n")
        self.assertEqual(lines[:2], [HEADER, ""])
        self.assertEqual([line for line in lines[2:] if line],
                         [f"  - {failure}" for failure in expected])

    # --- the tree the cases start from --------------------------------------

    def test_the_copy_reads_the_tree_it_stands_in(self):
        self.assertEqual(self.script.ROOT, self.root)
        self.assertEqual([entry.name for entry in self.checks], list(RUN))
        self.assertEqual(self.script.FAILURE_HEADER, HEADER)

    def test_counts_that_agree_exit_0_and_say_so(self):
        out = self.passes()
        self.assertIn("sentence on this repository's tags matches its carrying no tag;", out)

    def test_the_readme_is_not_this_repositorys(self):
        # The copy reads the README of its own tree: a count only that README
        # states is the count main() reports.
        self.assertEqual(self.script.read_readme(self.root), README)
        self.assertEqual(self.script.load_fixtures(self.root),
                         ({"alpha.json": False, "beta.json": False,
                           "v1_1-delta.json": False, "v1_1-gamma.json": True}, []))
        self.assertEqual(self.script.count_vectors(self.root), 1)

    # --- the two statements of the verifier result --------------------------

    def test_a_pass_count_the_fixtures_do_not_hold(self):
        self.readme("must report `4 pass, 0 fail`", "must report `5 pass, 0 fail`")
        self.fails("README claims `5 pass` but fixtures/ holds 4")

    def test_a_fail_count_other_than_0(self):
        self.readme("must report `4 pass, 0 fail`", "must report `4 pass, 1 fail`")
        self.fails("README claims `1 fail`, expected 0")

    def test_a_summary_line_with_another_fixture_count(self):
        self.readme("0 fail (4 fixtures)", "0 fail (3 fixtures)")
        self.fails("README claims (3 fixtures) but fixtures/ holds 4")

    def test_a_readme_with_no_pass_count(self):
        text = README.replace("must report `4 pass, 0 fail`", "must pass")
        self.readme("report `summary: 4 pass, 0 fail (4 fixtures)`", "agree", text)
        self.fails("no `N pass, 0 fail` claim found in README")

    def test_an_implementations_row_with_another_total(self):
        self.readme("4 / 4 PASS", "3 / 3 PASS")
        self.fails("README implementations table claims 3 / 3 PASS but fixtures/ holds 4")

    def test_an_implementations_row_that_is_not_a_full_pass(self):
        self.readme("4 / 4 PASS", "3 / 4 PASS")
        self.fails("README table row 3 / 4 PASS is not a full pass")

    def test_a_readme_with_no_implementations_row(self):
        self.readme("4 / 4 PASS", "all pass")
        self.fails("no `N / N PASS` row found in README")

    # --- the expected-output section ----------------------------------------

    def test_an_expected_output_section_without_the_byte_check(self):
        self.readme("`shasum -a 256 -c MANIFEST.sha256` checks", "nothing here checks")
        self.fails("README `### Expected output` does not name the byte check "
                   "`shasum -a 256 -c MANIFEST.sha256`; the verifiers check verdicts, "
                   "not bytes")

    def test_a_readme_with_no_expected_output_section(self):
        self.readme("### Expected output\n", "")
        self.fails("no `### Expected output` section found in README")

    # --- the repository layout ----------------------------------------------

    def test_a_layout_with_another_fixture_count(self):
        self.readme("the 4 conformance fixtures", "the 8 conformance fixtures")
        self.fails("README layout claims the 8 conformance fixtures but fixtures/ holds 4")

    def test_a_layout_with_no_fixture_count(self):
        self.readme("the 4 conformance fixtures", "the conformance fixtures")
        self.fails("no `the N conformance fixtures` line found in the README repository layout")

    # --- the sibling-repositories row ---------------------------------------

    def test_each_count_of_the_sibling_row(self):
        for old, new, failure in (
                ("| 4 fixtures (", "| 5 fixtures (",
                 f"{ROW} claims 5 fixtures but fixtures/ holds 4"),
                ("(2 v1.0,", "(3 v1.0,",
                 f"{ROW} claims 3 v1.0 fixtures but fixtures/ holds 2 not named v1_1-*.json"),
                (" 2 v1.1 JCS", " 1 v1.1 JCS",
                 f"{ROW} claims 1 v1.1 fixtures but fixtures/ holds 2 named v1_1-*.json"),
                ("incl. 1 declaredPurpose", "incl. 2 declaredPurpose",
                 f"{ROW} claims 2 declaredPurpose fixtures but 1 v1.1 fixtures carry a "
                 f"declaredPurpose member"),
                ("(1 vectors,", "(99 vectors,",
                 f"{ROW} claims 99 vectors but jcs-vectors/vectors/ holds 1")):
            with self.subTest(new=new):
                self.readme(old, new)
                self.fails(failure)

    def test_a_sibling_row_that_leaves_a_count_out(self):
        for old, new, failure in (
                ("| 4 fixtures (", "| Fixtures (", f"{ROW} states no `N fixtures` count"),
                ("(2 v1.0, ", "(", f"{ROW} states no `N v1.0` count"),
                (", 2 v1.1 JCS", ", JCS", f"{ROW} states no `N v1.1` count"),
                (" incl. 1 declaredPurpose", "", f"{ROW} states no `N declaredPurpose` count"),
                (" (1 vectors, Go/Python/TS)", "", f"{ROW} states no `N vectors` count")):
            with self.subTest(new=new):
                self.readme(old, new)
                self.fails(failure)

    def test_a_readme_with_no_row_for_this_repository(self):
        self.readme("| `atx-conformance` (this repo) |", "| `atx-conformance` |")
        self.fails("no `| `atx-conformance` (this repo) |` row found in the README "
                   "sibling-repositories table")

    # --- the fixture table ---------------------------------------------------

    def test_a_fixture_with_no_row(self):
        self.readme("| `fixtures/beta.json` | REJECT |\n", "")
        self.fails("README fixture table has no row for fixtures/beta.json")

    def test_a_fixture_listed_twice(self):
        row = "| `fixtures/beta.json` | REJECT |\n"
        self.readme(row, row + row)
        self.fails("README fixture table lists fixtures/beta.json 2 times")

    def test_a_row_for_a_fixture_that_is_not_there(self):
        row = "| `fixtures/beta.json` | REJECT |\n"
        self.readme(row, row + "| `fixtures/gone.json` | REJECT |\n")
        self.fails("README fixture table has a row for fixtures/gone.json, "
                   "which is not in fixtures/")

    def test_a_readme_with_no_fixture_table(self):
        self.put("README.md", README.replace("| `fixtures/", "| `"))
        self.fails("no `| `fixtures/<name>` |` row found in the README fixture table",
                   *(f"README fixture table has no row for fixtures/{name}"
                     for name in sorted(FIXTURES)))

    # --- the tree changes under a README that stays --------------------------

    def test_a_fixture_added_without_the_readme(self):
        self.put("fixtures/v1_1-epsilon.json",
                 json.dumps({"atx": {"declaredPurpose": "audit"}}) + "\n")
        self.fails(
            "COSIGNERS.md claims `4 pass` but fixtures/ holds 5",
            "COSIGNERS.md claims (4 fixtures) but fixtures/ holds 5",
            "README claims `4 pass` but fixtures/ holds 5",
            "README claims `4 pass` but fixtures/ holds 5",
            "README claims (4 fixtures) but fixtures/ holds 5",
            "README implementations table claims 4 / 4 PASS but fixtures/ holds 5",
            "README layout claims the 4 conformance fixtures but fixtures/ holds 5",
            f"{ROW} claims 4 fixtures but fixtures/ holds 5",
            f"{ROW} claims 2 v1.1 fixtures but fixtures/ holds 3 named v1_1-*.json",
            f"{ROW} claims 1 declaredPurpose fixtures but 2 v1.1 fixtures carry a "
            f"declaredPurpose member",
            "README fixture table has no row for fixtures/v1_1-epsilon.json")

    def test_a_fixture_removed_without_the_readme(self):
        (self.root / "fixtures" / "alpha.json").unlink()
        self.fails(
            "COSIGNERS.md claims `4 pass` but fixtures/ holds 3",
            "COSIGNERS.md claims (4 fixtures) but fixtures/ holds 3",
            "README claims `4 pass` but fixtures/ holds 3",
            "README claims `4 pass` but fixtures/ holds 3",
            "README claims (4 fixtures) but fixtures/ holds 3",
            "README implementations table claims 4 / 4 PASS but fixtures/ holds 3",
            "README layout claims the 4 conformance fixtures but fixtures/ holds 3",
            f"{ROW} claims 4 fixtures but fixtures/ holds 3",
            f"{ROW} claims 2 v1.0 fixtures but fixtures/ holds 1 not named v1_1-*.json",
            "README fixture table has a row for fixtures/alpha.json, "
            "which is not in fixtures/")

    def test_a_fixtures_folder_that_holds_none(self):
        shutil.rmtree(self.root / "fixtures")
        self.fails("no fixtures found; refusing to pass vacuously")

    def test_a_fixture_that_is_not_json(self):
        # It still counts as a fixture, so the counts hold and its name is
        # what the run reports.
        self.put("fixtures/beta.json", "{not json\n")
        status, out, err = self.run_main()
        self.assertEqual(status, 1, out + err)
        lines = [line for line in err.split("\n") if line]
        self.assertEqual(lines[0], HEADER)
        self.assertEqual(len(lines), 2, err)
        self.assertTrue(lines[1].startswith("  - fixtures/beta.json is not valid JSON ("), err)

    def test_a_vector_added_without_the_readme(self):
        self.put("jcs-vectors/vectors/two.json",
                 json.dumps({"expected": {"canonicalHex": "5b5d"}}) + "\n")
        self.fails(f"{ROW} claims 1 vectors but jcs-vectors/vectors/ holds 2")

    # --- COSIGNERS.md --------------------------------------------------------

    def test_a_cosigners_pass_count_the_fixtures_do_not_hold(self):
        self.cosigners("4 pass", "5 pass")
        self.fails("COSIGNERS.md claims `5 pass` but fixtures/ holds 4")

    def test_a_cosigners_fail_count_other_than_0(self):
        self.cosigners("0 fail", "2 fail")
        self.fails("COSIGNERS.md claims `2 fail`, expected 0")

    def test_a_cosigners_summary_with_another_fixture_count(self):
        self.cosigners("(4 fixtures)", "(40 fixtures)")
        self.fails("COSIGNERS.md claims (40 fixtures) but fixtures/ holds 4")

    def test_a_cosigners_file_with_no_pass_count(self):
        self.cosigners("`summary: 4 pass, 0 fail (4 fixtures)`", "every fixture passing")
        self.fails("no `N pass, 0 fail` claim found in COSIGNERS.md")

    def test_a_missing_cosigners_file(self):
        (self.root / "COSIGNERS.md").unlink()
        self.fails("COSIGNERS.md is missing; it states the count an external cosigner "
                   "is asked to observe and cannot go unchecked")

    # --- the repository's tags ------------------------------------------------

    def test_the_tags_are_those_of_the_tree(self):
        self.assertEqual(self.script.repository_tags(self.root), [])
        git(self.root, "tag", "v0.1.0")
        git(self.root, "tag", "kit-2026-11-14")
        self.assertEqual(self.script.repository_tags(self.root), ["kit-2026-11-14", "v0.1.0"])

    def test_a_tag_the_repository_does_not_carry(self):
        sentence = "`v0.1.0` is this repository's first tag."
        self.put("README.md", README + "\n" + sentence + "\n")
        self.fails(f"{SITE} names `v0.1.0` as a tag of this repository, but the "
                   f"repository carries no tag: {sentence!r}")
        git(self.root, "tag", "v0.1.0")
        out = self.passes()
        self.assertIn("matches its carrying the version tag v0.1.0;", out)

    def test_no_tag_said_of_a_repository_that_carries_one(self):
        sentence = "This repository carries no tag yet."
        self.put("README.md", README + "\n" + sentence + "\n")
        self.passes()
        git(self.root, "tag", "v0.1.0")
        self.fails(f"{SITE} says the repository has no tag, but it carries the "
                   f"version tag v0.1.0: {sentence!r}")

    def test_no_version_tag_said_beside_a_tag_that_names_no_version(self):
        sentence = "This repository has no Go version tag."
        self.put("README.md", README + "\n" + sentence + "\n")
        git(self.root, "tag", "kit-2026-11-14")
        out = self.passes()
        self.assertIn("matches its carrying the tag kit-2026-11-14 and no version tag;", out)
        self.put("README.md", README + "\nThis repository has no release tag.\n")
        self.fails(f"{SITE} says the repository has no tag, but it carries the tag "
                   f"kit-2026-11-14 and no version tag; say it has no Go version tag: "
                   f"'This repository has no release tag.'")

    def test_latest_said_to_resolve_to_a_tag_while_there_is_none(self):
        sentence = "`@latest` resolves to the highest release tag of this repository."
        self.put("README.md", README + "\n" + sentence + "\n")
        self.fails(f"{SITE} says what `@latest` resolves to and names no pseudo-version, "
                   f"but the repository carries no version tag, so `@latest` resolves to "
                   f"a pseudo-version of a commit on the default branch: {sentence!r}")
        git(self.root, "tag", "v0.1.0")
        self.passes()

    def test_a_changelog_opening_is_held_to_the_tags_too(self):
        sentence = "`v0.2.0` is this repository's first tag."
        self.put("CHANGELOG.md", CHANGELOG.replace("Changes to the suite, by release.", sentence))
        git(self.root, "tag", "v0.1.0")
        self.fails(f"{SITE} names `v0.2.0` as a tag of this repository, but the "
                   f"repository carries the version tag v0.1.0: {sentence!r}")

    def test_a_tree_that_is_no_repository_is_not_held_to_tags(self):
        # A copy of the tree with no .git beside it: the sentence that fails
        # above passes, and the closing line says the tags were not read.
        sentence = "`v0.1.0` is this repository's first tag."
        self.put("README.md", README + "\n" + sentence + "\n")
        hidden = self.root / "not-a-repository"
        (self.root / ".git").rename(hidden)
        self.addCleanup(lambda: hidden.rename(self.root / ".git"))
        self.assertIsNone(self.script.repository_tags(self.root))
        out = self.passes()
        self.assertIn("sentences on this repository's tags not held to them: none could "
                      "be read in this checkout;", out)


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
