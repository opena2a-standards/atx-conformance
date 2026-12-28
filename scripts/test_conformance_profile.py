#!/usr/bin/env python3
"""conformance_profile.py writes conformance.json from the fixtures and exits
0, exits 1 naming each fixture it cannot read into a requirement and writes
nothing then, and with --check exits 0 on a committed profile that matches and
1 saying why on one that does not.

The run on this repository's own files is `--check`, which writes nothing.
Every other run is on a tree built in a temporary directory: copies of the script
and of the two it imports under scripts/, so the script reads that tree as its
own, the vendored core.md and the workflow their self-tests read, and the
fixtures the case writes. The case runs the copy as its own process, as a
contributor or a workflow step does, then reads the exit status, what the run
printed and the conformance.json it left. No case writes outside its own
temporary directory, which it removes, and none reads the network.

The script's --self-test holds that a broken fixture fails by name, through
build(); scripts/test_script_options.py holds -h, --help and one unknown
argument. Neither is repeated here. What these cases add is the run a
contributor sees: the exit status, each failure as its line reads, the entry a
fixture gives, the options read together, and each reason --check fails for,
among them a red self-test of either script it imports. The self-test holds a
fixture nested past what json.loads reads only to failing by name; here the
line it fails with is held, on a Python that reads that deep and on one that
does not.

TheLayout reads the repository layout of CONTRIBUTING.md, as
check_readme_counts.py reads it, and holds its entry for this module to
saying what the module runs. Run from the repository root:

    python3 scripts/test_conformance_profile.py
"""

import json
import os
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

SCRIPT = "conformance_profile.py"
CONTRIBUTING = ROOT / "CONTRIBUTING.md"
THIS = "scripts/test_conformance_profile.py"
PROFILE = "conformance.json"
CORE_MD = "schemas/vendor/atx-spec/core.md"
VERSION_PINNING = "docs/version-pinning.md"
# What a tree holds beside its fixtures: the script, the two it imports, and
# the files those read.
COPIED = (f"scripts/{SCRIPT}", "scripts/check_spec_refs.py", "scripts/check_step7_coverage.py",
          CORE_MD, ".github/workflows/conformance.yml", VERSION_PINNING)

# The citations, as the committed fixtures carry them.
CORE_REF = ("https://github.com/opena2a-standards/atx-spec/blob/"
            "e89bed94ca0a7308e2d6915e384be4c89d3a67df/core.md")
AIP_REF = ("https://github.com/opena2a-standards/agent-identity-protocol/blob/"
           "80db7b2304b2f37bddf1c82e788c27e1ab874b3d/AIP-SPEC.md")
ED25519_SIGNING = "§3.1 Cryptographic Identity (Ed25519 signing)"
TRUST_SCORING = "§6.1 Multi-Factor Algorithm"
ATX_CITATION = {"id": "ATX", "ref": CORE_REF, "section": "1.3 Local verification algorithm"}
AIP_CITATIONS = [{"id": "AIP", "ref": AIP_REF, "section": ED25519_SIGNING},
                 {"id": "AIP", "ref": AIP_REF, "section": TRUST_SCORING}]
FIPS_CITATION = {"id": "FIPS 204", "ref": "https://csrc.nist.gov/pubs/fips/204/final",
                 "section": "ML-DSA-65"}

# Past what json.loads reads before Python 3.14, which raises RecursionError
# there; 3.14 reads it. check_spec_refs.py's DEEP, which the script's own
# self-test nests a fixture to.
DEEP = 100_000
TOO_DEEP_TO_READ = "is nested too deeply to read as JSON"
TOO_DEEP_TO_WRITE = "is nested too deeply to write into conformance.json"
# Runs the script named after it as __main__ with json.loads reading through
# the json package's scanner written in Python, in place of the one written in
# C. That one's nesting is held by the interpreter's recursion limit on every
# Python version, so a fixture nested DEEP levels raises RecursionError out of
# json.loads on each of them, as the C scanner does before 3.14.
PYTHON_SCANNER = """\
import json
import json.scanner
import runpy
import sys

json.scanner.make_scanner = json.scanner.py_make_scanner
json._default_decoder = json.JSONDecoder()
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""
# What a conformance.json holds before a run that must leave it as it is.
SENTINEL = "not written by the run\n"
CURRENT = "conformance.json is current"
# The last line of check_spec_refs.py's check, and of check_step7_coverage.py's,
# where each holds.
CITATIONS_HOLD = (f"every ATX citation names a heading of {CORE_MD}, "
                  "and every core.md link is pinned")
STEP_7_HOLDS = (f"{PROFILE} notCovered and the Coverage paragraph of {CORE_MD} "
                "both list §1.3 step 7")
# The last line of the self-test of either script the script imports, and the
# case of it that a docstring whose Usage block is not its USAGE turns red.
SELF_TEST_SUMMARY = re.compile(r"self-test: (\d+)/(\d+) cases green(?:, \d+ skipped)?")
RED_USAGE = "  [RED  ] the docstring's Usage block is USAGE"
# What the layout's entry for this module says, read by plain().
LAYOUT_SAYS = ("conformance_profile.py", "exit status", "temporary directory")


def plain(text):
    """text as one line of words in lower case, Markdown's backticks dropped."""
    return " ".join(text.replace("`", "").split()).lower()


def run(root, *args):
    """The script under root run as its own process with args; -B, so that no
    bytecode is written beside it."""
    return subprocess.run([sys.executable, "-B", str(root / "scripts" / SCRIPT), *args],
                          cwd=root, env={**os.environ, "PYTHONUTF8": "1"},
                          capture_output=True, encoding="utf-8", timeout=120)


def run_reading_no_deeper(root, *args):
    """run(), with json.loads raising RecursionError on a fixture nested past
    the interpreter's recursion limit, whatever the Python version."""
    return subprocess.run([sys.executable, "-B", "-c", PYTHON_SCANNER,
                           str(root / "scripts" / SCRIPT), *args],
                          cwd=root, env={**os.environ, "PYTHONUTF8": "1"},
                          capture_output=True, encoding="utf-8", timeout=120)


def nested(depth):
    """The text of a fixture whose description is arrays nested depth deep."""
    return json.dumps(fixture(description="NESTED")).replace(
        '"NESTED"', "[" * depth + "]" * depth)


def fixture(**members):
    """A fixture the script reads into a requirement, with `members` in place
    of its own; one given as None is left out."""
    doc = {
        "name": "t/one",
        "description": "A fixture a case wrote.",
        "requirement": "§1.3 step 2: a case's rule",
        "spec": [ATX_CITATION, *AIP_CITATIONS],
        "expected": {"verifyResult": "ACCEPT"},
        "atx": {"signatures": [{"algorithm": "Ed25519"}]},
        **members,
    }
    return {key: value for key, value in doc.items() if value is not None}


def written(text):
    """The requirement entries of a conformance.json's text."""
    return json.loads(text)["requirements"]


class TreeCase(unittest.TestCase):
    """A case on a tree of its own."""

    def tree(self, fixtures):
        """The root of a temporary tree, removed when the case ends, whose
        fixtures/ holds `fixtures` by name: a str as it is, else as JSON."""
        root = pathlib.Path(tempfile.mkdtemp(prefix="test-conformance-profile-"))
        self.addCleanup(shutil.rmtree, root)
        for name in COPIED:
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, root / name)
        (root / "fixtures").mkdir()
        for name, doc in fixtures.items():
            body = doc if isinstance(doc, str) else json.dumps(doc)
            (root / "fixtures" / name).write_text(body, encoding="utf-8")
        vectors = root / "jcs-vectors" / "vectors"
        vectors.mkdir(parents=True)
        (vectors / "one.json").write_text(json.dumps({"spec": ATX_CITATION}), encoding="utf-8")
        return root

    def writes(self, root):
        """The text of the conformance.json a run with no argument wrote, on a
        run that exits 0 and says how many requirements it wrote."""
        done = run(root)
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        text = (root / PROFILE).read_text(encoding="utf-8")
        self.assertEqual(done.stdout,
                         f"wrote conformance.json ({len(written(text))} requirements)\n")
        return text

    def refuses(self, fixtures, *args, run=run):
        """refused() on a tree holding `fixtures`."""
        return self.refused(self.tree(fixtures), *args, run=run)

    def refused(self, root, *args, run=run):
        """The failures of a run on the tree at root, each without its
        `FAIL `, on a run that exits 1, counts them on its last line and leaves
        conformance.json as it was."""
        (root / PROFILE).write_text(SENTINEL, encoding="utf-8")
        done = run(root, *args)
        self.assertEqual((done.returncode, done.stderr), (1, ""), done.stdout)
        *failures, last = done.stdout.splitlines()
        self.assertEqual(last, f"{len(failures)} fixture(s) cannot go into conformance.json; "
                               "nothing written")
        self.assertTrue(all(line.startswith("FAIL ") for line in failures), done.stdout)
        self.assertEqual((root / PROFILE).read_text(encoding="utf-8"), SENTINEL)
        return [line.removeprefix("FAIL ") for line in failures]

    def one_failure(self, doc):
        """What the one failure of a run on the fixture `doc` says of it."""
        failures = self.refuses({"one.json": doc})
        self.assertEqual(len(failures), 1, failures)
        self.assertTrue(failures[0].startswith("fixtures/one.json: "), failures[0])
        return failures[0].removeprefix("fixtures/one.json: ")

    def check_fails(self, root):
        """What a --check run printed after its own self-test, on a run that
        exits 1 with nothing on standard error and leaves conformance.json, or
        its absence, as it was."""
        profile = root / PROFILE
        before = profile.read_bytes() if profile.exists() else None
        done = run(root, "--check")
        self.assertEqual((done.returncode, done.stderr), (1, ""), done.stdout)
        self.assertEqual(profile.read_bytes() if profile.exists() else None, before)
        lines = done.stdout.splitlines()
        ends = [n for n, line in enumerate(lines)
                if line.startswith("conformance-profile self-test: ")]
        self.assertEqual(len(ends), 1, done.stdout)
        return lines[ends[0] + 1:]


class ThisRepository(TreeCase):
    """The committed profile is the one the committed fixtures give."""

    def test_check_passes_and_says_what_it_held(self):
        done = run(ROOT, "--check")
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        lines = done.stdout.splitlines()
        self.assertIn(CURRENT, lines)
        self.assertIn(CITATIONS_HOLD, lines)
        self.assertEqual(lines[-1], STEP_7_HOLDS)

    def test_a_run_on_the_committed_fixtures_writes_the_committed_profile(self):
        fixtures = {path.name: path.read_text(encoding="utf-8")
                    for path in (ROOT / "fixtures").glob("*.json")}
        text = self.writes(self.tree(fixtures))
        self.assertEqual(text, (ROOT / PROFILE).read_text(encoding="utf-8"))
        self.assertEqual([entry["fixture"] for entry in written(text)],
                         [f"fixtures/{name}" for name in sorted(fixtures)])


class WhatAFixtureGives(TreeCase):
    """The requirement entry a run writes for a fixture."""

    def entry(self, **members):
        entries = written(self.writes(self.tree({"one.json": fixture(**members)})))
        self.assertEqual(len(entries), 1, entries)
        return entries[0]

    def test_the_entry_carries_the_fixtures_members(self):
        self.assertEqual(self.entry(), {
            "fixture": "fixtures/one.json",
            "name": "t/one",
            "requirement": "§1.3 step 2: a case's rule",
            "fixtureType": "atx-credential",
            "level": "MUST",
            "specRefs": [ATX_CITATION, *AIP_CITATIONS],
            "expected": "ACCEPT",
            "description": "A fixture a case wrote.",
        })

    def test_a_reject_category_is_written_into_the_outcome(self):
        entry = self.entry(expected={"verifyResult": "REJECT", "rejectCategory": "EXPIRED"})
        self.assertEqual(entry["expected"], "REJECT[EXPIRED]")

    def test_a_reject_with_no_category_is_written_as_it_is(self):
        self.assertEqual(self.entry(expected={"verifyResult": "REJECT"})["expected"], "REJECT")

    def test_a_fixture_type_is_kept(self):
        self.assertEqual(self.entry(fixtureType="another-type")["fixtureType"], "another-type")

    def test_text_is_written_as_utf8_and_not_escaped(self):
        root = self.tree({"one.json": fixture(description="naïve §")})
        text = self.writes(root)
        self.assertIn('"description": "naïve §"', text)
        self.assertTrue(text.endswith("}\n"), text[-20:])

    def test_a_second_run_writes_the_same_bytes_over_any_content(self):
        root = self.tree({"b.json": fixture(), "a.json": fixture(requirement="§1.3 step 3: b")})
        first = self.writes(root)
        self.assertEqual([entry["fixture"] for entry in written(first)],
                         ["fixtures/a.json", "fixtures/b.json"])
        (root / PROFILE).write_text(SENTINEL, encoding="utf-8")
        self.assertEqual(self.writes(root), first)


class AFixtureItCannotRead(TreeCase):
    """Each failure as its line reads. The run exits 1 and writes nothing."""

    def test_not_json(self):
        failure = self.one_failure("{not json\n")
        self.assertTrue(failure.startswith("is not JSON ("), failure)

    def test_bytes_that_are_not_utf8(self):
        root = self.tree({})
        (root / "fixtures" / "one.json").write_bytes(b'{"name": "\xff"}')
        failures = self.refused(root)
        self.assertEqual(len(failures), 1, failures)
        self.assertTrue(failures[0].startswith("fixtures/one.json: is not JSON ('utf-8' codec "
                                               "can't decode byte 0xff "), failures[0])

    def test_a_file_name_that_is_not_utf8_is_named_in_printable_form(self):
        # pathlib reads the byte 0xFF of a name as the lone surrogate U+DCFF,
        # which cannot be printed; the failure names it as a backslash escape.
        root = self.tree({})
        try:
            (root / "fixtures" / "bad-\udcff.json").write_text("{not json\n", encoding="utf-8")
        except (OSError, ValueError) as exc:
            self.skipTest(f"no file can be named with the byte 0xFF here ({exc})")
        failures = self.refused(root)
        self.assertEqual(len(failures), 1, failures)
        self.assertTrue(failures[0].startswith("fixtures/bad-\\udcff.json: is not JSON ("),
                        failures[0])

    def test_not_an_object(self):
        self.assertEqual(self.one_failure([fixture()]), "is not a JSON object")

    def test_one_member_missing(self):
        self.assertEqual(self.one_failure(fixture(description=None)),
                         "has no 'description' member")

    def test_every_missing_member_is_named(self):
        self.assertEqual(self.one_failure({}), "has no 'name', 'description', 'requirement', "
                                               "'spec', 'expected' members")

    def test_a_requirement_that_is_not_text(self):
        for value in (" \t", ["§1.3 step 2: a case's rule"]):
            with self.subTest(requirement=value):
                self.assertEqual(self.one_failure(fixture(requirement=value)),
                                 "'requirement' is not a non-empty string")

    def test_a_requirement_that_opens_with_no_section_number(self):
        for value in ("step 2: a case's rule", "§1.3"):
            with self.subTest(requirement=value):
                self.assertEqual(
                    self.one_failure(fixture(requirement=value)),
                    "'requirement' does not open with the § number of a core.md section")

    def test_a_requirement_of_a_section_the_fixture_does_not_cite(self):
        for spec in ([ATX_CITATION, *AIP_CITATIONS], "not a list"):
            with self.subTest(spec=spec):
                self.assertEqual(
                    self.one_failure(fixture(requirement="§1.5: a case's rule", spec=spec)),
                    "'requirement' names §1.5, which no ATX citation in its 'spec' list carries")

    def test_fips_204_cited_without_its_signature(self):
        self.assertEqual(
            self.one_failure(fixture(spec=[ATX_CITATION, *AIP_CITATIONS, FIPS_CITATION])),
            "cites FIPS 204 but its credential carries no ML-DSA-65 signature")

    def test_an_ml_dsa_65_signature_without_its_citation(self):
        self.assertEqual(
            self.one_failure(fixture(atx={"signatures": [{"algorithm": "ML-DSA-65"}]})),
            "its credential carries an ML-DSA-65 signature but it does not cite FIPS 204")

    def test_aip_citations_that_are_not_the_ones_its_signatures_call_for(self):
        ed25519, ml_dsa = {"algorithm": "Ed25519"}, {"algorithm": "ML-DSA-65"}
        for signatures, spec, signing in (
            ([ed25519], [ATX_CITATION], ED25519_SIGNING),
            ([ed25519, ml_dsa], [ATX_CITATION, *AIP_CITATIONS, FIPS_CITATION],
             "§3.1 Cryptographic Identity (hybrid Ed25519 + ML-DSA-65 signing)"),
            ([ml_dsa], [ATX_CITATION, *AIP_CITATIONS, FIPS_CITATION],
             "§3.1 Cryptographic Identity (an ML-DSA-65 signature with no Ed25519 signature)"),
        ):
            with self.subTest(signing=signing):
                self.assertEqual(
                    self.one_failure(fixture(atx={"signatures": signatures}, spec=spec)),
                    f"its AIP citations are not AIP-SPEC.md at the pinned commit ({AIP_REF}) "
                    f"citing {signing!r}, then {TRUST_SCORING!r}")

    def test_an_expected_member_with_no_outcome(self):
        for value in ("ACCEPT", {"rejectCategory": "EXPIRED"}):
            with self.subTest(expected=value):
                self.assertEqual(self.one_failure(fixture(expected=value)),
                                 "'expected' is not an object with a 'verifyResult' member")

    def test_a_reject_category_that_is_not_text(self):
        self.assertEqual(
            self.one_failure(fixture(expected={"verifyResult": "REJECT", "rejectCategory": 5})),
            "'expected.rejectCategory' is not a string")

    def test_nested_too_deeply_to_write(self):
        description = []
        for _ in range(100):
            description = [description]
        self.assertEqual(self.one_failure(fixture(description=description)), TOO_DEEP_TO_WRITE)

    def test_nested_too_deeply_to_read(self):
        # json.loads raises RecursionError here on every Python version, and
        # the fixture beside it, which it reads, is not listed.
        fixtures = {"a.json": fixture(), "deep.json": nested(DEEP)}
        says = [f"fixtures/deep.json: {TOO_DEEP_TO_READ}"]
        self.assertEqual(self.refuses(fixtures, run=run_reading_no_deeper), says)
        # --check says the same, and stops there.
        self.assertEqual(self.refuses(fixtures, "--check", run=run_reading_no_deeper), says)

    def test_a_fixture_json_loads_reads_is_read_the_same_through_the_python_scanner(self):
        # What test_nested_too_deeply_to_read changes is how deep json.loads
        # reads, and nothing else of a run.
        root = self.tree({"one.json": fixture()})
        text = self.writes(root)
        done = run_reading_no_deeper(root)
        self.assertEqual((done.returncode, done.stdout, done.stderr),
                         (0, "wrote conformance.json (1 requirements)\n", ""))
        self.assertEqual((root / PROFILE).read_text(encoding="utf-8"), text)

    def test_nested_past_what_this_python_reads_or_writes(self):
        # The scanner the interpreter runs with, on the nesting the script's
        # self-test holds only to failing by name: before 3.14 json.loads
        # cannot read it, and from 3.14 it reads what is then too deep to write.
        text = nested(DEEP)
        try:
            json.loads(text)
        except RecursionError:
            says = TOO_DEEP_TO_READ
        else:
            says = TOO_DEEP_TO_WRITE
        self.assertEqual(self.one_failure(text), says)

    def test_text_with_no_utf8_form(self):
        # json.dumps writes the lone surrogate as the escape \ud800.
        self.assertEqual(self.one_failure(fixture(description="\ud800")),
                         "cannot be written into conformance.json as UTF-8 "
                         r"(surrogates not allowed: '\ud800')")

    def test_a_directory_named_like_a_fixture(self):
        root = self.tree({})
        (root / "fixtures" / "one.json").mkdir()
        done = run(root)
        self.assertEqual((done.returncode, done.stderr), (1, ""), done.stdout)
        self.assertTrue(done.stdout.startswith("FAIL fixtures/one.json: cannot be read ("),
                        done.stdout)
        self.assertFalse((root / PROFILE).exists())


class MoreThanOneFixture(TreeCase):
    def test_a_repeated_requirement_names_both_fixtures(self):
        self.assertEqual(self.refuses({"a.json": fixture(), "b.json": fixture(name="t/two")}),
                         ["fixtures/b.json: 'requirement' repeats that of fixtures/a.json"])

    def test_a_requirement_repeats_another_that_differs_in_case_and_blanks(self):
        again = fixture(name="t/two", requirement="§1.3  STEP 2:\ta Case's rule ")
        self.assertEqual(self.refuses({"a.json": fixture(), "b.json": again}),
                         ["fixtures/b.json: 'requirement' repeats that of fixtures/a.json"])

    def test_every_broken_fixture_is_listed_in_the_order_of_its_name(self):
        broken = {"c.json": [], "a.json": fixture(name=None), "b.json": fixture()}
        listed = ["fixtures/a.json: has no 'name' member", "fixtures/c.json: is not a JSON object"]
        self.assertEqual(self.refuses(broken), listed)
        # --check lists them too, and stops there.
        self.assertEqual(self.refuses(broken, "--check"), listed)


class WhatCheckFailsFor(TreeCase):
    """--check stops at the first thing that does not hold and says what."""

    def edited(self, old, new):
        """A tree of one fixture whose copy of the script has the first `old`
        replaced by `new`."""
        root = self.tree({"one.json": fixture()})
        script = root / "scripts" / SCRIPT
        source = script.read_text(encoding="utf-8")
        self.assertIn(old, source)
        script.write_text(source.replace(old, new, 1), encoding="utf-8")
        return root

    def test_a_missing_profile(self):
        self.assertEqual(self.check_fails(self.tree({"one.json": fixture()})),
                         ["conformance.json missing; run scripts/conformance_profile.py"])

    def test_a_stale_profile(self):
        root = self.tree({"one.json": fixture()})
        self.writes(root)
        (root / "fixtures" / "one.json").write_text(
            json.dumps(fixture(description="Edited after the run.")), encoding="utf-8")
        self.assertEqual(self.check_fails(root),
                         ["conformance.json is stale; run scripts/conformance_profile.py"])

    def test_a_version_pinning_page_that_does_not_link_the_aip_commit(self):
        root = self.tree({"one.json": fixture()})
        self.writes(root)
        page = root / VERSION_PINNING
        text = page.read_text(encoding="utf-8")
        page.write_text(text.replace(AIP_REF, AIP_REF.replace("80db7b2", "0000000")),
                        encoding="utf-8")
        self.assertEqual(self.check_fails(root), [
            CURRENT,
            f"FAIL {VERSION_PINNING}: does not link {AIP_REF}, the AIP-SPEC.md commit the "
            "fixtures cite; move AIP_REF and the generator's aipSpecRef with it"])

    def test_a_missing_version_pinning_page(self):
        root = self.tree({"one.json": fixture()})
        self.writes(root)
        (root / VERSION_PINNING).unlink()
        current, failure = self.check_fails(root)
        self.assertEqual(current, CURRENT)
        self.assertTrue(failure.startswith(f"FAIL {VERSION_PINNING}: cannot be read ("), failure)

    def test_a_version_pinning_page_that_is_not_utf8(self):
        root = self.tree({"one.json": fixture()})
        self.writes(root)
        (root / VERSION_PINNING).write_bytes(b"\xff")
        current, failure = self.check_fails(root)
        self.assertEqual(current, CURRENT)
        self.assertTrue(failure.startswith(f"FAIL {VERSION_PINNING}: cannot be read ('utf-8' "
                                           "codec can't decode byte 0xff "), failure)

    def test_a_citation_that_is_no_heading_of_core_md(self):
        cited = {**ATX_CITATION, "section": "1.3 No such heading"}
        root = self.tree({"one.json": fixture(spec=[cited, *AIP_CITATIONS])})
        self.writes(root)
        lines = self.check_fails(root)
        self.assertEqual(lines[0], CURRENT)
        says = (f"ATX section '1.3 No such heading' is not a heading of {CORE_MD}. Cite the "
                "heading text exactly; fix the generator and regenerate.")
        self.assertEqual(lines[-3:], [f"FAIL fixtures/one.json: {says}",
                                      f"FAIL conformance.json requirements[0]: {says}",
                                      "2 check failure(s)"])

    def test_a_not_covered_list_that_drops_step_7_before_core_md_does(self):
        root = self.edited("(ATX core.md section 1.3 step 7)", "(ATX core.md)")
        self.writes(root)
        lines = self.check_fails(root)
        self.assertEqual(lines[0], CURRENT)
        self.assertTrue(lines[-1].startswith(
            f"FAIL the Coverage paragraph of {CORE_MD} lists §1.3 step 7 among the requirements "
            "no fixture exercises, but no conformance.json notCovered item names"), lines[-1])

    def test_a_red_self_test_case_stops_the_check(self):
        # The first of the two is in the docstring, whose Usage block the
        # self-test holds equal to USAGE.
        root = self.edited("# print this usage", "# print that usage")
        self.writes(root)
        self.assertEqual(self.check_fails(root), [])
        done = run(root, "--self-test")
        self.assertEqual((done.returncode, done.stderr), (1, ""), done.stdout)
        self.assertEqual([line for line in done.stdout.splitlines() if "[RED  ]" in line],
                         ["  [RED  ] the docstring's Usage block is USAGE"])

    def red_self_test_of(self, imported):
        """What --check printed after its own self-test, split at the summary
        of the first self-test that is not all green, on a tree whose copy of
        the `imported` script has a docstring its self-test holds red: the
        lines down to that summary, which counts one case that is not green
        and is the one red line, and the lines after it."""
        root = self.tree({"one.json": fixture()})
        self.writes(root)
        script = root / "scripts" / imported
        source = script.read_text(encoding="utf-8")
        usage = f"python3 scripts/{imported} --help"
        self.assertEqual(source.count(usage), 2, imported)
        # The first of the two is in the docstring, whose Usage block the
        # script's self-test holds equal to its USAGE. Its check reads neither.
        script.write_text(source.replace(usage, usage + " ", 1), encoding="utf-8")
        lines = self.check_fails(root)
        self.assertEqual(lines[0], CURRENT)
        summaries = [n for n, line in enumerate(lines)
                     if SELF_TEST_SUMMARY.fullmatch(line)
                     and len(set(SELF_TEST_SUMMARY.fullmatch(line).groups())) == 2]
        self.assertEqual(len(summaries), 1, lines)
        ran, after = lines[:summaries[0] + 1], lines[summaries[0] + 1:]
        green, cases = map(int, SELF_TEST_SUMMARY.fullmatch(ran[-1]).groups())
        self.assertEqual(green, cases - 1, ran[-1])
        self.assertEqual([line for line in lines if "[RED  ]" in line], [RED_USAGE])
        return ran, after

    def test_a_red_self_test_of_check_spec_refs_stops_the_check(self):
        ran, after = self.red_self_test_of("check_spec_refs.py")
        # Its check, which would pass on this tree, is not run after it, nor
        # is anything of check_step7_coverage.py.
        self.assertEqual(after, [])
        self.assertNotIn(CITATIONS_HOLD, ran)

    def test_a_red_self_test_of_check_step7_coverage_stops_the_check(self):
        ran, after = self.red_self_test_of("check_step7_coverage.py")
        # check_spec_refs.py's self-test and check ran before it, and passed.
        self.assertIn(CITATIONS_HOLD, ran)
        # Its check, which would pass on this tree, is not run after it.
        self.assertEqual(after, [])
        self.assertNotIn(STEP_7_HOLDS, ran)

    def test_the_tree_these_cases_edit_passes_the_check_unedited(self):
        root = self.tree({"one.json": fixture()})
        self.writes(root)
        done = run(root, "--check")
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        lines = done.stdout.splitlines()
        self.assertIn(CITATIONS_HOLD, lines)
        self.assertEqual(lines[-1], STEP_7_HOLDS)
        self.assertFalse([line for line in lines if "[RED  ]" in line])


class Options(TreeCase):
    """What test_script_options.py leaves: --self-test, and more than one
    argument."""

    def test_self_test_passes_and_writes_nothing(self):
        root = self.tree({"one.json": "{not json\n"})
        done = run(root, "--self-test")
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        *cases, last = done.stdout.splitlines()
        self.assertTrue(cases and all(line.startswith("  [GREEN] ") for line in cases), done.stdout)
        self.assertEqual(last, f"conformance-profile self-test: {len(cases)}/{len(cases)} "
                               "cases green")
        self.assertFalse((root / PROFILE).exists())

    def test_two_arguments_exit_2_and_only_the_unknown_ones_are_named(self):
        root = self.tree({"one.json": fixture()})
        usage = run(root, "--help").stdout
        for args, named in ((("--check", "--self-test"), ""),
                            (("--check", "--check"), ""),
                            (("--help", "--check"), ""),
                            (("--check", "--bogus"), "unknown argument(s): --bogus\n"),
                            (("--bogus", "-x"), "unknown argument(s): --bogus -x\n")):
            with self.subTest(args=args):
                done = run(root, *args)
                self.assertEqual((done.returncode, done.stdout, done.stderr),
                                 (2, "", named + usage))
        self.assertFalse((root / PROFILE).exists())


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
