#!/usr/bin/env python3
"""check_spec_refs.py exits 0 on a tree whose ATX citations each name a heading
of the vendored core.md, and 1, with one FAIL line for each fault and a count
of them, on a tree where one does not.

Each case builds a tree in a temporary directory: copies of the vendored
core.md and of the workflow that pins its commit, a fixture and a JCS vector
written by the case, where the case gives them a conformance.json and prose
files, and a copy of the script under scripts/, so the script reads that tree
as its own. The case runs the copy as its own process, as a contributor does,
then reads the exit status and what the run wrote to standard output and
standard error. No case writes outside its own temporary directory, which it
removes, and the script reads no network.

The script's --self-test holds check(), the function that finds the
failures, on trees of its own, and `conformance_profile.py --check` runs it;
scripts/test_script_options.py holds -h, --help and an unknown argument.
Neither is repeated here. What these cases add is the run a contributor
sees: the exit status, the line a passing run prints, each failure as its
line reads, and the line that counts them.

The citation of a section core.md does not hold is reported where the check
reads it: the `spec` list of a fixture, the `spec` member of a JCS vector and
the `specRefs` of a conformance.json requirement. The script's docstring says
it does not read prose such as conformance.json `notCovered[].item`, and
ProseTheCheckDoesNotRead holds it to that: a notCovered item that names
section 1.6, which the pinned core.md does not hold, passes this check.
scripts/test_not_covered_sections.py is what reads those items.

TheLayout reads the repository layout of CONTRIBUTING.md, as
check_readme_counts.py reads it, and holds its entry for this module to
saying what the module runs. Run from the repository root:

    python3 scripts/test_check_spec_refs.py
"""

import json
import os
import pathlib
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
import check_spec_refs  # noqa: E402

SCRIPT = SCRIPTS / "check_spec_refs.py"
CONTRIBUTING = ROOT / "CONTRIBUTING.md"
THIS = "scripts/test_check_spec_refs.py"

# The pin is read from the script, so these cases follow it when it moves;
# the words of each line are written out here, so a reworded line fails.
CORE_REF = check_spec_refs.CORE_REF
CORE_MD = "schemas/vendor/atx-spec/core.md"
WORKFLOW = ".github/workflows/conformance.yml"
FIXTURE = "fixtures/probe.json"
VECTOR = "jcs-vectors/vectors/probe.json"
# core.md at another commit of atx-spec: its main branch.
STALE = CORE_REF.replace(check_spec_refs.CORE_MD_SPEC_REF, "main")

# The line a passing run prints.
PASSES = (f"every ATX citation names a heading of {CORE_MD}, and every core.md link is pinned")
# Three headings of the pinned core.md.
SCHEMA = "1.1 ATX schema"
JCS_FORM = '1.3a.2 JCS form (`atcVersion` = "1.1")'
LOG = "6. Transparency log"
# A section the pinned core.md does not hold, in the form of a heading.
ABSENT = "1.6 Resource attestation statements"
# What the layout's entry for this module says, read by plain().
LAYOUT_SAYS = ("check_spec_refs.py", "exit status", "section core.md does not hold",
               "tree built in a temporary directory")


def plain(text):
    """text as one line of words in lower case, Markdown's backticks dropped."""
    return " ".join(text.replace("`", "").split()).lower()


def atx(section, ref=CORE_REF):
    """An ATX citation of section in the form the generators write."""
    return {"id": "ATX", "ref": ref, "section": section}


def not_a_heading(where, shown):
    """The failure for an ATX citation in where whose section, shown as the
    script shows it, is not a heading of core.md."""
    return (f"{where}: ATX section {shown} is not a heading of {CORE_MD}. Cite the heading "
            f"text exactly; fix the generator and regenerate.")


def points_elsewhere(where, shown):
    """The failure for an ATX citation in where whose ref, shown as the script
    shows it, is not core.md at the pinned commit."""
    return (f"{where}: ATX citation points at {shown}, not {CORE_REF}. Cite core.md at the "
            f"pinned commit; fix the generator and regenerate.")


class Tree:
    """A tree in a temporary directory that a copy of the script, under its
    scripts/, reads as its own: copies of the vendored core.md and of the
    workflow, a fixture and a JCS vector that each cite a heading."""

    def __init__(self, root):
        self.root = pathlib.Path(root)
        for rel in (CORE_MD, WORKFLOW):
            self.write(rel, (ROOT / rel).read_bytes())
        self.write("scripts/check_spec_refs.py", SCRIPT.read_bytes())
        self.write(FIXTURE, {"spec": [atx(SCHEMA)]})
        self.write(VECTOR, {"spec": atx(JCS_FORM)})

    def write(self, rel, doc):
        """Writes doc at rel: bytes and text as they are, anything else as
        JSON."""
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(doc, bytes):
            path.write_bytes(doc)
        else:
            path.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")

    def cite(self, *citations):
        """Makes citations the fixture's `spec` list."""
        self.write(FIXTURE, {"spec": list(citations)})

    def files(self):
        """Every file of the tree with its bytes, the script's copy included."""
        return {path.relative_to(self.root).as_posix(): path.read_bytes()
                for path in sorted(self.root.rglob("*")) if path.is_file()}

    def run(self, *args):
        """The copy of the script run as its own process, from another
        directory than the tree, so the tree it reads is the one it is in."""
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        return subprocess.run([sys.executable, str(self.root / "scripts" / "check_spec_refs.py"),
                               *args], capture_output=True, text=True, cwd=tempfile.gettempdir(),
                              env=env, timeout=120)


class Case(unittest.TestCase):
    def tree(self):
        tmp = tempfile.mkdtemp(prefix="test-spec-refs-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        return Tree(tmp)

    def passes(self, tree):
        """Holds a run on tree to exit 0, the passing line and nothing else."""
        done = tree.run()
        self.assertEqual((done.returncode, done.stdout, done.stderr), (0, PASSES + "\n", ""))

    def failures(self, tree):
        """Holds a run on tree to exit 1, a FAIL line for each failure, the
        line that counts them and nothing on standard error, and returns the
        failures, each without its FAIL."""
        done = tree.run()
        self.assertEqual((done.returncode, done.stderr), (1, ""), done.stdout)
        lines = done.stdout.splitlines()
        self.assertGreater(len(lines), 1, done.stdout)
        self.assertEqual(lines[-1], f"{len(lines) - 1} check failure(s)")
        for line in lines[:-1]:
            self.assertTrue(line.startswith("FAIL "), line)
        self.assertNotIn(PASSES, lines)
        return [line[len("FAIL "):] for line in lines[:-1]]


class ReferencesThatResolve(Case):
    def test_a_fixture_and_a_vector_that_cite_headings_exit_0(self):
        # No conformance.json and no page that links core.md: neither is read.
        self.passes(self.tree())

    def test_a_requirement_that_cites_headings_exits_0(self):
        tree = self.tree()
        tree.write("conformance.json", {"requirements": [
            {"specRefs": [atx(SCHEMA), atx(LOG)]}, {"specRefs": [atx(JCS_FORM)]}]})
        self.passes(tree)

    def test_a_citation_of_another_document_beside_an_atx_one_is_not_checked(self):
        tree = self.tree()
        tree.cite(atx(SCHEMA), {"id": "AIP", "ref": "https://example.invalid/aip.md",
                                "section": "no such section"})
        self.passes(tree)

    def test_a_link_to_core_md_at_the_pinned_commit_exits_0(self):
        tree = self.tree()
        tree.write("README.md", f"See [the log]({CORE_REF}#6-transparency-log).\n"
                                "[spec](https://github.com/opena2a-standards/atx-spec)\n")
        self.passes(tree)

    def test_copies_of_the_citation_files_of_this_repository_exit_0(self):
        tree = self.tree()
        self.copy_citation_files(tree)
        self.passes(tree)

    def test_a_run_changes_no_file_of_the_tree_it_reads(self):
        tree = self.tree()
        before = tree.files()
        self.passes(tree)
        self.assertEqual(tree.files(), before)
        tree.cite(atx(ABSENT))
        before = tree.files()
        self.failures(tree)
        self.assertEqual(tree.files(), before)

    def copy_citation_files(self, tree):
        """Copies into tree each file of this repository the check reads: the
        fixtures, the JCS vectors, conformance.json and the pages that link
        core.md. The tree's own fixture and vector are removed."""
        for rel in (FIXTURE, VECTOR):
            (tree.root / rel).unlink()
        for directory in check_spec_refs.CITATION_DIRS:
            for path in sorted((ROOT / directory).glob("*.json")):
                tree.write(path.relative_to(ROOT).as_posix(), path.read_bytes())
        for rel in ("conformance.json", *(str(doc) for doc in check_spec_refs.LINKED_DOCS)):
            if (ROOT / rel).is_file():
                tree.write(rel, (ROOT / rel).read_bytes())


class ASectionCoreMdDoesNotHold(Case):
    def test_in_a_fixture_it_is_named_with_the_fixture_and_the_run_exits_1(self):
        tree = self.tree()
        tree.cite(atx(SCHEMA), atx(ABSENT))
        self.assertEqual(self.failures(tree), [not_a_heading(FIXTURE, repr(ABSENT))])

    def test_in_a_jcs_vector_it_is_named_with_the_vector(self):
        tree = self.tree()
        tree.write(VECTOR, {"spec": atx(ABSENT)})
        self.assertEqual(self.failures(tree), [not_a_heading(VECTOR, repr(ABSENT))])

    def test_in_a_requirement_it_is_named_with_the_place_of_the_requirement(self):
        tree = self.tree()
        tree.write("conformance.json", {"requirements": [
            {"specRefs": [atx(SCHEMA)]}, {"specRefs": [atx(LOG), atx(ABSENT)]}]})
        self.assertEqual(self.failures(tree),
                         [not_a_heading("conformance.json requirements[1]", repr(ABSENT))])

    def test_planted_in_a_copy_of_this_repositorys_conformance_json_it_is_the_one_failure(self):
        tree = self.tree()
        profile = json.loads((ROOT / "conformance.json").read_text(encoding="utf-8"))
        cited = [ref for ref in profile["requirements"][2]["specRefs"] if ref.get("id") == "ATX"]
        self.assertTrue(cited, "requirements[2] of conformance.json carries no ATX citation")
        cited[0]["section"] = ABSENT
        tree.write("conformance.json", profile)
        self.assertEqual(self.failures(tree),
                         [not_a_heading("conformance.json requirements[2]", repr(ABSENT))])

    def test_a_heading_cited_otherwise_than_its_text_is_no_heading(self):
        for section in ("§1.1 ATX schema", "ATX schema", "1.1 atx schema", "1.1 ATX schema ",
                        "1.1", ""):
            with self.subTest(section=section):
                tree = self.tree()
                tree.cite(atx(section))
                self.assertEqual(self.failures(tree), [not_a_heading(FIXTURE, repr(section))])

    def test_each_file_that_cites_one_has_a_line_and_the_last_line_counts_them(self):
        tree = self.tree()
        tree.cite(atx(ABSENT), atx("1.7 Another"))
        tree.write(VECTOR, {"spec": atx(ABSENT)})
        tree.write("conformance.json", {"requirements": [{"specRefs": [atx(ABSENT)]}]})
        # failures() holds the last line to the count; here that is 4.
        self.assertEqual(self.failures(tree),
                         [not_a_heading(FIXTURE, repr(ABSENT)),
                          not_a_heading(FIXTURE, repr("1.7 Another")),
                          not_a_heading(VECTOR, repr(ABSENT)),
                          not_a_heading("conformance.json requirements[0]", repr(ABSENT))])

    def test_adding_the_heading_to_core_md_fails_on_the_digest_instead(self):
        tree = self.tree()
        tree.cite(atx(ABSENT))
        tree.write(CORE_MD, (ROOT / CORE_MD).read_bytes() + f"\n## {ABSENT}\n".encode())
        failures = self.failures(tree)
        self.assertEqual(len(failures), 1, failures)
        self.assertTrue(failures[0].startswith(f"{CORE_MD} has SHA-256 "), failures[0])
        self.assertTrue(failures[0].endswith(
            f", not {check_spec_refs.CORE_MD_SHA256} (core.md at atx-spec "
            f"{check_spec_refs.CORE_MD_SPEC_REF}). Re-vendor it from the pinned commit; "
            f"do not edit it."), failures[0])


class ProseTheCheckDoesNotRead(Case):
    """The script's docstring: "Prose that mentions core.md, such as
    conformance.json `notCovered[].item`, is not read." A section named
    there that core.md does not hold is not this check's to report."""

    def test_a_notcovered_item_naming_a_section_core_md_does_not_hold_exits_0(self):
        tree = self.tree()
        tree.write("conformance.json", {
            "notCovered": [{"item": "Resource attestation statements (ATX core.md section 1.6)",
                            "reason": "no fixture is one"}],
            "requirements": [{"specRefs": [atx(SCHEMA)]}]})
        self.passes(tree)

    def test_a_page_the_check_is_not_told_to_read_may_link_core_md_anywhere(self):
        tree = self.tree()
        tree.write("docs/another-page.md", f"See {STALE}\n")
        self.passes(tree)


class MalformedReferences(Case):
    def one(self, tree):
        """The one failure of a run on tree."""
        failures = self.failures(tree)
        self.assertEqual(len(failures), 1, failures)
        return failures[0]

    def test_a_citation_list_that_is_not_a_list_of_objects_is_named(self):
        said = f"{FIXTURE}: citations must be a list of objects with id, ref and section"
        for spec in ("ATX", atx(SCHEMA), [atx(SCHEMA), "ATX"], [[atx(SCHEMA)]], None, 7):
            with self.subTest(spec=spec):
                tree = self.tree()
                tree.write(FIXTURE, {"spec": spec})
                self.assertEqual(self.one(tree), said)

    def test_a_vector_whose_spec_is_a_list_is_named(self):
        # A vector carries one citation object, not a list of them.
        tree = self.tree()
        tree.write(VECTOR, {"spec": [atx(JCS_FORM)]})
        self.assertEqual(self.one(tree),
                         f"{VECTOR}: citations must be a list of objects with id, ref and section")

    def test_a_list_with_no_atx_citation_is_named(self):
        for citations in ([], [{"id": "AIP", "ref": "https://example.invalid/aip.md",
                                "section": "anything"}]):
            with self.subTest(citations=citations):
                tree = self.tree()
                tree.cite(*citations)
                self.assertEqual(self.one(tree), f"{FIXTURE}: carries no ATX citation")

    def test_an_id_that_is_atx_but_for_case_or_blanks_fails_rather_than_being_skipped(self):
        for cid in ("atx", " ATX", "ATX\t", "Atx "):
            with self.subTest(id=cid):
                tree = self.tree()
                tree.cite(atx(SCHEMA), {**atx(ABSENT), "id": cid})
                self.assertEqual(
                    self.one(tree),
                    f"{FIXTURE}: citation id {cid!r} is not \"ATX\", so it would not be "
                    f"checked. Write the id exactly; fix the generator and regenerate.")

    def test_an_id_that_is_not_a_string_is_named(self):
        for cid, shown in ((7, "7"), (None, "None"), (["ATX"], "['ATX']"), (True, "True")):
            with self.subTest(id=cid):
                tree = self.tree()
                tree.cite(atx(SCHEMA), {**atx(ABSENT), "id": cid})
                self.assertEqual(self.one(tree),
                                 f"{FIXTURE}: citation id {shown} is not a string")

    def test_a_citation_with_no_id_is_named_and_leaves_the_list_with_no_atx_citation(self):
        tree = self.tree()
        tree.cite({"ref": CORE_REF, "section": SCHEMA})
        self.assertEqual(self.failures(tree),
                         [f"{FIXTURE}: citation id None is not a string",
                          f"{FIXTURE}: carries no ATX citation"])

    def test_a_ref_that_is_not_core_md_at_the_pinned_commit_is_named(self):
        other = "https://example.invalid/other.md"
        for ref, shown in ((STALE, repr(STALE)), (other, repr(other)),
                           (CORE_REF + "#1-1-atx-schema", repr(CORE_REF + "#1-1-atx-schema")),
                           (None, "None"), (["core.md"], "['core.md']")):
            with self.subTest(ref=ref):
                tree = self.tree()
                tree.cite(atx(SCHEMA, ref=ref))
                self.assertEqual(self.one(tree), points_elsewhere(FIXTURE, shown))

    def test_a_citation_with_no_ref_is_named_as_pointing_at_none(self):
        tree = self.tree()
        tree.cite({"id": "ATX", "section": SCHEMA})
        self.assertEqual(self.one(tree), points_elsewhere(FIXTURE, "None"))

    def test_a_ref_elsewhere_is_the_one_failure_of_a_citation_whose_section_is_absent_too(self):
        tree = self.tree()
        tree.cite(atx(ABSENT, ref=STALE))
        self.assertEqual(self.one(tree), points_elsewhere(FIXTURE, repr(STALE)))

    def test_a_section_that_is_not_a_string_is_named(self):
        for section, shown in (([SCHEMA], repr([SCHEMA])), (None, "None"), (1.1, "1.1"),
                               ({"number": "1.1"}, "{'number': '1.1'}")):
            with self.subTest(section=section):
                tree = self.tree()
                tree.cite(atx(section))
                self.assertEqual(self.one(tree), not_a_heading(FIXTURE, shown))

    def test_a_citation_with_no_section_is_named_as_citing_none(self):
        tree = self.tree()
        tree.cite({"id": "ATX", "ref": CORE_REF})
        self.assertEqual(self.one(tree), not_a_heading(FIXTURE, "None"))

    def test_a_file_that_is_not_json_is_named(self):
        for rel in (FIXTURE, VECTOR, "conformance.json"):
            with self.subTest(file=rel):
                tree = self.tree()
                tree.write(rel, '{"spec": [')
                self.assertTrue(self.one(tree).startswith(f"{rel}: is not JSON ("))

    def test_a_file_with_no_spec_member_is_named(self):
        for rel in (FIXTURE, VECTOR):
            for doc in ({"name": "x"}, [atx(SCHEMA)]):
                with self.subTest(file=rel, doc=doc):
                    tree = self.tree()
                    tree.write(rel, doc)
                    self.assertEqual(self.one(tree), f"{rel}: has no 'spec' member")

    def test_a_conformance_json_with_no_requirements_list_is_named(self):
        for profile, said in (({}, "conformance.json: has no 'requirements' member"),
                              ({"requirements": {"specRefs": [atx(SCHEMA)]}},
                               "conformance.json: 'requirements' is not a list"),
                              ({"requirements": [{"specRefs": [atx(SCHEMA)]}, {"name": "x"}]},
                               "conformance.json requirements[1]: has no 'specRefs' member"),
                              ({"requirements": ["x"]},
                               "conformance.json requirements[0]: has no 'specRefs' member"),
                              ({"requirements": [{"specRefs": []}]},
                               "conformance.json requirements[0]: carries no ATX citation")):
            with self.subTest(profile=profile):
                tree = self.tree()
                tree.write("conformance.json", profile)
                self.assertEqual(self.one(tree), said)

    def test_a_link_to_core_md_at_another_commit_is_named_with_its_line(self):
        tree = self.tree()
        tree.write("README.md", f"first line\nSee [core]({STALE}#6-transparency-log).\n")
        self.assertEqual(
            self.one(tree),
            f"README.md:2: links {STALE}#6-transparency-log, not {CORE_REF}. "
            f"Link core.md at the pinned commit.")


class MissingInputs(Case):
    def test_a_tree_with_no_core_md_has_that_one_failure_whatever_it_cites(self):
        tree = self.tree()
        tree.cite(atx(ABSENT, ref=STALE))
        (tree.root / CORE_MD).unlink()
        self.assertEqual(self.failures(tree),
                         [f"{CORE_MD} is missing; vendor core.md from the pinned atx-spec ref"])

    def test_a_directory_named_like_core_md_is_named_once_and_no_section_is_held_to_it(self):
        tree = self.tree()
        tree.cite(atx(ABSENT))
        (tree.root / CORE_MD).unlink()
        (tree.root / CORE_MD).mkdir()
        failures = self.failures(tree)
        self.assertEqual(len(failures), 1, failures)
        self.assertTrue(failures[0].startswith(f"{CORE_MD}: cannot be read ("), failures[0])

    def test_a_tree_with_no_workflow_is_told_to_restore_it(self):
        tree = self.tree()
        (tree.root / WORKFLOW).unlink()
        self.assertEqual(self.failures(tree),
                         [f"{WORKFLOW} is missing; restore it, as its atx-spec checkout pins "
                          f"the commit {CORE_MD} was vendored at"])

    def test_a_workflow_that_pins_another_commit_is_named_with_the_commit(self):
        tree = self.tree()
        text = (ROOT / WORKFLOW).read_text(encoding="utf-8")
        tree.write(WORKFLOW, text.replace(check_spec_refs.CORE_MD_SPEC_REF, "0" * 40))
        self.assertEqual(
            self.failures(tree),
            [f"{WORKFLOW} pins atx-spec at {'0' * 40}, but {CORE_MD} was vendored at "
             f"{check_spec_refs.CORE_MD_SPEC_REF}. Re-vendor core.md from the pinned commit "
             f"and update CORE_MD_SPEC_REF and CORE_MD_SHA256 in scripts/check_spec_refs.py."])

    def test_a_missing_citation_directory_is_named(self):
        for rel in ("fixtures", "jcs-vectors/vectors"):
            with self.subTest(directory=rel):
                tree = self.tree()
                shutil.rmtree(tree.root / rel)
                self.assertEqual(self.failures(tree),
                                 [f"{rel}/ is missing, so none of its citations is checked; "
                                  f"regenerate it"])

    def test_a_citation_directory_with_no_json_file_is_named(self):
        for rel in ("fixtures", "jcs-vectors/vectors"):
            with self.subTest(directory=rel):
                tree = self.tree()
                (tree.root / rel / "probe.json").rename(tree.root / rel / "probe.txt")
                self.assertEqual(self.failures(tree),
                                 [f"{rel}/ holds no *.json file, so none of its citations is "
                                  f"checked; regenerate it"])

    def test_a_directory_named_like_a_fixture_is_named(self):
        tree = self.tree()
        (tree.root / "fixtures" / "another.json").mkdir()
        failures = self.failures(tree)
        self.assertEqual(len(failures), 1, failures)
        self.assertTrue(failures[0].startswith("fixtures/another.json: cannot be read ("),
                        failures[0])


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
