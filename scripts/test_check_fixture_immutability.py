#!/usr/bin/env python3
"""check_fixture_immutability.py exits 0 on a tree whose existing fixtures keep
their atx, verifierState and expected members, 1 on one that changed any of
them, and 2 when the commit to compare with cannot be resolved.

Each case builds a git repository in a temporary directory: fixtures written
by the case under fixtures/, committed, and a copy of the script under
scripts/, so the script reads that repository as its own. The case changes the
tree the way a pull request would and runs the copy as its own process, as a
contributor or a workflow step does, then reads the exit status and what the
run wrote to standard output and standard error. No case reads fixtures/ or
MANIFEST.sha256 of this repository, and none writes outside its own
temporary directory, which it removes.

The cases' git commands, and the script's, run with the machine's and the
user's git configuration and every GIT_ variable of this process set aside
and with every transport refused, so a case run from a git hook writes to no
other repository and none reads the network.

The script's --self-test holds its comparison through check(), and the
workflow runs it as a step of its own; scripts/test_script_options.py holds
-h, --help and an unknown argument. Neither is repeated here. What these
cases add is the run a contributor sees: the exit status, the line naming the
commit compared with, each failure as its line reads, the note for a name
that is gone, and each reason the run gives for exit 2.

TheLayout reads the repository layout of CONTRIBUTING.md, as
check_readme_counts.py reads it, and holds its entry for this module to
saying what the module runs. Run from the repository root:

    python3 scripts/test_check_fixture_immutability.py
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

SCRIPT = SCRIPTS / "check_fixture_immutability.py"
CONTRIBUTING = ROOT / "CONTRIBUTING.md"
THIS = "scripts/test_check_fixture_immutability.py"

# The line a passing run ends with, and the line a failing run opens with,
# each before the commit compared with.
KEEPS = "every existing fixture keeps its atx, verifierState, expected members"
CHANGED = "existing fixtures changed in the part that defines them"
# What a failing run tells the contributor to do.
REMEDY = "ships under a new name"
# What every exit 2 opens with.
COULD_NOT_RUN = "fixture immutability check could not run: "
# What the layout's entry for this module says, read by plain().
LAYOUT_SAYS = ("check_fixture_immutability.py", "exit status",
               "git repository built in a temporary directory")


def environment():
    """This process's environment with every GIT_ variable dropped, the
    machine's and the user's git configuration set aside and every transport
    refused, for a case's git commands and for the script's own."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="protocol.allow",
               GIT_CONFIG_VALUE_0="never",
               GIT_AUTHOR_NAME="immutability test",
               GIT_AUTHOR_EMAIL="immutability-test@example.invalid",
               GIT_COMMITTER_NAME="immutability test",
               GIT_COMMITTER_EMAIL="immutability-test@example.invalid")
    return env


def git(cwd, *args):
    """What git printed, run in cwd."""
    done = subprocess.run(["git", "-c", "init.defaultBranch=main", *args], cwd=cwd,
                          env=environment(), capture_output=True, text=True, timeout=60)
    if done.returncode:
        raise AssertionError(f"git {' '.join(args)} exited {done.returncode}: {done.stderr}")
    return done.stdout.strip()


def plain(text):
    """text as one line of words in lower case, Markdown's backticks dropped."""
    return " ".join(text.replace("`", "").split()).lower()


def fixture(name="t/one"):
    """A fixture in the form the script reads: a name, the two documentation
    members and the three defining ones. name None leaves the name out."""
    doc = {
        "name": name,
        "description": "A fixture a case wrote.",
        "spec": ["core.md 1.3", "core.md 1.4"],
        "atx": {
            "capabilities": ["read:public", "db:read"],
            "revoked": False,
            "trustScore": 7,
            "signatures": [{"alg": "Ed25519", "value": "c2lnbmF0dXJl"}],
        },
        "verifierState": {"clockRfc3339": "2026-01-01T00:00:00Z"},
        "expected": {"verifyResult": "ACCEPT"},
    }
    if name is None:
        del doc["name"]
    return doc


def text(doc):
    return json.dumps(doc, indent=2) + "\n"


def changed(edit, name="t/one"):
    """fixture(name) after edit(doc), as the text of its file."""
    doc = fixture(name)
    edit(doc)
    return text(doc)


def raw(atx):
    """A fixture named t/raw whose atx member is the text given: for a
    repeated member or a number's spelling, which a dict cannot hold."""
    return f'{{"name": "t/raw", "atx": {atx}, "verifierState": {{}}, "expected": {{}}}}\n'


class Repo:
    """A git repository in a temporary directory, removed when the case ends:
    a copy of the script under scripts/ and one commit holding `base`, the
    files of fixtures/ by name."""

    def __init__(self, case, base):
        self.case = case
        self.root = pathlib.Path(tempfile.mkdtemp(prefix="test-fixture-immutability-"))
        case.addCleanup(shutil.rmtree, self.root)
        git(self.root, "init", "-q")
        (self.root / "scripts").mkdir()
        shutil.copy(SCRIPT, self.root / "scripts" / SCRIPT.name)
        self.write(base)
        self.first = self.commit("base")

    def write(self, files):
        """fixtures/ holds `files` and nothing else. A name may hold a `/`."""
        directory = self.root / "fixtures"
        if directory.exists():
            shutil.rmtree(directory)
        directory.mkdir()
        for name, body in files.items():
            path = directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")

    def commit(self, message):
        """The id of a commit of the tree as it stands."""
        git(self.root, "add", "--all")
        git(self.root, "commit", "-q", "--allow-empty", "-m", message)
        return git(self.root, "rev-parse", "HEAD")

    def upstream(self, commit):
        """origin/main is `commit` in this repository; nothing is fetched."""
        git(self.root, "update-ref", "refs/remotes/origin/main", commit)

    def run(self, *args):
        """The script's copy run as its own process with args."""
        return subprocess.run(
            [sys.executable, str(self.root / "scripts" / SCRIPT.name), *args],
            cwd=self.root, env=environment(), capture_output=True, text=True, timeout=120)

    def passes(self, *args, against=None):
        """The notes a run printed above its last line, on a run that exits
        0, writes nothing to standard error and ends naming `against`."""
        done = self.run(*args)
        self.case.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        *notes, last = done.stdout.splitlines()
        self.case.assertEqual(last, f"{KEEPS} ({against or self.first[:12]})")
        return notes

    def failures(self, *args, against=None):
        """The failures a run listed, each without its `  - `, on a run that
        exits 1, opens standard error naming `against`, tells the contributor
        the remedy and writes nothing but notes to standard output."""
        done = self.run(*args)
        self.case.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.case.assertEqual([line for line in done.stdout.splitlines()
                               if not line.startswith("  note: ")], [])
        lines = done.stderr.splitlines()
        self.case.assertEqual(lines[:2], [f"{CHANGED} ({against or self.first[:12]}):", ""])
        self.case.assertIn(REMEDY, done.stderr)
        self.case.assertNotIn(KEEPS, done.stdout + done.stderr)
        return [line[4:] for line in lines if line.startswith("  - ")]

    def could_not_run(self, *args):
        """The reason a run gave, on a run that exits 2 and writes one line
        to standard error and nothing to standard output."""
        done = self.run(*args)
        self.case.assertEqual((done.returncode, done.stdout), (2, ""), done.stderr)
        self.case.assertTrue(done.stderr.startswith(COULD_NOT_RUN), done.stderr)
        self.case.assertEqual(done.stderr.count("\n"), 1, done.stderr)
        return done.stderr[len(COULD_NOT_RUN):].rstrip("\n")


class RepoCase(unittest.TestCase):
    def repo(self, base=None):
        return Repo(self, {"one.json": text(fixture())} if base is None else base)

    def one_failure(self, head, base=None):
        """The one failure of a run against the base commit, on a tree whose
        fixtures/ holds `head`."""
        repo = self.repo(base)
        repo.write(head)
        failures = repo.failures("--base", "HEAD")
        self.assertEqual(len(failures), 1, failures)
        return failures[0]


class ATreeThatKeepsItsFixtures(RepoCase):
    """Exit 0, nothing on standard error, and a last line that names the
    three members and the first twelve characters of the commit compared
    with."""

    def test_an_unchanged_tree_passes_and_names_the_members_and_the_base(self):
        repo = self.repo()
        self.assertEqual(repo.passes("--base", "HEAD"), [])

    def test_a_corrected_description_and_spec_pass(self):
        def correct(doc):
            doc["description"] += " Corrected."
            doc["spec"] = doc["spec"][:1]
        repo = self.repo()
        repo.write({"one.json": changed(correct)})
        self.assertEqual(repo.passes("--base", "HEAD"), [])

    def test_a_changed_credential_under_a_new_name_beside_the_old_passes(self):
        def recut(doc):
            doc["atx"]["capabilities"][0] = "write:public"
        repo = self.repo()
        repo.write({"one.json": text(fixture()),
                    "one-recut.json": changed(recut, name="t/one-recut")})
        self.assertEqual(repo.passes("--base", "HEAD"), [])

    def test_an_unchanged_fixture_at_another_path_passes(self):
        repo = self.repo()
        repo.write({"moved.json": text(fixture())})
        self.assertEqual(repo.passes("--base", "HEAD"), [])

    def test_members_in_another_order_pass(self):
        repo = self.repo({"raw.json": raw('{"a": 1, "b": [true, null]}')})
        repo.write({"raw.json": raw('{"b": [true, null], "a": 1}')})
        self.assertEqual(repo.passes("--base", "HEAD"), [])

    def test_a_name_that_is_gone_is_a_note_and_the_run_passes(self):
        repo = self.repo({"one.json": text(fixture()), "two.json": text(fixture("t/two"))})
        repo.write({"one.json": text(fixture())})
        self.assertEqual(repo.passes("--base", "HEAD"),
                         ["  note: 't/two' (fixtures/two.json) is no longer in fixtures/"])

    def test_a_file_in_a_directory_under_fixtures_is_not_compared(self):
        # The script reads fixtures/*.json, the files directly in fixtures/.
        def resign(doc):
            doc["atx"]["signatures"][0]["value"] = "b3RoZXI="
        base = {"one.json": text(fixture()), "load-errors/deep.json": text(fixture("t/deep"))}
        repo = self.repo(base)
        repo.write({**base, "load-errors/deep.json": changed(resign, name="t/deep"),
                    "notes.txt": "not a fixture\n"})
        self.assertEqual(repo.passes("--base", "HEAD"), [])


class AChangedDefiningMember(RepoCase):
    """Exit 1 and one line for each member that changed: the fixture's name,
    its path, the member and where in it the change is."""

    def test_a_changed_atx_fails_by_name_path_and_member_path(self):
        def edit(doc):
            doc["atx"]["capabilities"][0] = "write:public"
        self.assertEqual(self.one_failure({"one.json": changed(edit)}),
                         "'t/one' (fixtures/one.json): `atx` changed at atx.capabilities[0]")

    def test_a_changed_signature_fails(self):
        def edit(doc):
            doc["atx"]["signatures"][0]["value"] = "b3RoZXI="
        self.assertEqual(self.one_failure({"one.json": changed(edit)}),
                         "'t/one' (fixtures/one.json): `atx` changed at atx.signatures[0].value")

    def test_a_changed_verifier_state_fails(self):
        def edit(doc):
            doc["verifierState"]["clockRfc3339"] = "2000-01-01T00:00:00Z"
        self.assertEqual(self.one_failure({"one.json": changed(edit)}),
                         "'t/one' (fixtures/one.json): `verifierState` changed at "
                         "verifierState.clockRfc3339")

    def test_a_changed_expected_outcome_fails(self):
        def edit(doc):
            doc["expected"]["verifyResult"] = "REJECT"
        self.assertEqual(self.one_failure({"one.json": changed(edit)}),
                         "'t/one' (fixtures/one.json): `expected` changed at "
                         "expected.verifyResult")

    def test_each_changed_member_has_its_own_line_beside_an_unchanged_fixture(self):
        def edit(doc):
            doc["atx"]["revoked"] = True
            doc["verifierState"]["clockRfc3339"] = "2000-01-01T00:00:00Z"
            doc["expected"]["verifyResult"] = "REJECT"
        base = {"one.json": text(fixture()), "two.json": text(fixture("t/two"))}
        repo = self.repo(base)
        repo.write({**base, "two.json": changed(edit, name="t/two")})
        self.assertEqual(repo.failures("--base", "HEAD"), [
            "'t/two' (fixtures/two.json): `atx` changed at atx.revoked",
            "'t/two' (fixtures/two.json): `verifierState` changed at verifierState.clockRfc3339",
            "'t/two' (fixtures/two.json): `expected` changed at expected.verifyResult",
        ])

    def test_a_changed_fixture_at_another_path_fails_and_names_both_paths(self):
        def edit(doc):
            doc["atx"]["capabilities"][1] = "db:write"
        self.assertEqual(self.one_failure({"moved.json": changed(edit)}),
                         "'t/one' (fixtures/one.json -> fixtures/moved.json): "
                         "`atx` changed at atx.capabilities[1]")

    def test_a_fixture_with_no_name_is_matched_by_its_path(self):
        def edit(doc):
            doc["atx"]["revoked"] = True
        self.assertEqual(
            self.one_failure({"one.json": changed(edit, name=None)},
                             base={"one.json": text(fixture(None))}),
            "'fixtures/one.json' (fixtures/one.json): `atx` changed at atx.revoked")

    def test_a_member_added_and_a_member_removed_are_named_as_such(self):
        def edit(doc):
            del doc["atx"]["revoked"]
            doc["atx"]["issuer"] = "did:example:issuer"
        self.assertEqual(self.one_failure({"one.json": changed(edit)}),
                         "'t/one' (fixtures/one.json): `atx` changed at "
                         "atx.revoked (removed), atx.issuer (added)")

    def test_a_defining_member_that_is_gone_fails(self):
        def edit(doc):
            del doc["expected"]
        self.assertEqual(self.one_failure({"one.json": changed(edit)}),
                         "'t/one' (fixtures/one.json): `expected` changed at "
                         "expected (present 1 -> 0 times)")

    def test_an_array_of_another_length_fails_at_the_array(self):
        def edit(doc):
            doc["atx"]["capabilities"].append("db:write")
        self.assertEqual(self.one_failure({"one.json": changed(edit)}),
                         "'t/one' (fixtures/one.json): `atx` changed at atx.capabilities")

    def test_a_number_spelled_another_way_fails(self):
        self.assertEqual(self.one_failure({"raw.json": raw('{"n": 7.0}')},
                                          base={"raw.json": raw('{"n": 7}')}),
                         "'t/raw' (fixtures/raw.json): `atx` changed at atx.n")

    def test_a_boolean_replaced_by_a_number_fails(self):
        self.assertEqual(self.one_failure({"raw.json": raw('{"revoked": 0}')},
                                          base={"raw.json": raw('{"revoked": false}')}),
                         "'t/raw' (fixtures/raw.json): `atx` changed at atx.revoked")

    def test_a_change_to_the_first_of_two_repeated_members_fails(self):
        self.assertEqual(self.one_failure({"raw.json": raw('{"a": 3, "a": 2}')},
                                          base={"raw.json": raw('{"a": 1, "a": 2}')}),
                         "'t/raw' (fixtures/raw.json): `atx` changed at atx.a (repeated member)")

    def test_five_paths_are_listed_and_the_rest_counted(self):
        def members(value):
            return json.dumps({f"m{n}": value for n in range(1, 8)})
        self.assertEqual(self.one_failure({"raw.json": raw(members("new"))},
                                          base={"raw.json": raw(members("old"))}),
                         "'t/raw' (fixtures/raw.json): `atx` changed at "
                         "atx.m1, atx.m2, atx.m3, atx.m4, atx.m5, and 2 more")


class NothingIsPassedOver(RepoCase):
    """What the script cannot compare fails the run; it is not skipped."""

    def test_a_fixture_that_is_not_json_fails(self):
        failure = self.one_failure({"one.json": "{not json\n"})
        self.assertTrue(failure.startswith("fixtures/one.json (head): not valid JSON ("), failure)
        self.assertTrue(failure.endswith("); its defining members cannot be compared"), failure)

    def test_two_fixtures_with_one_name_fail(self):
        self.assertEqual(
            self.one_failure({"one.json": text(fixture()), "two.json": text(fixture())}),
            "fixtures/two.json (head): name 't/one' is also used by fixtures/one.json; "
            "a name must identify one fixture")

    def test_a_base_commit_with_no_fixture_fails(self):
        self.assertEqual(self.one_failure({"one.json": text(fixture())}, base={}),
                         "no fixtures/*.json at the base commit; refusing to pass on nothing")

    def test_a_tree_with_no_fixture_fails_and_notes_the_name_that_is_gone(self):
        repo = self.repo()
        repo.write({})
        done = repo.run("--base", "HEAD")
        self.assertEqual(done.stdout,
                         "  note: 't/one' (fixtures/one.json) is no longer in fixtures/\n")
        self.assertEqual(repo.failures("--base", "HEAD"),
                         ["no fixtures/*.json in the tree under test; refusing to pass on nothing"])


class TheCommitComparedWith(RepoCase):
    """With no --base the tree is compared with the merge base of HEAD and
    origin/main, or with HEAD's parent when HEAD is that merge base. A commit
    that cannot be resolved is exit 2 and one line saying why, never a pass."""

    @staticmethod
    def edit(doc):
        doc["atx"]["capabilities"][0] = "write:public"

    FAILURE = "'t/one' (fixtures/one.json): `atx` changed at atx.capabilities[0]"

    def test_on_a_branch_the_tree_is_compared_with_the_merge_base(self):
        def correct(doc):
            doc["description"] += " Corrected."
        repo = self.repo()
        repo.upstream(repo.first)
        repo.write({"one.json": changed(correct)})
        repo.commit("a correction on the branch")
        self.assertEqual(repo.passes(), [])
        repo.write({"one.json": changed(self.edit)})
        self.assertEqual(repo.failures(), [self.FAILURE])
        # Committed on the branch, the change still fails against the merge base.
        repo.commit("branch work")
        self.assertEqual(repo.failures(), [self.FAILURE])

    def test_on_origin_main_itself_the_tree_is_compared_with_the_parent_of_head(self):
        repo = self.repo()
        repo.write({"one.json": changed(self.edit)})
        repo.upstream(repo.commit("landed on main"))
        self.assertEqual(repo.failures(), [self.FAILURE])

    def test_base_names_the_commit_and_the_run_names_its_first_twelve_characters(self):
        repo = self.repo()
        git(repo.root, "tag", "published")
        repo.write({"one.json": changed(self.edit)})
        second = repo.commit("changed")
        self.assertEqual(repo.failures("--base", "published"), [self.FAILURE])
        self.assertEqual(repo.passes("--base", "HEAD", against=second[:12]), [])

    def test_head_names_a_commit_to_compare_in_place_of_the_tree(self):
        repo = self.repo()
        repo.write({"one.json": changed(self.edit)})
        second = repo.commit("changed")
        # The tree is put back as it was: the commit named is what fails.
        repo.write({"one.json": text(fixture())})
        self.assertEqual(repo.passes("--base", repo.first), [])
        self.assertEqual(
            repo.failures("--base", repo.first, "--head", second,
                          against=f"{repo.first[:12]} -> {second}"),
            [self.FAILURE])
        # And a changed tree does not fail a commit that kept the fixture.
        repo.write({"one.json": changed(self.edit)})
        self.assertEqual(repo.passes("--base", repo.first, "--head", repo.first,
                                     against=f"{repo.first[:12]} -> {repo.first}"), [])

    def test_a_base_that_is_no_commit_is_exit_2(self):
        repo = self.repo()
        self.assertEqual(repo.could_not_run("--base", "no-such-ref"),
                         "--base no-such-ref is not a commit in this clone")

    def test_a_head_that_is_no_commit_is_exit_2(self):
        repo = self.repo()
        self.assertEqual(repo.could_not_run("--base", "HEAD", "--head", "no-such-ref"),
                         "--head no-such-ref is not a commit in this clone")

    def test_a_clone_without_origin_main_is_exit_2_and_says_how_to_get_it(self):
        repo = self.repo()
        self.assertEqual(repo.could_not_run(),
                         "origin/main is not in this clone; fetch it (`git fetch origin main`, "
                         "or a full-history checkout in CI) or pass --base")

    def test_no_merge_base_with_origin_main_is_exit_2(self):
        repo = self.repo()
        # A commit of the same tree with no parent: no history is shared.
        repo.upstream(git(repo.root, "commit-tree", "HEAD^{tree}", "-m", "unrelated"))
        self.assertEqual(repo.could_not_run(),
                         "HEAD and origin/main have no merge base in this clone; "
                         "a shallow clone needs more history, or pass --base")

    def test_head_as_the_merge_base_with_no_parent_is_exit_2(self):
        repo = self.repo()
        repo.upstream(repo.first)
        git(repo.root, "checkout", "-q", "--detach", repo.first)
        # HEAD is origin/main and the first commit: there is no parent to compare with.
        self.assertEqual(repo.could_not_run(),
                         "HEAD is the merge base and its parent is not in this clone; "
                         "fetch more history or pass --base")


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
