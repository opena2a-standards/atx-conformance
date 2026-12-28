#!/usr/bin/env python3
"""schema_validation.py exits 0 on the repository as it is and nonzero on a
tree where a fixture, conformance.json, a format schema or a credential is
outside its schema, and each failure is a line a contributor can read.

The script reads the tree its own file sits in, so each case but the first
two builds that tree in a temporary directory: a copy of the script under
scripts/, and copies of schemas/, fixtures/ and conformance.json. The case
alters the copies the way a pull request would and runs the copied script as
its own process, as a contributor or a workflow step does, then reads the
exit status and what the run wrote to standard output and standard error. No
case writes to this repository: the module reads the script, the schemas,
the fixtures and the profile before its first case and after its last, and
fails if a byte or a name differs. None reads the network.

The script's own self-test holds format_errors() and schema_problem() to
altered copies it builds in memory, and scripts/test_script_options.py holds
-h, --help and an unknown argument. Neither is repeated here. What these
cases add is the run: the exit status, the line naming each document that
failed, the counts of both summaries, the self-test turning red on a tracked
document it cannot alter, each schema file that cannot be used, and each
branch of the credential pass that holds a fixture to the schema errors it
is pinned to.

A file the script cannot read (a fixture that is not JSON, a tracked document
or the vendored schema that is missing) ends the run in an exception the
script does not catch. The cases hold what that leaves a caller: a nonzero
exit status, and no summary of the pass that could not finish.

One case is an expected failure. A fixture pinned to one additionalProperties
error still passes when a second member the schema does not define sits
beside the member the fixture is named for: jsonschema reports every such
member of one object in one error, and the script looks for the pinned name
in that error's message. The case says what the script should do, and stays
marked until the script does it.

Two branches no run reaches, and no case holds: `error: no fixtures found`,
since the self-test reads fixtures/revoked.json before the credential pass
looks, and `is already defined by another file`, since two files cannot both
carry the `$id` that is one file's address.

TheLayout reads the repository layout of CONTRIBUTING.md, as
check_readme_counts.py reads it, and holds its entry for this module to
saying what the module runs. Needs jsonschema, which the script imports
first. Run from the repository root:

    python3 scripts/test_schema_validation.py
"""

import functools
import hashlib
import json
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

SCRIPT = SCRIPTS / "schema_validation.py"
CONTRIBUTING = ROOT / "CONTRIBUTING.md"
THIS = "scripts/test_schema_validation.py"
# What the script reads, as paths under the repository root.
READS = ("scripts/schema_validation.py", "schemas", "fixtures", "conformance.json")
VENDORED = "schemas/vendor/atx-spec/atx-credential-v1.1.schema.json"
FIXTURE_FORMAT = "schemas/fixture-v1.schema.json"
# The two fixtures and the profile the self-test alters. A case that is not
# about the self-test alters another document, so the self-test stays green.
SELF_TEST_READS = ("revoked.json", "baseline-valid.json")
# A fixture whose credential validates cleanly, under no pin.
CLEAN = "baseline-valid-hybrid.json"
# Fixtures under no pin that the self-test does not read, for a case to alter.
PLAIN = ("expired.json", "wrong-issuer.json")
# What the layout's entry for this module says, read by plain().
LAYOUT_SAYS = ("schema_validation.py", "exit status", "copy in a temporary directory")

# One fixture of each branch of the credential pass that holds a fixture to
# the schema errors it carries by design, with what the branch prints when
# the fixture's credential validates cleanly.
PINNED_BRANCHES = {
    "malformed-schema.json": "fixture no longer exercises the version registry",
    "v1_1-declared-purpose-string-injected.json":
        "fixture no longer carries an injected non-object",
    "v1_1-case-variant-member.json": "fixture no longer carries the case-variant decoy",
    "v1_1-scan-summary-member-outside-type.json": "fixture no longer carries a string count",
    "v1_1-dotless-i-member.json": "fixture no longer carries the added member",
    "v1_1-behavioral-profile-not-object.json":
        "fixture no longer carries a malformed behavioralProfile",
    "v1_1-scan-summary-extra-member.json":
        "fixture no longer carries a scanSummary member outside its six",
    "v1_1-declared-purpose-integer-outside-range.json":
        "fixture no longer carries a declaredPurpose number",
}
# Fixtures pinned to one additionalProperties error, and the object of the
# credential that carries the member the schema does not define.
PINNED_TO_ONE_MEMBER = {
    "v1_1-case-variant-member.json": (),
    "v1_1-dotted-capital-i-member.json": (),
    "v1_1-dotless-i-member.json": (),
    "v1_1-behavioral-profile-extra-member.json": ("behavioralProfile",),
    "v1_1-scan-summary-extra-member.json": ("scanSummary",),
}


def digest() -> dict[str, str]:
    """The SHA-256 of each file the script reads in this repository, by path."""
    found = {}
    for rel in READS:
        top = ROOT / rel
        for path in [top] if top.is_file() else sorted(top.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                found[path.relative_to(ROOT).as_posix()] = hashlib.sha256(
                    path.read_bytes()).hexdigest()
    return found


def setUpModule():
    global BEFORE
    BEFORE = digest()


def tearDownModule():
    if digest() != BEFORE:
        raise AssertionError("a case changed a file of this repository that the script reads")


def run(root: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    """The script under `root`, run as its own process from `root`."""
    return subprocess.run([sys.executable, str(root / "scripts" / "schema_validation.py"), *args],
                          capture_output=True, text=True, cwd=root, timeout=120)


@functools.cache
def as_it_is() -> subprocess.CompletedProcess[str]:
    """The script's run on this repository."""
    return run(ROOT)


def lines(done: subprocess.CompletedProcess[str]) -> list[str]:
    return done.stdout.splitlines()


def under(done: subprocess.CompletedProcess[str], head: str) -> list[str]:
    """The indented lines that follow the line `head` of standard output,
    each without its indent; None when no line is `head`."""
    out = lines(done)
    if head not in out:
        return None
    found = []
    for line in out[out.index(head) + 1:]:
        if not line.startswith("      "):
            break
        found.append(line.strip())
    return found


def summary(done: subprocess.CompletedProcess[str], opens: str) -> str:
    """The one line of standard output that opens with `opens`; empty when
    there is none."""
    found = [line for line in lines(done) if line.startswith(opens)]
    return found[0] if len(found) == 1 else ""


def red(done: subprocess.CompletedProcess[str]) -> list[str]:
    """The label of each self-test case the run printed as red."""
    return [line.partition("] ")[2] for line in lines(done) if line.startswith("  [RED  ]")]


def pinned() -> list[str]:
    """Each fixture the credential pass passes as failing the schema where it
    is pinned to, on this repository."""
    return [line.split()[1].rstrip(":") for line in lines(as_it_is())
            if line.startswith("PASS  ") and line.endswith("as pinned)")]


def fixture_count() -> int:
    return len(list((ROOT / "fixtures").glob("*.json")))


class OnACopy(unittest.TestCase):
    """Cases that alter a copy of what the script reads."""

    def copy(self) -> pathlib.Path:
        """A temporary directory holding the script and what it reads, laid
        out as in this repository; removed when the case ends."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        for rel in READS:
            source, target = ROOT / rel, root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            if source.is_dir():
                shutil.copytree(source, target, ignore=shutil.ignore_patterns("__pycache__"))
            else:
                shutil.copy(source, target)
        return root

    def alter(self, path: pathlib.Path, change) -> None:
        """Apply `change` to the JSON document at `path`, in place."""
        doc = json.loads(path.read_text(encoding="utf-8"))
        change(doc)
        self.write(path, doc)

    def write(self, path: pathlib.Path, doc: object) -> None:
        path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def counts(self, done, formats: str, credentials: str) -> None:
        """Both summaries of a run, as `N pass, M fail`."""
        self.assertEqual(
            (summary(done, "format summary: ").partition(" (")[0],
             summary(done, "summary: ").partition(" (")[0]),
            (f"format summary: {formats}", f"summary: {credentials}"), done.stdout)


class TheRepositoryAsItIs(OnACopy):
    def test_the_run_exits_0_and_passes_every_document(self):
        done = as_it_is()
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        n = fixture_count()
        self.assertGreater(n, len(SELF_TEST_READS))
        self.assertRegex(done.stdout, r"\nself-test passed: \d+ cases\n")
        self.assertEqual(red(done), [])
        self.assertEqual([line for line in lines(done) if line.startswith("FAIL")], [])
        # Every fixture and conformance.json in the format pass, every fixture
        # in the credential pass.
        self.assertEqual(summary(done, "format summary: "),
                         f"format summary: {n + 1} pass, 0 fail "
                         f"({n + 1} documents, 3 format schemas)")
        self.assertEqual(summary(done, "summary: "), f"summary: {n} pass, 0 fail ({n} fixtures)")
        self.assertIn("PASS  conformance.json", lines(done))
        for name in SELF_TEST_READS + PLAIN + (CLEAN,):
            self.assertIn(f"PASS  fixtures/{name}", lines(done))
            self.assertIn(f"PASS  {name}", lines(done))

    def test_each_pinned_branch_has_its_fixture(self):
        self.assertTrue(set(PINNED_BRANCHES) | set(PINNED_TO_ONE_MEMBER) <= set(pinned()),
                        pinned())

    def test_self_test_alone_stops_before_the_two_passes(self):
        done = run(ROOT, "--self-test")
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        self.assertRegex(done.stdout, r"\nself-test passed: \d+ cases\n")
        self.assertEqual([line for line in lines(done) if "summary: " in line], [])
        # What the whole run prints opens with what the self-test prints.
        self.assertTrue(as_it_is().stdout.startswith(done.stdout))

    def test_an_unaltered_copy_prints_what_the_repository_does(self):
        done = run(self.copy())
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        self.assertEqual(done.stdout, as_it_is().stdout)


class TheFormatPass(OnACopy):
    """A fixture or a profile outside the format its `$schema` names."""

    def test_a_fixture_with_a_required_member_removed_exits_1(self):
        root = self.copy()
        self.alter(root / "fixtures" / PLAIN[0], lambda d: d.pop("requirement"))
        done = run(root)
        self.assertEqual((done.returncode, done.stderr), (1, ""), done.stdout)
        self.assertEqual(under(done, f"FAIL  fixtures/{PLAIN[0]}:"),
                         ["$: 'requirement' is a required property"])
        self.assertNotIn(f"PASS  fixtures/{PLAIN[0]}", lines(done))
        n = fixture_count()
        # The member is not part of the credential, so that pass keeps its count.
        self.counts(done, f"{n} pass, 1 fail", f"{n} pass, 0 fail")
        self.assertEqual(red(done), [])

    def test_a_fixture_member_of_the_wrong_type_exits_1(self):
        root = self.copy()
        self.alter(root / "fixtures" / PLAIN[0], lambda d: d.update(description=7))
        self.alter(root / "fixtures" / PLAIN[1],
                   lambda d: d["verifierState"].update(publicKeys="none"))
        done = run(root)
        self.assertEqual((done.returncode, done.stderr), (1, ""), done.stdout)
        self.assertEqual(under(done, f"FAIL  fixtures/{PLAIN[0]}:"),
                         ["$.description: 7 is not of type 'string'"])
        self.assertEqual(under(done, f"FAIL  fixtures/{PLAIN[1]}:"),
                         ["$.verifierState.publicKeys: 'none' is not of type 'array'"])
        n = fixture_count()
        self.counts(done, f"{n - 1} pass, 2 fail", f"{n} pass, 0 fail")

    def test_a_fixture_naming_no_tracked_format_exits_1(self):
        root = self.copy()
        elsewhere = "https://example.invalid/schemas/fixture-v1.json"
        self.alter(root / "fixtures" / PLAIN[0], lambda d: d.update({"$schema": elsewhere}))
        self.alter(root / "fixtures" / PLAIN[1], lambda d: d.pop("$schema"))
        done = run(root)
        self.assertEqual((done.returncode, done.stderr), (1, ""), done.stdout)
        tail = "is not the `$id` of any schemas/*.schema.json file"
        self.assertEqual(under(done, f"FAIL  fixtures/{PLAIN[0]}:"),
                         [f"`$schema` {elsewhere!r} {tail}"])
        self.assertEqual(under(done, f"FAIL  fixtures/{PLAIN[1]}:"), [f"`$schema` None {tail}"])

    def test_a_fixture_that_is_not_an_object_is_named_and_the_run_does_not_exit_0(self):
        root = self.copy()
        path = root / "fixtures" / PLAIN[0]
        self.write(path, [json.loads(path.read_text(encoding="utf-8"))])
        done = run(root)
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertEqual(under(done, f"FAIL  fixtures/{PLAIN[0]}:"), ["is not a JSON object"])
        n = fixture_count()
        self.assertTrue(summary(done, "format summary: ").startswith(
            f"format summary: {n} pass, 1 fail "), done.stdout)

    def test_a_profile_outside_its_format_exits_1_and_turns_the_self_test_red(self):
        root = self.copy()
        # The self-test alters the first requirement; this is the second.
        self.alter(root / "conformance.json",
                   lambda d: d["requirements"][1].update(level="OPTIONAL"))
        error = "$.requirements[1].level: 'OPTIONAL' is not one of ['MUST', 'SHOULD', 'MAY']"
        done = run(root)
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertEqual(under(done, "FAIL  conformance.json:"), [error])
        n = fixture_count()
        self.counts(done, f"{n} pass, 1 fail", f"{n} pass, 0 fail")
        # The self-test holds the tracked profile to its format as well.
        self.assertEqual(red(done), ["tracked conformance.json conforms"])
        self.assertRegex(done.stderr, r"^\nself-test FAILED: 1 of \d+ case\(s\)\n\n$")
        alone = run(root, "--self-test")
        self.assertEqual((alone.returncode, alone.stderr), (1, done.stderr), alone.stdout)
        self.assertEqual(red(alone), ["tracked conformance.json conforms"])
        self.assertEqual([line for line in lines(alone) if "summary: " in line], [])


class TheSelfTest(OnACopy):
    """A self-test that is red fails the run, whatever the two passes find."""

    def test_a_tracked_fixture_without_the_member_cases_alter_is_red_by_name(self):
        root = self.copy()
        self.alter(root / "fixtures" / "revoked.json", lambda d: d.pop("expected"))
        done = run(root)
        self.assertEqual(done.returncode, 1, done.stdout)
        labels = red(done)
        self.assertIn("tracked REJECT fixture (with a CRL) conforms", labels)
        # Each case that alters the member is red and names it; no traceback.
        for label in ("fixture with no 'expected' member", "REJECT with no rejectCategory",
                      "REJECT with no reasonContains", "rejectCategory no verifier reports"):
            self.assertIn(label, labels)
            self.assertIn("          the tracked document has no member for this case to alter "
                          "(KeyError: 'expected')", lines(done)[lines(done).index(
                              f"  [RED  ] {label}") + 1])
        self.assertNotIn("Traceback", done.stderr)
        self.assertRegex(done.stderr,
                         rf"^\nself-test FAILED: {len(labels)} of \d+ case\(s\)\n\n$")
        # The format pass still runs, and names the fixture.
        self.assertEqual(under(done, "FAIL  fixtures/revoked.json:"),
                         ["$: 'expected' is a required property"])
        n = fixture_count()
        self.counts(done, f"{n} pass, 1 fail", f"{n} pass, 0 fail")

    def test_a_red_self_test_exits_1_with_both_passes_clean(self):
        root = self.copy()
        # The path a self-test case takes for one this repository has no file at.
        unserved = FIXTURE_FORMAT.removesuffix(".schema.json") + ".json"
        (root / unserved).write_text("{}\n", encoding="utf-8")
        done = run(root)
        self.assertEqual(done.returncode, 1, done.stdout)
        label = f"{FIXTURE_FORMAT} identified by a path under the served prefix that no file has"
        self.assertEqual(red(done), [label])
        self.assertEqual(lines(done)[lines(done).index(f"  [RED  ] {label}") + 1].strip(),
                         f"{unserved} is a file this repository has")
        self.assertRegex(done.stderr, r"^\nself-test FAILED: 1 of \d+ case\(s\)\n\n$")
        n = fixture_count()
        self.counts(done, f"{n + 1} pass, 0 fail", f"{n} pass, 0 fail")
        self.assertEqual([line for line in lines(done) if line.startswith("FAIL")], [])


class TheFormatSchemas(OnACopy):
    """A schemas/*.schema.json file that cannot be used, and one that can."""

    def served(self, rel: str) -> str:
        """The `$id` this repository's schema at `rel` would carry: the fixture
        format's, with that file's path replaced by `rel`."""
        sid = json.loads((ROOT / FIXTURE_FORMAT).read_text(encoding="utf-8"))["$id"]
        self.assertTrue(sid.endswith("/" + FIXTURE_FORMAT), sid)
        return sid.removesuffix(FIXTURE_FORMAT) + rel

    def identify(self, doc: dict, sid: str) -> None:
        doc["$id"] = sid
        doc["properties"]["$schema"]["const"] = sid

    def test_an_id_that_is_not_the_address_the_file_is_served_from_exits_1(self):
        root = self.copy()
        elsewhere = "https://example.invalid/schemas/fixture-v1.json"
        self.alter(root / FIXTURE_FORMAT, lambda d: self.identify(d, elsewhere))
        done = run(root)
        self.assertEqual(done.returncode, 1, done.stdout)
        problem = (f"{FIXTURE_FORMAT}: `$id` {elsewhere!r} is not the address the file is "
                   f"served from, {self.served(FIXTURE_FORMAT)!r}")
        self.assertIn(f"FAIL  {problem}", lines(done))
        self.assertIn(f"format schema unusable: {problem}", red(done))
        # No fixture's format is defined now; the profile's still is.
        named = self.served(FIXTURE_FORMAT)
        self.assertEqual(under(done, f"FAIL  fixtures/{PLAIN[0]}:"),
                         [f"`$schema` {named!r} is not the `$id` of any schemas/*.schema.json file"])
        self.assertIn("PASS  conformance.json", lines(done))
        n = fixture_count()
        self.assertEqual(summary(done, "format summary: "),
                         f"format summary: 1 pass, {n} fail ({n + 1} documents, "
                         f"2 format schemas, 1 schema file unusable)")
        # The credential pass reads the vendored schema, not this one.
        self.assertEqual(summary(done, "summary: "), f"summary: {n} pass, 0 fail ({n} fixtures)")

    def test_a_schema_const_that_is_not_the_id_exits_1(self):
        root = self.copy()
        elsewhere = "https://example.invalid/schemas/fixture-v1.json"
        self.alter(root / FIXTURE_FORMAT,
                   lambda d: d["properties"]["$schema"].update(const=elsewhere))
        done = run(root)
        self.assertEqual(done.returncode, 1, done.stdout)
        problem = (f"{FIXTURE_FORMAT}: `$schema` const {elsewhere!r} is not its `$id` "
                   f"{self.served(FIXTURE_FORMAT)!r}")
        self.assertIn(f"FAIL  {problem}", lines(done))
        self.assertIn(f"format schema unusable: {problem}", red(done))

    def test_schema_files_that_cannot_be_used_are_counted_apart_from_the_documents(self):
        root = self.copy()
        n = fixture_count()
        for count, name, says in ((1, "one", "1 schema file unusable"),
                                  (2, "two", "2 schema files unusable")):
            with self.subTest(unusable=count):
                (root / "schemas" / f"{name}.schema.json").write_text("{}\n", encoding="utf-8")
                done = run(root)
                self.assertEqual(done.returncode, 1, done.stdout)
                self.assertIn(f"FAIL  schemas/{name}.schema.json: `$schema` const None is not "
                              f"its `$id` None", lines(done))
                # Every document still passes: the files are counted beside them.
                self.assertEqual(summary(done, "format summary: "),
                                 f"format summary: {n + 1} pass, 0 fail ({n + 1} documents, "
                                 f"3 format schemas, {says})")
                self.assertEqual(summary(done, "summary: "),
                                 f"summary: {n} pass, 0 fail ({n} fixtures)")

    def test_a_format_schema_added_at_its_served_address_is_read_and_exits_0(self):
        root = self.copy()
        rel = "schemas/added-v1.schema.json"
        shutil.copy(root / FIXTURE_FORMAT, root / rel)
        self.alter(root / rel, lambda d: self.identify(d, self.served(rel)))
        done = run(root)
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        n = fixture_count()
        self.assertEqual(summary(done, "format summary: "),
                         f"format summary: {n + 1} pass, 0 fail "
                         f"({n + 1} documents, 4 format schemas)")
        # The self-test gives the added schema its two address cases.
        self.assertIn(f"  [GREEN] tracked {rel} is identified by the address it is served from",
                      lines(done))
        self.assertIn(f"  [GREEN] {rel} identified by a path under the served prefix that no "
                      f"file has", lines(done))


class TheCredentialPass(OnACopy):
    """A fixture's `atx` member against the vendored credential schema."""

    def credential(self, name: str) -> dict:
        return json.loads((ROOT / "fixtures" / name).read_text(encoding="utf-8"))["atx"]

    def test_a_credential_with_a_required_member_removed_exits_1(self):
        root = self.copy()
        self.alter(root / "fixtures" / PLAIN[0], lambda d: d["atx"].pop("trustLevel"))
        done = run(root)
        self.assertEqual((done.returncode, done.stderr), (1, ""), done.stdout)
        self.assertEqual(under(done, f"FAIL  {PLAIN[0]}:"),
                         ["$: 'trustLevel' is a required property"])
        self.assertNotIn(f"PASS  {PLAIN[0]}", lines(done))
        n = fixture_count()
        # The fixture format does not read into `atx`, so that pass keeps its count.
        self.counts(done, f"{n + 1} pass, 0 fail", f"{n - 1} pass, 1 fail")
        self.assertEqual(red(done), [])

    def test_a_credential_member_of_the_wrong_type_or_outside_the_schema_exits_1(self):
        root = self.copy()
        self.alter(root / "fixtures" / PLAIN[0], lambda d: d["atx"].update(revoked="no"))
        self.alter(root / "fixtures" / PLAIN[1], lambda d: d["atx"].update(verdict="ACCEPT"))
        done = run(root)
        self.assertEqual((done.returncode, done.stderr), (1, ""), done.stdout)
        self.assertEqual(under(done, f"FAIL  {PLAIN[0]}:"),
                         ["$.revoked: 'no' is not of type 'boolean'"])
        self.assertEqual(under(done, f"FAIL  {PLAIN[1]}:"),
                         ["$: Additional properties are not allowed ('verdict' was unexpected)"])
        n = fixture_count()
        self.counts(done, f"{n + 1} pass, 0 fail", f"{n - 2} pass, 2 fail")

    def test_a_fixture_with_no_atx_member_fails_both_passes(self):
        root = self.copy()
        self.alter(root / "fixtures" / PLAIN[0], lambda d: d.pop("atx"))
        self.alter(root / "fixtures" / PLAIN[1], lambda d: d.update(atx=None))
        done = run(root)
        self.assertEqual((done.returncode, done.stderr), (1, ""), done.stdout)
        self.assertEqual(under(done, f"FAIL  fixtures/{PLAIN[0]}:"),
                         ["$: 'atx' is a required property"])
        self.assertEqual(under(done, f"FAIL  fixtures/{PLAIN[1]}:"),
                         ["$.atx: None is not of type 'object'"])
        for name in PLAIN:
            self.assertIn(f"FAIL  {name}: no atx member", lines(done))
        n = fixture_count()
        self.counts(done, f"{n - 1} pass, 2 fail", f"{n - 2} pass, 2 fail")

    def test_a_pinned_fixture_whose_credential_validates_cleanly_exits_1(self):
        root = self.copy()
        clean = self.credential(CLEAN)
        names = pinned()
        for name in names:
            self.alter(root / "fixtures" / name, lambda d: d.update(atx=clean))
        done = run(root)
        self.assertEqual((done.returncode, done.stderr), (1, ""), done.stdout)
        for name in names:
            with self.subTest(fixture=name):
                heads = [line for line in lines(done)
                         if line.startswith(f"FAIL  {name}: expected ") and line.endswith(", got:")]
                self.assertEqual(len(heads), 1, done.stdout)
                said = under(done, heads[0])
                self.assertEqual(len(said), 1, said)
                self.assertTrue(said[0].startswith("(validated cleanly - fixture no longer "),
                                said)
                if name in PINNED_BRANCHES:
                    self.assertEqual(said[0], f"(validated cleanly - {PINNED_BRANCHES[name]})")
        n = fixture_count()
        self.counts(done, f"{n + 1} pass, 0 fail", f"{n - len(names)} pass, {len(names)} fail")

    def test_a_pinned_fixture_with_an_error_beside_its_own_exits_1(self):
        root = self.copy()
        names = pinned()
        for name in names:
            self.alter(root / "fixtures" / name, lambda d: d["atx"].pop("createdAt"))
        done = run(root)
        self.assertEqual((done.returncode, done.stderr), (1, ""), done.stdout)
        tracked = lines(as_it_is())
        for name in names:
            with self.subTest(fixture=name):
                heads = [line for line in lines(done)
                         if line.startswith(f"FAIL  {name}: expected ") and line.endswith(", got:")]
                self.assertEqual(len(heads), 1, done.stdout)
                said = under(done, heads[0])
                # The error added, and at least the one the fixture is pinned to.
                self.assertIn("$: 'createdAt' is a required property", said)
                self.assertGreater(len(said), 1, said)
                self.assertFalse([line for line in said if line.startswith("(")], said)
                # This repository's own run passes the fixture as pinned.
                self.assertEqual(len([line for line in tracked
                                      if line.startswith(f"PASS  {name}: schema-invalid on ")]), 1)
        n = fixture_count()
        self.counts(done, f"{n + 1} pass, 0 fail", f"{n - len(names)} pass, {len(names)} fail")

    def test_a_clean_credential_expected_to_be_an_unsupported_version_exits_1(self):
        root = self.copy()
        # The branch is taken on expected.rejectCategory, not on the file's name.
        self.alter(root / "fixtures" / "revoked-crl-only.json",
                   lambda d: d["expected"].update(rejectCategory="UNSUPPORTED_VERSION"))
        done = run(root)
        self.assertEqual((done.returncode, done.stderr), (1, ""), done.stdout)
        self.assertEqual(
            under(done, "FAIL  revoked-crl-only.json: expected exactly one atcVersion enum "
                        "error, got:"),
            ["(validated cleanly - fixture no longer exercises the version registry)"])

    @unittest.expectedFailure
    def test_a_second_undefined_member_beside_the_pinned_one_exits_1(self):
        # schema_validation.py passes each of these: jsonschema reports both
        # members in the one additionalProperties error, and the script looks
        # for the pinned member's name in its message. Its header says any
        # other schema error means fixture and schema have drifted apart.
        root = self.copy()

        def add(doc, where):
            holder = doc["atx"]
            for key in where:
                holder = holder[key]
            holder["stray"] = 1

        for name, where in PINNED_TO_ONE_MEMBER.items():
            self.alter(root / "fixtures" / name, lambda d, where=where: add(d, where))
        done = run(root)
        passed = [name for name in PINNED_TO_ONE_MEMBER
                  if [line for line in lines(done) if line.startswith(f"PASS  {name}: ")]]
        self.assertEqual((passed, done.returncode), ([], 1), done.stdout)


class WhatCannotBeRead(OnACopy):
    """The script catches no error of reading a file. The run ends nonzero,
    says why on standard error, and prints no summary of a pass it did not
    finish."""

    def ended(self, done, finished: tuple[str, ...] = ()) -> None:
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertTrue(done.stderr.strip())
        for opens in ("self-test passed", "format summary: ", "summary: "):
            self.assertEqual(bool(summary(done, opens)), opens in finished,
                             f"{opens!r} in:\n{done.stdout}")

    def test_a_fixture_that_is_not_json(self):
        root = self.copy()
        (root / "fixtures" / PLAIN[0]).write_text('{"name": "atx-v1/expired",\n', encoding="utf-8")
        done = run(root)
        self.ended(done)
        self.assertIn("JSONDecodeError", done.stderr)

    def test_the_fixture_the_self_test_alters_is_missing(self):
        root = self.copy()
        (root / "fixtures" / "revoked.json").unlink()
        done = run(root)
        self.ended(done)
        self.assertIn("revoked.json", done.stderr.splitlines()[-1])

    def test_no_fixture_at_all(self):
        root = self.copy()
        shutil.rmtree(root / "fixtures")
        (root / "fixtures").mkdir()
        done = run(root)
        self.ended(done)
        self.assertNotIn("PASS", done.stdout)

    def test_the_profile_is_missing(self):
        root = self.copy()
        (root / "conformance.json").unlink()
        done = run(root)
        self.ended(done)
        self.assertIn("conformance.json", done.stderr.splitlines()[-1])

    def test_the_vendored_credential_schema_is_missing(self):
        root = self.copy()
        (root / VENDORED).unlink()
        done = run(root)
        # The self-test and the format pass read only the format schemas.
        self.ended(done, finished=("self-test passed", "format summary: "))
        self.assertIn(pathlib.PurePosixPath(VENDORED).name, done.stderr.splitlines()[-1])
        n = fixture_count()
        self.assertTrue(summary(done, "format summary: ").startswith(
            f"format summary: {n + 1} pass, 0 fail "), done.stdout)

    def test_a_format_schema_that_is_not_json(self):
        root = self.copy()
        (root / FIXTURE_FORMAT).write_text("{\n", encoding="utf-8")
        done = run(root)
        self.ended(done)
        self.assertIn("JSONDecodeError", done.stderr)


def plain(text):
    """text as one line of words in lower case, Markdown's backticks dropped."""
    return " ".join(text.replace("`", "").split()).lower()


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
