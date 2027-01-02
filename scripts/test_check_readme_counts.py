#!/usr/bin/env python3
"""check_readme_counts.py exits 0 saying the counts match on a tree whose
README and the files it describes state what the tree holds, and exits 1
naming each count or claim that does not match.

The cases of Counts read none of this repository's README.md, its fixtures,
its JCS vectors or its tags. They run on a tree built in a temporary
directory: a copy of the script under scripts/, so the script reads that tree
as its own, and the files of TREE below, each a few lines: README.md and
three pages read with it, COSIGNERS.md, CHANGELOG.md, four fixtures, a JCS
vector, a key vector, a workflow, a go.mod, and the sources, descriptions and
schemas the checks read. The tree is a git repository of two commits that the
tag cases tag; the first commit holds three of the fixtures, the module's
go.mod and a go.mod under verifiers/go, and the kit, `@<commit>` and `@latest`
cases read it. git runs there with the machine's and the user's configuration
and every GIT_ variable of this process set aside. The files the cases write
and the repository git keeps are all in that directory, which the class
removes.

Each case of Counts calls the copy's main(), and one that ended without a
call fails; all but the case of a fixture that is not JSON read the exit
status and what main() printed. The cases call nothing else of the copy.
Unless it is given --self-test, main() runs each check the script lists. The
tree above passes them all; a case alters the tree, and one that expects
failures lists each the run prints, as its line reads, and no other. The
order of the failures is not held: it is the order of the script's list.

CASES names, for a check of the script, one case that lists a failure of it.
One case runs each of those with its check reporting nothing, where it must
fail. CASES is not held to the script's list: a check CASES does not name
that reports nothing on the tree, and a name the script no longer uses, fail
nothing, and another case runs the script's list reordered, with a check
renamed and one gained, to show it.

One part of main() is set aside: the self-test, which alters the sites of
this repository's published README and so needs that text, and builds git
repositories of its own in the system's temporary directory. The class
replaces it in the copy, before any case, by one that runs nothing, and no
case runs the copy as a program: a case that gives subprocess.run a program
other than git fails. Three cases hold what main() makes of a self-test that
fails, of a sentence it found, and of --self-test, under which main() returns
before it runs a check. Not held either are the lines that say a pattern of
the script no longer matches a sentence it was written for, which no README
or tree brings about.

A fixture that is not JSON ends main() on an error one of its checks does not
catch; test_a_fixture_that_is_not_json holds that main() does not say the
counts match, by that error or by a list that names the fixture.

scripts/test_script_options.py holds -h, --help and an unknown argument;
they are not repeated here.

TheLayout runs no main(). It reads the repository layout of this
repository's CONTRIBUTING.md, as check_readme_counts.py reads it, and holds
its entry for this module to saying what the module runs. Run from the
repository root:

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
# By the name of a check in the script's CHECKS, a case of Counts that lists a
# failure of that check and uses no subTest. Counts runs each with its check
# silenced. The script's list is not held to this one: a name here that the
# script does not use is passed over, and so is a check with no name here.
CASES = {
    "count": "test_an_implementations_row_that_is_not_a_full_pass",
    "threshold": "test_a_scope_row_for_a_threshold_no_fixture_declares",
    "signature coverage": "test_a_scope_row_that_says_every_fixture",
    "behavioralProfile": "test_a_readme_with_no_behavioral_profile_note",
    "CI trigger": "test_a_workflow_with_no_triggers",
    "key source": "test_a_fixture_key_no_vector_provides",
    "version label": "test_an_intro_that_leaves_out_a_version_the_fixtures_accept",
    "Go dependency": "test_a_dependency_list_with_another_version",
    "`@<commit>` first commit": "test_a_first_commit_the_history_does_not_bear_out",
    "`@latest` package path": "test_a_latest_command_under_a_directory_that_held_a_go_mod",
    "CHANGELOG.md first command": "test_a_first_command_the_readme_does_not_open_with",
    "release tag": "test_latest_said_to_resolve_to_a_tag_while_there_is_none",
    "source comment on the version `go run` resolves": "test_a_missing_source_file",
    "Go release difference": "test_a_missing_verify_go_test",
    "CHANGELOG.md running total": "test_a_running_total_in_the_top_section",
    "Python dependency": "test_a_missing_requirements_file",
    "RFC 8785 library": "test_a_file_that_does_not_cite_appendix_g",
    "TBS number": "test_a_tbs_number_that_is_not_an_integer",
    "signing scope": "test_every_future_field_said_to_be_signed",
    "outside code": "test_the_gate_said_to_run_no_code_from_another_repository",
    "gate leg": "test_a_missing_profile",
    "Ed25519-only count": "test_a_second_suite_on_an_accept_fixture_changes_the_count",
    "CI gate label": "test_a_script_the_workflow_does_not_run",
    "repository layout": "test_a_format_the_layout_does_not_name",
    "README.md toolchain minimum":
        "test_a_minimum_the_readme_does_not_state_above_its_first_command",
    "pip version check": "test_a_readme_with_no_pip_install_line",
    "specification name": "test_a_name_the_specification_does_not_use",
    "kit fixture count": "test_a_readme_with_no_kit_section",
    "kit install-line fixture counts": "test_a_count_for_main_the_fixtures_do_not_hold",
    "README.md version or date": "test_a_version_or_a_date_in_readme_md",
    "README.md paragraph length": "test_two_paragraphs_over_sixty_words",
    "README.md closed bounty": "test_a_readme_that_offers_the_bounty",
}

HEADER = "Counts and claims stated in the README and the files it describes do not match the tree:"
MATCH = ("README and COSIGNERS counts match the tree: 4 fixtures (each with one "
         "fixture-table row), 1 JCS vectors, all stated as passing;")
SITE = "README or CHANGELOG.md opening-paragraph sentence on this repository's tags"
ROW = "README sibling-repositories row for this repo"
KIT = "## Try your verifier in two minutes"
KIT_SITE = f"README `{KIT}` sentence"
SIGNATURE = "README Scope table states 'Signature verification' is covered by"
GENERATOR_NAME = "scripts/generate-fixtures/main.go"
REPRODUCING = "README `## Reproducing the fixtures`"
IMPLEMENTATIONS = "## Implementations that validate against this suite"
WORKFLOW_NAME = ".github/workflows/conformance.yml"
CONTINUOUS = "README `## Continuous verification`"
GO_LIST = "README Go verifier dependency list"
GO_PINS = "README `## Version pinning` table"
GO_HEADER = "verifiers/go/verifier/verify.go header comment"
TOP_SENTENCE = "CHANGELOG.md top-section sentence"
ABOVE = "README.md text above its first command"
PIP_SITE = "fenced `pip install` command"
PIP_NOTICE = ("does not pass --disable-pip-version-check; in a new virtual environment "
              "whose pip is older than the newest release, pip writes a notice to "
              "standard error suggesting an upgrade of pip")
INTEGERS = "every JSON number left in the TBS is an integer"
# What each count of the Scope section says of a fixture it cannot place.
UNPLACED = ("fixtures/beta.json: expected outcome is neither ACCEPT nor a reject "
            "category placed before or at step 5, so the fixtures that reach "
            "signature verification cannot be counted")
NO_V1_0 = ("names v1.0, which no fixture expects to ACCEPT; the fixtures accept "
           "ATX v1.1")
UNREAD = ("fixtures/beta.json: no expected object or atx.signatures list, so the "
          "ACCEPT fixtures that carry Ed25519 signatures only cannot be counted")
# The three sentences of the kit section, as a failure quotes them.
CARRIES = "This commit carries 3 of the 4 fixtures on main."
SENDS = "The kit sends each of the 4 fixtures to your verifier."
EXITS = "It exits 0 only when all 4 agree."

# The tree: two v1.0 fixtures and two v1.1, one of those with a
# declaredPurpose, and one JCS vector whose bytes the generator cross-checks.
# Two fixtures are expected to ACCEPT, one of each version and one of them
# with Ed25519 signatures only; beta.json rejects before signature
# verification, so three reach it. alpha.json names the one key vectors/ holds.
KEY_ID = "did:opena2a:authority:issuer.example#key-1"
ED25519 = {"algorithm": "Ed25519"}
FIXTURES = {
    "alpha.json": {"atx": {"agentId": "a", "atcVersion": "1.0", "issuerKey": KEY_ID,
                           "signatures": [ED25519]},
                   "expected": {"verifyResult": "ACCEPT"}},
    "beta.json": {"atx": {"agentId": "b", "atcVersion": "1.0", "signatures": [ED25519]},
                  "expected": {"verifyResult": "REJECT", "rejectCategory": "EXPIRED"}},
    "v1_1-gamma.json": {"atx": {"agentId": "c", "atcVersion": "1.1",
                                "declaredPurpose": "billing",
                                "signatures": [ED25519, {"algorithm": "ML-DSA-65"}]},
                        "expected": {"verifyResult": "ACCEPT"}},
    "v1_1-delta.json": {"atx": {"agentId": "d", "atcVersion": "1.1",
                                "signatures": [ED25519]},
                        "expected": {"verifyResult": "REJECT",
                                     "rejectCategory": "SIGNATURE_INVALID"}},
}
# The fixtures of the repository's first commit, which the kit cases pin.
PINNED_FIXTURES = ("alpha.json", "beta.json", "v1_1-gamma.json")
# A commit id no repository built here holds: the kit section's install line
# names it until a case names the first commit, so the count stated for it is
# held to no tree.
ABSENT = "f" * 40
INSTALL = "go install example.invalid/kit/cmd/atx-kit@"
MODULE = "example.invalid/suite"
LIBRARY = "example.invalid/sigs"
FIRST_COMMAND = f"go run {MODULE}/cmd/atx-verify@latest fixtures/"
# A directory that held a go.mod of its own in the first commit only.
NESTED = "verifiers/go"
VECTOR = "jcs-vectors/vectors/one.json"
CANONICAL = '{"trustLevel":3}'
CANONICAL_HEX = CANONICAL.encode("ascii").hex()
VECTOR_TEXT = json.dumps({"expected": {"canonicalHex": CANONICAL_HEX,
                                       "canonicalString": CANONICAL}}) + "\n"
GENERATOR = f"""package main

const jcsOneCanonicalHex = "{CANONICAL_HEX}"

func canonicalPayloadV10() string {{ return "" }}
"""
PINNED = "https://github.com/opena2a-standards/atx-spec/blob/" + "0123456789abcdef" * 2 + "01234567"
TRACKER = "https://github.com/opena2a-standards/atx-conformance/issues"
TIMESTAMP = "2099-12-31T23:59:59+25:00x"
KEY_SOURCE = "RFC 8032 §7.1 Test 1"
TRIGGERS = "on every pull request and every push to `main`"
GATE_SENTENCE = ("The gate in jcs-vectors/ holds the Go and Python canonicalizers, "
                 "verifiers/go and verifiers/python to the same bytes.")

BOUNTY = "## Bounty\n\nThe bounty ran in November and is closed."

README = f"""# A small suite

Fixtures for the Agent Trust Exchange credential, ATX v1.0 and v1.1.

It needs Go 1.22 or later and Python 3.9 or later.

```
{FIRST_COMMAND}
```

{BOUNTY}

## Continuous verification

The gates run {TRIGGERS}.
Each run of the verifiers must report `4 pass, 0 fail`.

{GATE_SENTENCE}

### Expected output

Both verifiers report `summary: 4 pass, 0 fail (4 fixtures)`. They check
verdicts; `shasum -a 256 -c MANIFEST.sha256` checks the bytes.

### Trust scoring: 9-factor reference

Each trustScore is an illustrative value.

{KIT}

```
{INSTALL}{ABSENT}
```

{CARRIES}
{SENDS}
{EXITS}

## Scope

| Item | Covered by |
|---|---|
| Signature verification | 3 of 4 fixtures |

The suite is small: 1 of its 2 ACCEPT fixtures carry Ed25519 signatures only.

- Behavioral profile validation. It is omitted from the fixtures.

## Fixtures

- Ed25519 keypair sources: {KEY_SOURCE}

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
schemas/*.schema.json   the fixture-v1 format
scripts/*.py   CI gates
scripts/test_small.py   the tests of the gates
```
"""

# The pages read_readme() joins to README.md. They hold what README.md, read
# alone, may not: a version of three numbers, and the lists and tables.
RUNNING = "docs/running-the-verifiers.md"
PIP_INSTALL = "python3 -m pip install --disable-pip-version-check -r requirements.txt"
RUNNING_TEXT = f"""## Running the verifiers

- Go 1.22 or later
- Python 3.9 or later

### Go

The Go verifier requires one module:

- `{LIBRARY} v1.2.3`

### Python

```
{PIP_INSTALL}
```
"""
PINNING = "docs/version-pinning.md"
PINNING_TEXT = f"""## Version pinning

| Component | Version | Source |
|---|---|---|
| ATX schema | v1.0 and v1.1 | [core.md]({PINNED}/core.md) |
| Signature library | v1.2.3 | {LIBRARY} |
| Ed25519 keypair sources | {KEY_SOURCE} | vectors/ |
"""
# The page that offers `@<commit>`; write_tree() names the first commit in it.
VERSIONING = "docs/versioning.md"
OFFERS = "The `@<commit>` form of the first command runs for `{pin}` or a later commit."
VERSIONING_TEXT = f"## Versioning\n\n{OFFERS}\n"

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

WORKFLOW = """name: conformance

on:
  push:
    branches: [main]
  pull_request:

jobs:
  gates:
    runs-on: ubuntu-latest
    steps:
      - run: python3 scripts/check_readme_counts.py
      - run: python3 -m unittest discover -s scripts -t scripts -p "test_*.py"
"""
GO_MOD = f"""module {MODULE}

go 1.22

require {LIBRARY} v1.2.3
"""
VERIFY_GO = "verifiers/go/verifier/verify.go"
VERIFY_GO_TEXT = f"""// Package verifier checks a credential. It depends on
// {LIBRARY} for its signatures.
package verifier
"""
VERIFY_GO_TEST = "verifiers/go/verifier/verify_test.go"
ASSEMBLE = "scripts/kit/assemble.sh"
REQUIREMENTS = "verifiers/python/requirements.txt"
SERIALIZER = '"""An RFC 8785 serializer. It is zero-dependency."""\n'
JCS_README = "jcs-vectors/README.md"
JCS_README_TEXT = f"""# JCS vectors

Each vector pins the bytes of one TBS. In each of them {INTEGERS}.
Any field the spec adds to the TBS projection is signed.

The TypeScript leg runs canonicalize, which RFC 8785 Appendix G lists.
"""
PACKAGE = "jcs-vectors/ts/package.json"
PACKAGE_DOC = {"name": "jcs-check",
               "description": "Checks the vectors with canonicalize, which "
                              "RFC 8785 Appendix G lists.",
               "dependencies": {"canonicalize": "2.0.0"}}
CHECK_MJS = "jcs-vectors/ts/check.mjs"
PIN_GO = "jcs-vectors/pin/main.go"
GATE = "jcs-vectors/run-agreement.sh"
GATE_TEXT = """#!/bin/sh
# Runs each leg over vectors/ and exits 0 when they agree.
echo "=== [verifier/go] verifiers/go v1.1 path ==="
echo "=== [verifier/python] verifiers/python v1.1 path ==="
"""
PROFILE = "conformance.json"
PROFILE_SAYS = ("The Go and Python canonicalizers, verifiers/go and verifiers/python "
                "must reproduce each vector's bytes.")
PROFILE_DOC = {"additionalGates": [{"path": GATE, "description": PROFILE_SAYS}]}
SPEC = "schemas/vendor/atx-spec/core.md"
KEY_VECTOR = "vectors/issuer.json"
KEY_DOC = {"algorithm": "Ed25519", "keyId": KEY_ID,
           "provenance": {"source": KEY_SOURCE,
                          "ref": "https://datatracker.ietf.org/doc/html/rfc8032#section-7.1"}}

# Every file of the tree but the copy of the script, by its path.
TREE = {
    "README.md": README,
    RUNNING: RUNNING_TEXT,
    PINNING: PINNING_TEXT,
    VERSIONING: VERSIONING_TEXT,
    "COSIGNERS.md": COSIGNERS,
    "CHANGELOG.md": CHANGELOG,
    WORKFLOW_NAME: WORKFLOW,
    "go.mod": GO_MOD,
    VERIFY_GO: VERIFY_GO_TEXT,
    VERIFY_GO_TEST: f'package verifier\n\nvar issuedAt = "{TIMESTAMP}"\n',
    "interop/suite.go": "// Package interop runs the suite on another verifier.\npackage interop\n",
    ASSEMBLE: "#!/bin/sh\n# Assembles the kit.\n",
    "docs/demo/record-atx-verify.sh": "#!/bin/sh\n# Records the demo.\n",
    REQUIREMENTS: "cryptography\n",
    "verifiers/python/rfc8785.py": SERIALIZER,
    "jcs-vectors/python/rfc8785.py": SERIALIZER,
    "verifiers/python/verify.py": f"# trustScore is a string, so {INTEGERS}.\n",
    JCS_README: JCS_README_TEXT,
    PACKAGE: json.dumps(PACKAGE_DOC) + "\n",
    CHECK_MJS: "// Runs canonicalize, which RFC 8785 Appendix G lists, on each vector.\n",
    PIN_GO: "// Command pin prints the bytes of each vector.\npackage main\n",
    GATE: GATE_TEXT,
    PROFILE: json.dumps(PROFILE_DOC) + "\n",
    SPEC: "# ATX core\n\nThe Agent Trust Exchange credential is the ATX.\n",
    "schemas/fixture-v1.schema.json": "{}\n",
    "scripts/test_small.py": "import unittest\n",
    GENERATOR_NAME: GENERATOR,
    VECTOR: VECTOR_TEXT,
    KEY_VECTOR: json.dumps(KEY_DOC) + "\n",
    **{f"fixtures/{name}": json.dumps(doc) + "\n" for name, doc in FIXTURES.items()},
}


def plain(text):
    """text as one line of words in lower case, Markdown's backticks dropped."""
    return " ".join(text.replace("`", "").split()).lower()


def words(count):
    """A paragraph of `count` words on two lines."""
    half = count // 2
    return " ".join(["word"] * half) + "\n" + " ".join(["word"] * (count - half)) + "\n"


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
    the files of TREE, which agree, from the two commits of setUpClass() and
    from a repository with no tag; it alters the tree and calls main(), and
    one that ends without a call fails. The copy's self_test() is replaced,
    for the class, by one that runs no case, and a case that gives
    subprocess.run a program other than git fails. The checks and main() are the copy's own, and
    main() is all of the copy a case calls."""

    pin = ABSENT
    # What the copy's self-test returns: none of no cases failed, and it found
    # no sentence.
    self_test = (0, 0, [])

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
        # The copy's self-test is gone before any case runs: what stands in
        # for it runs nothing and returns what run_main() was given.
        cls.script.self_test = lambda *args, **kwargs: cls.self_test
        git(cls.root, "init", "-q")
        cls.write_tree()
        # The first commit: three fixtures, the module's go.mod, and a go.mod
        # of its own under verifiers/go, which the second commit removes.
        cls.put(f"{NESTED}/go.mod", f"module {MODULE}/{NESTED}\n")
        git(cls.root, "add", "--", "README.md", "go.mod", f"{NESTED}/go.mod",
            *(f"fixtures/{name}" for name in PINNED_FIXTURES))
        git(cls.root, "commit", "-q", "-m", "suite")
        cls.pin = git(cls.root, "rev-parse", "HEAD")
        git(cls.root, "rm", "-q", "--", f"{NESTED}/go.mod")
        git(cls.root, "add", "--", "fixtures")
        git(cls.root, "commit", "-q", "-m", "a fourth fixture")

    @classmethod
    def write_tree(cls):
        """Put back every file a case may alter or add, and leave the
        repository with no tag and nothing staged."""
        for path in cls.root.iterdir():
            if path.name not in (".git", "scripts"):
                shutil.rmtree(path) if path.is_dir() else path.unlink()
        for path in (cls.root / "scripts").iterdir():
            if path.name != SCRIPT:
                shutil.rmtree(path) if path.is_dir() else path.unlink()
        for name, text in TREE.items():
            cls.put(name, text)
        cls.put(VERSIONING, VERSIONING_TEXT.format(pin=cls.pin[:7]))
        if cls.pin != ABSENT:
            git(cls.root, "reset", "-q")
        for tag in git(cls.root, "tag", "--list").split():
            git(cls.root, "tag", "-d", tag)

    @classmethod
    def put(cls, name, text):
        path = cls.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def setUp(self):
        self.write_tree()
        self.mains = 0
        self.addCleanup(self.called_main)
        only_git = mock.patch.object(subprocess, "run", self.only_git(subprocess.run))
        only_git.start()
        self.addCleanup(only_git.stop)

    def only_git(self, run):
        """subprocess.run for the length of a case: it runs git and fails the
        case on any other program, so none runs the copy as a program, where
        the copy's own self-test would run."""
        def guarded(argv, *args, **kwargs):
            if list(argv)[:1] != ["git"]:
                raise AssertionError(f"{self.id()} runs {argv!r}, which is not git")
            return run(argv, *args, **kwargs)
        return guarded

    def called_main(self):
        """Fails a case that ends without a call of main()."""
        self.assertTrue(self.mains, f"{self.id()} did not call main()")

    def readme(self, old, new, text=README):
        """Write README.md with its one `old` replaced by `new`."""
        self.assertEqual(text.count(old), 1, f"the README holds {old!r} other than once")
        self.put("README.md", text.replace(old, new))

    def cosigners(self, old, new):
        self.assertEqual(COSIGNERS.count(old), 1, f"COSIGNERS.md holds {old!r} other than once")
        self.put("COSIGNERS.md", COSIGNERS.replace(old, new))

    def edit(self, name, old, new):
        """Write the file `name` of TREE with its one `old` replaced by `new`."""
        text = (self.root / name).read_text(encoding="utf-8")
        self.assertEqual(text.count(old), 1, f"{name} holds {old!r} other than once")
        self.put(name, text.replace(old, new))

    def add(self, name, text):
        """Write the file `name` of TREE with `text` after it."""
        self.put(name, (self.root / name).read_text(encoding="utf-8") + text)

    def changelog(self, sentence):
        """Write CHANGELOG.md with `sentence` as the one item added to its
        top section, and return the item as a failure quotes it, with its
        list marker."""
        self.put("CHANGELOG.md", CHANGELOG + f"- {sentence}\n")
        return f"- {sentence}"

    def remove(self, name):
        (self.root / name).unlink()

    def run_main(self, self_test=(0, 0, []), argv=()):
        """(exit status, standard output, standard error) of the copy's
        main(), given the arguments `argv`, with `self_test` as what stands
        in for its self-test returns."""
        self.mains += 1
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(type(self), "self_test", self_test), \
                mock.patch.object(sys, "argv", [SCRIPT, *argv]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = self.script.main()
        return status, out.getvalue(), err.getvalue()

    def passes(self):
        """main() exits 0 and says the counts match; its standard output."""
        status, out, err = self.run_main()
        self.assertEqual((status, err), (0, ""), out)
        self.assertIn(MATCH, out)
        return out

    def stale(self, holds, reach, only, accept, between=()):
        """The failures of the Scope and kit sections once fixtures/ holds
        `holds` fixtures of which `reach` reach signature verification and
        `accept` are expected to ACCEPT, `only` of those with Ed25519
        signatures only, under the README above. `between` are the failures
        of other checks that the same change brings about."""
        return (
            f"{SIGNATURE} 3 of 4 fixtures, but {reach} of {holds} reach signature "
            f"verification (step 5)",
            *between,
            f"README states 1 of its 2 ACCEPT fixtures carry Ed25519 signatures only, "
            f"but {only} of the {accept} fixtures expected to ACCEPT do",
            *(f"{KIT_SITE} states 4, but fixtures/ holds {holds}; a number there reads "
              f"as the count of fixtures the kit sends, so state {holds} or no number: "
              f"{sentence!r}" for sentence in (SENDS, EXITS)),
            f"{KIT_SITE} states 4 fixtures on main, but fixtures/ holds {holds}; "
            f"state {holds}: {CARRIES!r}")

    def fails(self, *expected):
        """main() exits 1, says no count matches, and lists `expected`, each
        failure as its line reads and as many times, and no other. The order
        of the lines is that of the script's list of checks and is not held."""
        status, out, err = self.run_main()
        self.assertEqual(status, 1, out + err)
        self.assertNotIn("counts match the tree", out)
        lines = err.split("\n")
        self.assertEqual(lines[:2], [HEADER, ""])
        self.assertCountEqual([line for line in lines[2:] if line],
                              [f"  - {failure}" for failure in expected])

    # --- the tree the cases start from --------------------------------------

    def test_counts_that_agree_exit_0_and_say_so(self):
        # MATCH states the four fixtures and the one vector of TREE, which are
        # this tree's counts and not this repository's: the copy reads the
        # tree it stands in.
        out = self.passes()
        self.assertIn("sentence on this repository's tags matches its carrying no tag;", out)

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
                 json.dumps({"atx": {"declaredPurpose": "audit", "signatures": [ED25519]},
                             "expected": {"verifyResult": "ACCEPT"}}) + "\n")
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
            "README fixture table has no row for fixtures/v1_1-epsilon.json",
            *self.stale(holds=5, reach=4, only=2, accept=3))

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
            "which is not in fixtures/",
            *self.stale(holds=3, reach=2, only=0, accept=1, between=(
                # alpha.json was the one v1.0 fixture expected to ACCEPT.
                f"README intro paragraph {NO_V1_0}",
                f"README `## Version pinning` `ATX schema` row {NO_V1_0}")))

    def test_a_fixtures_folder_that_holds_none(self):
        shutil.rmtree(self.root / "fixtures")
        self.fails("no fixtures found; refusing to pass vacuously",
                   *self.stale(holds=0, reach=0, only=0, accept=0, between=(
                       "no fixture expects a credential to ACCEPT; refusing to pass "
                       "the README version labels vacuously",)))

    def test_a_fixture_that_is_not_json(self):
        # main() never says the counts match. As the script stands, the call
        # ends on the error: a check that parses each fixture again does not
        # catch it, and no failure is listed. A main() that caught it would
        # exit 1 and name the fixture in its list, as its load_fixtures()
        # words it, and the case holds that outcome too.
        self.put("fixtures/beta.json", "{not json\n")
        try:
            status, out, err = self.run_main()
        except json.JSONDecodeError:
            return
        self.assertEqual(status, 1, out + err)
        self.assertNotIn("counts match the tree", out)
        self.assertIn("  - fixtures/beta.json is not valid JSON (", err)

    def test_a_vector_added_without_the_readme(self):
        self.put("jcs-vectors/vectors/two.json",
                 json.dumps({"expected": {"canonicalHex": "5b5d",
                                          "canonicalString": "[]"}}) + "\n")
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

    # --- the kit section's fixture counts -------------------------------------

    def test_a_kit_sentence_with_another_fixture_count(self):
        for old, new, stated, sentence in (
                ("each of the 4 fixtures to", "each of the 3 fixtures to", 3,
                 "The kit sends each of the 3 fixtures to your verifier."),
                ("when all 4 agree", "when all 5 agree", 5,
                 "It exits 0 only when all 5 agree.")):
            with self.subTest(new=new):
                self.readme(old, new)
                self.fails(f"{KIT_SITE} states {stated}, but fixtures/ holds 4; "
                           f"a number there reads as the count of fixtures the kit sends, "
                           f"so state 4 or no number: {sentence!r}")

    def test_a_kit_sentence_that_states_no_count(self):
        text = README.replace("each of the 4 fixtures to", "each fixture to")
        self.readme("when all 4 agree", "when every fixture agrees", text)
        self.passes()

    def test_a_kit_section_without_one_of_its_sentences(self):
        for sentence, site in ((SENDS, "what the kit sends"), (EXITS, "when the kit exits 0")):
            with self.subTest(site=site):
                self.readme(sentence + "\n", "")
                self.fails(f"no sentence on {site} found in the README `{KIT}` section; "
                           f"the count it states cannot be held to fixtures/")

    def test_a_readme_with_no_kit_section(self):
        self.readme(KIT + "\n", "## Try it\n")
        self.fails(f"no `{KIT}` section found in the README; what it says the kit sends "
                   f"cannot be held to fixtures/",
                   f"no `{KIT}` section found in the README; the fixture counts stated "
                   f"under its install line cannot be held")

    # --- the counts under the kit section's install line ----------------------

    def test_a_count_for_main_the_fixtures_do_not_hold(self):
        self.readme("of the 4 fixtures on main", "of the 5 fixtures on main")
        self.fails(f"{KIT_SITE} states 5 fixtures on main, but fixtures/ holds 4; state 4: "
                   f"'This commit carries 3 of the 5 fixtures on main.'")

    def test_a_kit_section_with_no_count_for_main(self):
        self.readme("of the 4 fixtures on main", "of the fixtures on main")
        self.fails(f"no `N fixtures on main` count found in the README `{KIT}` section; "
                   f"the count of fixtures on main stated under its install line cannot "
                   f"be held to fixtures/")

    def test_a_kit_section_that_does_not_say_what_the_commit_carries(self):
        self.readme(CARRIES, "There are 4 fixtures on main.")
        self.fails(f"no `This commit carries N` sentence found in the README `{KIT}` "
                   f"section; the count of fixtures stated for the commit its install "
                   f"line pins cannot be held to that commit")

    def test_what_the_commit_carries_said_under_no_install_line(self):
        self.readme(f"```\n{INSTALL}{ABSENT}\n```\n\n", "")
        self.fails(f"{KIT_SITE} says what this commit carries, but no `go install "
                   f"<path>@<commit>` above it in the section names a commit: {CARRIES!r}")

    def test_a_count_the_pinned_commit_does_not_carry(self):
        # The first commit holds three of the four fixtures: the count stated
        # for it is held to its tree, and the count for main to fixtures/.
        self.readme(ABSENT, self.pin)
        out = self.passes()
        self.assertIn(f"the README kit section states 4 fixtures on main, and 3 for "
                      f"{self.pin[:7]}, the commit its install line pins, as that commit's "
                      f"tree holds", out)
        self.readme("carries 3 of", "carries 4 of", README.replace(ABSENT, self.pin))
        self.fails(f"{KIT_SITE} says {self.pin[:7]}, the commit the install line above it "
                   f"pins, carries 4 fixtures, but that commit's tree holds 3 "
                   f"fixtures/*.json; state 3: "
                   f"'This commit carries 4 of the 4 fixtures on main.'")

    def test_a_count_for_a_commit_the_repository_does_not_hold_is_not_held(self):
        self.readme("carries 3 of", "carries 2 of")
        out = self.passes()
        self.assertIn(f"the README kit section states 4 fixtures on main, and a count for "
                      f"{ABSENT[:7]}, the commit its install line pins, not held to the "
                      f"history: that commit could not be read in this checkout", out)

    # --- the Scope section: fixtures that reach signature verification --------

    def test_a_scope_row_with_another_count_of_fixtures(self):
        for new in ("4 of 4 fixtures", "3 of 5 fixtures", "2 of 4 fixtures"):
            with self.subTest(new=new):
                self.readme("3 of 4 fixtures", new)
                self.fails(f"{SIGNATURE} {new}, but 3 of 4 reach signature verification "
                           f"(step 5)")

    def test_a_scope_row_that_says_every_fixture(self):
        self.readme("3 of 4 fixtures", "every fixture")
        self.fails("README Scope table lists 'Signature verification' as covered by every "
                   "fixture, but 1 of 4 reject before signature verification (step 5): "
                   "beta.json; state the count as `3 of 4`")

    def test_a_scope_row_that_claims_no_set_of_fixtures(self):
        self.readme("3 of 4 fixtures", "the signed fixtures")
        self.passes()

    def test_a_readme_with_no_scope_section(self):
        self.readme("## Scope\n", "## What is covered\n")
        self.fails("no `## Scope` section found in README",
                   "no `## Scope` section found in README; its signature-verification row "
                   "cannot be held to the fixtures")

    def test_a_fixture_whose_expected_outcome_no_step_holds(self):
        doc = dict(FIXTURES["beta.json"],
                   expected={"verifyResult": "REJECT", "rejectCategory": "NOT_A_CATEGORY"})
        self.put("fixtures/beta.json", json.dumps(doc) + "\n")
        self.fails(UNPLACED)

    def test_the_fixture_that_rejects_early_changes_the_count(self):
        # beta.json rejecting at step 5 instead: four of four reach it.
        doc = dict(FIXTURES["beta.json"],
                   expected={"verifyResult": "REJECT", "rejectCategory": "SIGNATURE_INVALID"})
        self.put("fixtures/beta.json", json.dumps(doc) + "\n")
        self.fails(f"{SIGNATURE} 3 of 4 fixtures, but 4 of 4 reach signature verification "
                   f"(step 5)")

    # --- the Scope section: ACCEPT fixtures with Ed25519 signatures only -------

    def test_an_ed25519_only_count_the_fixtures_do_not_hold(self):
        for stated in ("2 of its 2", "1 of its 3"):
            with self.subTest(stated=stated):
                self.readme("1 of its 2 ACCEPT", f"{stated} ACCEPT")
                self.fails(f"README states {stated} ACCEPT fixtures carry Ed25519 signatures "
                           f"only, but 1 of the 2 fixtures expected to ACCEPT do")

    def test_a_second_suite_on_an_accept_fixture_changes_the_count(self):
        doc = {"atx": dict(FIXTURES["alpha.json"]["atx"],
                           signatures=[ED25519, {"algorithm": "ML-DSA-65"}]),
               "expected": {"verifyResult": "ACCEPT"}}
        self.put("fixtures/alpha.json", json.dumps(doc) + "\n")
        self.fails("README states 1 of its 2 ACCEPT fixtures carry Ed25519 signatures only, "
                   "but 0 of the 2 fixtures expected to ACCEPT do")

    def test_a_fixture_with_no_signatures_list(self):
        doc = {"atx": {"agentId": "b"}, "expected": FIXTURES["beta.json"]["expected"]}
        self.put("fixtures/beta.json", json.dumps(doc) + "\n")
        self.fails(UNREAD)

    # --- criterion (c) ---------------------------------------------------------

    def test_criterion_c_called_closed_with_no_second_party_cosignature(self):
        self.put("README.md", README + "\nThis suite closes criterion (c) of the "
                                       "maturity bar.\n")
        self.fails('README states "closes criterion (c)" but the COSIGNERS.md registry '
                   "records no second-party cosignature (self-cosignatures do not count); "
                   "state it as designed to close criterion (c) once one is recorded")
        self.put("COSIGNERS.md", COSIGNERS + "| another verifier's maintainers | recorded |\n")
        self.passes()

    def test_criterion_c_said_to_be_designed_for_states_no_claim(self):
        self.put("README.md", README + "\nThis suite is designed to close criterion (c) "
                                       "of the maturity bar.\n")
        self.passes()

    def test_a_cosigners_file_with_no_registry(self):
        self.cosigners("## Cosignature registry\n", "## Cosignatures\n")
        self.fails("COSIGNERS.md has no `## Cosignature registry` table with a Cosigner "
                   "column; the criterion (c) claim cannot be checked")

    # --- the trustScore wording -------------------------------------------------

    def test_a_trust_score_called_the_output_of_the_algorithm(self):
        self.readme("is an illustrative value.",
                    "is an illustrative value, output from the 9-factor algorithm.")
        self.fails('README states the fixture trustScore is "output from the 9-factor '
                   'algorithm", but no fixture carries factor inputs that produce it; '
                   "call it an illustrative value")

    def test_a_trust_section_that_does_not_say_illustrative(self):
        self.readme("is an illustrative value.", "is a score.")
        self.fails("README `### Trust scoring: 9-factor reference` does not call the "
                   "fixture trustScore illustrative; nothing in this suite computes it")

    def test_a_readme_with_no_trust_section(self):
        self.readme("### Trust scoring: 9-factor reference\n", "### Trust scoring\n")
        self.fails("no `### Trust scoring: 9-factor reference` section found in README")

    # --- the version-pinning links ----------------------------------------------

    def test_a_version_pinning_link_that_names_no_commit(self):
        branch = "https://github.com/opena2a-standards/atx-spec/blob/main/core.md"
        self.edit(PINNING, f"{PINNED}/core.md", branch)
        self.fails(f"README Version pinning row 'ATX schema' links {branch} at no commit; "
                   f"link the document at the commit whose text states the version "
                   f"(.../blob/<40-hex commit>/<file>)")

    def test_a_version_pinning_table_with_no_link(self):
        self.edit(PINNING, f"[core.md]({PINNED}/core.md)", "core.md")
        self.fails("README `## Version pinning` links no opena2a-standards document; "
                   "refusing to pass vacuously")

    def test_a_readme_with_no_version_pinning_section(self):
        self.edit(PINNING, "## Version pinning\n", "## Versions\n")
        self.fails("no `## Version pinning` section found in README",
                   "README `## Version pinning` `ATX schema` row not found; the ATX "
                   "versions it names cannot be checked",
                   f"{GO_PINS} not found; the Go module versions it states cannot be "
                   f"checked")

    # --- the reproduction steps -------------------------------------------------

    def test_reproduction_steps_that_leave_out_a_signing_form(self):
        self.readme("`canonicalPayloadV10`", "its payload")
        self.fails(f"{REPRODUCING} does not name `canonicalPayloadV10`, a canonical "
                   f"payload {GENERATOR_NAME} signs fixtures over")

    def test_reproduction_steps_that_name_a_form_the_generator_does_not_define(self):
        self.readme("`canonicalPayloadV10`", "`canonicalPayloadV10` or `canonicalPayloadV99`")
        self.fails(f"{REPRODUCING} names `canonicalPayloadV99`, which {GENERATOR_NAME} "
                   f"does not define")

    def test_reproduction_steps_that_leave_out_the_cross_checked_vector(self):
        self.readme(f"equal those of {VECTOR}.", "equal those of a vector.")
        self.fails(f"{REPRODUCING} does not name {VECTOR}, a vector {GENERATOR_NAME} "
                   f"cross-checks its v1.1 bytes against")

    def test_reproduction_steps_that_name_a_vector_the_generator_does_not_check(self):
        other = "jcs-vectors/vectors/zero.json"
        self.readme(f"equal those of {VECTOR}.", f"equal those of {VECTOR} and {other}.")
        self.fails(f"{REPRODUCING} names {other}, which {GENERATOR_NAME} does not "
                   f"cross-check against")

    def test_a_readme_with_no_reproduction_section(self):
        self.readme("## Reproducing the fixtures\n", "## Regenerating\n")
        self.fails("no `## Reproducing the fixtures` section found in README")

    def test_a_generator_constant_that_is_no_vectors_bytes(self):
        self.put(GENERATOR_NAME, GENERATOR.replace(CANONICAL_HEX, "5b5d"))
        self.fails(f"{GENERATOR_NAME} constant jcsOneCanonicalHex equals the "
                   f"expected.canonicalHex of no jcs-vectors/vectors/*.json",
                   f"{REPRODUCING} names {VECTOR}, which {GENERATOR_NAME} does not "
                   f"cross-check against")

    def test_a_generator_with_no_signing_form(self):
        self.put(GENERATOR_NAME, GENERATOR.replace("func canonicalPayloadV10", "func payload"))
        self.fails(f"{GENERATOR_NAME} defines no canonicalPayload* function; refusing to "
                   f"pass vacuously",
                   f"{REPRODUCING} names `canonicalPayloadV10`, which {GENERATOR_NAME} "
                   f"does not define")

    def test_a_generator_that_is_not_there(self):
        (self.root / GENERATOR_NAME).unlink()
        status, out, err = self.run_main()
        self.assertEqual(status, 1, out + err)
        lines = [line for line in err.split("\n") if line]
        self.assertEqual(lines[0], HEADER)
        self.assertEqual(len(lines), 4, err)
        self.assertTrue(lines[1].startswith(f"  - {GENERATOR_NAME} cannot be read ("), err)
        self.assertEqual(lines[2:], [
            f"  - {REPRODUCING} names `canonicalPayloadV10`, which {GENERATOR_NAME} "
            f"does not define",
            f"  - {REPRODUCING} names {VECTOR}, which {GENERATOR_NAME} does not "
            f"cross-check against"])

    # --- the issue-tracker links ------------------------------------------------

    def test_an_implementations_section_that_does_not_link_the_tracker(self):
        self.readme(f"Report another at {TRACKER}.", "Report another by mail.")
        self.fails(f"README `{IMPLEMENTATIONS}` does not link this repository's issue "
                   f"tracker ({TRACKER}), the open place to report a second-party "
                   f"implementation or arrange a cosignature")

    def test_a_readme_with_no_implementations_section(self):
        self.readme(IMPLEMENTATIONS + "\n", "## Implementations\n")
        self.fails(f"no `{IMPLEMENTATIONS}` section found in README")

    def test_readers_sent_to_a_closed_issue(self):
        closed = "[a2aproject/A2A#1876](https://github.com/a2aproject/A2A/issues/1876)"
        for said in ("tracked", "coordinated"):
            with self.subTest(said=said):
                self.put("README.md", README + f"\nImplementations are {said} on {closed}.\n")
                self.fails(f"README.md sends readers to a2aproject/A2A#1876, which is "
                           f'closed (the sentence says "{said}"); point them to this '
                           f"repository's issue tracker ({TRACKER}) instead")

    def test_a_closed_issue_cited_without_saying_it_is_closed(self):
        for name, text in (("README.md", README), ("COSIGNERS.md", COSIGNERS)):
            with self.subTest(name=name):
                self.put(name, text + "\nCriterion (c) was stated on a2aproject/A2A#1885.\n")
                self.fails(f"{name} cites a2aproject/A2A#1885 without saying it is closed; "
                           f"write `(closed ...)` right after it so no reader takes it for "
                           f"a live tracking location")
                self.put(name, text + "\nCriterion (c) was stated on a2aproject/A2A#1885 "
                                      "(closed as not planned).\n")
                self.passes()
                self.write_tree()

    # --- the repository's tags ------------------------------------------------

    def test_the_tags_are_those_of_the_tree(self):
        # The closing line names the tags the temporary repository was given,
        # which are not this repository's.
        carrying = "sentence on this repository's tags matches its carrying "
        self.assertIn(f"{carrying}no tag;", self.passes())
        git(self.root, "tag", "kit-2026-11-14")
        self.assertIn(f"{carrying}the tag kit-2026-11-14 and no version tag;", self.passes())
        git(self.root, "tag", "v0.1.0")
        self.assertIn(f"{carrying}the tags kit-2026-11-14, v0.1.0, of which v0.1.0 names "
                      f"a version;", self.passes())

    def test_a_tag_the_repository_does_not_carry(self):
        sentence = "`v0.1.0` is this repository's first tag."
        self.add(VERSIONING, "\n" + sentence + "\n")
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

    def test_a_pseudo_version_given_to_a_commit_with_no_tag(self):
        sentence = "A commit that has no tag resolves to a pseudo-version."
        self.put("README.md", README + "\n" + sentence + "\n")
        self.passes()
        git(self.root, "tag", "kit-2026-11-14")
        self.fails(f"{SITE} gives a pseudo-version to a commit with no tag, but the "
                   f"repository carries the tag kit-2026-11-14 and no version tag, and "
                   f"`go list -m` resolves a commit whose only tag names no version to a "
                   f"pseudo-version too; say the commit has no Go version tag: {sentence!r}")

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
        self.add(VERSIONING, "\n" + sentence + "\n")
        hidden = self.root / "not-a-repository"
        (self.root / ".git").rename(hidden)
        self.addCleanup(lambda: hidden.rename(self.root / ".git"))
        out = self.passes()
        self.assertIn("sentences on this repository's tags not held to them: none could "
                      "be read in this checkout;", out)


    # --- threshold ---------------------------------------------------------------

    def test_a_scope_row_for_a_threshold_no_fixture_declares(self):
        row = "| Signature verification | 3 of 4 fixtures |\n"
        self.readme(row, row + "| Threshold 2-of-3 cosignature path | 1 fixture |\n")
        self.fails("README Scope table lists 'Threshold 2-of-3 cosignature path' as covered, "
                   "but no fixture's verifierState declares requiredSignatures, so no "
                   "verifier is held to a threshold")

    def test_a_threshold_row_a_fixture_bears_out_or_that_claims_no_cover(self):
        row = "| Signature verification | 3 of 4 fixtures |\n"
        self.readme(row, row + "| Threshold 2-of-3 cosignature path | Not covered |\n")
        self.passes()
        self.readme(row, row + "| Threshold 2-of-3 cosignature path | 1 fixture |\n")
        doc = dict(FIXTURES["alpha.json"], verifierState={"requiredSignatures": 2})
        self.put("fixtures/alpha.json", json.dumps(doc) + "\n")
        self.passes()

    # --- the behavioralProfile scope note ------------------------------------------

    def carry(self, *names):
        """Give each of the fixtures `names` a behavioralProfile."""
        for name in names:
            doc = dict(FIXTURES[name],
                       atx=dict(FIXTURES[name]["atx"], behavioralProfile={"days": 30}))
            self.put(f"fixtures/{name}", json.dumps(doc) + "\n")

    def test_a_profile_called_omitted_that_the_v1_1_fixtures_carry(self):
        self.carry("v1_1-gamma.json", "v1_1-delta.json")
        self.fails("README says behavioralProfile is omitted from the fixtures, but 2 of 4 "
                   "carry it",
                   "exactly the 2 v1.1 fixtures carry behavioralProfile, but the README "
                   "scope note does not say `carried and signed in the v1.1 fixtures`")
        self.readme("It is omitted from the fixtures.",
                    "It is carried and signed in the v1.1 fixtures.")
        self.passes()

    def test_a_profile_no_fixture_carries_that_is_not_called_omitted(self):
        self.readme("It is omitted from the fixtures.",
                    "It is carried and signed in the v1.1 fixtures.")
        self.fails("no fixture carries behavioralProfile, but the README scope note does "
                   "not say it is omitted")

    def test_a_profile_carried_by_other_than_the_v1_1_fixtures(self):
        self.carry("alpha.json", "v1_1-gamma.json")
        self.fails("README says behavioralProfile is omitted from the fixtures, but 2 of 4 "
                   "carry it",
                   "behavioralProfile is carried by a fixture set other than the v1.1 "
                   "fixtures; restate the README scope note. Carried but not v1.1: "
                   "['alpha.json']; v1.1 but not carried: ['v1_1-delta.json']")

    def test_a_readme_with_no_behavioral_profile_note(self):
        self.readme("- Behavioral profile validation. It", "- Behavioral profiles. It")
        self.fails("no `- Behavioral profile validation.` scope note found in README")

    # --- the CI triggers ----------------------------------------------------------

    def test_a_trigger_sentence_the_workflow_does_not_bear_out(self):
        self.readme(TRIGGERS, "on each push and pull request")
        self.fails(f'{CONTINUOUS} does not say the gates run "{TRIGGERS}", which is what '
                   f"{WORKFLOW_NAME} triggers on",
                   f'{CONTINUOUS} says "each push", but {WORKFLOW_NAME} runs on pushes to '
                   f"`main` only")

    def test_triggers_that_change_under_a_readme_that_stays(self):
        self.edit(WORKFLOW_NAME, "    branches: [main]\n", "")
        self.fails(f'{CONTINUOUS} does not say the gates run "on every pull request and '
                   f'every push", which is what {WORKFLOW_NAME} triggers on')

    def test_a_trigger_or_a_filter_the_check_cannot_phrase(self):
        self.edit(WORKFLOW_NAME, "  pull_request:\n", "  pull_request:\n  schedule:\n")
        self.fails(f"{WORKFLOW_NAME} triggers on `schedule`, which this check cannot "
                   f"phrase; extend trigger_phrase()")
        self.write_tree()
        self.edit(WORKFLOW_NAME, "    branches: [main]\n",
                  "    branches: [main]\n    paths: [fixtures]\n")
        self.fails(f"{WORKFLOW_NAME} filters `push` by `paths`, which this check cannot "
                   f"phrase; extend trigger_phrase()")

    def test_a_workflow_that_runs_on_neither_a_push_nor_a_pull_request(self):
        self.edit(WORKFLOW_NAME, "  push:\n    branches: [main]\n  pull_request:\n",
                  "  workflow_dispatch:\n")
        self.fails(f"{WORKFLOW_NAME} triggers on `workflow_dispatch`, which this check "
                   f"cannot phrase; extend trigger_phrase()",
                   f"{WORKFLOW_NAME} triggers on neither `push` nor `pull_request`")

    def test_a_workflow_with_no_triggers(self):
        self.edit(WORKFLOW_NAME, "on:\n  push:\n    branches: [main]\n  pull_request:\n", "")
        self.fails(f"no `on:` triggers found in {WORKFLOW_NAME}")

    def test_a_missing_workflow(self):
        # No step runs the script either, which the layout calls a CI gate;
        # the test module has a layout line of its own that calls it none.
        self.remove(WORKFLOW_NAME)
        self.fails(f"{WORKFLOW_NAME} is missing; the README's statement of when the gates "
                   f"run cannot be checked",
                   f"README layout calls every scripts/*.py a CI gate, but "
                   f"{WORKFLOW_NAME} does not run scripts/{SCRIPT}; give it its own "
                   f"layout line saying how it is run")

    def test_a_readme_with_no_continuous_verification_section(self):
        self.readme("## Continuous verification\n", "## Gates\n")
        self.fails("no `## Continuous verification` section found in README")

    # --- the key sources ----------------------------------------------------------

    def key(self, name=KEY_VECTOR, **changes):
        """Write a key vector: KEY_DOC with `changes` made to its members,
        those of provenance among them."""
        doc = dict(KEY_DOC, provenance=dict(KEY_DOC["provenance"]))
        for member, value in changes.items():
            holder = doc["provenance"] if member in ("source", "ref") else doc
            if value is None:
                del holder[member]
            else:
                holder[member] = value
        self.put(name, json.dumps(doc) + "\n")

    def test_a_fixture_key_no_vector_provides(self):
        nobody = "did:opena2a:authority:nobody.example#key-1"
        doc = dict(FIXTURES["beta.json"], atx=dict(FIXTURES["beta.json"]["atx"], key=nobody))
        self.put("fixtures/beta.json", json.dumps(doc) + "\n")
        self.fails(f"fixtures name key {nobody}, which no vectors/*.json provides, so its "
                   f"source is listed nowhere")

    def test_a_key_source_a_readme_site_does_not_name(self):
        self.readme(f"sources: {KEY_SOURCE}", "sources: RFC 8032 §7.1 Test 2")
        self.fails(f"README fixture conventions list does not name the key source of "
                   f"{KEY_VECTOR} ({KEY_ID}): {KEY_SOURCE}")
        self.write_tree()
        self.edit(PINNING, f"| {KEY_SOURCE} |", "| RFC 8032 §7.3 Test 1 |")
        self.fails(f"README version-pinning table does not name the key source of "
                   f"{KEY_VECTOR} ({KEY_ID}): {KEY_SOURCE}")

    def test_a_readme_with_no_key_source_list(self):
        self.readme("- Ed25519 keypair sources:", "- Keys:")
        self.fails("no README fixture conventions list row found in README (pattern "
                   "'^- Ed25519 keypair sources?:.*$')")

    def test_a_version_pinning_table_with_no_key_source_row(self):
        self.edit(PINNING, "| Ed25519 keypair sources |", "| Keys |")
        self.fails("no README version-pinning table row found in README (pattern "
                   "'^\\\\| Ed25519 keypair sources? \\\\|.*$')")

    def test_a_vector_whose_ref_does_not_link_the_section_it_cites(self):
        self.key(ref="https://datatracker.ietf.org/doc/html/rfc8032#section-7.3")
        self.fails(f"{KEY_VECTOR} cites RFC 8032 §7.1 but its ref links §7.3")
        self.key(ref="https://example.invalid/keys")
        self.fails(f"{KEY_VECTOR} cites RFC 8032 §7.1 but its ref links no RFC 8032 section")

    def test_a_vector_whose_source_names_no_test_or_is_not_there(self):
        self.key(source="RFC 8032")
        self.fails(f"{KEY_VECTOR} source 'RFC 8032' names no `§N Test N`")
        self.key(source=None)
        self.fails(f"{KEY_VECTOR} has no provenance.source")

    def test_a_key_derived_from_a_label(self):
        partner = "did:opena2a:authority:partner.example#key-1"
        label = "SHA-256 of the label partner.example"
        self.key("vectors/partner.json", keyId=partner, source=label, ref=None)
        self.fails(*(f"{site} does not name the key source of vectors/partner.json "
                     f"({partner}): {label}"
                     for site in ("README fixture conventions list",
                                  "README version-pinning table")))
        self.readme(f"sources: {KEY_SOURCE}", f"sources: {KEY_SOURCE}; {label}")
        self.edit(PINNING, f"| {KEY_SOURCE} |", f"| {KEY_SOURCE}; {label} |")
        self.passes()

    def test_vectors_that_hold_no_ed25519_key(self):
        self.key(algorithm="ML-DSA-65")
        self.fails("no Ed25519 keypair found in vectors/; refusing to pass vacuously")

    def test_a_key_vector_that_cannot_be_read(self):
        unprovided = (f"fixtures name key {KEY_ID}, which no vectors/*.json provides, so "
                      f"its source is listed nowhere")
        none = "no Ed25519 keypair found in vectors/; refusing to pass vacuously"
        self.put(KEY_VECTOR, "[]\n")
        self.fails(f"{KEY_VECTOR} is not a JSON object", unprovided, none)
        self.put(KEY_VECTOR, "{not json\n")
        status, out, err = self.run_main()
        self.assertEqual(status, 1, out + err)
        lines = [line for line in err.split("\n") if line]
        self.assertEqual(lines[0], HEADER)
        self.assertTrue(lines[1].startswith(f"  - {KEY_VECTOR} cannot be read as JSON ("), err)
        self.assertEqual(lines[2:], [f"  - {unprovided}", f"  - {none}"])

    # --- the version labels --------------------------------------------------------

    def test_an_intro_that_leaves_out_a_version_the_fixtures_accept(self):
        self.readme("ATX v1.0 and v1.1.", "ATX v1.0.")
        self.fails("README intro paragraph omits v1.1; the fixtures accept ATX v1.0 and v1.1")

    def test_a_schema_row_that_names_a_version_no_fixture_accepts(self):
        self.edit(PINNING, "| v1.0 and v1.1 |", "| v1.0, v1.1 and v2.0 |")
        self.fails("README `## Version pinning` `ATX schema` row names v2.0, which no "
                   "fixture expects to ACCEPT; the fixtures accept ATX v1.0 and v1.1")

    def test_a_label_that_leaves_out_one_version_and_names_another(self):
        self.readme("ATX v1.0 and v1.1.", "ATX v1.0 and v1.2.")
        self.fails("README intro paragraph omits v1.1 and names v1.2, which no fixture "
                   "expects to ACCEPT; the fixtures accept ATX v1.0 and v1.1")

    def test_a_readme_with_no_title_has_no_intro_to_hold(self):
        self.readme("# A small suite\n", "")
        self.fails("README intro paragraph not found; the ATX versions it names cannot "
                   "be checked")

    def test_a_version_pinning_table_with_no_schema_row(self):
        self.edit(PINNING, "| ATX schema |", "| Schema |")
        self.fails("README `## Version pinning` `ATX schema` row not found; the ATX "
                   "versions it names cannot be checked")

    # --- the Go verifier's dependencies --------------------------------------------

    def test_a_requirement_the_three_sites_leave_out(self):
        self.add("go.mod", "\nrequire example.invalid/curves v0.4.0\n")
        self.fails(f"{GO_LIST} omits `example.invalid/curves v0.4.0`, which go.mod requires",
                   f"{GO_PINS} has no row for example.invalid/curves, which go.mod pins "
                   f"at v0.4.0",
                   f"{GO_HEADER} does not name example.invalid/curves, which go.mod requires")

    def test_an_indirect_requirement_is_not_held(self):
        self.add("go.mod", "\nrequire example.invalid/curves v0.4.0 // indirect\n")
        self.passes()

    def test_a_dependency_list_with_another_version(self):
        self.edit(RUNNING, f"`{LIBRARY} v1.2.3`", f"`{LIBRARY} v1.2.4`")
        self.fails(f"{GO_LIST} states `{LIBRARY} v1.2.4` but go.mod pins v1.2.3")

    def test_a_dependency_list_with_a_module_go_mod_does_not_require(self):
        item = f"- `{LIBRARY} v1.2.3`\n"
        self.edit(RUNNING, item, item + "- `example.invalid/curves v0.4.0`\n")
        self.fails(f"{GO_LIST} lists `example.invalid/curves`, which go.mod does not "
                   f"require directly")

    def test_a_version_pinning_row_with_another_module_version(self):
        self.edit(PINNING, "| Signature library | v1.2.3 |", "| Signature library | v1.2.4 |")
        self.fails(f"{GO_PINS} states {LIBRARY} v1.2.4 but go.mod pins v1.2.3")

    def test_a_verify_go_header_that_does_not_name_a_requirement(self):
        self.edit(VERIFY_GO, LIBRARY, "a library")
        self.fails(f"{GO_HEADER} does not name {LIBRARY}, which go.mod requires")

    def test_a_readme_with_no_go_section(self):
        self.edit(RUNNING, "### Go\n", "### The Go verifier\n")
        self.fails(f"{GO_LIST} not found: README has no `### Go` section")

    def test_a_go_mod_with_no_direct_requirement(self):
        self.edit("go.mod", f"require {LIBRARY} v1.2.3\n", "")
        self.fails("go.mod states no direct requirement; refusing to pass the Go "
                   "verifier's stated dependencies vacuously")

    def test_a_missing_go_mod(self):
        self.remove("go.mod")
        self.fails("go.mod is missing; the Go verifier's stated dependencies cannot be "
                   "checked")

    def test_a_missing_verify_go(self):
        self.remove(VERIFY_GO)
        self.fails(f"{GO_HEADER} not found: {VERIFY_GO} is missing",
                   f"{VERIFY_GO} is missing; what its comments say about the version "
                   f"`go run` resolves cannot be checked")

    # --- the first commit `@<commit>` runs from --------------------------------------

    def test_the_first_commit_of_the_module_is_read_from_the_history(self):
        out = self.passes()
        self.assertIn(f"each sentence offering `@<commit>` names its first commit, "
                      f"{self.pin[:7]}, the first in HEAD's history whose go.mod at the "
                      f"root declares the module;", out)

    def test_a_first_commit_the_history_does_not_bear_out(self):
        self.edit(VERSIONING, f"`{self.pin[:7]}`", "`0000000`")
        self.fails(f"README `@<commit>` sentence names `0000000` as the first commit the "
                   f"form runs from, but the first commit in HEAD's history whose go.mod "
                   f"at the root declares the module is {self.pin[:7]} ({self.pin})")

    def test_a_commit_form_offered_with_no_first_commit(self):
        sentence = "The `@<commit>` form of the first command runs at any commit."
        self.put(VERSIONING, f"## Versioning\n\n{sentence}\n")
        self.fails(f"README `@<commit>` sentence names no first commit the form runs from "
                   f"(\"for `<commit>` or a later commit\"); before the first commit whose "
                   f"go.mod at the root declares the module, `go run` cannot resolve the "
                   f"verifier: {sentence!r}")

    # --- the package a `@latest` command names ---------------------------------------

    def test_a_latest_command_under_a_directory_that_held_a_go_mod(self):
        command = f"go run {MODULE}/{NESTED}@latest"
        self.add(RUNNING, f"\n```\n{command} fixtures/\n```\n")
        self.fails(f"README `go run <module>/<dir>@latest` command `{command}` names a "
                   f"package under {NESTED}, which held a go.mod of its own in HEAD's "
                   f"history; the module proxy can answer `{MODULE}/{NESTED}@latest` with "
                   f"that module, and go run exits 1 when its go.mod declares another path")

    def test_a_latest_command_of_another_module_is_not_held(self):
        self.add(RUNNING, f"\n```\ngo run example.invalid/other/{NESTED}@latest fixtures/\n```\n")
        out = self.passes()
        self.assertIn("each fenced `go run <module>/<dir>@latest` command names a package "
                      "under none of the 1 directories whose go.mod is in HEAD's history;",
                      out)

    # --- the command CHANGELOG.md calls the README's first ---------------------------

    def test_a_first_command_the_readme_does_not_open_with(self):
        named = f"go run {MODULE}/{NESTED}@latest"
        sentence = self.changelog(f"`{named}` is README.md's first command.")
        self.fails(f"{TOP_SENTENCE} names `{named}` as README.md's first command, but "
                   f"README.md opens with `{FIRST_COMMAND}`: {sentence!r}")

    def test_the_first_command_named_as_it_is_or_by_its_module(self):
        for named in (FIRST_COMMAND, FIRST_COMMAND.replace(MODULE, "<module>")):
            self.changelog(f"`{named}` is README.md's first command.")
            out = self.passes()
            self.assertIn(f"each `go run` command the CHANGELOG.md top section, "
                          f"`## Unreleased`, names as README.md's first command is "
                          f"`{FIRST_COMMAND}`;", out)

    def test_a_missing_changelog(self):
        self.remove("CHANGELOG.md")
        self.fails("CHANGELOG.md is missing; the commands its top section names as "
                   "README.md's first command cannot be checked")

    def test_a_changelog_with_no_section(self):
        self.edit("CHANGELOG.md", "## Unreleased\n", "### Unreleased\n")
        self.fails("CHANGELOG.md has no `## ` heading; the commands its top section names "
                   "as README.md's first command cannot be checked")

    # --- the source comments on the version `go run` resolves ------------------------

    def test_a_comment_that_gives_a_pseudo_version_to_a_commit_with_no_tag(self):
        told = ("gives a pseudo-version to a commit with no tag, but Go resolves a commit "
                "to a pseudo-version unless the commit carries a Go version tag, a tag "
                "named for a semantic version; say the commit has no Go version tag:")
        sentence = "At a commit that has no tag, go run resolves the module to a pseudo-version."
        self.add(VERIFY_GO, "\n// At a commit that has no tag, go run resolves the\n"
                            "// module to a pseudo-version.\n")
        self.fails(f"comment on the version `go run` resolves in {VERIFY_GO} {told} "
                   f"{sentence!r}")
        self.write_tree()
        sentence = "An untagged commit resolves to a pseudo-version."
        self.add(ASSEMBLE, f"# {sentence}\n")
        self.fails(f"comment on the version `go run` resolves in {ASSEMBLE} {told} "
                   f"{sentence!r}")

    def test_a_comment_that_says_the_commit_has_no_go_version_tag(self):
        self.add(VERIFY_GO, "\n// At a commit that has no Go version tag, go run resolves\n"
                            "// the module to a pseudo-version.\n")
        self.passes()

    def test_a_missing_source_file(self):
        self.remove(ASSEMBLE)
        self.fails(f"{ASSEMBLE} is missing; what its comments say about the version "
                   f"`go run` resolves cannot be checked")

    # --- a result CHANGELOG.md says can still differ by Go release -------------------

    def test_a_difference_by_release_on_a_timestamp_the_tests_write(self):
        sentence = self.changelog(f"The error on `{TIMESTAMP}` can still differ by release.")
        self.fails(f"CHANGELOG.md top-section sentence on the Go release says the result "
                   f"on `{TIMESTAMP}` can still differ by release, but {VERIFY_GO_TEST} "
                   f"writes that timestamp, and what its tests expect of it does not "
                   f"depend on the Go release; say which change made the result the same: "
                   f"{sentence!r}")

    def test_a_difference_by_release_on_a_timestamp_the_tests_do_not_write(self):
        self.changelog("The error on `2099-01-01T00:00:00+25:00x` can still differ by release.")
        self.passes()

    def test_a_missing_verify_go_test(self):
        self.remove(VERIFY_GO_TEST)
        self.fails(f"{VERIFY_GO_TEST} is missing; a CHANGELOG.md top-section sentence "
                   f"saying a result can still differ by release cannot be held to the "
                   f"timestamps its tests write")

    # --- a running total in CHANGELOG.md ---------------------------------------------

    def test_a_running_total_in_the_top_section(self):
        for sentence, total in (
                ("The self-test stands at 319 altered count sites.", "319 altered count sites"),
                ("The suite has 41 fixtures.", "has 41 fixtures"),
                ("The step runs the 12 tests of the gate.", "the 12 tests")):
            sentence = self.changelog(sentence)
            self.fails(f"{TOP_SENTENCE} states `{total}`, a total another change of the "
                       f"release can add to while this sentence stays as it is; say what "
                       f"the change adds or how the count went, as `adds 3 cases` and "
                       f"`go from 41 to 43` do: {sentence!r}")

    def test_what_a_change_adds_and_a_total_below_the_top_section(self):
        self.changelog("The change adds 3 cases, and the fixtures go from 41 to 43.")
        self.passes()
        self.add("CHANGELOG.md", "\n## An earlier release\n\n- The suite has 41 fixtures.\n")
        self.passes()

    # --- the Python verifier's dependencies ------------------------------------------

    def test_the_python_verifier_called_zero_dependency(self):
        claim = "The Python verifier is zero-dependency."
        self.add(JCS_README, f"\n{claim}\n")
        self.fails(f'{JCS_README} calls the Python verifier zero-dependency ("{claim}"), '
                   f"but {REQUIREMENTS} requires cryptography")
        # It is true of a verifier whose requirements.txt names no package.
        self.put(REQUIREMENTS, "# no package\n")
        self.passes()

    def test_a_missing_requirements_file(self):
        self.remove(REQUIREMENTS)
        self.fails(f"{REQUIREMENTS} is missing; the Python verifier's stated dependencies "
                   f"cannot be checked")

    def test_a_missing_serializer(self):
        self.remove("verifiers/python/rfc8785.py")
        self.fails("verifiers/python/rfc8785.py is missing; what it says about the Python "
                   "verifier's dependencies cannot be checked")

    # --- the RFC 8785 libraries --------------------------------------------------------

    def test_a_library_called_a_reference_implementation_or_port(self):
        self.add(CHECK_MJS, "// canonicalize is the RFC 8785 reference\n// implementation.\n")
        self.fails(f'{CHECK_MJS} calls an RFC 8785 library "RFC 8785 reference '
                   f'implementation", but RFC 8785 designates no reference implementation')
        self.write_tree()
        self.add(PIN_GO, "// It runs the webpki.org reference port.\n")
        self.fails(f'{PIN_GO} calls an RFC 8785 library "reference port", but RFC 8785 '
                   f"designates no reference implementation")

    def test_a_file_that_does_not_cite_appendix_g(self):
        self.put(CHECK_MJS, "// Runs canonicalize on each vector.\n")
        self.fails(f"{CHECK_MJS} does not say canonicalize is listed in RFC 8785 Appendix G")

    def test_a_missing_file_of_the_typescript_leg(self):
        self.remove(CHECK_MJS)
        self.fails(f"{CHECK_MJS} is missing; what it says about an RFC 8785 library "
                   f"cannot be checked")

    # --- the JSON numbers of the TBS ---------------------------------------------------

    def vector(self, canonical):
        """Write the JCS vector with `canonical` as its canonical string; the
        bytes the generator cross-checks stay."""
        doc = {"expected": {"canonicalHex": CANONICAL_HEX}}
        if canonical is not None:
            doc["expected"]["canonicalString"] = canonical
        self.put(VECTOR, json.dumps(doc) + "\n")

    def test_a_tbs_number_that_is_not_an_integer(self):
        self.vector('{"trustLevel":3,"trustScore":0.5}')
        self.fails(f"{VECTOR}: TBS member trustScore is the JSON number 0.5, not an "
                   f"integer; {JCS_README} states {INTEGERS}")

    def test_a_member_called_the_only_json_number(self):
        self.add("verifiers/python/verify.py", "# trustLevel is the only JSON number.\n")
        self.passes()
        self.vector('{"behavioralProfile":{"observationDays":30},"trustLevel":3}')
        self.fails(f"verifiers/python/verify.py says `trustLevel` is the only JSON number "
                   f"in the TBS, but the vectors carry 2: behavioralProfile.observationDays "
                   f"(1 of 1), trustLevel (1 of 1); say {INTEGERS}")

    def test_a_jcs_readme_that_does_not_say_the_numbers_are_integers(self):
        self.edit(JCS_README, f" In each of them {INTEGERS}.", "")
        self.fails(f"{JCS_README} does not state that {INTEGERS}; it is what "
                   f"cross-language agreement on the TBS numbers rests on")

    def test_a_vector_with_no_canonical_string(self):
        self.vector(None)
        self.fails(f"{VECTOR} has no parseable expected.canonicalString")

    def test_a_tree_with_no_jcs_vector(self):
        # The count of the sibling row, the generator's cross-check and the
        # reproduction steps lose the vector with the TBS check.
        self.remove(VECTOR)
        self.fails(f"{ROW} claims 1 vectors but jcs-vectors/vectors/ holds 0",
                   f"{GENERATOR_NAME} constant jcsOneCanonicalHex equals the "
                   f"expected.canonicalHex of no jcs-vectors/vectors/*.json",
                   f"{REPRODUCING} names {VECTOR}, which {GENERATOR_NAME} does not "
                   f"cross-check against",
                   "no jcs-vectors/vectors/*.json found; refusing to pass vacuously")

    def test_a_missing_pin_program(self):
        self.remove(PIN_GO)
        self.fails(f"{PIN_GO} is missing; what it says about an RFC 8785 library cannot "
                   f"be checked",
                   f"{PIN_GO} is missing; it states which JSON numbers the TBS carries")

    # --- what jcs-vectors/README.md says v1.1 signs -------------------------------------

    def test_every_future_field_said_to_be_signed(self):
        self.add(JCS_README, "\nIn v1.1 every future field is signed.\n")
        self.fails(f'{JCS_README} says "every future field" is signed, but the TBS is an '
                   f"explicit projection and a member it does not name stays unsigned; "
                   f'say "any field the spec adds to the TBS projection"')

    def test_a_jcs_readme_without_the_projection_rule(self):
        self.edit(JCS_README, "Any field the spec adds to the TBS projection is signed.\n", "")
        self.fails(f"{JCS_README} does not say a field is signed once the spec adds it to "
                   f"the TBS projection")

    def test_a_missing_jcs_readme(self):
        # Five checks read the file, and each says what it could not hold.
        self.remove(JCS_README)
        self.fails(f"{JCS_README} is missing; what it says about the Python verifier's "
                   f"dependencies cannot be checked",
                   f"{JCS_README} is missing; what it says about an RFC 8785 library "
                   f"cannot be checked",
                   f"{JCS_README} is missing; it states which JSON numbers the TBS carries",
                   f"{JCS_README} is missing; it states what v1.1 signs",
                   f"{JCS_README} is missing; what it says the byte-agreement gate runs "
                   f"cannot be checked")

    # --- the code the byte-agreement gate runs -------------------------------------------

    def test_the_gate_said_to_run_no_code_from_another_repository(self):
        self.add(JCS_README, "\nIt runs no code from another repository.\n")
        self.fails(f'{JCS_README} says the gate "runs no code from another repository", '
                   f"but its legs run canonicalize; say it runs no issuer, "
                   f"offline-verifier or broker code")

    def test_the_gate_script_said_to_run_no_code_outside_this_repository(self):
        self.add(GATE, "# It runs no code outside this\n# repository.\n")
        self.put("jcs-vectors/go.mod",
                 f"module {MODULE}/jcs\n\nrequire example.invalid/jcs v1.0.0\n")
        self.fails(f'{GATE} says the gate "runs no code outside this repository", but its '
                   f"legs run example.invalid/jcs, canonicalize; say it runs no issuer, "
                   f"offline-verifier or broker code")

    def test_the_claim_is_true_of_a_gate_whose_legs_run_no_library(self):
        self.add(JCS_README, "\nIt runs no code from another repository.\n")
        self.put(PACKAGE, json.dumps(dict(PACKAGE_DOC, dependencies={})) + "\n")
        self.passes()

    def test_a_missing_gate_script(self):
        self.remove(GATE)
        self.fails(f"{GATE} is missing; what it says the byte-agreement gate runs cannot "
                   f"be checked",
                   f"{GATE} is missing; the legs its descriptions must name cannot be read")

    # --- the legs a description of the gate names ----------------------------------------

    def unnamed(self, site, text, leg):
        return (f'{site} ("{text[:60]}...") does not name {leg}, whose own v1.1 path '
                f"{GATE} also runs over the vectors")

    def test_a_readme_description_that_leaves_out_a_leg(self):
        self.readme(", verifiers/go and verifiers/python to", " and verifiers/go to")
        self.fails(self.unnamed(
            "README description of the JCS byte-agreement gate",
            GATE_SENTENCE.replace(", verifiers/go and verifiers/python to",
                                  " and verifiers/go to"),
            "verifiers/python"))

    def test_a_profile_description_that_leaves_out_the_legs(self):
        says = "The Go and Python canonicalizers must reproduce each vector's bytes."
        self.put(PROFILE, json.dumps({"additionalGates": [{"path": GATE,
                                                           "description": says}]}) + "\n")
        self.fails(*(self.unnamed(f"conformance.json description of {GATE}", says, leg)
                     for leg in ("verifiers/go", "verifiers/python")))

    def test_a_leg_the_gate_gains(self):
        self.add(GATE, 'echo "=== [verifier/rust] verifiers/rust v1.1 path ==="\n')
        self.fails(self.unnamed("README description of the JCS byte-agreement gate",
                                GATE_SENTENCE, "verifiers/rust"),
                   self.unnamed(f"conformance.json description of {GATE}", PROFILE_SAYS,
                                "verifiers/rust"))

    def test_a_missing_profile(self):
        self.remove(PROFILE)
        self.fails(f"conformance.json is missing; its description of {GATE} cannot be "
                   f"checked")

    # --- the scripts the layout calls CI gates -------------------------------------------

    def test_a_script_the_workflow_does_not_run(self):
        self.put("scripts/report.py", "print('report')\n")
        self.fails(f"README layout calls every scripts/*.py a CI gate, but {WORKFLOW_NAME} "
                   f"does not run scripts/report.py; give it its own layout line saying "
                   f"how it is run")

    def test_a_script_with_a_layout_line_of_its_own(self):
        self.put("scripts/report.py", "print('report')\n")
        line = "scripts/test_small.py "
        self.readme(line, "scripts/report.py   a CI gate\n" + line)
        self.fails(f"README layout calls scripts/report.py a CI gate, but {WORKFLOW_NAME} "
                   f"does not run it")
        self.readme(line, "scripts/report.py   run by hand\n" + line)
        self.passes()

    def test_a_script_a_step_runs_or_a_script_so_run_imports(self):
        self.put("scripts/report.py", "import report_lines\n")
        self.put("scripts/report_lines.py", "LINES = ()\n")
        self.add(WORKFLOW_NAME, "      - run: python3 scripts/report.py\n")
        self.passes()

    def test_the_forms_of_a_step_that_runs_a_script(self):
        unrun = (f"README layout calls every scripts/*.py a CI gate, but {WORKFLOW_NAME} "
                 f"does not run scripts/report.py; give it its own layout line saying "
                 f"how it is run")
        self.put("scripts/report.py", "print('report')\n")
        for step in ("      - run: |\n          python3 scripts/report.py\n",
                     "      - name: report\n        run: >\n          python3\n"
                     "          scripts/report.py\n",
                     "      - {name: report, run: python3 scripts/report.py}\n",
                     '      - run: "python3 scripts/report.py"\n',
                     "      - run: python3 scripts/check_readme_counts.py && \\\n"
                     "          python3 scripts/report.py\n"):
            self.put(WORKFLOW_NAME, WORKFLOW + step)
            status, out, err = self.run_main()
            self.assertEqual((status, err), (0, ""), step)
        # A script a comment names, in the workflow or in a command, is not run.
        for step in ("      # - run: python3 scripts/report.py\n",
                     "      - run: |\n          # python3 scripts/report.py\n"
                     "          true\n"):
            self.put(WORKFLOW_NAME, WORKFLOW + step)
            self.fails(unrun)

    def test_a_discovery_run_over_another_directory_runs_no_module_here(self):
        self.put("scripts/test_more.py", "import unittest\n")
        self.edit(WORKFLOW_NAME, "discover -s scripts -t scripts", "discover -s tests -t tests")
        self.fails(f"README layout calls every scripts/*.py a CI gate, but {WORKFLOW_NAME} "
                   f"does not run scripts/test_more.py; give it its own layout line saying "
                   f"how it is run")

    def test_a_layout_that_calls_no_script_a_gate(self):
        self.put("scripts/report.py", "print('report')\n")
        self.readme("scripts/*.py   CI gates", "scripts/*.py   scripts")
        self.passes()

    # --- the repository layout -----------------------------------------------------------

    def test_a_top_level_directory_with_no_layout_line(self):
        git(self.root, "add", "--", "vectors")
        self.fails("README layout has no line for vectors/, a top-level directory holding "
                   "tracked files; give it one saying what it holds")
        self.readme("fixtures/   the 4", "vectors/   the keys\nfixtures/   the 4")
        out = self.passes()
        self.assertIn("the repository layout opens a line with each of the 2 top-level "
                      "directories holding tracked files;", out)

    def test_a_format_the_layout_does_not_name(self):
        self.put("schemas/revocation-v1.schema.json", "{}\n")
        self.fails("README layout's `schemas/*.schema.json` line does not name "
                   "revocation-v1, the format of schemas/revocation-v1.schema.json")

    def test_a_layout_with_no_format_line(self):
        self.readme("schemas/*.schema.json   the fixture-v1 format\n", "")
        self.fails("README layout's `schemas/*.schema.json` line does not name fixture-v1, "
                   "the format of schemas/fixture-v1.schema.json; the layout has no such "
                   "line")

    def test_a_test_module_with_no_layout_line(self):
        self.put("scripts/test_more.py", "import unittest\n")
        self.fails(f"README layout has no line of its own for scripts/test_more.py, a test "
                   f"module {WORKFLOW_NAME} runs; give it one saying what it tests")

    def test_a_readme_with_no_layout_block(self):
        self.readme("## Repository layout\n", "## Layout\n")
        self.fails("no `## Repository layout` section with a fenced block found in "
                   "README.md or its pages")

    # --- the toolchain minimums above the first command ----------------------------------

    def test_a_minimum_the_readme_does_not_state_above_its_first_command(self):
        self.readme(" and Python 3.9 or later.", ".")
        self.fails(f"{ABOVE} does not state `Python 3.9 or later`, a toolchain minimum the "
                   f"README text lists; a reader without that toolchain meets the command "
                   f"first")

    def test_the_minimums_stated_below_the_first_command(self):
        needs = "It needs Go 1.22 or later and Python 3.9 or later.\n\n"
        command = f"```\n{FIRST_COMMAND}\n```\n\n"
        self.readme(needs + command, command + needs)
        self.fails(*(f"{ABOVE} does not state `{minimum}`, a toolchain minimum the README "
                     f"text lists; a reader without that toolchain meets the command first"
                     for minimum in ("Go 1.22 or later", "Python 3.9 or later")))

    def test_a_readme_md_with_no_fenced_block_has_no_first_command(self):
        # The layout is no fenced block either, once README.md holds none.
        self.put("README.md", README.replace("```\n", ""))
        self.fails("no `## Repository layout` section with a fenced block found in "
                   "README.md or its pages",
                   f"README.md has no fenced block, so no first command; the {ABOVE} "
                   f"cannot be held to the toolchain minimums")

    def test_a_readme_that_lists_no_minimum(self):
        self.edit(RUNNING, "- Go 1.22 or later\n- Python 3.9 or later\n", "")
        self.fails(f"no toolchain minimum (`- Go 1.22 or later`) found in a list item of "
                   f"the README or its pages; the {ABOVE} cannot be held to one")

    # --- the pip install lines -----------------------------------------------------------

    def test_a_pip_install_line_without_the_flag(self):
        line = "python3 -m pip install -r requirements.txt"
        self.edit(RUNNING, PIP_INSTALL, line)
        self.fails(f"README {PIP_SITE} `{line}` {PIP_NOTICE}")
        self.write_tree()
        self.add("COSIGNERS.md", f"\n```\n{line}\n```\n")
        self.fails(f"COSIGNERS.md {PIP_SITE} `{line}` {PIP_NOTICE}")

    def test_a_readme_with_no_pip_install_line(self):
        self.edit(RUNNING, PIP_INSTALL, "make install")
        self.fails(f"no {PIP_SITE} found in a fenced block of the README or its pages; the "
                   f"Python verifier's install line cannot be held to "
                   f"--disable-pip-version-check")

    # --- the name of the specification ---------------------------------------------------

    def test_a_name_the_specification_does_not_use(self):
        self.readme("the Agent Trust Exchange credential", "the Agent Trust Credential")
        self.fails(f"README names `Agent Trust Credential`, a name {SPEC} does not use; it "
                   f"calls the credential the ATX and uses Agent Trust Exchange")

    def test_a_specification_that_uses_no_such_name(self):
        self.put(SPEC, "# ATX core\n")
        self.fails(f"{SPEC} uses no `Agent Trust <word>` name; refusing to pass the names "
                   f"in the README text vacuously")

    def test_a_missing_specification(self):
        self.remove(SPEC)
        self.fails(f"{SPEC} not found; the names the README text gives the credential "
                   f"cannot be checked")

    # --- a version or a date in README.md ------------------------------------------------

    def test_a_version_or_a_date_in_readme_md(self):
        line = README.count("\n") + 2
        for sentence, found in (("Closed on 2026-06-15.", "2026-06-15"),
                                ("Built with Go 1.22.12.", "1.22.12")):
            self.put("README.md", README + f"\n{sentence}\n")
            self.fails(f"README.md:{line} states {found!r}; move the passage to the page "
                       f"README.md links for it, or to CHANGELOG.md, and keep the link")

    def test_a_date_in_a_page_is_not_held(self):
        self.add(VERSIONING, "\nClosed on 2026-06-15.\n")
        self.passes()

    # --- the paragraphs of README.md -----------------------------------------------------

    def test_a_paragraph_of_readme_md_over_the_most_words(self):
        line = README.count("\n") + 2
        self.put("README.md", README + "\n" + words(70))
        self.fails(f"README.md:{line} opens a paragraph of 70 words, more than 69; move "
                   f"the sentences a first run does not need to the page README.md links "
                   f"for them and keep the link, or split the paragraph where its subject "
                   f"changes")
        self.put("README.md", README + "\n" + words(69))
        self.passes()

    def test_two_paragraphs_over_sixty_words(self):
        line = README.count("\n") + 2
        self.put("README.md", README + "\n" + words(61) + "\n" + words(62))
        self.fails(f"README.md holds 2 paragraphs of more than 60 words, more than 1: "
                   f"README.md:{line} (61 words), README.md:{line + 3} (62 words)")

    def test_a_long_paragraph_in_a_page_is_not_held(self):
        self.add(VERSIONING, "\n" + words(90))
        self.passes()

    # --- the bounty section of README.md ---------------------------------------------------

    def test_a_readme_that_offers_the_bounty(self):
        line = README.splitlines().index("## Bounty") + 1
        self.readme(BOUNTY, "## Bounty\n\n- donated to a project\n- up to $1,500\n\n"
                            "### Rules\n\n1. One cause, one bug.")
        offers = "; the bounty is closed, so README.md offers no donation and no amount"
        self.fails(f"README.md:{line + 2} holds 'donat'{offers}",
                   f"README.md:{line + 3} holds '$1,500'{offers}",
                   "README.md section `## Bounty` is not one paragraph; it says the "
                   "bounty is closed and holds no list or rules")

    # --- main()'s verdict ------------------------------------------------------------------

    def test_a_self_test_that_fails_fails_a_run_whose_counts_agree(self):
        status, out, err = self.run_main(self_test=(2, 5, []))
        self.assertEqual((status, out, err),
                         (1, "", "self-test FAILED: 2 of 5 case(s) not caught by the check\n"))

    def test_what_the_self_test_found_follows_the_checks_failures(self):
        self.readme("4 / 4 PASS", "3 / 4 PASS")
        status, out, err = self.run_main(self_test=(0, 7, ["a sentence the self-test found"]))
        self.assertEqual(status, 1)
        self.assertEqual(out, "self-test passed: the check fails on each of 7 altered "
                              "count sites\n")
        self.assertEqual(err, f"{HEADER}\n\n  - README table row 3 / 4 PASS is not a full "
                              f"pass\n  - a sentence the self-test found\n")

    def test_the_self_test_alone_does_not_run_the_check(self):
        self.readme("4 / 4 PASS", "3 / 4 PASS")
        self.assertEqual(self.run_main(argv=("--self-test",)),
                         (0, "self-test passed: the check fails on each of 0 altered "
                             "count sites\n", ""))
        self.assertEqual(self.run_main(self_test=(1, 4, []), argv=("--self-test",)),
                         (1, "", "self-test FAILED: 1 of 4 case(s) not caught by the check\n"))

    # --- the cases CASES names --------------------------------------------------------------

    def silenced(self):
        """For each check of the copy that CASES names, in no order: its name
        and the copy's list of checks with that one check reporting nothing."""
        checks = tuple(self.script.CHECKS)
        return [(entry.name, checks[:index] + (entry._replace(run=lambda tree: []),)
                 + checks[index + 1:])
                for index, entry in enumerate(checks) if entry.name in CASES]

    def test_a_case_named_for_a_check_fails_once_the_check_reports_nothing(self):
        # A case named in CASES lists a failure of its check, so it must go
        # red when main() runs with that check's call replaced by one that
        # reports nothing. A name of CASES the script does not use, and a
        # check of the script CASES does not name, are passed over.
        self.passes()
        silenced = self.silenced()
        if not silenced:
            self.skipTest("the script's CHECKS uses no name of CASES")
        for name, checks in silenced:
            self.write_tree()
            with mock.patch.object(self.script, "CHECKS", checks):
                try:
                    getattr(self, CASES[name])()
                except AssertionError:
                    continue
            self.fail(f"{CASES[name]} passes without the {name} check")

    def test_a_check_the_script_gains_renames_or_moves_fails_no_case(self):
        # The script's list of checks in another order, with one check under
        # a name CASES does not hold and one more that reports nothing: the
        # counts still agree, two cases that list many failures still list
        # them, and the case above still passes.
        checks = tuple(self.script.CHECKS)
        gained = checks[0]._replace(name="a check CASES names no case for",
                                    run=lambda tree: [])
        renamed = checks[0]._replace(name="the first check under another name")
        with mock.patch.object(self.script, "CHECKS",
                               (gained, *reversed(checks[1:]), renamed)):
            self.passes()
            for name in ("test_a_fixture_added_without_the_readme",
                         "test_a_fixture_removed_without_the_readme",
                         "test_a_case_named_for_a_check_fails_once_the_check_reports_nothing"):
                with self.subTest(case=name):
                    self.write_tree()
                    getattr(self, name)()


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
