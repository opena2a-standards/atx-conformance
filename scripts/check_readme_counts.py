#!/usr/bin/env python3
"""Assert the counts stated in README.md and COSIGNERS.md match the tree.

The README states the expected verifier result in two places: the continuous
verification list ("N pass, 0 fail") and the implementations table ("N / N
PASS"). Both are measurements over fixtures/, so they are enforced here
rather than maintained by hand. They drifted apart once already: the table
still claimed 11 / 11 after the fixture set had grown to 20.

The same holds for every other count the README states about this tree: the
repository layout ("the N conformance fixtures"), the expected-output line
("summary: N pass, 0 fail (N fixtures)"), the per-version breakdown and JCS
vector count in this repository's sibling-repositories row, and the fixture
table, which must carry exactly one row per fixtures/*.json. Only the first
two were gated once, so the layout still said 8 fixtures after the set passed
20, the table had lost a row, and a sibling row reading "99 vectors" passed.

The README's expected-output section also says what a verifier result does
and does not measure, so it must name the MANIFEST.sha256 byte check.

The README's reference sections (the scope table and notes, the gates, the
fixture table, the dependency lists, the reproduction steps, the version
pins, the sibling rows and the repository layout) moved to the pages it
links, listed in README_PAGES. Every count and claim below is read from
README.md and those pages as one text, README.md first, so a passage that
moved is held where it now stands; "README" in a failure means that text.
The start-block capture in README.md states the expected result too, and is
checked with the other sites.

Every run starts with a self-test: each count-bearing site in the published
README and COSIGNERS.md is altered in memory, one at a time, and the check
must fail on it. A site the check cannot see is reported by name instead of
silently passing.

Those cases call the checks directly, so the self-test also runs this whole
script in a child process on a copy of the tree with one README count
altered, and that run must exit 1 naming the count: a main() that stopped
running the checks would exit 0 there. The child skips that one case
(CHECK_README_COUNTS_CHILD is set for it), so the runs do not nest.

Usage:
    python3 scripts/check_readme_counts.py              # self-test, then the check
    python3 scripts/check_readme_counts.py --self-test  # the self-test alone, per case
    python3 scripts/check_readme_counts.py --help       # the usage line

The Scope table may name a k-of-n signature threshold as covered only when a
fixture's verifierState declares the count it requires (THRESHOLD_FIELD).

A covered Scope row for signature verification that claims a set of fixtures
("every fixture", or "N of M") must state as "N of M" the count of fixtures
that reach signature verification (step 5); "every fixture" alone holds only
while no fixture rejects at steps 0 to 4.

It also holds the README's scope note on `behavioralProfile` to the fixtures.
That note said the field was omitted from the fixtures while every v1.1
fixture carried it inside its signed bytes.

It also gates the README's criterion (c) claim against the cosignature
registry in COSIGNERS.md. The README said the suite "closes criterion (c)"
(peer-cosigned conformance fixtures) while the registry's only row was the CI
self-cosignature. Criterion (c) is closed by a second-party row, so the README
may state it as closed only once such a row is recorded.

It also holds the README's trust-scoring note to what the suite contains. The
README called each fixture's trustScore composite output from the AIP-SPEC
§6.1 9-factor algorithm while no fixture carries factor inputs, so it must
call the value illustrative and must not call it the algorithm's output.

It also holds the README's statement of when the gates run to the `on:`
block of .github/workflows/conformance.yml. The README said "on each push and
pull request" while the workflow runs on pushes to main only.

It also holds the README's two Ed25519 key-source lists to vectors/. Both
named RFC 8032 Tests 1, 2, 3 and 1024 only, while the trusted partner.example
key two fixtures sign with is derived from a SHA-256 label. Every key id the
fixtures name must be a vector's keyId, every Ed25519 vector's source must be
named in both lists, and an RFC 8032 source must cite the section its own ref
links (issuer-untrusted.json cited Test 1024 under §7.3; it is in §7.1).

It also holds the ATX versions the README says the suite covers, in the intro
paragraph and the `ATX schema` row of the version-pinning table, to the
versions the fixtures expect to ACCEPT. Both said "v1.0" alone while most
fixtures were v1.1 and the vendored schema was the v1.1 schema.

It also holds the Go verifier's stated dependencies to the direct requirements
of go.mod at the repository root (the module whose package
verifiers/go/verifier is the verifier), in the three places that state them:
the dependency list under the README's Go heading, the version-pinning table
and the header comment of verifiers/go/verifier/verify.go. All three named cloudflare/circl alone while go.mod
also required gowebpki/jcs.

It also holds what jcs-vectors/README.md and both copies of the vendored RFC
8785 serializer say about the Python verifier's dependencies to
verifiers/python/requirements.txt. All three called the verifier
zero-dependency while that file names cryptography and dilithium-py; the
serializer adds no dependency, but the verifier is not dependency-free.

It also holds every link to an opena2a-standards document in the README's
Version pinning table to a commit. The AIP row linked the repository and the
did:opena2a row linked the document on its default branch, so both stated
versions the documents had moved past: v1.0 while AIP-SPEC.md read
1.2.0-draft, and v0.1 with registration "filed" after the method reached 0.2
and was registered. A link at a commit names the bytes the stated version is
read from.

It also holds the README's "Reproducing the fixtures" steps to the generator
in scripts/generate-fixtures/main.go. The steps described only the v1.0
pipe-delimited payload while the v1.1 fixtures are signed over JCS(TBS), and
they never mentioned the generator's cross-check of those bytes against
jcs-vectors. The section must name every canonicalPayload* function the
generator defines and every jcs-vectors file it cross-checks against, and no
other.

It also holds what jcs-vectors/README.md, jcs-vectors/ts/package.json and
jcs-vectors/ts/check.mjs say about the TypeScript leg's library to RFC 8785.
All three called erdtman/canonicalize the RFC 8785 reference implementation,
while RFC 8785 designates none and lists canonicalize in Appendix G among the
open-source implementations verified to be compatible with JCS. Each must cite
Appendix G and must not call the library the reference implementation.
jcs-vectors/README.md and jcs-vectors/pin/main.go called gowebpki/jcs, the Go
leg's library, a reference port in the same way; neither may.

It also holds what jcs-vectors/README.md and jcs-vectors/run-agreement.sh say
the byte-agreement gate runs. Both said it runs no code from another
repository while its Go and TypeScript legs run the modules
jcs-vectors/go.mod requires and the package jcs-vectors/ts/package.json
depends on. What both meant is that it runs no issuer, offline-verifier or
broker code.

It also holds how README.md and conformance.json describe that gate to the
legs jcs-vectors/run-agreement.sh runs. Both described it as agreement across
three canonicalizers after it began running each conformance verifier's own
v1.1 path over the vectors. Each description must name every verifiers/
directory the script runs a leg in.

It also holds where README.md and COSIGNERS.md send readers to coordinate.
Both kept naming a2aproject/A2A#1876 as the place second-party
implementations and coordination are tracked after that issue was closed as
not planned; its re-file #1885 is closed too. A closed upstream issue may be
cited only with `(closed` written right after it and never in a sentence that
says something is tracked or coordinated there, and the implementations
section must link this repository's issue tracker.

It also holds what jcs-vectors/README.md, verifiers/python/verify.py and
jcs-vectors/pin/main.go say about the JSON numbers left in the v1.1 TBS to
the vectors' canonical strings. All three said `trustLevel` was the only one
while every vector also carries scanSummary.criticalFindings and
scanSummary.highFindings, and four carry behavioralProfile.observationDays.
None may name one member as the only JSON number while the vectors carry
another, the README must state that every JSON number left in the TBS is an
integer, and every number in every vector must be one.

It also holds what jcs-vectors/README.md says v1.1 signs to the explicit TBS
projection. It said "every future field" becomes integrity-protected while a
member the projection does not name stays unsigned: added after signing, it
leaves the signature valid and both verifiers report ACCEPT. The README must
not claim future fields are signed and must say a field is signed once the
spec adds it to the TBS projection.

It also holds the scope page's count of ACCEPT fixtures that carry Ed25519
signatures only ("6 of its 8 ACCEPT fixtures") to the fixtures' expected
verifyResult and signature algorithms. Changed to "5 of its 9", it passed.

It also holds the repository layout's label of the scripts/*.py glob as CI
gates to the workflow. The layout called check_fixture_immutability.py a CI
gate while no workflow step ran it. A script the workflow runs neither by
name nor through a script it runs that imports it must have its own layout
line, and that line must not call it a CI gate. Only a name in the command of
a `run:` step, outside a shell comment, counts as run: a name anywhere in the
workflow file counted, so a YAML comment naming a script made it pass. A
`python3 -m unittest discover` run over scripts/ in such a command counts as
running each scripts/*.py its pattern matches: the layout called
scripts/test_script_options.py run by hand while the workflow's Python unit
tests step discovered and ran it. The arguments after `discover` are read as
unittest reads them, by argparse with unittest's discover options. The check
had read the value of -k or --durations as a positional argument, so as the
start directory or the pattern, ignored -s or -p joined to its value with no
`=` (`-sscripts`), and kept a start directory or pattern given by position
over a later -s or -p, where unittest keeps the last value given. With
`--durations 5` added to the workflow's discover line it reported
scripts/test_script_options.py as not run, and with that line changed to
`discover -v scripts -s verifiers/python`, which discovers in
verifiers/python, it counted the script as run. A line of such a command
that ends in a backslash continues on the next, and a run after another on
the same line is read as well. A run's arguments were read to the end of its
line, so a run whose arguments a trailing backslash put on the next line
counted no script, and a second run on a line, after `&&` or `;`, was not
read: the Python unit tests step, with its discover run continued that way
or placed second after `&&`, failed the check on test_script_options.py.
An empty argument, written `''` or `""`, is read as an argument, as
unittest reads it. The check had read it as a shell operator and stopped
with an IndexError traceback, printing no verdict: with the workflow's
discover line given `-p ''`, on which unittest runs no test, it raised
IndexError where it now reports scripts/test_script_options.py as not run.
`discover` is read in either case of each of its letters, as unittest reads
it. The check had matched the lowercase word alone: with the workflow's
discover line written `DISCOVER`, which runs the same tests, it reported
scripts/test_script_options.py as not run.

A command written as a block scalar (`run: |` or `run: >`) is read as YAML
reads it, with the block's indentation removed and a folded block's lines
folded, and then as bash reads it: a line that ends in a backslash is
joined to the next, so a `#` the join puts inside a word stays part of it,
and a `#` that starts a word after a blank, a line break or one of
`;&|()<>` begins a comment. The check kept the block's indentation and
removed comments line by line before it joined the lines.
With the Python unit tests step's discover line split inside its -s
value, `-s "scr\\` on one line and `ipts"` on the next at the block's
indentation, bash passes `-s scripts`, while the check read
`-s "scr          ipts"`, the block's ten spaces inside the word, and
reported test_script_options.py as not run. With `-s scripts\\` followed by
a line `#x`, the check dropped `#x` as a comment and counted the script as
run, while bash passes `-s scripts#x`, a directory that does not exist,
and unittest stops with an ImportError. The check had also read a folded
block's line breaks where YAML folds them into spaces, and a `#` right
after `;` as part of a word.

A test module's imports are not read as run. test_check_wall.py, a test
module the Python unit tests step discovers, imports check_wall.py, which no
step runs, so the check counted check_wall.py as run and passed a layout
whose scripts/*.py line labels the scripts CI gates and which gave
check_wall.py no line of its own. Imports are followed from the scripts a
step names alone.

It also holds the repository layout to the tree. The layout gave no line to
wall/, its schemas/*.schema.json line named fixture-v1 and
conformance-profile-v1 but not wall-v1, and it gave no line to
scripts/test_check_wall.py while each other test module the workflow runs had
one, and the check exited 0 (#415). Each top-level directory holding a file
git tracks, other than one whose name opens with a dot, must open a line of
the layout, alone or as the start of a longer path; the schemas/*.schema.json
line must name the format of each file that glob matches, the file's name less
`.schema.json`; and each test module the workflow's unittest discovery imports
must open a line of its own. Where git cannot list the tracked files, the
directories are not checked, and the closing line says so.

The criterion (c) claim is matched in more wordings than the one the README
used ("fulfils criterion (c)", "closes criterion c"), and a failure is
reported under a header that names claims as well as counts.

It also reads README.md alone, apart from the pages it links, and fails on
each line that states a three-part version or an ISO date (VERSION_OR_DATE).
README.md cited the day a2aproject/A2A#1876 closed above its first section
heading; that paragraph moved to docs/scope.md, as the version pins moved to
docs/version-pinning.md and the toolchain minimums to
docs/running-the-verifiers.md.

It also holds the README's `@<commit>` sentence to the history. The README
said `go run <module>/verifiers/go@<commit>` runs the verifier of "that
commit" while the form resolves only from the first commit whose go.mod at
the root declares the module; at the commit before it, `go run` exited 1.
Each sentence offering `@<commit>` must name its first commit ("for
`<commit>` or a later commit"). Where the checkout has full history, that
commit must be the oldest in HEAD's history whose go.mod declares the module
go.mod declares; a shallow clone, or a tree with no repository, is held to
the first half alone, and the closing line says so.

It also holds each `go run <module>/<dir>@latest` command in a fenced block
of the README and its pages to the history. README.md opened with
`go run <module>/verifiers/go@latest`, which exited 1 through the default
module proxy: before go.mod moved to the root, verifiers/go held a go.mod of
its own declaring another module path, the proxy answers
`<module>/verifiers/go@latest` with a version of that module it stored, and
the path mismatch stops `go run`. A stored version cannot be removed, so the
package such a command names must lie under no directory other than the root
whose go.mod appears in HEAD's history. A shallow clone, or a tree with no
repository, is not held to it, and the closing line says so. A README that
fails it is reported as this check's failure: the self-test's `@latest`
cases run on the README less each fenced line the check fails.

It also holds what CHANGELOG.md's top section names as README.md's first
command to README.md; the top section is the first `## ` section, whatever
its heading says. The section then headed Unreleased said `go run
<module>/verifiers/go@latest` runs the Go verifier with nothing cloned and is
README.md's first command after README.md came to open with `go run
<module>/cmd/atx-verify@latest`, and the older command exits 1 through the
module proxy. Each `go run` code span in a sentence of the top section that
names README.md's first command must be the first line of README.md's first
fenced block, with or without its `cd <dir> && ` prefix; `<module>` reads as
the module go.mod declares, and a span with another placeholder (`go run
<import path>@<version>`) names a form of command and is not held. The
sections below the top one record past commits and are not held to it. The
check read the section headed `## Unreleased` alone, so it read no sentence
once that section was retitled `## v0.1.0`; a CHANGELOG.md with no `## `
heading fails it. A sentence of the top section does not end at the `.` that
closes `e.g.`, `i.e.`, `incl.`, `approx.`, `ca.`, `cf.` or `viz.`: the check
split it there, so with a list item opening with `go run
<module>/verifiers/go@latest` and going on `runs the Go verifier, i.e. with
nothing cloned, and is README.md's first command`, the span fell outside the
sentence naming README.md's first command, and it exited 0.

It also holds what the README and CHANGELOG.md's opening paragraph, the text
above its first `## ` heading, say about this repository's tags to the tags
the repository carries. README.md said `@latest` resolves to the highest
release tag of this repository that the Go module proxy reports, and
CHANGELOG.md said `v0.1.0` is this repository's first tag, while the
repository carried no tag and `go list -m <module>@latest` answered a
pseudo-version of a commit on main. A sentence naming a tag as this
repository's (`v0.1.0` is this repository's first tag) must name a version
tag the repository carries; while it carries none, a sentence saying what
`@latest` resolves to must name the pseudo-version; once it carries one, a
sentence saying the repository has or carries no tag, with up to two words
before `tag` (no release tag, no Go version tag), fails. Once the
repository carried `kit-2026-11-14`, a tag that names no version,
docs/running-the-verifiers.md still said it has no release tag and no tags
and that `go run` resolves a commit to a pseudo-version when the commit has
no tag, and CHANGELOG.md said it carries no tag yet, while `go list -m`
answered a pseudo-version for the commit that tag names. So the check reads
every tag: while the repository carries one, such a sentence fails, unless
it says no version tag or no Go version tag and none of the tags names a
version; and while it carries one that names no version, a sentence naming
a pseudo-version that says a commit has or carries no tag or no release tag
fails. A shallow clone, or a tree with no repository, is not held to it,
and the closing line says so. There, a sentence of that text that a
release-tag case of the self-test adds and expects the check to fail, and
that the check fails held to that case's tags, is reported as a failure
opening with the file that holds it (#385).

It also holds what the comments of the files that say what version `go run`
resolves say about an untagged commit. The comment above versionLine in
verifiers/go/verifier/verify.go said the version is the commit's release tag
"or a pseudo-version naming the commit when it has no tag", and the comment
above version_line() in scripts/kit/assemble.sh called the commit Go stamps
that way "an untagged commit", while commit a38e000, whose only tag is
kit-2026-11-14, resolves to a pseudo-version. So a sentence of a whole-line
comment in one of those files that names a pseudo-version, by that word or by
the version form Go builds, names a commit, and says a commit has no tag,
carries no tag or is untagged, fails. This rule reads none of the
repository's tags, so a shallow clone is held to it too.

It also holds what CHANGELOG.md's top section says the Go release still
changes to the Go verifier's tests. Its #259 entry said that outside the RFC
3339 layout the Go verifier's error can still differ by release, built with
Go 1.22.12 naming the extra text in an issuedAt of
2099-12-31T23:59:59+25:00x, while its #266 entry said the verifier gives the
offset's error there under Go 1.22 too. A sentence of the top section that
says a result can still differ by release, or still differs between Go
releases, may quote as a code span no timestamp that
verifiers/go/verifier/verify_test.go writes as a string literal outside its
comments: what those tests expect of a timestamp does not depend on the Go
release that runs them. A sentence saying the result differed until a later
change is not held, and a missing verify_test.go fails the check. A sentence
does not end at the `.` closing `e.g.`, `i.e.`, `incl.`, `approx.`, `ca.`,
`cf.` or `viz.` here either, so a timestamp quoted after one is read with the
claim.

It also holds what README.md states above its first command to the toolchain
minimums. README.md opened with `go run <module>/cmd/atx-verify@latest` and
said nothing above it about the toolchain the command needs, so on a machine
without Go the first thing a reader saw was the shell reporting that `go` was
not found; the minimums stood two links away, in the dependency lists of
docs/running-the-verifiers.md. README.md, read alone, must state above its
first fenced block each minimum a list item of the README text states (`- Go
1.22 or later`), in the item's words; a minimum in two parts is not a
version VERSION_OR_DATE matches.

It also holds each `pip install` command in a fenced block of the README text
and of COSIGNERS.md to --disable-pip-version-check. In a new virtual
environment whose pip was older than the newest release, the install line
README.md gave wrote a notice to standard error that a new release of pip was
available, the only text on its first-time path a reader did not ask for.

It also holds each `Agent Trust <word>` name in the README text to the names
the vendored specification text, schemas/vendor/atx-spec/core.md, uses.
README.md said each fixture bundles "an Agent Trust Credential", a name
core.md does not use: it calls the credential the Agent Trust eXtension
(ATX), the name conformance.json gives the specification. A name whose words
are joined by hyphens, as in the Agent-Trust-Credential header, is not held.

It also holds CHANGELOG.md's top section to stating no running total. Its #325
entry said the Python unit tests step runs the 2 tests of
docs/demo/test_record_atx_verify.py, and its #327 entry said 319 altered count
sites, where the commit that carried them held 8 tests in that file and printed
324 sites: a total in a sentence goes stale when another change of the release
adds to it. A sentence may say what its change adds (`adds 3 cases`) or what a
run held before it (`held 3 tests`). It may not state how many tests a file or
a run holds (`the 8 tests`, `holds 8 tests`, `runs 8 tests`, `Ran 8 tests`) or a
self-test's total (`324 altered count sites`, `293 cases green`, `68 cases, from
67`). A run of no test or of one test says what that run did and is not held,
a set of tests named by what they did (`the three tests that held the old
reading`) is not held, `the` being the one form `that` exempts (`holds 8 tests
that check the script` still counts the file and is held), and the sections
below the top one record past commits and are not held.

It also holds that section to stating no fixture total. Its entry for the two
did:web fixtures said the capture's summary line counts 43, docs/scope.md
counts 34 of 43 fixtures and the kit's self-tests count 43 fixtures, and the
entry for fixtures/expired-beyond-skew.json took each of those to 44 while
that entry stayed as it was. A sentence may say how a count went (`go from 41
to 43`), what it was before the change (`counted 41`) or what a change adds
(`adds two fixtures`), and may name the fixtures there were before the change
or that it adds (`the 41 existing fixtures`, `the two new fixtures`, `the 43
fixtures before this one`, `the two fixtures that it adds`). It may not state
a count in the present tense (`counts 43`, `count 43 fixtures`) or how many
fixtures there are (`34 of 44 fixtures`, `the 44 embedded fixtures`, `holds 44
fixtures`, `embeds 44 fixtures`, `runs 44 fixtures`).

It also holds the two sentences of README.md's interop kit section, `## Try
your verifier in two minutes`, on what the kit sends and on when it exits 0.
They said the kit sends each of the 41 fixtures and exits 0 only when all 41
agree, and the check passed them with fixtures/ holding 44. A number either
sentence states in digits must be the number of fixtures/*.json. The words
each sentence is found by (`the kit sends`, `exits 0 only when`) and link
targets are not read, and the section's other sentences are not held. A
sentence does not end at the `.` that closes `e.g.`, `i.e.`, `incl.`,
`approx.`, `ca.`, `cf.` or `viz.`: the check split it there, so with the
sentence on what the kit sends stating 41 after one of them (`each fixture
built into it (e.g. all 41)`, `(incl. 41 that must fail)`), the count fell
outside the sentence it holds, and it exited 0.

It also holds the fixture counts that section states under its install line.
It said "This commit carries 41 of the 52 fixtures on main; the Hackathon kit
release carries 47", and the check held none of them: with the 52 taken to
51, or the 41 to 40, it exited 0 (#377). A count stated as `N fixtures on
main` must be the number of fixtures/*.json, so it goes stale as soon as a
fixture is added. The N of `This commit carries N` must be the number of
fixtures/*.json in the tree of the commit the last `go install
<path>@<commit>` above it names, the set fixtures.go embeds in the kit built
from that commit. That count is held where the checkout holds the commit; a
copy of the tree outside the repository, or a shallow clone that does not
hold the commit, is not held to it, and the closing line says so. The kit
release's count names no tag and is not held.

It also holds the paragraphs of README.md, read alone, to their length: none
may be over 69 words, and at most one over 60. With its reference sections
moved to the pages it links, its longest paragraph was 47 words at d8887e6;
at 5f260e1 four were over 60 words, the longest 83, and no check read their
length.

It also holds README.md, read alone, to saying the bounty is closed: no line
offers a donation or an amount (BOUNTY_OFFER), and the section `## Bounty`,
up to the next `## ` heading, is one paragraph.

Exit 0 when the self-test passes, every stated count matches the tree, the
byte check is named, the Scope table claims no threshold that no fixture
declares, each signature-verification Scope row that claims a set of fixtures
states the count that reach step 5, the behavioralProfile note matches the
fixtures, no criterion (c)
claim outruns the registry, the trustScore is called illustrative, the
trigger sentence matches the workflow, both key-source lists name every
Ed25519 key, both version labels name exactly the accepted versions, each
Go dependency site names every direct requirement (the two README sites at
its pinned version; the verify.go header states no versions, so it is held
to module names alone), each sentence offering `@<commit>` names its first
commit (the first with the module's go.mod at the root, where the history
can be read), each fenced `go run <module>/<dir>@latest` command names a
package under no directory that held a go.mod in HEAD's history (where the
history can be read), each `go run` command the top `## ` section of
CHANGELOG.md names as README.md's first command is the one README.md opens
with, each README and CHANGELOG.md opening-paragraph sentence on this
repository's tags matches the tags it carries (where they can be read), no
sentence of CHANGELOG.md's top section saying a result can still
differ by release quotes a timestamp verify_test.go writes, no sentence of that
section states a running total of tests, of a self-test or of fixtures, no
Python dependency site calls the Python verifier zero-dependency while requirements.txt names a package, each jcs-vectors
file describing canonicalize cites RFC 8785 Appendix G, none calls an RFC
8785 library a reference implementation or port, neither description of what
the byte-agreement gate runs says it runs no code from another repository,
every description of that gate names each verifier leg, every Version
pinning link names a commit, the reproduction steps match the generator, no
coordination link points at a closed issue, every statement of the TBS
numbers matches the vectors, the jcs-vectors README scopes signing to the
TBS projection, the Ed25519-only ACCEPT count matches the fixtures, the
workflow runs every script the layout calls a CI gate, the layout opens a
line with each top-level directory holding tracked files (where git can list
them) and with each test module the workflow runs, and names the format of
each schemas/*.schema.json file, README.md states no
version or date, holds no paragraph over 69 words and at most one over 60,
offers no donation, holds one paragraph under `## Bounty`,
and states each toolchain minimum above its first command,
every fenced `pip install` command passes --disable-pip-version-check, each
`Agent Trust <word>` name in the README text is one core.md uses, each
fixture count the kit section's sentences on what the kit sends and when it
exits 0 state is the number of fixtures, and that section's count for main
is the number of fixtures and its count for the commit its install line pins
is the number in that commit's tree (where the history can be read), 1
otherwise, 2 on an unknown argument.
"""

import argparse
import collections
import fnmatch
import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
# The pages README.md links that took its reference sections, read after it.
README_PAGES = tuple(pathlib.Path(p) for p in (
    "docs/scope.md",
    "docs/continuous-verification.md",
    "docs/fixtures.md",
    "docs/running-the-verifiers.md",
    "docs/reproducing-the-fixtures.md",
    "docs/version-pinning.md",
    "docs/versioning.md",
    "docs/sibling-repositories.md",
    "CONTRIBUTING.md",
))
# README.md read alone states no version or date; the pages above hold them.
# A three-part version (1.22.0, v0.4.1) or an ISO date (2026-10-01) matches.
# A two-part label such as "ATX v1.0" does not.
VERSION_OR_DATE = re.compile(r"v?[0-9]+\.[0-9]+\.[0-9]+|20[0-9]{2}-[0-9]{2}-[0-9]{2}")
# The README.md line the pattern was written for, as it was wrapped. The
# pattern must keep matching it, or the gate cannot fire on that text.
RETRACTED_DATE_LINE = ('not planned on 2026-06-15), "peer-cosigned conformance '
                       'fixtures comparable to')
FIXTURES = ROOT / "fixtures"
JCS_VECTORS = ROOT / "jcs-vectors" / "vectors"
# COSIGNERS.md tells an external cosigner what to observe before they sign.
# It stated 15 while fixtures/ held 20, because only README.md was gated here.
# A number a stranger is asked to verify against is exactly the number that
# must not be maintained by hand.
COSIGNERS = ROOT / "COSIGNERS.md"
# The verifiers compare verdicts, not bytes: an edit outside a fixture's signed
# payload still reports PASS. The expected-output section once said a modified
# fixture "shows up as one or more FAIL lines", which sent a reader to the
# verifiers for a check only MANIFEST.sha256 performs.
EXPECTED_OUTPUT = "### Expected output"
BYTE_CHECK = "shasum -a 256 -c MANIFEST.sha256"

# The Scope table listed "Threshold 2-of-3 cosignature path" as covered while
# no fixture states a required signature count and neither reference verifier
# reads one: both require every declared signature to verify and at least one
# to be present, so the threshold credential cut to one of its three
# signatures is accepted. A covered row that names a threshold is therefore a
# claim with no fixture behind it until some verifierState carries this field.
THRESHOLD_FIELD = "requiredSignatures"
THRESHOLD_CLAIM = re.compile(r"threshold|\b(?:\d+|k)-of-(?:\d+|n)\b", re.IGNORECASE)

# The Scope table listed Ed25519 signature verification as covered by "every
# fixture" while some fixtures reject at steps 0 to 4 (strict parse, schema
# version, expiry, revocation, trusted issuer), so neither reference verifier
# checks their signatures. Which fixtures reach step 5 follows from each
# fixture's expected outcome: ACCEPT, or a reject category from step 5 on. A
# category placed in neither map fails the check rather than being guessed.
EARLY_REJECT_STEP = {
    "PARSE_ERROR": 0,
    "UNSUPPORTED_VERSION": 1,
    "EXPIRED": 2,
    "REVOKED": 3,
    "REVOCATION_UNKNOWN": 3,
    "UNTRUSTED_ISSUER": 4,
}
# SIGNATURE_INVALID rejects at step 5, and INSUFFICIENT_SIGNER_AUTHORITIES at
# step 7, which counts signer authorities once every declared signature has
# verified: a fixture with either category reaches step 5.
SIGNATURE_STEP_REJECTS = {"SIGNATURE_INVALID", "INSUFFICIENT_SIGNER_AUTHORITIES"}
SIGNATURE_ROW = re.compile(r"signature verification", re.IGNORECASE)
EVERY_FIXTURE = re.compile(r"\b(?:every|all|each)\s+fixtures?\b", re.IGNORECASE)
N_OF_M = re.compile(r"\b(\d+) of (\d+)\b")

# The "What this suite does NOT verify" bullet on behavioral profiles. It runs
# from its lead-in to the next bullet or blank line.
BEHAVIORAL_BULLET = re.compile(
    r"^- Behavioral profile validation\.(.*?)(?=\n- |\n\s*\n|\Z)",
    re.MULTILINE | re.DOTALL,
)
# The sentence that bullet must carry while exactly the v1.1 fixtures hold the
# field. v1.1 signs JCS(TBS), whose projection includes behavioralProfile.
BEHAVIORAL_V11_CLAIM = "carried and signed in the v1.1 fixtures"

# A present-tense statement that criterion (c) is closed, matched over
# whitespace-collapsed text so a line wrap cannot hide it. The criterion may
# be written with or without its parentheses. The conditional form ("designed
# to close criterion (c) ... once") does not match.
_CRITERION_C = r"criterion\s+(?:\(c\)|c\b)"
CRITERION_C_CLAIM = re.compile(
    r"\b(?:closes|closed|satisfies|satisfied|meets|met|fulfils|fulfills|fulfilled)\s+"
    + _CRITERION_C
    + r"|\b" + _CRITERION_C
    + r"\s+(?:is|has\s+been)\s+(?:closed|satisfied|met|fulfilled)\b",
    re.IGNORECASE,
)
# The sentence README.md published before a second-party cosignature existed,
# with its original line wrap. The claim pattern must keep matching it, or the
# gate has stopped being able to fire on the text it was written for.
RETRACTED_CLAIM = "It closes criterion (c)\non the OpenA2A maturity bar"
# Other wordings of the same claim. The pattern missed the first two.
CRITERION_C_SYNONYMS = (
    "It fulfils criterion (c) on the OpenA2A maturity bar",
    "It closes criterion c on the OpenA2A maturity bar",
    "It fulfills\ncriterion (c)",
    "Criterion (c) has been met",
)
# The README's own wording, which states the claim as conditional.
CRITERION_C_CONDITIONAL = "It is designed to close\ncriterion (c) on the OpenA2A maturity bar"
REGISTRY_HEADING = "## Cosignature registry"

# The README called each fixture's `trustScore` (87.5) "composite output from
# the 9-factor algorithm specified in AIP-SPEC §6.1". No fixture carries the
# factor inputs that would produce it, and AIP-SPEC §6.1 states the composite
# on 0.0 to 1.0 while the fixtures use 0 to 100. The value is a placeholder,
# so the README may reproduce the weights but not call the value their output.
# Matched over whitespace-collapsed text so a line wrap cannot hide it.
TRUST_SCORE_CLAIM = re.compile(
    r"\b(?:output|result|computed|calculated|produced|derived)\s+"
    r"(?:from|of|by|with|using)\s+the\s+9-factor\s+(?:algorithm|formula|model)",
    re.IGNORECASE,
)
# The sentence README.md published, with its original line wrap. The claim
# pattern must keep matching it, or the gate cannot fire on the text it was
# written for.
RETRACTED_TRUST_CLAIM = (
    "is composite\noutput from the 9-factor algorithm specified in AIP-SPEC §6.1"
)
TRUST_HEADING = "### Trust scoring: 9-factor reference"
TRUST_PLACEHOLDER = "illustrative"

# jcs-vectors/README.md said v1.1 signing makes "every future field"
# integrity-protected. The TBS is an explicit projection: a member it does not
# name is unsigned, so a field added after signing leaves the signature valid
# and both verifiers report ACCEPT. A field is signed only once the spec adds it
# to the projection. Matched over whitespace-collapsed text.
JCS_README = ROOT / "jcs-vectors" / "README.md"
JCS_README_NAME = "jcs-vectors/README.md"
FUTURE_FIELD_CLAIM = re.compile(
    r"\b(?:every|any|all)\s+(?:future|new|later|unknown|added)\s+fields?\b",
    re.IGNORECASE,
)
# The sentence jcs-vectors/README.md published, with its original line wrap.
RETRACTED_FUTURE_CLAIM = (
    "`publisher`, and every future field become integrity-protected"
)
JCS_PROJECTION_RULE = re.compile(
    r"\bfield the spec adds to the TBS\s+projection\b", re.IGNORECASE
)

# The README's continuous-verification section says when the gates run. It said
# "on each push and pull request" while the workflow runs on pull requests and
# on pushes to main only, so a push to any other branch without a pull request
# ran no gate. The sentence is held to the workflow's `on:` block.
WORKFLOW = ROOT / ".github" / "workflows" / "conformance.yml"
WORKFLOW_NAME = ".github/workflows/conformance.yml"
CONTINUOUS = "## Continuous verification"
# The wording published before the triggers were gated.
RETRACTED_TRIGGERS = "on each push and pull request"
# A claim that every push runs the gates. Only true when push has no branch
# filter; "every push to `main`" does not match.
EVERY_PUSH_CLAIM = re.compile(r"\b(?:each|every|any|all)\s+push(?:es)?\b(?!\s+to\s)",
                              re.IGNORECASE)

# Each Ed25519 keypair the generator signs with is a vectors/*.json file whose
# `provenance.source` says where its seed comes from, and the README restates
# those sources in two places. Both listed RFC 8032 Tests 1, 2, 3 and 1024 only,
# while the trusted `partner.example` key two fixtures sign with is derived from
# a SHA-256 label. Each site must name every vector's source: an RFC 8032
# vector by its section and test number, any other vector by its source string.
VECTORS = ROOT / "vectors"
KEY_SOURCE_SITES = (
    ("README fixture conventions list",
     re.compile(r"^- Ed25519 keypair sources?:.*$", re.M)),
    ("README version-pinning table",
     re.compile(r"^\| Ed25519 keypair sources? \|.*$", re.M)),
)
RFC8032_SOURCE = re.compile(r"^RFC 8032 §(\d+(?:\.\d+)*)\b.*?\bTest (\d+)\b")
RFC8032_REF = re.compile(r"/rfc8032#section-(\d+(?:\.\d+)*)$")
# "Test 1", "Tests 2 / 3", "Tests 2 and 3", "Tests 1, 2, 3, 1024".
TEST_LIST = re.compile(r"\bTests?\s+(\d+(?:\s*(?:,|/|and)\s*\d+)*)")
# issuer-untrusted.json cited Test 1024 under §7.3, which holds the Ed25519ph
# vectors, while its own `ref` linked §7.1, where Test 1024 is. A source is
# held to the section its ref links.
RETRACTED_KEY_SOURCE = "RFC 8032 §7.3 Abbreviated Test 1024 (first 32 bytes)"
AUTHORITY_KEY_ID = re.compile(r"did:opena2a:authority:[\w.-]+#[\w-]+")


def load_key_vectors(root):
    """Return (vectors, failures): one dict per vectors/*.json file with its
    name, algorithm, keyId and provenance source and ref."""
    vectors, failures = [], []
    for path in sorted((root / "vectors").glob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            failures.append(f"vectors/{path.name} cannot be read as JSON ({exc})")
            continue
        if not isinstance(doc, dict):
            failures.append(f"vectors/{path.name} is not a JSON object")
            continue
        prov = doc.get("provenance")
        prov = prov if isinstance(prov, dict) else {}
        vectors.append({
            "name": path.name,
            "algorithm": doc.get("algorithm"),
            "keyId": doc.get("keyId"),
            "source": prov.get("source"),
            "ref": prov.get("ref"),
        })
    return vectors, failures


def fixture_key_ids(paths):
    """Every authority key id named anywhere in the given fixture files."""
    ids = set()
    for path in paths:
        ids.update(AUTHORITY_KEY_ID.findall(path.read_text(encoding="utf-8")))
    return ids


def key_source_failures(readme, vectors, used_key_ids):
    """Check every Ed25519 vector's provenance, and that both README key-source
    sites name it. `used_key_ids` are the key ids the fixtures name; each must
    be the keyId of a vector, or the key it names has no listed source."""
    failures = []
    known = {v["keyId"] for v in vectors}
    for key_id in sorted(used_key_ids - known):
        failures.append(f"fixtures name key {key_id}, which no vectors/*.json "
                        "provides, so its source is listed nowhere")
    ed25519 = [v for v in vectors if v["algorithm"] == "Ed25519"]
    if not ed25519:
        return failures + ["no Ed25519 keypair found in vectors/; refusing to "
                           "pass vacuously"]

    sites = []
    for label, pattern in KEY_SOURCE_SITES:
        found = pattern.findall(readme)
        if not found:
            failures.append(f"no {label} row found in README (pattern "
                            f"{pattern.pattern!r})")
        sites.extend((label, line) for line in found)

    for v in ed25519:
        where = f"vectors/{v['name']}"
        source = v["source"]
        if not isinstance(source, str) or not source.strip():
            failures.append(f"{where} has no provenance.source")
            continue
        rfc = RFC8032_SOURCE.match(source)
        if source.startswith("RFC 8032") and not rfc:
            failures.append(f"{where} source {source!r} names no `§N Test N`")
            continue
        if rfc:
            section, test = rfc.groups()
            link = RFC8032_REF.search(v["ref"] or "")
            if not link:
                failures.append(f"{where} cites RFC 8032 §{section} but its ref "
                                "links no RFC 8032 section")
            elif link.group(1) != section:
                failures.append(f"{where} cites RFC 8032 §{section} but its ref "
                                f"links §{link.group(1)}")
        for label, line in sites:
            if rfc:
                tests = {n for group in TEST_LIST.findall(line)
                         for n in re.findall(r"\d+", group)}
                named = f"RFC 8032 §{section}" in line and test in tests
                want = f"RFC 8032 §{section} Test {test}"
            else:
                named = source in line
                want = source
            if not named:
                failures.append(f"{label} does not name the key source of "
                                f"{where} ({v['keyId']}): {want}")
    return failures


# The two places a reader learns which ATX versions this suite covers. Both
# read "v1.0" while the fixtures, the vendored schema and the pinned spec were
# also v1.1. A version is covered when some fixture expects a credential of
# that atcVersion to ACCEPT: malformed-schema.json carries "2.0" only so that
# it is rejected as unsupported.
VERSION_PINNING = "## Version pinning"
SCHEMA_PIN_ROW = re.compile(r"^\| ATX schema \| ([^|\n]*) \|", re.M)
INTRO_SITE = "README intro paragraph"
PIN_SITE = f"README `{VERSION_PINNING}` `ATX schema` row"
ATX_VERSION = re.compile(r"\bv(\d+\.\d+)\b")

# The three places a reader learns what the Go verifier depends on. Each named
# cloudflare/circl alone after go.mod had come to require gowebpki/jcs for the
# v1.1 signed payload, so each is held to the direct requirements of go.mod.
GO_MOD = ROOT / "go.mod"
VERIFY_GO = ROOT / "verifiers" / "go" / "verifier" / "verify.go"
GO_MOD_NAME = "go.mod"
GO_HEADING = re.compile(r"^### Go\b.*$", re.M)
# A dependency-list item naming a module at a version: "- `<module> <version>`".
GO_MODULE_ITEM = re.compile(r"^- `([^`\s]+/[^`\s]+) (v[^`\s]+)`", re.M)
GO_PACKAGE_CLAUSE = re.compile(r"^package \w+", re.M)
GO_LIST_SITE = "README Go verifier dependency list"
GO_PIN_SITE = f"README `{VERSION_PINNING}` table"
GO_HEADER_SITE = "verifiers/go/verifier/verify.go header comment"


def accepted_versions(paths):
    """The atcVersion of every fixture whose expected verifyResult is ACCEPT."""
    versions = set()
    for path in paths:
        try:
            fx = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        atx = fx.get("atx") if isinstance(fx, dict) else None
        expected = fx.get("expected") if isinstance(fx, dict) else None
        if (isinstance(atx, dict) and isinstance(expected, dict)
                and expected.get("verifyResult") == "ACCEPT"
                and isinstance(atx.get("atcVersion"), str)):
            versions.add(atx["atcVersion"])
    return versions


def intro_paragraph(readme):
    """The first paragraph after the title, whitespace-collapsed, or None."""
    lines = readme.splitlines()
    starts = [i for i, line in enumerate(lines) if line.startswith("# ")]
    if not starts:
        return None
    para = []
    for line in lines[starts[0] + 1:]:
        if not line.strip():
            if para:
                break
            continue
        if line.startswith("#"):
            break
        para.append(line.strip())
    return " ".join(para) or None


def _versions(names):
    return " and ".join(f"v{v}" for v in sorted(names))


def version_label_failures(readme, versions):
    """Each README version label must name exactly the accepted versions."""
    if not versions:
        return ["no fixture expects a credential to ACCEPT; refusing to pass "
                "the README version labels vacuously"]
    pinning = section(readme, VERSION_PINNING)
    row = SCHEMA_PIN_ROW.search(pinning) if pinning is not None else None
    sites = ((INTRO_SITE, intro_paragraph(readme)),
             (PIN_SITE, row.group(1) if row else None))
    failures = []
    for where, text in sites:
        if text is None:
            failures.append(f"{where} not found; the ATX versions it names "
                            f"cannot be checked")
            continue
        named = set(ATX_VERSION.findall(text))
        problems = []
        if versions - named:
            problems.append(f"omits {_versions(versions - named)}")
        if named - versions:
            problems.append(f"names {_versions(named - versions)}, which no "
                            f"fixture expects to ACCEPT")
        if problems:
            failures.append(f"{where} {' and '.join(problems)}; the fixtures "
                            f"accept ATX {_versions(versions)}")
    return failures


def direct_requirements(go_mod):
    """Map each module a go.mod requires directly to its pinned version."""
    required = {}
    block = False
    for line in go_mod.splitlines():
        code, _, comment = line.partition("//")
        words = code.split()
        if words == ["require", "("]:
            block = True
            continue
        if words == [")"]:
            block = False
            continue
        if words[:1] == ["require"]:
            words = words[1:]
        elif not block:
            continue
        if len(words) == 2 and "indirect" not in comment:
            required[words[0]] = words[1]
    return required


def go_header(source):
    """The comment above a Go file's package clause."""
    clause = GO_PACKAGE_CLAUSE.search(source)
    return source[:clause.start()] if clause else ""


def _names(text, module):
    """Whether `text` names `module`, not a longer module name starting with it."""
    return re.search(re.escape(module) + r"(?![\w-])", text) is not None


def go_dependency_failures(readme, go_mod, verify_go):
    """Each place that states the Go verifier's dependencies must name every
    direct requirement of go.mod (None when a file is missing). The README
    sites state versions, so those must be the pinned ones; the verify.go
    header is prose, so it is checked for omissions only."""
    if go_mod is None:
        return [f"{GO_MOD_NAME} is missing; the Go verifier's stated "
                f"dependencies cannot be checked"]
    required = direct_requirements(go_mod)
    if not required:
        return [f"{GO_MOD_NAME} states no direct requirement; refusing to pass "
                f"the Go verifier's stated dependencies vacuously"]
    failures = []

    heading = GO_HEADING.search(readme)
    body = section(readme, heading.group(0)) if heading else None
    if body is None:
        failures.append(f"{GO_LIST_SITE} not found: README has no `### Go` section")
    else:
        listed = dict(GO_MODULE_ITEM.findall(body))
        for module, version in sorted(required.items()):
            if module not in listed:
                failures.append(f"{GO_LIST_SITE} omits `{module} {version}`, "
                                f"which {GO_MOD_NAME} requires")
            elif listed[module] != version:
                failures.append(f"{GO_LIST_SITE} states `{module} {listed[module]}` "
                                f"but {GO_MOD_NAME} pins {version}")
        for module in sorted(set(listed) - set(required)):
            failures.append(f"{GO_LIST_SITE} lists `{module}`, which "
                            f"{GO_MOD_NAME} does not require directly")

    pinning = section(readme, VERSION_PINNING)
    if pinning is None:
        failures.append(f"{GO_PIN_SITE} not found; the Go module versions it "
                        f"states cannot be checked")
    else:
        rows = [[c.strip() for c in line.strip().strip("|").split("|")]
                for line in pinning.splitlines() if line.startswith("|")]
        for module, version in sorted(required.items()):
            stated = [r[1] for r in rows if len(r) >= 3 and _names(r[2], module)]
            if not stated:
                failures.append(f"{GO_PIN_SITE} has no row for {module}, which "
                                f"{GO_MOD_NAME} pins at {version}")
            for found in stated:
                if found != version:
                    failures.append(f"{GO_PIN_SITE} states {module} {found} but "
                                    f"{GO_MOD_NAME} pins {version}")

    if verify_go is None:
        failures.append(f"{GO_HEADER_SITE} not found: verifiers/go/verifier/verify.go "
                        f"is missing")
    else:
        header = go_header(verify_go)
        for module in sorted(required):
            if not _names(header, module):
                failures.append(f"{GO_HEADER_SITE} does not name {module}, "
                                f"which {GO_MOD_NAME} requires")
    return failures


# The README offers `go run <module>/verifiers/go@<commit>`. That form resolves
# only at a commit whose go.mod at the repository root declares the module;
# before that commit verifiers/go was a module of its own, and `go run` of
# `@d8887e6` exited 1. The README said `@<commit>` runs the verifier of "that
# commit" with no first commit named, so each sentence offering it must name
# one ("for `<commit>` or a later commit"), and that commit is held to the
# history when the checkout has it.
COMMIT_FORM = "`@<commit>`"
START_CLAIM = re.compile(r"\bfor\s+`([0-9a-f]{7,40})`\s+or\s+(?:a|any)\s+later\s+commit\b")
GO_MODULE = re.compile(r"^module[ \t]+(\S+)", re.M)
START_SITE = f"README {COMMIT_FORM} sentence"


def _history_git(root):
    """A function running one git command in `root` with every GIT_*
    variable removed and git not let look for a repository above `root`, so
    a copy of the tree outside the repository reads as having no history."""
    env = {name: value for name, value in os.environ.items()
           if not name.startswith("GIT_")}
    env["GIT_CEILING_DIRECTORIES"] = str(pathlib.Path(root).resolve().parent)

    def git(*args):
        return subprocess.run(["git", *args], cwd=root, env=env,
                              capture_output=True, text=True, check=False)
    return git


def first_module_commit(root, go_mod):
    """The id of the oldest commit in HEAD's history whose go.mod at the root
    declares the module `go_mod` declares, or None when it cannot be read: no
    module line, git cannot run, `root` is not a repository's top level, or
    the clone is shallow (its oldest commit is where the clone was cut).

    git runs with every GIT_* variable removed and is not let look for a
    repository above `root`, so a copy of the tree outside the repository
    reads as having no history."""
    module = GO_MODULE.search(go_mod or "")
    if module is None:
        return None
    git = _history_git(root)
    try:
        shallow = git("rev-parse", "--is-shallow-repository")
        if shallow.returncode != 0 or shallow.stdout.strip() != "false":
            return None
        listed = git("rev-list", "--reverse", "HEAD", "--", GO_MOD_NAME)
        if listed.returncode != 0:
            return None
        for commit in listed.stdout.split():
            shown = git("show", f"{commit}:{GO_MOD_NAME}")
            found = GO_MODULE.search(shown.stdout) if shown.returncode == 0 else None
            if found is not None and found.group(1) == module.group(1):
                return commit
    except OSError:
        return None
    return None


def module_start_failures(readme, start):
    """Each sentence of the README that offers `@<commit>` must name the first
    commit the form runs from; when `start` (first_module_commit()) is known,
    the commit named must be that one."""
    failures = []
    for sentence in statements(readme):
        if COMMIT_FORM not in sentence:
            continue
        named = START_CLAIM.search(sentence)
        if named is None:
            failures.append(
                f"{START_SITE} names no first commit the form runs from "
                f"(\"for `<commit>` or a later commit\"); before the first "
                f"commit whose {GO_MOD_NAME} at the root declares the module, "
                f"`go run` cannot resolve the verifier: {sentence!r}")
        elif start is not None and not start.startswith(named.group(1)):
            failures.append(
                f"{START_SITE} names `{named.group(1)}` as the first commit the "
                f"form runs from, but the first commit in HEAD's history whose "
                f"{GO_MOD_NAME} at the root declares the module is {start[:7]} "
                f"({start})")
    return failures


# README.md opened with `go run <module>/verifiers/go@latest`, which exited 1
# through the default module proxy: before go.mod moved to the root,
# verifiers/go held a go.mod of its own declaring another module path, and the
# proxy answers `<module>/verifiers/go@latest` with a version of that module it
# stored. go run tries the longest module path first and stops on the path
# mismatch. A stored version cannot be removed, so the package a fenced
# `go run <module>/<dir>@latest` command names must lie under no directory that
# held a go.mod.
FENCED = re.compile(r"^```[^\n]*\n(.*?)^```", re.M | re.S)
LATEST_RUN = re.compile(r"\bgo run (\S+?)@latest\b")
LATEST_SITE = "README `go run <module>/<dir>@latest` command"


def nested_module_dirs(root):
    """Each directory other than the root whose go.mod appears in HEAD's
    history, sorted, or None when it cannot be read: git cannot run, `root` is
    not a repository's top level, or the clone is shallow (a go.mod removed
    before the commit the clone was cut at is not in it)."""
    git = _history_git(root)
    try:
        shallow = git("rev-parse", "--is-shallow-repository")
        if shallow.returncode != 0 or shallow.stdout.strip() != "false":
            return None
        listed = git("log", "--format=", "--name-only", "HEAD", "--",
                     f":(glob)**/{GO_MOD_NAME}")
        if listed.returncode != 0:
            return None
    except OSError:
        return None
    return sorted({str(pathlib.PurePosixPath(p).parent)
                   for p in listed.stdout.split() if p != GO_MOD_NAME})


def latest_run_failures(readme, go_mod, nested):
    """Each `go run <import path>@latest` in a fenced block of the README and
    its pages that names a package of the module go.mod declares must name
    one under no directory of `nested` (nested_module_dirs()). With no module
    line, or `nested` None, nothing is checked."""
    module = GO_MODULE.search(go_mod or "")
    if module is None or nested is None:
        return []
    module = module.group(1)
    failures = []
    commands = [path for block in FENCED.findall(readme)
                for path in LATEST_RUN.findall(block)]
    for path in dict.fromkeys(commands):
        if not path.startswith(module + "/"):
            continue
        rel = path[len(module) + 1:]
        for directory in nested:
            if rel == directory or rel.startswith(directory + "/"):
                failures.append(
                    f"{LATEST_SITE} `go run {path}@latest` names a package under "
                    f"{directory}, which held a {GO_MOD_NAME} of its own in HEAD's "
                    f"history; the module proxy can answer "
                    f"`{module}/{directory}@latest` with that module, and go run "
                    f"exits 1 when its {GO_MOD_NAME} declares another path")
    return failures


# CHANGELOG.md's Unreleased section still said `go run
# <module>/verifiers/go@latest` "runs the Go verifier with nothing cloned, and
# is README.md's first command" once README.md opened with `go run
# <module>/cmd/atx-verify@latest`, and the older command exits 1 through the
# module proxy (LATEST_SITE above). Each `go run` command a sentence of the
# top section names as README.md's first command must be the one README.md
# opens with. The top section is the first `## ` section, whatever its heading
# says: finding it by the heading `## Unreleased` alone, the check read no
# sentence once that section was retitled `## v0.1.0`. The sections below it
# record past commits and are not held to it.
CHANGELOG = ROOT / "CHANGELOG.md"
CHANGELOG_NAME = "CHANGELOG.md"
SECTION_HEADING = "## "
FIRST_COMMAND_CLAIM = re.compile(r"\bREADME(?:\.md)?['’]s\s+first\s+command\b")
CODE_SPAN = re.compile(r"`([^`]*)`")
# A code span holding a `go run` command, with or without a `cd <dir> && `
# prefix. One holding a placeholder other than <module>, such as `go run
# <import path>@<version>`, names a form of command and is not held.
GO_RUN_COMMAND = re.compile(r"(?:cd [^\s&;|]+ && )?go run \S.*")
CD_PREFIX = re.compile(r"cd [^\s&;|]+ && (.+)")
PLACEHOLDER = re.compile(r"<(?!module>)[^<>\s][^<>]*>")
# A lookbehind that fails just after the `.` that closes `e.g.` or `i.e.`, in
# either letter case (#352), or one of MID_SENTENCE_ABBREVIATIONS, in lower
# case or capitalized (#354), so a sentence break read there ends no
# sentence; statements() and top_section() both split with it. Each of these
# abbreviations introduces what follows it. `etc.`, which can close a
# sentence, and a `.` after another word still end one. One of
# MID_SENTENCE_ABBREVIATIONS is read only as a word of its own, not after a
# letter, a digit, `_` or a `.`: `replica.` and the dotted name
# `example.ca.` end a sentence.
MID_SENTENCE_ABBREVIATIONS = ("incl.", "approx.", "ca.", "cf.", "viz.")
NOT_AN_ABBREVIATION = r"(?<!\b[Ee]\.[Gg]\.)(?<!\b[Ii]\.[Ee]\.)" + "".join(
    rf"(?<!(?<![\w.])[{word[0].upper()}{word[0]}]{re.escape(word[1:])})"
    for word in MID_SENTENCE_ABBREVIATIONS)
# A sentence ends at `.`, `!` or `?` and a blank outside a code span: a span
# is matched whole and passed over, so `go run . ../../fixtures` is not split.
# It does not end where NOT_AN_ABBREVIATION fails, at the `.` closing `e.g.`,
# `i.e.` or one of MID_SENTENCE_ABBREVIATIONS (#355). Split at the one closing
# `i.e.`, the list item opening with the span `go run
# <module>/verifiers/go@latest` and going on `runs the Go verifier, i.e. with
# nothing cloned, and is README.md's first command` was read as two
# sentences, the first holding the span and the second the words that name
# README.md's first command, and the check passed it.
SENTENCE_BREAK = re.compile(rf"`[^`]*`|(?<=[.!?]){NOT_AN_ABBREVIATION}\s+")
# A paragraph ends at a blank line, and a list item where the next one opens.
ITEM_BREAK = re.compile(r"\n[ \t]*\n|\n(?=[ \t]*[-*+][ \t])")
FIRST_COMMAND_SITE = f"{CHANGELOG_NAME} top-section sentence"
# The sentence the check was written for, as it was wrapped. The check must
# keep failing it while README.md opens with another command.
RETRACTED_FIRST_COMMAND = (
    "- `go run github.com/opena2a-standards/atx-conformance/verifiers/go@latest`\n"
    "  runs the Go verifier with nothing cloned, and is README.md's first\n"
    "  command.")


def first_command(front_page):
    """The command README.md, read alone, opens with: the first line of its
    first fenced block that is not blank, or None when there is none."""
    block = FENCED.search(front_page or "")
    lines = block.group(1).split("\n") if block else []
    return next((line.strip() for line in lines if line.strip()), None)


def top_heading_at(lines):
    """The index in `lines` of the first `## ` heading, or None."""
    return next((i for i, line in enumerate(lines) if line.startswith(SECTION_HEADING)),
                None)


def top_section(changelog):
    """The heading of the top section of `changelog`, its first `## ` section
    whatever the heading says, and each sentence of that section, up to the
    next heading of level 1 or 2, on one line; None when it has no `## `
    heading. A paragraph or list item never shares a sentence with the next,
    a code span is never split, and a sentence ends where SENTENCE_BREAK
    matches, so not after `e.g.`, `i.e.` or one of
    MID_SENTENCE_ABBREVIATIONS."""
    lines = changelog.split("\n")
    at = top_heading_at(lines)
    if at is None:
        return None
    body = []
    for line in lines[at + 1:]:
        if re.match(r"#{1,2} ", line):
            break
        body.append(line)
    sentences = []
    for item in ITEM_BREAK.split("\n".join(body)):
        flat = " ".join(item.split())
        start = 0
        for found in SENTENCE_BREAK.finditer(flat):
            if not found.group(0).startswith("`"):
                sentences.append(flat[start:found.start()])
                start = found.end()
        if flat[start:]:
            sentences.append(flat[start:])
    return lines[at].rstrip(), sentences


def changelog_first_command_failures(changelog, front_page, go_mod):
    """Each `go run` code span in a sentence of CHANGELOG.md's top section
    (top_section()) that names README.md's first command must be the command
    first_command() reads from README.md, with or without its `cd <dir> && `
    prefix; `<module>` in a span reads as the module go.mod declares, and a
    span holding another placeholder is passed over. `changelog` is None when
    the file is missing. A file with no `## ` heading is a failure, so the
    check does not pass having read no section."""
    if changelog is None:
        return [f"{CHANGELOG_NAME} is missing; the commands its top section "
                f"names as README.md's first command cannot be checked"]
    top = top_section(changelog)
    if top is None:
        return [f"{CHANGELOG_NAME} has no `{SECTION_HEADING}` heading; the commands "
                f"its top section names as README.md's first command cannot be "
                f"checked"]
    first = first_command(front_page)
    named = set()
    if first is not None:
        bare = CD_PREFIX.fullmatch(first)
        named = {first, bare.group(1)} if bare else {first}
    module = GO_MODULE.search(go_mod or "")
    failures = []
    for sentence in top[1]:
        if not FIRST_COMMAND_CLAIM.search(sentence):
            continue
        for span in CODE_SPAN.findall(sentence):
            if not GO_RUN_COMMAND.fullmatch(span) or PLACEHOLDER.search(span):
                continue
            command = span.replace("<module>", module.group(1)) if module else span
            if command not in named:
                failures.append(
                    f"{FIRST_COMMAND_SITE} names `{span}` as README.md's first "
                    f"command, but README.md opens with "
                    + (f"`{first}`" if first is not None else "no fenced block")
                    + f": {sentence!r}")
    return failures


# README.md said `@latest` resolves to the highest release tag of this
# repository that the Go module proxy reports, and CHANGELOG.md's opening
# paragraph said `v0.1.0` is this repository's first tag, while the repository
# carried no tag and `go list -m <module>@latest` answered a pseudo-version of
# a commit on main. Where the tags can be read, each sentence of the README and
# of CHANGELOG.md's opening paragraph (the text above its first `## ` heading)
# is held to them: one naming a tag as this repository's must name one the
# repository carries; while it carries no version tag, one saying what
# `@latest` resolves to must name the pseudo-version; once it carries one, a
# sentence saying the repository has or carries no tag, with up to two words
# before `tag` (no release tag, no Go version tag: UNTAGGED_CLAIM), fails.
# The sections below the opening paragraph record past changes and are not
# held to it.
#
# Once the repository carried `kit-2026-11-14`, a tag that names no version,
# docs/running-the-verifiers.md still said the repository has no release tag
# and no tags and that `go run` resolves a commit to a pseudo-version when the
# commit has no tag, and CHANGELOG.md's opening said the repository carries no
# tag yet, while `go list -m <module>@<commit>` answered a pseudo-version for
# the commit that tag names. So the check reads every tag: while the
# repository carries one, a sentence matching UNTAGGED_CLAIM fails, unless it
# says the repository has or carries no version tag or no Go version tag
# (NO_VERSION_TAG_CLAIM) and none of the tags names a version; and while it
# carries one that names no version, a sentence naming a pseudo-version that
# says a commit has or carries no tag or no release tag (UNTAGGED_COMMIT_CLAIM)
# fails.
VERSION_TAG = re.compile(r"v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?")
TAG_CLAIM = re.compile(
    r"`(v\d+\.\d+\.\d+[0-9A-Za-z.+-]*)`\s+is\s+(?:this|the)\s+repository['’]s\s+"
    r"(?:[\w-]+\s+){0,2}tag\b")
LATEST_RESOLVES = re.compile(r"`@latest`\s+resolves\s+to\b")
PSEUDO_VERSION = "pseudo-version"
UNTAGGED_CLAIM = re.compile(
    r"\brepository\s+(?:has|carries)\s+no\s+(?:[\w-]+\s+){0,2}tags?\b")
NO_VERSION_TAG_CLAIM = re.compile(
    r"\brepository\s+(?:has|carries)\s+no\s+(?:Go\s+)?version\s+tags?\b")
UNTAGGED_COMMIT_CLAIM = re.compile(
    r"\bcommits?\s+(?:that\s+|which\s+)?(?:has|have|carries|carry)\s+no\s+"
    r"(?:release\s+)?tags?\b", re.IGNORECASE)
TAG_SITE = f"README or {CHANGELOG_NAME} opening-paragraph sentence on this repository's tags"
# The two sentences the check was written for, as they were wrapped.
RETRACTED_LATEST = (
    "`@latest` resolves to the highest release tag of this\n"
    "repository that the Go module proxy reports.")
RETRACTED_FIRST_TAG = (
    "`v0.1.0` is this repository's first tag, and the section of that name lists\n"
    "changes it carries; the section below it, named for commit `e2f9dc4`, lists\n"
    "the fixtures that commit changed.")


def repository_tags(root):
    """Every tag of the repository at `root`, sorted, or None when they cannot
    be read: git cannot run, `root` is not a repository's top level, or the
    clone is shallow (cut at one commit, a clone's tags are not a reading of
    the repository's)."""
    git = _history_git(root)
    try:
        shallow = git("rev-parse", "--is-shallow-repository")
        if shallow.returncode != 0 or shallow.stdout.strip() != "false":
            return None
        listed = git("for-each-ref", "--format=%(refname)", "refs/tags/")
        if listed.returncode != 0:
            return None
    except OSError:
        return None
    return sorted(ref[len("refs/tags/"):] for ref in listed.stdout.split())


def version_names(tags):
    """The names in `tags` that name a version (`v1.2.3`, `v1.2.3-rc.1`), in
    the order `tags` lists them."""
    return [tag for tag in tags if VERSION_TAG.fullmatch(tag)]


def version_tags(root):
    """The tags of the repository at `root` that name a version, sorted, or
    None when repository_tags() cannot read the repository's tags."""
    tags = repository_tags(root)
    return None if tags is None else version_names(tags)


def carried_tags(tags):
    """How a failure and the closing line name `tags` (repository_tags()):
    each tag, and which of them name a version."""
    if not tags:
        return "no tag"
    version = version_names(tags)
    plural = "s" if len(tags) > 1 else ""
    if len(version) == len(tags):
        return f"the version tag{plural} {', '.join(tags)}"
    if not version:
        return f"the tag{plural} {', '.join(tags)} and no version tag"
    return (f"the tags {', '.join(tags)}, of which {', '.join(version)} "
            f"name{'s' if len(version) == 1 else ''} a version")


def changelog_opening(changelog):
    """The text of `changelog` above its first `## ` heading, the whole text
    when it has none, and "" when it is None."""
    lines = (changelog or "").split("\n")
    at = top_heading_at(lines)
    return "\n".join(lines if at is None else lines[:at])


def release_tag_failures(readme, changelog, tags):
    """Each sentence of the README and of CHANGELOG.md's opening paragraph
    (changelog_opening()) held to `tags`, every tag the repository carries
    (repository_tags()): one naming a tag as this repository's must name one
    of `tags` that names a version; while none of `tags` names a version, one
    saying what `@latest` resolves to must name the pseudo-version. While
    `tags` holds a tag, one matching UNTAGGED_CLAIM fails, unless each claim
    it matches also matches NO_VERSION_TAG_CLAIM and none of `tags` names a
    version; and while it holds one that names no version, one that names a
    pseudo-version and matches UNTAGGED_COMMIT_CLAIM fails. With `tags` None
    nothing is checked."""
    if tags is None:
        return []
    version = version_names(tags)
    unversioned = [tag for tag in tags if tag not in version]
    carried = carried_tags(tags)
    say_go_version = "" if version else "; say it has no Go version tag"
    failures = []
    sentences = [*statements(readme), *statements(changelog_opening(changelog))]
    for sentence in dict.fromkeys(sentences):
        for tag in TAG_CLAIM.findall(sentence):
            if tag not in version:
                failures.append(
                    f"{TAG_SITE} names `{tag}` as a tag of this repository, but "
                    f"the repository carries {carried}: {sentence!r}")
        if not version and LATEST_RESOLVES.search(sentence) and PSEUDO_VERSION not in sentence:
            failures.append(
                f"{TAG_SITE} says what `@latest` resolves to and names no "
                f"{PSEUDO_VERSION}, but the repository carries no version tag, so "
                f"`@latest` resolves to a {PSEUDO_VERSION} of a commit on the "
                f"default branch: {sentence!r}")
        if tags and any(version or not NO_VERSION_TAG_CLAIM.fullmatch(claim.group(0))
                        for claim in UNTAGGED_CLAIM.finditer(sentence)):
            failures.append(
                f"{TAG_SITE} says the repository has no tag, but it carries "
                f"{carried}{say_go_version}: {sentence!r}")
        if (unversioned and PSEUDO_VERSION in sentence.lower()
                and UNTAGGED_COMMIT_CLAIM.search(sentence)):
            failures.append(
                f"{TAG_SITE} gives a {PSEUDO_VERSION} to a commit with no tag, but "
                f"the repository carries {carried}, and `go list -m` resolves a "
                f"commit whose only tag names no version to a {PSEUDO_VERSION} "
                f"too; say the commit has no Go version tag: {sentence!r}")
    return failures


# The comment above versionLine in verifiers/go/verifier/verify.go said the
# version `go run <module>/cmd/atx-verify@<version>` resolves is the commit's
# release tag "or a pseudo-version naming the commit when it has no tag", and
# the comment above version_line() in scripts/kit/assemble.sh called the commit
# Go stamps that way "an untagged commit" (#386). Go resolves a commit to a
# pseudo-version unless the commit carries a Go version tag, so commit
# `a38e000`, whose only tag is `kit-2026-11-14`, resolves to the pseudo-version
# v0.0.0-20261112212443-a38e00017076. release_tag_failures() holds the README,
# its pages and CHANGELOG.md's opening to that wording (#375) and reads no
# comment. So each sentence of a whole-line comment in SOURCE_TAG_SITES that
# names a pseudo-version, by that word or by the version form Go builds, names
# a commit, and says a commit has no tag, carries no tag or is untagged, fails.
# This rule reads none of the repository's tags: these comments state Go's
# resolution rule, which does not depend on the tags this repository carries,
# so a shallow clone is held to it too.
#
# PSEUDO_VERSION_FORM, NAMES_A_COMMIT, the two claim patterns below and
# UNTAGGED_COMMIT_CLAIM matched their words in lower case only, and
# release_tag_failures() looked for the pseudo-version the same way. So the
# comments `// Untagged commits resolve to a pseudo-version.`, `// Commits that
# carry no tag resolve to a pseudo-version.`, `// Pseudo-versions name untagged
# commits.` and `// It has no tag, so Go resolves the commit to a
# pseudo-version.` passed, and so did the README sentences `Commits that carry
# no tag resolve to a pseudo-version.` and `Pseudo-versions name commits that
# have no tag.` (#389). Each pattern matches in either letter case, and
# release_tag_failures() looks for the pseudo-version in the lower-cased
# sentence.
GO_TAG_SITE = "verifiers/go/verifier/verify.go"
ASSEMBLE_TAG_SITE = "scripts/kit/assemble.sh"
SOURCE_TAG_SITES = (
    GO_TAG_SITE,
    "interop/suite.go",
    ASSEMBLE_TAG_SITE,
    "docs/demo/record-atx-verify.sh",
)
# A whole-line comment, Go's `//` or a shell or Python `#`, with the marker and
# one blank after it removed. A `//` or `#` inside a string literal does not
# open its line, so a line holding one is not read as a comment; neither is a
# line of a `/* ... */` block, which these files do not use for prose.
COMMENT_LINE = re.compile(r"[ \t]*(?://|#)[ \t]?(.*)")
# A pseudo-version named by that word, or written as Go builds it.
PSEUDO_VERSION_FORM = re.compile(rf"{PSEUDO_VERSION}|\bv0\.0\.0-", re.IGNORECASE)
NAMES_A_COMMIT = re.compile(r"\bcommits?\b", re.IGNORECASE)
# The two shapes of the claim that UNTAGGED_COMMIT_CLAIM does not match: a
# pronoun standing for the commit, and the word untagged.
UNTAGGED_PRONOUN_CLAIM = re.compile(
    r"\bit\s+(?:has|carries)\s+no\s+(?:release\s+)?tags?\b", re.IGNORECASE)
UNTAGGED_WORD_CLAIM = re.compile(r"\buntagged\b", re.IGNORECASE)
SOURCE_TAG_SITE = "comment on the version `go run` resolves in"


def comment_prose(source):
    """Each run of adjacent whole-line comments in `source` as one block, the
    markers removed, so statements() reads a sentence a comment wrapped over
    several lines whole. A line that is not a whole-line comment ends the run,
    so two runs are never read as one sentence."""
    runs, run = [], []
    for line in source.split("\n"):
        body = COMMENT_LINE.fullmatch(line)
        if body is None:
            if run:
                runs.append(" ".join(run))
                run = []
            continue
        run.append(body.group(1).strip())
    if run:
        runs.append(" ".join(run))
    return runs


def source_tag_failures(comments):
    """Each sentence of a whole-line comment of a file in SOURCE_TAG_SITES
    (comment_prose()) that names a pseudo-version and a commit and says a
    commit has no tag, carries no tag or is untagged. `comments` maps each site
    to its text, None when the file is missing."""
    failures = []
    for site in SOURCE_TAG_SITES:
        text = comments.get(site)
        if text is None:
            failures.append(
                f"{site} is missing; what its comments say about the version "
                f"`go run` resolves cannot be checked")
            continue
        for run in comment_prose(text):
            for sentence in statements(run):
                if not (PSEUDO_VERSION_FORM.search(sentence)
                        and NAMES_A_COMMIT.search(sentence)):
                    continue
                if not (UNTAGGED_COMMIT_CLAIM.search(sentence)
                        or UNTAGGED_PRONOUN_CLAIM.search(sentence)
                        or UNTAGGED_WORD_CLAIM.search(sentence)):
                    continue
                failures.append(
                    f"{SOURCE_TAG_SITE} {site} gives a {PSEUDO_VERSION} to a commit "
                    f"with no tag, but Go resolves a commit to a {PSEUDO_VERSION} "
                    f"unless the commit carries a Go version tag, a tag named for a "
                    f"semantic version; say the commit has no Go version tag: "
                    f"{sentence!r}")
    return failures


# CHANGELOG.md's #259 entry said that outside the RFC 3339 layout the Go
# verifier's error "can still differ by release", built with Go 1.22.12 naming
# the extra text in an issuedAt of 2099-12-31T23:59:59+25:00x, while its #266
# entry said the verifier gives the offset's error there under Go 1.22 too and
# verify_test.go expected that error of the timestamp. A sentence of the top
# section that says a result can still differ by release, or still differs
# between Go releases (RELEASE_DIFFERENCE_CLAIM), may quote, as a code span, no
# timestamp verify_test.go writes as a string literal: what those tests expect
# of a timestamp does not depend on the Go release that runs them, so a release
# under which the result on one differs fails `go test`. A sentence saying the
# result differed until a later change is not such a sentence.
VERIFY_GO_TEST = ROOT / "verifiers" / "go" / "verifier" / "verify_test.go"
VERIFY_GO_TEST_NAME = "verifiers/go/verifier/verify_test.go"
RELEASE_DIFFERENCE_CLAIM = re.compile(
    r"\b(?:(?:can|may)\s+(?:still\s+)?differ|still\s+differs?)\s+(?:by|between|across)\s+"
    r"(?:the\s+)?(?:Go\s+)?releases?\b", re.IGNORECASE)
# One Go token that can hold a quote: an interpreted string literal, a raw one,
# a rune literal, or a comment. Matched in one pass, so a quote inside a
# comment or a `//` inside a string is read as part of that token.
GO_QUOTED = re.compile(
    r'"(?P<interpreted>(?:[^"\\\n]|\\.)*)"|`(?P<raw>[^`]*)`'
    r"|'(?:[^'\\\n]|\\.)+'|//[^\n]*|/\*.*?\*/", re.S)
# A string literal that is a timestamp whole: a date, a T and no blank.
TIMESTAMP_LITERAL = re.compile(r"[+-]?\d{4,}-\d{2}-\d{2}[Tt]\S*")
RELEASE_DIFFERENCE_SITE = f"{CHANGELOG_NAME} top-section sentence on the Go release"
# The sentence the check was written for, as it was wrapped, and the timestamp
# it quotes.
RETRACTED_RELEASE_DIFFERENCE = (
    "Outside the RFC 3339 layout the\n"
    "  error can still differ by release: built with Go 1.22.12 the verifier\n"
    "  names the extra text in an `issuedAt` of `2099-12-31T23:59:59+25:00x`,\n"
    "  and built with Go 1.23.0 or Go 1.26.3 the offset.")
RETRACTED_DIFFERENCE_TIMESTAMP = "2099-12-31T23:59:59+25:00x"


def go_test_timestamps(source):
    """The timestamps `source`, Go source text, writes as a whole string
    literal, interpreted or raw, outside comments; an empty set when it is
    None."""
    found = set()
    for token in GO_QUOTED.finditer(source or ""):
        text = token.group("interpreted")
        if text is None:
            text = token.group("raw")
        if text is not None and TIMESTAMP_LITERAL.fullmatch(text):
            found.add(text)
    return found


def release_difference_failures(changelog, verify_go_test):
    """Each sentence of CHANGELOG.md's top section (top_section()) that says
    a result can still differ by release (RELEASE_DIFFERENCE_CLAIM) must
    quote, as a code span, no timestamp go_test_timestamps() reads from
    verify_test.go. `verify_go_test` is None when that file is missing, which
    is a failure. A CHANGELOG.md that is missing or has no `## ` heading has
    no top section to hold here; the first-command check reports it."""
    if verify_go_test is None:
        return [f"{VERIFY_GO_TEST_NAME} is missing; a {CHANGELOG_NAME} top-section "
                f"sentence saying a result can still differ by release cannot be held "
                f"to the timestamps its tests write"]
    top = top_section(changelog) if changelog is not None else None
    if top is None:
        return []
    held = go_test_timestamps(verify_go_test)
    failures = []
    for sentence in top[1]:
        if not RELEASE_DIFFERENCE_CLAIM.search(sentence):
            continue
        for span in dict.fromkeys(CODE_SPAN.findall(sentence)):
            if span in held:
                failures.append(
                    f"{RELEASE_DIFFERENCE_SITE} says the result on `{span}` can still "
                    f"differ by release, but {VERIFY_GO_TEST_NAME} writes that "
                    f"timestamp, and what its tests expect of it does not depend on "
                    f"the Go release; say which change made the result the same: "
                    f"{sentence!r}")
    return failures


# The places that say what the vendored RFC 8785 serializer means for the
# Python verifier's dependencies: the jcs-vectors README's Python row and the
# docstring of each copy of the serializer. All three called the verifier
# zero-dependency while requirements.txt names cryptography and dilithium-py.
# The serializer adds no dependency; the verifier still has those two.
PY_REQUIREMENTS = ROOT / "verifiers" / "python" / "requirements.txt"
PY_REQUIREMENTS_NAME = "verifiers/python/requirements.txt"
PY_DEPENDENCY_SITES = (
    "jcs-vectors/README.md",
    "verifiers/python/rfc8785.py",
    "jcs-vectors/python/rfc8785.py",
)
# A requirement line opens with the package name; comments and `-r`-style
# options open with another character. The indent is `[ \t]*`: `\s*` also
# matches newlines, so under re.M every line start in a run of blank lines
# rescanned the rest of the run, and 20,000 blank lines took 2 s.
PY_REQUIREMENT = re.compile(r"^[ \t]*([A-Za-z0-9][A-Za-z0-9._-]*)", re.M)
ZERO_DEPENDENCY = re.compile(r"\bzero[- ]dep", re.I)


def python_requirements(requirements):
    """The package names a requirements.txt lists, in order."""
    return PY_REQUIREMENT.findall(requirements)


# A sentence of statements() ends at `.`, `!` or `?` and a blank, but not at
# the `.` that closes `e.g.` or `i.e.`, in either letter case (#352), or one
# of MID_SENTENCE_ABBREVIATIONS, in lower case or capitalized (#354), where
# NOT_AN_ABBREVIATION fails. Split there, `The kit sends each fixture built
# into it (e.g. all 41) to your verifier` was read as two sentences, the
# first holding the words the kit section's sentence is found by and the
# second the count, and the check on that sentence passed it with fixtures/
# holding 44; so was `The kit sends each fixture built into it (incl. 41 that
# must fail) to your verifier`.
STATEMENT_BREAK = re.compile(rf"(?<=[.!?]){NOT_AN_ABBREVIATION}\s+")


def statements(text):
    """Each sentence of `text` on one line, and each table row as one. A
    sentence ends where STATEMENT_BREAK matches, so not after `e.g.`, `i.e.`
    or one of MID_SENTENCE_ABBREVIATIONS."""
    for block in re.split(r"\n\s*\n", text):
        if block.lstrip().startswith("|"):
            yield from (line.strip() for line in block.splitlines())
        else:
            yield from STATEMENT_BREAK.split(" ".join(block.split()))


def python_dependency_failures(requirements, texts):
    """No site may call the Python verifier zero-dependency while
    requirements.txt (None when missing) names a package. `texts` maps each of
    PY_DEPENDENCY_SITES to its text, None when the file is missing. A
    zero-dependency statement about the serializer alone is true and passes."""
    if requirements is None:
        return [f"{PY_REQUIREMENTS_NAME} is missing; the Python verifier's "
                f"stated dependencies cannot be checked"]
    packages = python_requirements(requirements)
    failures = []
    for site in PY_DEPENDENCY_SITES:
        text = texts.get(site)
        if text is None:
            failures.append(f"{site} is missing; what it says about the Python "
                            f"verifier's dependencies cannot be checked")
            continue
        for claim in statements(text):
            if (packages and ZERO_DEPENDENCY.search(claim)
                    and re.search(r"\bPython\b", claim)
                    and re.search(r"\bverifiers?\b", claim, re.I)):
                failures.append(f"{site} calls the Python verifier zero-dependency "
                                f"(\"{claim}\"), but {PY_REQUIREMENTS_NAME} requires "
                                f"{', '.join(packages)}")
    return failures


# The TypeScript leg of the JCS byte-agreement gate runs erdtman/canonicalize,
# and the three files that describe it called it the RFC 8785 reference
# implementation. RFC 8785 designates none: Appendix G lists canonicalize among
# the open-source implementations verified to be compatible with JCS. Each file
# is paired with the wording it published, with its original line wrap; the
# claim pattern must keep matching each, or the gate cannot fire on it.
JCS_LIBRARY_SITES = (
    ("jcs-vectors/README.md", "(erdtman, RFC 8785 reference impl)"),
    ("jcs-vectors/ts/package.json",
     "(erdtman/canonicalize, the RFC 8785 reference implementation)."),
    ("jcs-vectors/ts/check.mjs",
     "// from the vector's `tbs` object using erdtman/canonicalize (the RFC 8785\n"
     "// reference implementation, the same library the Secretless broker ATX verifier"),
)
# The Go leg runs github.com/gowebpki/jcs, which the jcs-vectors README and the
# vector pinner called a reference port in the same way. Each is paired with
# the wording it published.
JCS_PORT_SITES = (
    ("jcs-vectors/README.md", "(webpki.org reference port)"),
    ("jcs-vectors/pin/main.go", "//     (the webpki.org RFC 8785 reference port)."),
)
JCS_REFERENCE_CLAIM = re.compile(
    r"\bRFC\s*8785(?:'s)?\s+reference\s+impl(?:ementation)?\b"
    r"|\breference\s+impl(?:ementation)?\s+(?:of|for)\s+RFC\s*8785\b"
    r"|\b(?:RFC\s*8785(?:'s)?\s+)?reference\s+port\b",
    re.IGNORECASE,
)
JCS_APPENDIX_G = "RFC 8785 Appendix G"
# A line-leading `//` or `#` comment marker and its indent. The indent is
# `[ \t]*`: `\s*` also matches newlines, so under re.M every line start in a
# run of blank lines rescanned the rest of the run, and 20,000 blank lines
# took 2 s.
COMMENT_MARKER = re.compile(r"^[ \t]*(?://+|#+)", re.M)


def _flat_prose(text):
    """`text` with line-leading `//` and `#` markers removed and whitespace
    collapsed, so neither a line wrap nor a comment continuation splits a
    phrase."""
    return " ".join(COMMENT_MARKER.sub("", text).split())


def jcs_library_failures(sites):
    """No file that describes an RFC 8785 library the gate runs (missing from
    `sites` when the file is) may call it a reference implementation or a
    reference port, and each file that describes the TypeScript leg's library
    must say RFC 8785 Appendix G lists it."""
    failures = []
    cited = [path for path, _ in JCS_LIBRARY_SITES]
    paths = []
    for path, retracted in JCS_LIBRARY_SITES + JCS_PORT_SITES:
        if not JCS_REFERENCE_CLAIM.search(_flat_prose(retracted)):
            failures.append(f"RFC 8785 reference claim pattern no longer matches "
                            f"the wording {path} published; the gate cannot fire")
        if path not in paths:
            paths.append(path)
    for path in paths:
        if path not in sites:
            failures.append(f"{path} is missing; what it says about an RFC 8785 "
                            f"library cannot be checked")
            continue
        flat = _flat_prose(sites[path])
        for claim in JCS_REFERENCE_CLAIM.finditer(flat):
            failures.append(f"{path} calls an RFC 8785 library \"{claim.group(0)}\", "
                            f"but RFC 8785 designates no reference implementation")
        if path in cited and JCS_APPENDIX_G not in flat:
            failures.append(f"{path} does not say canonicalize is listed in "
                            f"{JCS_APPENDIX_G}")
    return failures


# jcs-vectors/README.md and the header of jcs-vectors/run-agreement.sh said the
# gate runs no code from another repository, while its Go and TypeScript legs
# run the modules jcs-vectors/go.mod requires and the package
# jcs-vectors/ts/package.json depends on. What both meant is that the gate runs
# no issuer, offline-verifier or broker code. Each file is paired with the
# wording it published, with its original line wrap.
GATE_SCRIPT_NAME = "jcs-vectors/run-agreement.sh"
GATE_GO_MOD_NAME = "jcs-vectors/go.mod"
GATE_PACKAGE_NAME = "jcs-vectors/ts/package.json"
OUTSIDE_CODE_SITES = (
    ("jcs-vectors/README.md", "It runs no code from another repository."),
    (GATE_SCRIPT_NAME,
     "# script exits 0. It runs no code outside this repository: an issuer, offline\n"
     "# verifier or broker is held to these bytes only by running vectors/ in its own"),
)
OUTSIDE_CODE_CLAIM = re.compile(
    r"\bruns?\s+no\s+code\s+(?:from\s+(?:another|any\s+other|other)|outside\s+(?:this|the))"
    r"\s+repositor(?:y|ies)\b",
    re.IGNORECASE,
)


def gate_libraries(go_mod, package):
    """The third-party libraries the gate's Go and TypeScript legs run: the
    direct requirements of jcs-vectors/go.mod and the dependencies of
    jcs-vectors/ts/package.json (each the file's text, None when missing)."""
    try:
        dependencies = json.loads(package or "{}").get("dependencies", {})
    except (ValueError, AttributeError):
        dependencies = {}
    return (sorted(direct_requirements(go_mod or ""))
            + sorted(dependencies if isinstance(dependencies, dict) else ()))


def outside_code_failures(sites, libraries):
    """Neither file that says what the gate runs (missing from `sites` when
    the file is) may say it runs no code from another repository while its
    legs run `libraries`, from gate_libraries."""
    failures = []
    for path, retracted in OUTSIDE_CODE_SITES:
        if not OUTSIDE_CODE_CLAIM.search(_flat_prose(retracted)):
            failures.append(f"outside-code claim pattern no longer matches the "
                            f"wording {path} published; the gate cannot fire")
        if path not in sites:
            failures.append(f"{path} is missing; what it says the byte-agreement "
                            f"gate runs cannot be checked")
            continue
        claim = OUTSIDE_CODE_CLAIM.search(_flat_prose(sites[path]))
        if claim and libraries:
            failures.append(f"{path} says the gate \"{claim.group(0)}\", but its "
                            f"legs run {', '.join(libraries)}; say it runs no "
                            f"issuer, offline-verifier or broker code")
    return failures


# The gate also runs each conformance verifier's own v1.1 path over the
# vectors. README.md, in the continuous-verification list and the v1.1 section,
# and the profile's description of the gate kept calling it agreement across
# three canonicalizers. Each must name every directory the gate script runs a
# verifier leg in, read from the leg's banner line.
VERIFIER_LEG = re.compile(r'^echo "=== \[verifier/\w+\] (verifiers/[\w-]+) ', re.M)
PROFILE = ROOT / "conformance.json"
PROFILE_NAME = "conformance.json"
README_GATE_SITE = "README description of the JCS byte-agreement gate"
PROFILE_GATE_SITE = f"{PROFILE_NAME} description of {GATE_SCRIPT_NAME}"
CANONICALIZERS = re.compile(r"\bcanonicalizers\b", re.IGNORECASE)
# The two sentences README.md published, with their original line wraps, and
# the description the profile carried.
RETRACTED_GATE_CLAIMS = (
    "The JCS byte-agreement gate\n"
    "   ([`jcs-vectors/run-agreement.sh`](./jcs-vectors/run-agreement.sh)) must\n"
    "   pass across the independent Go, Python, and TypeScript canonicalizers,\n"
    "   and every Go module in the repository must pin one `cloudflare/circl`\n"
    "   version ([`scripts/check_circl_pin.sh`](./scripts/check_circl_pin.sh)),\n"
    "   so the vectors and the verifier share one crypto tree.",
    "Cross-language byte agreement on `JCS(TBS)` is proven by\n"
    "[`jcs-vectors/`](jcs-vectors/) (Go, Python, and TypeScript canonicalizers must\n"
    "agree byte-for-byte).",
)
RETRACTED_PROFILE_GATE = (
    "three independent canonicalizers (Go gowebpki/jcs, vendored Python RFC 8785, "
    "TypeScript erdtman/canonicalize) must reproduce each vector's pinned "
    "canonical bytes exactly"
)


def verifier_legs(gate_script):
    """The directories jcs-vectors/run-agreement.sh runs a verifier leg in."""
    return VERIFIER_LEG.findall(gate_script)


def gate_descriptions(readme, profile):
    """(site, text) for each description of the byte-agreement gate: every
    README statement that names jcs-vectors/ and its canonicalizers, and the
    description of each additionalGates entry of conformance.json (its text,
    None when missing) whose path is the gate script. The repository layout,
    a fenced block, lists what the directory holds and is not one."""
    found = [(README_GATE_SITE, claim) for claim in statements(readme)
             if "jcs-vectors/" in claim and CANONICALIZERS.search(claim)
             and not claim.startswith("```")]
    try:
        gates = json.loads(profile or "{}").get("additionalGates", [])
    except (ValueError, AttributeError):
        gates = []
    for gate in gates if isinstance(gates, list) else []:
        if isinstance(gate, dict) and gate.get("path") == GATE_SCRIPT_NAME:
            found.append((PROFILE_GATE_SITE, str(gate.get("description", ""))))
    return found


def gate_leg_failures(readme, profile, gate_script):
    """Each description of the byte-agreement gate must name every directory
    jcs-vectors/run-agreement.sh (its text, None when missing) runs a verifier
    leg in. `profile` is conformance.json's text, None when missing."""
    if gate_script is None:
        return [f"{GATE_SCRIPT_NAME} is missing; the legs its descriptions must "
                f"name cannot be read"]
    failures = []
    if profile is None:
        failures.append(f"{PROFILE_NAME} is missing; its description of "
                        f"{GATE_SCRIPT_NAME} cannot be checked")
    for site, text in gate_descriptions(readme, profile):
        for leg in verifier_legs(gate_script):
            if not _names(text, leg):
                failures.append(f"{site} (\"{text[:60]}...\") does not name {leg}, "
                                f"whose own v1.1 path {GATE_SCRIPT_NAME} also runs "
                                f"over the vectors")
    return failures


# Upstream A2A issues this suite once named as the place where second-party
# implementations and coordination are tracked. Both are closed: 1876 as not
# planned on 2026-06-15, and 1885, its re-file, on 2026-06-23. The README kept
# sending readers to 1876 for both after it closed. A mention may stay as a
# citation of where criterion (c) was stated, but only with `(closed` written
# right after it, and never in a sentence that says something is tracked,
# coordinated or happening there.
CLOSED_TRACKERS = ("1876", "1885")
_CLOSED = "|".join(CLOSED_TRACKERS)
# The link text is bounded: unbounded, every `[` in a run of them scanned to
# the end of the run, so a paragraph of 40,000 `[` took seconds.
LINK_TEXT_MAX = 200
CLOSED_TRACKER_REF = re.compile(
    rf"\[[^\]\n]{{0,{LINK_TEXT_MAX}}}\]\(https://github\.com/a2aproject/A2A/issues/({_CLOSED})\)"
    rf"|https://github\.com/a2aproject/A2A/issues/({_CLOSED})\b"
    rf"|`?(?:a2aproject/)?A2A#({_CLOSED})\b`?"
)
CLOSED_NOTE = re.compile(r"\s*\(closed\b", re.IGNORECASE)
TRACKING_CLAIM = re.compile(r"\b(?:tracked|tracking|coordinated|happens)\b", re.IGNORECASE)
# The two sentences README.md published after 1876 closed, with their original
# line wraps. The gate must keep failing each of them.
RETRACTED_TRACKING = (
    "Independent second-party implementations are tracked on the sibling issue\n"
    "[a2aproject/A2A#1876](https://github.com/a2aproject/A2A/issues/1876)."
)
RETRACTED_COORDINATION = (
    "Substantive coordination on the\n"
    "ATX wire format itself happens in "
    "[`opena2a-org/atx-spec`](https://github.com/opena2a-standards/atx-spec)\n"
    "and in the A2A coordination map on\n"
    "[a2aproject/A2A#1876](https://github.com/a2aproject/A2A/issues/1876)."
)
# The open location the implementations section must send readers to instead.
OPEN_TRACKER = "https://github.com/opena2a-standards/atx-conformance/issues"
IMPLEMENTATIONS = "## Implementations that validate against this suite"


def registry_cosigners(cosigners):
    """Return the Cosigner cell of every data row in the registry table, or
    None when the heading or the table header row cannot be found."""
    lines = cosigners.splitlines()
    try:
        start = [line.strip() for line in lines].index(REGISTRY_HEADING)
    except ValueError:
        return None
    rows = []
    in_table = False
    for line in lines[start + 1:]:
        if not line.startswith("|"):
            if in_table:
                break
            continue
        in_table = True
        rows.append(line)
    if not rows or rows[0].split("|")[1].strip() != "Cosigner":
        return None
    return [
        r.split("|")[1].strip()
        for r in rows[1:]
        if not re.match(r"^\|\s*:?-", r)
    ]


def is_self_cosignature(cosigner):
    name = cosigner.lower()
    return name.startswith("opena2a") or "self-cosigned" in name


def criterion_c_failures(readme, cosigners):
    failures = []
    if not CRITERION_C_CLAIM.search(" ".join(RETRACTED_CLAIM.split())):
        failures.append(
            "criterion (c) claim pattern no longer matches the sentence it was "
            "written for; the gate cannot fire"
        )
    for wording in CRITERION_C_SYNONYMS:
        if not CRITERION_C_CLAIM.search(" ".join(wording.split())):
            failures.append(
                f"criterion (c) claim pattern does not match {wording!r}; the "
                f"gate cannot fire on that wording"
            )
    if CRITERION_C_CLAIM.search(" ".join(CRITERION_C_CONDITIONAL.split())):
        failures.append(
            f"criterion (c) claim pattern matches the conditional "
            f"{CRITERION_C_CONDITIONAL!r}, which states no claim"
        )
    rows = registry_cosigners(cosigners)
    if rows is None:
        failures.append(
            f"COSIGNERS.md has no `{REGISTRY_HEADING}` table with a Cosigner "
            "column; the criterion (c) claim cannot be checked"
        )
        return failures
    second_party = [r for r in rows if not is_self_cosignature(r)]
    claim = CRITERION_C_CLAIM.search(" ".join(readme.split()))
    if claim and not second_party:
        failures.append(
            f"README states \"{claim.group(0)}\" but the COSIGNERS.md registry "
            "records no second-party cosignature (self-cosignatures do not "
            "count); state it as designed to close criterion (c) once one is "
            "recorded"
        )
    return failures


def trust_score_failures(readme):
    """Check that the README calls the fixture trustScore a placeholder."""
    failures = []
    if not TRUST_SCORE_CLAIM.search(" ".join(RETRACTED_TRUST_CLAIM.split())):
        failures.append(
            "trustScore claim pattern no longer matches the sentence it was "
            "written for; the gate cannot fire"
        )
    claim = TRUST_SCORE_CLAIM.search(" ".join(readme.split()))
    if claim:
        failures.append(
            f"README states the fixture trustScore is \"{claim.group(0)}\", but "
            "no fixture carries factor inputs that produce it; call it an "
            "illustrative value"
        )
    body = section(readme, TRUST_HEADING)
    if body is None:
        failures.append(f"no `{TRUST_HEADING}` section found in README")
    elif TRUST_PLACEHOLDER not in body:
        failures.append(
            f"README `{TRUST_HEADING}` does not call the fixture trustScore "
            f"{TRUST_PLACEHOLDER}; nothing in this suite computes it"
        )
    return failures


def jcs_scope_failures(jcs_readme):
    """Check that jcs-vectors/README.md scopes v1.1 signing to the TBS
    projection (None when the file is missing)."""
    if jcs_readme is None:
        return [f"{JCS_README_NAME} is missing; it states what v1.1 signs"]
    failures = []
    if not FUTURE_FIELD_CLAIM.search(" ".join(RETRACTED_FUTURE_CLAIM.split())):
        failures.append(
            "future-field claim pattern no longer matches the sentence it was "
            "written for; the gate cannot fire"
        )
    text = " ".join(jcs_readme.split())
    claim = FUTURE_FIELD_CLAIM.search(text)
    if claim:
        failures.append(
            f"{JCS_README_NAME} says \"{claim.group(0)}\" is signed, but the "
            "TBS is an explicit projection and a member it does not name stays "
            "unsigned; say \"any field the spec adds to the TBS projection\""
        )
    if not JCS_PROJECTION_RULE.search(text):
        failures.append(
            f"{JCS_README_NAME} does not say a field is signed once the spec "
            "adds it to the TBS projection"
        )
    return failures


def closed_tracker_mentions(name, text):
    """Mentions of a closed upstream issue in `text` that sit in a sentence
    sending the reader there to track or coordinate something, or that do not
    say the issue is closed. Matched per paragraph over whitespace-collapsed
    text so a line wrap cannot hide either."""
    failures = []
    for para in re.split(r"\n\s*\n", text):
        flat = " ".join(para.split())
        for ref in CLOSED_TRACKER_REF.finditer(flat):
            issue = f"a2aproject/A2A#{next(g for g in ref.groups() if g)}"
            start = flat.rfind(". ", 0, ref.start())
            end = flat.find(". ", ref.end())
            sentence = flat[start + 2 if start >= 0 else 0:end if end >= 0 else len(flat)]
            claim = TRACKING_CLAIM.search(sentence)
            if claim:
                failures.append(
                    f"{name} sends readers to {issue}, which is closed (the "
                    f"sentence says \"{claim.group(0)}\"); point them to this "
                    f"repository's issue tracker ({OPEN_TRACKER}) instead"
                )
            elif not CLOSED_NOTE.match(flat, ref.end()):
                failures.append(
                    f"{name} cites {issue} without saying it is closed; write "
                    f"`(closed ...)` right after it so no reader takes it for a "
                    f"live tracking location"
                )
    return failures


def tracker_failures(readme, cosigners):
    """Check README.md and COSIGNERS.md (None when missing) for coordination
    links that point at a closed upstream issue, and the README
    implementations section for a link to an open one."""
    failures = []
    for retracted in (RETRACTED_TRACKING, RETRACTED_COORDINATION):
        if not closed_tracker_mentions("x", retracted):
            failures.append(
                "closed-tracker pattern no longer matches a sentence it was "
                "written for; the gate cannot fire"
            )
    failures.extend(closed_tracker_mentions("README.md", readme))
    if cosigners is not None:
        failures.extend(closed_tracker_mentions("COSIGNERS.md", cosigners))
    implementations = section(readme, IMPLEMENTATIONS)
    if implementations is None:
        failures.append(f"no `{IMPLEMENTATIONS}` section found in README")
    elif OPEN_TRACKER not in implementations:
        failures.append(
            f"README `{IMPLEMENTATIONS}` does not link this repository's issue "
            f"tracker ({OPEN_TRACKER}), the open place to report a second-party "
            f"implementation or arrange a cosignature"
        )
    return failures


def behavioral_profile_failures(readme, fixtures):
    """Check the README's behavioralProfile scope note against fixtures/."""
    carriers, v11 = set(), set()
    for path in fixtures:
        atx = json.loads(path.read_text(encoding="utf-8")).get("atx", {})
        if "behavioralProfile" in atx:
            carriers.add(path.name)
        if atx.get("atcVersion") == "1.1":
            v11.add(path.name)

    found = BEHAVIORAL_BULLET.search(readme)
    if not found:
        return ["no `- Behavioral profile validation.` scope note found in README"]
    note = re.sub(r"\s+", " ", found.group(1)).strip()

    failures = []
    if carriers and "omitted" in note:
        failures.append(
            f"README says behavioralProfile is omitted from the fixtures, but "
            f"{len(carriers)} of {len(fixtures)} carry it"
        )
    if not carriers:
        if "omitted" not in note:
            failures.append(
                "no fixture carries behavioralProfile, but the README scope note "
                "does not say it is omitted"
            )
    elif carriers == v11:
        if BEHAVIORAL_V11_CLAIM not in note:
            failures.append(
                f"exactly the {len(v11)} v1.1 fixtures carry behavioralProfile, "
                f"but the README scope note does not say "
                f"`{BEHAVIORAL_V11_CLAIM}`"
            )
    else:
        failures.append(
            "behavioralProfile is carried by a fixture set other than the v1.1 "
            "fixtures; restate the README scope note. Carried but not v1.1: "
            f"{sorted(carriers - v11)}; v1.1 but not carried: {sorted(v11 - carriers)}"
        )
    return failures


def declares_threshold(path):
    try:
        fx = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    state = fx.get("verifierState") if isinstance(fx, dict) else None
    return isinstance(state, dict) and THRESHOLD_FIELD in state


def scope_rows(readme):
    """(item, covered-by) cells of the README Scope table; None without one."""
    scope = re.search(r"^## Scope\n(.*?)(?=^## )", readme, re.MULTILINE | re.DOTALL)
    if not scope:
        return None
    rows = []
    for line in scope.group(1).splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if not line.startswith("|") or len(cells) < 2 or set(cells[0]) <= set("-"):
            continue
        rows.append((cells[0], cells[1]))
    return rows


def threshold_claims(readme, fixtures):
    """Covered Scope-table rows that name a threshold no fixture declares."""
    if any(declares_threshold(p) for p in fixtures):
        return []
    rows = scope_rows(readme)
    if rows is None:
        return ["no `## Scope` section found in README"]
    failures = []
    for item, covered_by in rows:
        if covered_by.lower().startswith("not covered"):
            continue
        if THRESHOLD_CLAIM.search(item):
            failures.append(
                f"README Scope table lists {item!r} as covered, but no "
                f"fixture's verifierState declares {THRESHOLD_FIELD}, so no "
                f"verifier is held to a threshold"
            )
    return failures


def expected_outcomes(paths):
    """Map each fixture name to its expected (verifyResult, rejectCategory),
    or to None when the file states no `expected` object."""
    outcomes = {}
    for path in paths:
        try:
            fx = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            fx = None
        expected = fx.get("expected") if isinstance(fx, dict) else None
        outcomes[path.name] = (
            (expected.get("verifyResult"), expected.get("rejectCategory"))
            if isinstance(expected, dict) else None)
    return outcomes


def reaches_signature_step(outcome):
    """True if a fixture with this expected outcome reaches step 5, False if
    it rejects at steps 0 to 4, None if the outcome cannot be placed."""
    if outcome is None:
        return None
    result, category = outcome
    if result == "ACCEPT":
        return True
    if not isinstance(category, str):
        return None
    if category in EARLY_REJECT_STEP:
        return False
    if category in SIGNATURE_STEP_REJECTS:
        return True
    return None


def signature_coverage_failures(readme, outcomes):
    """Covered signature-verification Scope rows whose fixture count is wrong.
    `outcomes` is the map expected_outcomes() returns."""
    rows = scope_rows(readme)
    if rows is None:
        return ["no `## Scope` section found in README; its signature-"
                "verification row cannot be held to the fixtures"]
    claims = [
        (item, covered_by)
        for item, covered_by in rows
        if SIGNATURE_ROW.search(item)
        and not covered_by.lower().startswith("not covered")
        and (EVERY_FIXTURE.search(covered_by) or N_OF_M.search(covered_by))
    ]
    if not claims:
        return []
    failures, reached, early = [], [], []
    for name in sorted(outcomes):
        step = reaches_signature_step(outcomes[name])
        if step is None:
            failures.append(
                f"fixtures/{name}: expected outcome is neither ACCEPT nor "
                f"a reject category placed before or at step 5, so the "
                f"fixtures that reach signature verification cannot be counted"
            )
        elif step:
            reached.append(name)
        else:
            early.append(name)
    if failures:
        return failures
    total = len(outcomes)
    for item, covered_by in claims:
        stated = N_OF_M.findall(covered_by)
        for n, m in stated:
            if (int(n), int(m)) != (len(reached), total):
                failures.append(
                    f"README Scope table states {item!r} is covered by {n} of "
                    f"{m} fixtures, but {len(reached)} of {total} reach "
                    f"signature verification (step 5)"
                )
        if not stated and early:
            failures.append(
                f"README Scope table lists {item!r} as covered by every "
                f"fixture, but {len(early)} of {total} reject before signature "
                f"verification (step 5): {', '.join(early)}; state the count "
                f"as `{len(reached)} of {total}`"
            )
    return failures


# docs/scope.md says how many of the fixtures expected to ACCEPT carry Ed25519
# signatures only ("6 of its 8 ACCEPT fixtures"). Matched over the raw text
# with `\s+`, so a line wrap inside it cannot hide it.
ED25519_ONLY_CLAIM = re.compile(r"\b(\d+)\s+of\s+its\s+(\d+)\s+ACCEPT\s+fixtures\b")
ED25519 = "Ed25519"


def signature_suites(paths):
    """Map each fixture name to (expected verifyResult, the `algorithm` of each
    atx.signatures entry), or to None when the file states neither."""
    suites = {}
    for path in paths:
        try:
            fx = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            fx = None
        expected = fx.get("expected") if isinstance(fx, dict) else None
        atx = fx.get("atx") if isinstance(fx, dict) else None
        sigs = atx.get("signatures") if isinstance(atx, dict) else None
        if (not isinstance(expected, dict) or not isinstance(sigs, list)
                or not all(isinstance(s, dict) for s in sigs)):
            suites[path.name] = None
            continue
        suites[path.name] = (expected.get("verifyResult"),
                             tuple(s.get("algorithm") for s in sigs))
    return suites


def ed25519_only_failures(readme, suites):
    """Statements of how many ACCEPT fixtures carry Ed25519 signatures only
    that do not match the fixtures. `suites` is the map signature_suites()
    returns."""
    claims = ED25519_ONLY_CLAIM.findall(readme)
    if not claims:
        return []
    unread = sorted(n for n in suites if suites[n] is None)
    if unread:
        return [f"fixtures/{n}: no expected object or atx.signatures list, so "
                f"the ACCEPT fixtures that carry Ed25519 signatures only cannot "
                f"be counted" for n in unread]
    accept = [n for n in suites if suites[n][0] == "ACCEPT"]
    only = [n for n in accept if set(suites[n][1]) == {ED25519}]
    return [
        f"README states {n} of its {m} ACCEPT fixtures carry Ed25519 signatures "
        f"only, but {len(only)} of the {len(accept)} fixtures expected to "
        f"ACCEPT do"
        for n, m in claims if (int(n), int(m)) != (len(only), len(accept))
    ]


# The repository layout labels the scripts/*.py glob "CI gates". A script the
# workflow does not run, either by name in the command of a `run:` step, by a
# `python3 -m unittest discover` run over scripts/ in such a command, or
# through a script so named that imports it, must have its own layout line,
# and that line must not call it a CI gate. The layout called
# check_fixture_immutability.py a CI gate while no workflow step ran it, and a
# name the workflow held only in a comment counted as run. A test module's
# imports counted as run too, so check_wall.py, which only test_check_wall.py
# imports, passed with no layout line of its own.
SCRIPTS = ROOT / "scripts"
CI_GATE_GLOB = re.compile(r"^scripts/\*\.py[ \t]+CI gates\b", re.M)
# A layout line naming one script, with the indented lines that continue it.
SCRIPT_LINE = re.compile(r"^scripts/([\w-]+\.py)\b(.*(?:\n[ \t]+\S.*)*)", re.M)
SCRIPT_IMPORT = re.compile(r"^[ \t]*(?:import[ \t]+(\w+)|from[ \t]+(\w+)[ \t]+import\b)", re.M)
# A block-style YAML line holding a key: its indentation, an optional
# sequence dash, the key, plain, single-quoted or double-quoted, any spaces
# before its `:` (`run : x` holds the key `run`), and the value written on the
# same line.
WORKFLOW_KEY = re.compile(
    r"^( *)(-[ ]+)?([\w-]+|'(?:[^']|'')*'|\"(?:[^\"\\]|\\.)*\")[ ]*:(?:[ \t]+(.*))?$")
# A double-quoted YAML scalar's escapes: `\x`, `\u` or `\U` and its hex
# digits, or the one character after the backslash, which YAML_ESCAPES maps.
YAML_ESCAPE = re.compile(r"\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|(.))", re.S)
YAML_ESCAPES = {
    "0": "\0", "a": "\a", "b": "\b", "t": "\t", "\t": "\t", "n": "\n",
    "v": "\v", "f": "\f", "r": "\r", "e": "\x1b", " ": " ", '"': '"',
    "/": "/", "\\": "\\", "N": "\x85", "_": "\xa0", "L": " ",
    "P": " ",
}
WORKFLOW_ITEM = re.compile(r"^( *)-(?:[ ]+|$)")
BLOCK_SCALAR = re.compile(r"^[|>][-+0-9]*[ \t]*(?:#.*)?$")
# The characters after which bash, outside quotes, starts a new word: a
# blank, a line break and the characters of its operators. A `#` that
# starts a word begins a comment.
SHELL_WORD_BREAK = " \t\n;&|()<>"
# Flow-style YAML: the spaces, line breaks and comments between tokens, and a
# single-quoted, double-quoted or plain scalar. A plain scalar ends at a flow
# indicator, at a `:` before a space or a flow indicator, and before a comment.
FLOW_SPACE = re.compile(r"(?:\s+|(?<=\s)#[^\n]*)*")
FLOW_SCALAR = re.compile(
    r"'(?:[^']|'')*'(?!')|\"(?:[^\"\\]|\\.)*\""
    r"|(?:[^\s,\[\]{}:'\"]|:(?=[^\s,\[\]{}]))"
    r"(?:[^\s,\[\]{}:]|:(?=[^\s,\[\]{}])|\s+(?=[^\s#,\[\]{}:]|:[^\s,\[\]{}]))*",
    re.S)


def yaml_unescape(match):
    """The character a YAML_ESCAPE match names. Raises KeyError or
    ValueError for an escape YAML does not define."""
    code = match.group(1) or match.group(2) or match.group(3)
    return chr(int(code, 16)) if code else YAML_ESCAPES[match.group(4)]


def yaml_key(scalar):
    """The key a mapping key's scalar text names: a single-quoted key without
    its quotes and with each `''` read as `'`, a double-quoted key without
    its quotes and with its backslash escapes undone, and a plain key as it
    is written. A double-quoted key holding an escape YAML does not define
    is returned with its quotes, so it names no plain key."""
    if scalar[:1] == "'":
        return scalar[1:-1].replace("''", "'")
    if scalar[:1] != '"':
        return scalar
    try:
        return YAML_ESCAPE.sub(yaml_unescape, scalar[1:-1])
    except (KeyError, ValueError):
        return scalar


def flow_node(text, pos):
    """The flow-style YAML node at text[pos], after the spaces, line breaks
    and comments before it, and the index past it: a mapping as a dict, a
    sequence as a list and a scalar as its source text, quotes kept, as the
    block-style lines are read. A mapping key is read by yaml_key(). A node
    left empty before `,`, `:`, `]` or `}` is None. Raises EOFError when the
    text ends inside the node and ValueError when it is not flow-style
    YAML."""
    pos = FLOW_SPACE.match(text, pos).end()
    if pos == len(text):
        raise EOFError
    opener = text[pos]
    if opener not in "{[":
        scalar = FLOW_SCALAR.match(text, pos)
        if scalar:
            return scalar.group(), scalar.end()
        if opener in "'\"":
            raise EOFError
        return None, pos
    close = "}" if opener == "{" else "]"
    mapping, sequence = {}, []
    pos += 1
    while True:
        pos = FLOW_SPACE.match(text, pos).end()
        if pos == len(text):
            raise EOFError
        if text[pos] == close:
            return (mapping if opener == "{" else sequence), pos + 1
        key, pos = flow_node(text, pos)
        pos = FLOW_SPACE.match(text, pos).end()
        pair = text.startswith(":", pos)
        value = None
        if isinstance(key, str) and (pair or opener == "{"):
            key = yaml_key(key)
        if pair:
            value, pos = flow_node(text, pos + 1)
            pos = FLOW_SPACE.match(text, pos).end()
        if opener == "[":
            sequence.append({key: value} if pair and isinstance(key, str) else key)
        elif isinstance(key, str):
            mapping[key] = value
        if pos == len(text):
            raise EOFError
        if text[pos] == ",":
            pos += 1
        elif text[pos] != close:
            raise ValueError(f"expected `,` or `{close}` at offset {pos}")


def flow_node_lines(lines, i, text):
    """The flow-style node `text`, the rest of a line, opens, read on through
    lines[i:] until it closes, and the index of the line after it; None and
    i when it does not close or is not flow-style YAML."""
    for end in range(i, len(lines) + 1):
        try:
            return flow_node("\n".join([text] + lines[i:end]), 0)[0], end
        except EOFError:
            continue
        except ValueError:
            break
    return None, i


def workflow_run_commands(workflow):
    """The command text of each `run:` key of an item in a `steps:` sequence
    of the workflow text, read as block-style YAML and then as bash reads
    it (bash_text()), with its lines that end in a backslash joined to the
    next and its comments removed. The command may start on the key's line
    or on a later line indented past it, and a step may be a flow mapping
    on one line or more (`- {name: a, run: python3 scripts/a.py}`). A
    command written as a block scalar (`run: |` or `run: >`) is read as
    YAML reads it, its indentation removed (block_scalar()), and one
    written as a plain scalar on more than one line, in a block-style step
    or a flow mapping, is folded as YAML folds it before bash reads it
    (plain_scalar()): each line break into one space and each empty line
    into a line break, so arguments on the line after
    `run: python3 -m unittest discover`, indented past the key, follow it
    on one line. A command written as a single- or double-quoted scalar, on
    one line or more, in a block-style step or a flow mapping, is read as
    YAML reads it before bash reads it (quoted_scalar()): its quotes
    removed, `''` in single quotes read as `'`, the escapes of double
    quotes undone and its line breaks folded. The spaces and tabs that end
    its first line reach quoted_scalar() with it, so a backslash before
    them is read as an escaped space or tab, as YAML reads it, and not as
    one that ends the line. One that does not close, holds an escape YAML
    does not define, or has text other than a comment after its closing
    quote is kept as it is written, quotes included. A key may be quoted
    (`- "run": python3 scripts/a.py`) and is read by yaml_key(), and spaces
    may stand between a block-style key and its `:`
    (`- run : python3 scripts/a.py`). A script named in a YAML comment, a
    step `name:` or an action's `with:` input is in none of them."""
    lines = (workflow or "").splitlines()
    commands = []
    # Open nodes, innermost last: (column, "-") for a sequence item and
    # (column, key) for a mapping key.
    stack = []
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key = WORKFLOW_KEY.match(line)
        item = WORKFLOW_ITEM.match(line)
        indent = len(line) - len(line.lstrip(" "))
        # A sequence may sit at its parent key's own indentation, so an item
        # closes only the items and keys indented past it, and earlier items
        # at its own column.
        while stack and (stack[-1][0] > indent or (
                stack[-1][0] == indent and (not item or stack[-1][1] == "-"))):
            stack.pop()
        if item:
            stack.append((indent, "-"))
        is_step = (len(stack) >= 2 and stack[-1][1] == "-"
                   and stack[-2][1] == "steps")
        if item and line.startswith("{", item.end()):
            # A sequence item written as a flow mapping, on as many lines as
            # it takes to close.
            step, i = flow_node_lines(lines, i, line[item.end():])
            if is_step and isinstance(step, dict) and isinstance(step.get("run"), str):
                command = step["run"]
                if command[:1] in ("'", '"'):
                    read = quoted_scalar(command)
                    command = command if read is None else read
                else:
                    command = plain_scalar(command.splitlines())
                commands.append(bash_text(command))
            continue
        if not key:
            continue
        column = key.start(3)
        # `first` is the value's first line with the white space that ends
        # it kept: in a double-quoted scalar a backslash before that white
        # space escapes a space or tab and does not end the line.
        first = key.group(4) or ""
        name, value = yaml_key(key.group(3)), first.strip()
        # A step's command may start on a later line than its `run:` key,
        # indented past it, after any YAML comment lines.
        if not value and name == "run" and is_step:
            j = i
            while j < len(lines) and (not lines[j].strip()
                                      or lines[j].lstrip().startswith("#")):
                j += 1
            if j < len(lines) and len(lines[j]) - len(lines[j].lstrip(" ")) > column:
                first, i = lines[j], j + 1
                value = first.strip()
        # Lines indented past the key carry its value: a block scalar's body,
        # or the continuation of a value begun on the key's line.
        body, header = [], None
        if value:
            while i < len(lines) and (not lines[i].strip()
                                      or len(lines[i]) - len(lines[i].lstrip(" ")) > column):
                body.append(lines[i])
                i += 1
            if BLOCK_SCALAR.match(value):
                header, value = value, ""
        stack.append((column, name))
        if name == "run" and is_step:
            if header:
                command = block_scalar(header, body, column)
            elif value[:1] in ("'", '"'):
                command = "\n".join([first.lstrip()] + body)
                read = quoted_scalar(command)
                command = command if read is None else read
            else:
                command = plain_scalar([value] + body)
            commands.append(bash_text(command))
    return commands


def block_scalar(header, body, column):
    """The value YAML reads from a block scalar. `header` is the `|` or `>`
    that opens it, with its indicators, `column` the column of its key, and
    `body` the lines after the header's line that are blank or indented
    past that column. The block's indentation is removed from each line. It
    is the key's column plus the indentation indicator where the header
    gives one (`|2`). Otherwise it is the indentation of the block's first
    line that holds a character other than a space, or the length of a
    line of spaces before that line where one is longer, as PyYAML and
    LibYAML find it. A line that holds a character other than a space and
    begins with fewer spaces than the block's indentation ends the block.
    A folded block (`>`) joins with a space two lines that each start with
    a character other than a space or tab, or, where empty lines stand
    between them, with those lines' line breaks alone, and keeps its other
    line breaks. The value ends with one line break after its last line that
    holds text, none where the header strips it (`-`), and, where the header
    keeps them (`+`), one more for each empty line after that line."""
    indicator = re.search(r"[1-9]", header)
    if indicator:
        indent = column + int(indicator.group())
    else:
        indent = column + 1
        for line in body:
            indent = max(indent, len(line) - len(line.lstrip(" ")))
            if line.strip(" "):
                break
    parts, last, empty = [], None, 0
    for line in body:
        if line.strip(" ") and len(line) - len(line.lstrip(" ")) < indent:
            break
        text = line[indent:]
        if not text:
            empty += 1
            continue
        if last is not None:
            folds = (header[0] == ">" and last[0] not in " \t"
                     and text[0] not in " \t")
            parts.append(("" if empty else " ") if folds else "\n")
        parts.append("\n" * empty + text)
        last, empty = text, 0
    if last is not None and "-" not in header:
        parts.append("\n")
    if "+" in header:
        parts.append("\n" * empty)
    return "".join(parts)


def plain_scalar(lines):
    """The value YAML reads from a plain scalar written on `lines`: the line
    it starts on, from its first character, and each line indented past its
    key that goes on with it. The spaces that indent a line and those that
    end it are no part of the value. Two lines that hold text are joined by
    one space, or, where empty lines stand between them, by one line break
    for each of those lines; a line of spaces alone is empty. Empty lines
    after the last line that holds text add nothing, so the value ends in
    no line break. A backslash that ends a line is kept, as YAML gives it
    no meaning in a plain scalar: bash_text() reads the folded text after
    this, where that backslash stands before a space and joins no line."""
    parts, empty = [], 0
    for line in lines:
        text = line.strip(" \t")
        if not text:
            empty += 1
            continue
        if parts:
            parts.append("\n" * empty if empty else " ")
        parts.append(text)
        empty = 0
    return "".join(parts)


def quoted_scalar(text):
    """The value YAML reads from the single- or double-quoted scalar that
    opens `text`, whose lines are joined by line breaks with their
    indentation kept; None where the scalar does not close, holds an escape
    YAML does not define, or is followed by anything but spaces, tabs, line
    breaks and comments. The quotes are no part of the value. In a
    single-quoted scalar `''` is read as `'` and a backslash is a backslash;
    in a double-quoted one each escape YAML_ESCAPE matches is undone
    (yaml_unescape()). A line break, with the spaces and tabs that end the
    line before it and start the line after it, is folded into one space,
    or, where empty lines follow it, into one line break for each of them.
    In a double-quoted scalar a backslash that ends a line removes that
    line break and the next line's indentation, and each empty line after
    it adds a line break."""
    quote = text[:1]
    if quote not in ("'", '"'):
        return None
    double = quote == '"'
    parts, i = [], 1

    def empty_lines(i):
        # From text[i], the start of a line: the number of empty lines there
        # and the index of the first character past them and the
        # indentation of the line after them.
        count = 0
        while True:
            while i < len(text) and text[i] in " \t":
                i += 1
            if not text.startswith("\n", i):
                return count, i
            count, i = count + 1, i + 1

    while i < len(text):
        char = text[i]
        if char == quote and (double or not text.startswith("''", i)):
            for line in text[i + 1:].split("\n"):
                if line.strip(" \t") and not line.lstrip(" \t").startswith("#"):
                    return None
            return "".join(parts)
        if char == quote:
            parts.append("'")
            i += 2
        elif double and char == "\\" and text.startswith("\n", i + 1):
            count, i = empty_lines(i + 2)
            parts.append("\n" * count)
        elif double and char == "\\":
            escape = YAML_ESCAPE.match(text, i)
            if not escape:
                return None
            try:
                parts.append(yaml_unescape(escape))
            except (KeyError, ValueError):
                return None
            i = escape.end()
        elif char in " \t\n":
            end = i
            while end < len(text) and text[end] in " \t":
                end += 1
            if text.startswith("\n", end):
                count, end = empty_lines(end + 1)
                parts.append("\n" * count if count else " ")
            else:
                parts.append(text[i:end])
            i = end
        else:
            parts.append(char)
            i += 1
    return None


# `python3 -m unittest discover`; its arguments follow it. The match ends
# there, so a second run later on the same line is matched as well.
# unittest compares `argv[1].lower()` to `discover`, so the word is read here
# with `(?i)` too. The `a` flag holds that to its ASCII letters: `(?i)` alone
# also reads the word written with U+0130, U+0131 or U+017F, and given
# `-s scripts -p 'test_*.py'` after such a word unittest exits 2 and runs no
# test.
UNITTEST_DISCOVER = re.compile(
    r"\bpython[\d.]*[ \t]+-m[ \t]+unittest[ \t]+(?ai:discover)\b")
# The file name unittest's discovery imports as a test module.
TEST_MODULE_NAME = re.compile(r"[_a-z]\w*\.py$", re.I)


class UnittestUsageError(Exception):
    """Arguments unittest's discover parser refuses: unittest prints its
    usage, exits 2 and runs no test."""


class UnittestDiscoverParser(argparse.ArgumentParser):
    """Reads the arguments of `python3 -m unittest discover` as unittest does
    in Python 3.12, the version the workflow sets up. unittest builds its
    discover parser with argparse from these option strings, each taking a
    value or not as here, and also takes the start directory, the pattern
    and the top-level directory by position, in that order. So a later -s,
    -p or -t value replaces an earlier one given by option or by position,
    an option that takes a value consumes the argument after it, `-sDIR`
    reads as `-s DIR`, and a long option may be shortened to a prefix only
    it has. Where unittest stops with a usage error, this parser raises
    UnittestUsageError. -h and --help, on which unittest prints its usage
    and runs no test, are read here as a flag."""

    def __init__(self):
        super().__init__(prog="python3 -m unittest discover", add_help=False)
        for flags in (("-h", "--help"), ("-v", "--verbose"), ("-q", "--quiet"),
                      ("--locals",), ("-f", "--failfast"), ("-c", "--catch"),
                      ("-b", "--buffer")):
            self.add_argument(*flags, action="store_true")
        self.add_argument("--durations", type=int)
        self.add_argument("-k", action="append")
        self.add_argument("-s", "--start-directory", dest="start")
        self.add_argument("-p", "--pattern", dest="pattern")
        self.add_argument("-t", "--top-level-directory", dest="top")
        for dest in ("start", "pattern", "top"):
            self.add_argument(dest, nargs="?", default=argparse.SUPPRESS)

    def error(self, message):
        raise UnittestUsageError(message)


def bash_text(command):
    """The command text as bash reads it, in one pass from its start, before
    it splits the text into words. A line that ends in a backslash is
    joined to the line after it: the backslash and the newline are dropped,
    outside quotes and inside double quotes. Inside single quotes both are
    kept, and a line ending in an escaped backslash (`\\\\`) is not
    continued. A `#` that starts a word outside quotes, at the start of the
    text or after a blank, a newline or one of `;&|()<>`, begins a comment,
    which is removed up to the end of its line. Bash joins a line to the
    next as it reaches the backslash, before it reads the `#` after it, so
    a `#` a joined line puts inside a word is part of that word
    (`-s scripts\\` then a line `#x` reads as `-s scripts#x`), and a
    backslash that ends a comment joins no line."""
    text, quote, word_start, i = [], None, True, 0
    while i < len(command):
        char = command[i]
        if char == "#" and quote is None and word_start:
            end = command.find("\n", i)
            i = len(command) if end < 0 else end
            continue
        if char == "\\" and quote != "'":
            if command.startswith("\n", i + 1):
                i += 2
                continue
            text.append(command[i:i + 2])
            i += 2
            word_start = False
            continue
        if char in "'\"" and quote in (None, char):
            quote = None if quote else char
        text.append(char)
        word_start = quote is None and char in SHELL_WORD_BREAK
        i += 1
    return "".join(text)


def unittest_discover_scripts(command, scripts):
    """The scripts/*.py names a `python3 -m unittest discover` run in the
    command text imports: the start directory, given by -s or
    --start-directory or as the first positional argument, must be scripts/,
    and each name must match the pattern, given by -p or --pattern or as the
    second positional argument (unittest's default `test*.py`), and be a name
    unittest imports as a module. UnittestDiscoverParser reads the arguments
    as unittest reads them: a later -s or -p value replaces a start
    directory or pattern given before it, by option or by position, and a
    run with arguments unittest refuses, or with -h or --help, counts no
    script. The arguments end at the first shell operator or at the newline
    that ends the command; an empty argument, written `''` or `""`, is not
    an operator, and a run after another on the same line, past `&&` or
    `;`, is read as well. A file-descriptor number before a redirection
    (`2>&1`) is not an argument. A discovery run from another directory
    counts no script. The command text comes from workflow_run_commands()
    as bash reads it (bash_text()): each line that ends in a backslash is
    already joined to the next and the comments are removed, so a `#` the
    arguments still hold is part of a word. `discover` is read in either
    case of each of its letters, as unittest reads it (UNITTEST_DISCOVER)."""
    found = set()
    for match in UNITTEST_DISCOVER.finditer(command):
        # A newline outside quotes ends the command, as an operator does.
        lexer = shlex.shlex(command[match.end():], posix=True,
                            punctuation_chars="();<>|&\n")
        lexer.whitespace = lexer.whitespace.replace("\n", "")
        lexer.whitespace_split = True
        lexer.commenters = ""
        args = []
        try:
            for token in lexer:
                # all() holds for an empty token, written '' or "", with no
                # character to test; it is an argument, not an operator.
                if token and all(c in lexer.punctuation_chars for c in token):
                    if token[0] in "<>" and args and args[-1].isdigit():
                        args.pop()
                    break
                args.append(token)
        except ValueError:
            continue
        # unittest sets these before its parser reads the arguments.
        read = argparse.Namespace(start=".", pattern="test*.py", top=None)
        try:
            UnittestDiscoverParser().parse_args(args, read)
        except UnittestUsageError:
            continue
        if read.help or os.path.normpath(read.start) != "scripts":
            continue
        found.update(name for name in scripts
                     if TEST_MODULE_NAME.match(name)
                     and fnmatch.fnmatchcase(name, read.pattern))
    return found


def ci_test_modules(workflow, scripts):
    """The scripts/*.py names a `python3 -m unittest discover` run over
    scripts/ in the command of a `run:` step imports as test modules
    (unittest_discover_scripts()). `scripts` maps each name to its source
    text."""
    found = set()
    for command in workflow_run_commands(workflow):
        found |= unittest_discover_scripts(command, scripts)
    return found


def ci_run_scripts(workflow, scripts):
    """The scripts/*.py names the workflow runs: those named in the command of
    a `run:` step, those a script so named imports, directly or through
    another, and the test modules a `python3 -m unittest discover` run over
    scripts/ in such a command imports (ci_test_modules()). A test module's
    own imports are not followed: test_check_wall.py imports check_wall.py
    and runs its check on git repositories it builds in a temporary
    directory, while no step runs check_wall.py on this tree. `scripts` maps
    each name to its source text."""
    commands = workflow_run_commands(workflow)
    named = "\n".join(commands)
    run = {name for name in re.findall(r"\bscripts/([\w-]+\.py)\b", named)
           if name in scripts}
    todo = list(run)
    while todo:
        source = scripts.get(todo.pop()) or ""
        for match in SCRIPT_IMPORT.finditer(source):
            name = f"{match.group(1) or match.group(2)}.py"
            if name in scripts and name not in run:
                run.add(name)
                todo.append(name)
    return run | ci_test_modules(workflow, scripts)


def ci_gate_label_failures(readme, workflow, scripts):
    """scripts/*.py files the README layout calls CI gates that the workflow
    does not run."""
    if not CI_GATE_GLOB.search(readme):
        return []
    run = ci_run_scripts(workflow, scripts)
    own_line = {m.group(1): m.group(2) for m in SCRIPT_LINE.finditer(readme)}
    failures = []
    for name in sorted(set(scripts) - run):
        if name not in own_line:
            failures.append(
                f"README layout calls every scripts/*.py a CI gate, but "
                f"{WORKFLOW_NAME} does not run scripts/{name}; give it its own "
                f"layout line saying how it is run")
        elif "CI gate" in own_line[name]:
            failures.append(
                f"README layout calls scripts/{name} a CI gate, but "
                f"{WORKFLOW_NAME} does not run it")
    return failures


# The repository layout gave no line to wall/, its schemas/*.schema.json line
# named fixture-v1 and conformance-profile-v1 but not wall-v1, and it gave no
# line to scripts/test_check_wall.py, while each other test module the
# workflow runs had one (#415). The layout is the first fenced block of the
# `## Repository layout` section. Each top-level directory holding a file git
# tracks, other than one whose name opens with a dot, must open a line of it,
# alone or as the start of a longer path (cmd/atx-verify/ opens one for
# cmd/); its schemas/*.schema.json line must name the format of each schema
# that glob matches, the file's name less `.schema.json`; and each test module
# a `python3 -m unittest discover` run of the workflow imports must open a
# line of its own.
LAYOUT_HEADING = re.compile(r"^## Repository layout[ \t]*$", re.M)
ANY_HEADING = re.compile(r"^#{1,6}[ \t]", re.M)
# A path opening a line of the layout, with the indented lines that continue it.
LAYOUT_ENTRY = re.compile(r"^(\S+)(.*(?:\n[ \t]+\S.*)*)", re.M)
FORMAT_ENTRY = "schemas/*.schema.json"
FORMAT_SUFFIX = ".schema.json"


def tracked_top_directories(root):
    """Each top-level directory of `root` holding a file git tracks, other
    than one whose name opens with a dot, sorted, or None when they cannot be
    read: git cannot run, or `root` is not a repository's top level. git runs
    as _history_git() runs it, so for a copy of the tree outside the
    repository they cannot be read."""
    git = _history_git(root)
    try:
        listed = git("ls-files", "-z")
    except OSError:
        return None
    if listed.returncode != 0:
        return None
    return sorted({path.split("/", 1)[0] for path in listed.stdout.split("\0")
                   if "/" in path and not path.startswith(".")})


def format_names(root):
    """The format each schemas/*.schema.json file of `root` defines, named as
    the file is less `.schema.json` (`fixture-v1`), sorted."""
    return sorted(path.name[:-len(FORMAT_SUFFIX)]
                  for path in (root / "schemas").glob("*" + FORMAT_SUFFIX))


def layout_entries(readme):
    """The repository layout, the first fenced block of the `## Repository
    layout` section of README.md or its pages, as each path opening a line of
    it mapped to the rest of that line and the indented lines that continue
    it. None when the section is missing or holds no fenced block before the
    next heading."""
    heading = LAYOUT_HEADING.search(readme)
    if heading is None:
        return None
    block = FENCED.search(readme, heading.end())
    if block is None or ANY_HEADING.search(readme[heading.end():block.start()]):
        return None
    return {m.group(1): m.group(2) for m in LAYOUT_ENTRY.finditer(block.group(1))}


def layout_failures(readme, directories, formats, test_modules):
    """What the repository layout leaves out: a line opening with each of
    `directories` (tracked_top_directories(); None when they could not be
    read, which leaves them unchecked), the name of each of `formats`
    (format_names()) on its schemas/*.schema.json line, and a line of its own
    for each of `test_modules` (ci_test_modules())."""
    entries = layout_entries(readme)
    if entries is None:
        return ["no `## Repository layout` section with a fenced block found in "
                "README.md or its pages"]
    failures = []
    for name in directories or ():
        if not any(path.startswith(name + "/") for path in entries):
            failures.append(
                f"README layout has no line for {name}/, a top-level directory "
                f"holding tracked files; give it one saying what it holds")
    held = entries.get(FORMAT_ENTRY)
    for name in formats:
        if held is None or not re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", held):
            failures.append(
                f"README layout's `{FORMAT_ENTRY}` line does not name {name}, the "
                f"format of schemas/{name}{FORMAT_SUFFIX}"
                + ("" if held is not None else "; the layout has no such line"))
    for name in sorted(test_modules):
        if f"scripts/{name}" not in entries:
            failures.append(
                f"README layout has no line of its own for scripts/{name}, a test "
                f"module {WORKFLOW_NAME} runs; give it one saying what it tests")
    return failures


def _flow_list(value):
    """Parse a YAML scalar or flow sequence (`main`, `[main, dev]`)."""
    value = value.strip()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    return [v.strip().strip("'\"") for v in value.split(",") if v.strip()]


def workflow_triggers(workflow):
    """Return {event: {filter: [value, ...]}} for the top-level `on:` key of
    the workflow text, or None when it has none. Covers the block form this
    repository uses and the inline `on: push` / `on: [push, pull_request]`
    forms; a filter listed as a block sequence is read item by item."""
    lines = workflow.splitlines()
    start = next((i for i, line in enumerate(lines)
                  if re.match(r"""^(?:on|'on'|"on"):(?:\s|$)""", line)), None)
    if start is None:
        return None
    inline = lines[start].split(":", 1)[1].split("#", 1)[0].strip()
    if inline:
        return {event: {} for event in _flow_list(inline)}
    triggers = {}
    event = key = None
    event_indent = 0
    for line in lines[start + 1:]:
        text = line.split("#", 1)[0].rstrip()
        if not text.strip():
            continue
        if not line[0].isspace():
            break
        indent = len(text) - len(text.lstrip())
        body = text.strip()
        if body.startswith("- ") and event is not None and key is not None:
            triggers[event][key].append(body[2:].strip().strip("'\""))
            continue
        name, _, value = body.partition(":")
        if event is None or indent <= event_indent:
            event, event_indent, key = name.strip(), indent, None
            triggers[event] = {}
        else:
            key = name.strip()
            triggers[event][key] = _flow_list(value)
    return triggers


def trigger_phrase(triggers):
    """Return (phrase, problems): how the README must say when the gates run,
    e.g. "on every pull request and every push to `main`", or the triggers
    this check cannot phrase."""
    problems = [f"{WORKFLOW_NAME} triggers on `{e}`, which this check cannot "
                "phrase; extend trigger_phrase()"
                for e in sorted(set(triggers) - {"pull_request", "push"})]
    for event in ("pull_request", "push"):
        for key in sorted(set(triggers.get(event, {})) - {"branches"}):
            problems.append(f"{WORKFLOW_NAME} filters `{event}` by `{key}`, which "
                            "this check cannot phrase; extend trigger_phrase()")
    parts = []
    for event, noun, prep in (("pull_request", "pull request", "into"),
                              ("push", "push", "to")):
        if event not in triggers:
            continue
        branches = triggers[event].get("branches")
        if branches:
            parts.append(f"every {noun} {prep} "
                         + " or ".join(f"`{b}`" for b in branches))
        else:
            parts.append(f"every {noun}")
    if not parts:
        problems.append(f"{WORKFLOW_NAME} triggers on neither `push` nor "
                        "`pull_request`")
    return "on " + " and ".join(parts), problems


def ci_trigger_failures(readme, workflow):
    """Check the README's continuous-verification sentence against the
    workflow's triggers. `workflow` is the workflow text, None when missing."""
    if workflow is None:
        return [f"{WORKFLOW_NAME} is missing; the README's statement of when "
                "the gates run cannot be checked"]
    triggers = workflow_triggers(workflow)
    if not triggers:
        return [f"no `on:` triggers found in {WORKFLOW_NAME}"]
    phrase, problems = trigger_phrase(triggers)
    if problems:
        return problems
    body = section(readme, CONTINUOUS)
    if body is None:
        return [f"no `{CONTINUOUS}` section found in README"]
    text = " ".join(body.split())
    failures = []
    # The phrase must end where the clause ends, or "on every pull request and
    # every push" would be found inside "... every push to `main`".
    if not re.search(re.escape(phrase) + r"(?=[.,;:)]|$)", text):
        failures.append(
            f"README `{CONTINUOUS}` does not say the gates run \"{phrase}\", "
            f"which is what {WORKFLOW_NAME} triggers on"
        )
    if triggers.get("push", {}).get("branches"):
        for claim in EVERY_PUSH_CLAIM.finditer(text):
            failures.append(
                f"README `{CONTINUOUS}` says \"{claim.group(0)}\", but "
                f"{WORKFLOW_NAME} runs on pushes to "
                + " or ".join(f"`{b}`" for b in triggers["push"]["branches"])
                + " only"
            )
    return failures


def section(text, heading):
    """Return the body under `heading` up to the next heading, or None.

    Lines inside fenced code blocks are never headings, so a `# comment` in a
    shell example does not end the section early.
    """
    lines = text.splitlines()
    if heading not in lines:
        return None
    body = []
    fenced = False
    for line in lines[lines.index(heading) + 1:]:
        if line.startswith("```"):
            fenced = not fenced
        elif not fenced and re.match(r"#{1,6} ", line):
            break
        body.append(line)
    return "\n".join(body)


# A link to anything in an opena2a-standards repository, and the same link
# naming a file at a full commit id, optionally with a #fragment.
STANDARDS_LINK = re.compile(r"https://github\.com/opena2a-standards/[^\s()<>\[\]|]*")
PINNED_LINK = re.compile(
    r"https://github\.com/opena2a-standards/[^/\s]+/blob/[0-9a-f]{40}/[^\s()<>\[\]|#?]+"
    r"(?:#[^\s()<>\[\]|]*)?"
)


def version_pin_failures(readme):
    """Every opena2a-standards link in the Version pinning table that does
    not name a file at a commit, and the table missing or carrying no such
    link at all."""
    body = section(readme, VERSION_PINNING)
    if body is None:
        return [f"no `{VERSION_PINNING}` section found in README"]
    failures = []
    linked = 0
    for line in body.splitlines():
        if not line.startswith("|"):
            continue
        component = line.strip("|").split("|")[0].strip()
        for url in STANDARDS_LINK.findall(line):
            linked += 1
            if not PINNED_LINK.fullmatch(url):
                failures.append(
                    f"README Version pinning row {component!r} links {url} at no "
                    f"commit; link the document at the commit whose text states the "
                    f"version (.../blob/<40-hex commit>/<file>)"
                )
    if not linked:
        failures.append(
            f"README `{VERSION_PINNING}` links no opena2a-standards document; "
            f"refusing to pass vacuously"
        )
    return failures


# The README's account of how the generator signs. It described only the v1.0
# pipe-delimited payload while every v1.1 fixture is signed over JCS(TBS) by
# canonicalPayloadV11, and it never mentioned that the generator panics unless
# those bytes equal two jcs-vectors vectors. Both lists are read from the
# generator, so a new signing form or cross-check cannot go undocumented.
REPRODUCING = "## Reproducing the fixtures"
GENERATOR = pathlib.Path("scripts") / "generate-fixtures" / "main.go"
# A signing form the generator defines, and a canonical-bytes constant it
# compares a v1.1 credential against before it builds any fixture.
PAYLOAD_FUNC = re.compile(r"^func (canonicalPayload\w*)\(", re.M)
CROSS_CHECK_HEX = re.compile(r'^const (jcs\w*CanonicalHex) = "([0-9a-f]+)"', re.M)
NAMED_FUNC = re.compile(r"`(canonicalPayload\w*)`")
NAMED_VECTOR = re.compile(r"jcs-vectors/vectors/[\w.-]+\.json")


def generator_signing(root):
    """Read the fixture generator. Return (the canonicalPayload* functions it
    defines, the jcs-vectors file each jcs*CanonicalHex constant equals the
    expected.canonicalHex of, failures)."""
    try:
        src = (root / GENERATOR).read_text(encoding="utf-8")
    except OSError as exc:
        return [], [], [f"{GENERATOR.as_posix()} cannot be read ({exc})"]
    pinned = {}
    for path in sorted((root / "jcs-vectors" / "vectors").glob("*.json")):
        try:
            hex_ = json.loads(path.read_text(encoding="utf-8"))["expected"]["canonicalHex"]
        except (OSError, ValueError, KeyError, TypeError):
            continue
        pinned.setdefault(hex_, path.relative_to(root).as_posix())
    failures = []
    vectors = []
    for name, hex_ in CROSS_CHECK_HEX.findall(src):
        if hex_ in pinned:
            vectors.append(pinned[hex_])
        else:
            failures.append(
                f"{GENERATOR.as_posix()} constant {name} equals the "
                f"expected.canonicalHex of no jcs-vectors/vectors/*.json"
            )
    funcs = PAYLOAD_FUNC.findall(src)
    if not funcs:
        failures.append(
            f"{GENERATOR.as_posix()} defines no canonicalPayload* function; "
            f"refusing to pass vacuously"
        )
    return funcs, vectors, failures


def reproduction_failures(readme, signing):
    """The Reproducing the fixtures section must name every signing form the
    generator defines and every jcs-vectors vector it cross-checks against,
    and name no form or vector the generator does not have."""
    funcs, vectors, failures = signing
    failures = list(failures)
    body = section(readme, REPRODUCING)
    if body is None:
        return failures + [f"no `{REPRODUCING}` section found in README"]
    where = f"README `{REPRODUCING}`"
    for name in funcs:
        if f"`{name}`" not in body:
            failures.append(
                f"{where} does not name `{name}`, a canonical payload "
                f"{GENERATOR.as_posix()} signs fixtures over"
            )
    for name in sorted(set(NAMED_FUNC.findall(body)) - set(funcs)):
        failures.append(f"{where} names `{name}`, which {GENERATOR.as_posix()} does not define")
    for path in vectors:
        if path not in body:
            failures.append(
                f"{where} does not name {path}, a vector "
                f"{GENERATOR.as_posix()} cross-checks its v1.1 bytes against"
            )
    for path in sorted(set(NAMED_VECTOR.findall(body)) - set(vectors)):
        failures.append(
            f"{where} names {path}, which {GENERATOR.as_posix()} does not "
            f"cross-check against"
        )
    return failures


# jcs-vectors/README.md said `trustLevel` was the only JSON number left in the
# TBS, and the Python verifier and the vector pinner said the same in comments,
# while every vector also carries scanSummary.criticalFindings and
# scanSummary.highFindings as JSON numbers and four carry
# behavioralProfile.observationDays. The agreement argument rests on every one
# of them being an integer, so that is what the README must state, and no site
# may name one member as the only number unless the vectors carry no other.
# Each site is paired with the wording it published, with its original wrap.
TBS_NUMBER_SITES = (
    ("jcs-vectors/README.md",
     "`trustLevel` (an integer) is\n  the only JSON number left in the TBS"),
    ("verifiers/python/verify.py",
     "        # trustScore is string-encoded %.6f so trustLevel is the only JSON number."),
    ("jcs-vectors/pin/main.go",
     "// the float -> JCS-number cross-language hazard never arises). trustLevel is the\n"
     "// only JSON number in the TBS and is always an integer."),
)
INTEGER_SITE = "jcs-vectors/README.md"
INTEGER_CLAIM = "every JSON number left in the TBS is an integer"
# "`trustLevel` (an integer) is the only JSON number", matched over prose with
# comment markers and line wraps removed; group 1 is the member named. The
# member name and the parenthesis after it are bounded: unbounded, each was
# rescanned from every position in one long word or in a run of unclosed
# parentheses, and a 16,000-character word took 4 s.
MEMBER_NAME_MAX = 64
ASIDE_MAX = 200
ONLY_NUMBER_CLAIM = re.compile(
    rf"`?(\w{{1,{MEMBER_NAME_MAX}}})`?(?:\s+\([^)]{{0,{ASIDE_MAX}}}\))?"
    r"\s+(?:is\s+)?the\s+only\s+JSON\s+number\b",
    re.IGNORECASE,
)
# This file says, in its docstring and above TBS_NUMBER_SITES, how many of the
# vectors have the observationDays member. Both said five while four do, so
# the self-test holds the count to the vectors.
OBSERVATION_DAYS = "behavioralProfile.observationDays"
COUNT_WORDS = ("zero", "one", "two", "three", "four", "five", "six", "seven",
               "eight", "nine", "ten", "eleven", "twelve")
CARRIER_COUNT = re.compile(
    rf"\b({'|'.join(COUNT_WORDS)}|\d+)\s+carry\s+{re.escape(OBSERVATION_DAYS)}",
    re.IGNORECASE,
)


class _NonInteger(str):
    """A JSON number token with a fraction or an exponent."""


def _prose(text):
    """Collapse whitespace and drop line-leading `//` and `#` comment markers,
    so a claim wrapped across comment lines reads as one sentence."""
    return " ".join(COMMENT_MARKER.sub(" ", text).split())


def _tbs_numbers(value, path="", member=""):
    """Yield (path, member name, value) for every JSON number in a parsed TBS."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _tbs_numbers(item, f"{path}.{key}" if path else key, key)
    elif isinstance(value, list):
        for item in value:
            yield from _tbs_numbers(item, f"{path}[]", member)
    elif isinstance(value, _NonInteger) or (
            isinstance(value, int) and not isinstance(value, bool)):
        yield path, member, value


def load_canonical_strings(root):
    """Map each jcs-vectors/vectors/*.json name to its expected.canonicalString,
    or to None when the file has none."""
    canonical = {}
    for path in sorted((root / "jcs-vectors" / "vectors").glob("*.json")):
        try:
            text = json.loads(path.read_text(encoding="utf-8"))["expected"]["canonicalString"]
        except (OSError, ValueError, KeyError, TypeError):
            text = None
        canonical[path.name] = text if isinstance(text, str) else None
    return canonical


def tbs_number_failures(sites, canonical):
    """Hold each statement of which JSON numbers the TBS carries to the
    vectors' canonical strings. `sites` maps a TBS_NUMBER_SITES path to its
    text (None when missing); `canonical` is from load_canonical_strings."""
    if not canonical:
        return ["no jcs-vectors/vectors/*.json found; refusing to pass vacuously"]
    failures = []
    carriers = collections.defaultdict(set)
    members = set()
    for name, text in sorted(canonical.items()):
        try:
            tbs = json.loads(text, parse_float=_NonInteger)
        except (TypeError, ValueError):
            failures.append(f"jcs-vectors/vectors/{name} has no parseable "
                            f"expected.canonicalString")
            continue
        for path, member, value in _tbs_numbers(tbs):
            carriers[path].add(name)
            members.add(member)
            if isinstance(value, _NonInteger):
                failures.append(
                    f"jcs-vectors/vectors/{name}: TBS member {path} is the JSON "
                    f"number {value}, not an integer; {INTEGER_SITE} states "
                    f"{INTEGER_CLAIM}"
                )
    carried = ", ".join(f"{p} ({len(carriers[p])} of {len(canonical)})"
                        for p in sorted(carriers))
    for site, text in sites.items():
        if text is None:
            failures.append(f"{site} is missing; it states which JSON numbers "
                            f"the TBS carries")
            continue
        for claim in ONLY_NUMBER_CLAIM.finditer(_prose(text)):
            if members != {claim.group(1)}:
                failures.append(
                    f"{site} says `{claim.group(1)}` is the only JSON number in "
                    f"the TBS, but the vectors carry {len(carriers)}: {carried}; "
                    f"say {INTEGER_CLAIM}"
                )
    readme = sites.get(INTEGER_SITE)
    if readme is not None and INTEGER_CLAIM not in _prose(readme):
        failures.append(
            f"{INTEGER_SITE} does not state that {INTEGER_CLAIM}; it is what "
            f"cross-language agreement on the TBS numbers rests on"
        )
    return failures


def _tbs_number_cases(sites, canonical):
    """Restate each site's published only-number wording, drop the README's
    integer statement, and give one vector a fractional number; each must add
    a failure."""
    baseline = set(tbs_number_failures(sites, canonical))
    cases = []

    def new(altered_sites=sites, altered_canonical=canonical):
        return [f for f in tbs_number_failures(altered_sites, altered_canonical)
                if f not in baseline]

    for site, retracted in TBS_NUMBER_SITES:
        label = f"{site} naming `trustLevel` the only JSON number in the TBS"
        if sites.get(site) is None:
            cases.append((False, label, f"{site} not found"))
            continue
        altered = dict(sites)
        altered[site] = sites[site] + "\n" + retracted + "\n"
        got = new(altered_sites=altered)
        cases.append((any(f.startswith(f"{site} says `trustLevel`") for f in got),
                      label, f"appending its published wording still passes: {got}"))

    label = f"{INTEGER_SITE} not stating that {INTEGER_CLAIM}"
    readme = sites.get(INTEGER_SITE)
    if readme is None or INTEGER_CLAIM not in _prose(readme):
        cases.append((False, label, f"the statement is not in {INTEGER_SITE}"))
    else:
        altered = dict(sites)
        altered[INTEGER_SITE] = _prose(readme).replace(
            INTEGER_CLAIM, "every JSON number left in the TBS is small")
        got = new(altered_sites=altered)
        cases.append((any(f.startswith(f"{INTEGER_SITE} does not state") for f in got),
                      label, f"a README without it still passes: {got}"))

    label = "a vector whose TBS carries a fractional JSON number"
    name = next((n for n, t in sorted(canonical.items())
                 if t and re.search(r'"trustLevel":\d+', t)), None)
    if name is None:
        cases.append((False, label, "no vector carries an integer trustLevel"))
    else:
        altered = dict(canonical)
        altered[name] = re.sub(r'("trustLevel":\d+)', r"\g<1>.5", canonical[name], count=1)
        got = new(altered_canonical=altered)
        cases.append((any("not an integer" in f for f in got),
                      label, f"trustLevel 3.5 in {name} still passes: {got}"))

    label = f"this script's count of the vectors that carry {OBSERVATION_DAYS}"
    carrying = sum(1 for text in canonical.values()
                   if any(path == OBSERVATION_DAYS
                          for path, _, _ in _tbs_numbers(_parsed(text))))
    source = pathlib.Path(__file__).read_text(encoding="utf-8")
    stated = [word.lower() for word in CARRIER_COUNT.findall(_prose(source))]
    counts = [COUNT_WORDS.index(word) if word in COUNT_WORDS else int(word)
              for word in stated]
    cases.append((bool(counts) and all(n == carrying for n in counts), label,
                  f"it says {', '.join(stated) or 'nothing'}, and {carrying} of "
                  f"the {len(canonical)} vectors carry it"))
    return cases


def _parsed(text):
    """A vector's canonical string as a parsed TBS, or None when it has none."""
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None


# The sibling-repositories table row that describes this repository.
THIS_REPO_ROW = re.compile(r"^\| `atx-conformance` \(this repo\) \|.*$", re.M)
# A row of the README fixture table: "| `fixtures/<name>` | <expected> | ...".
FIXTURE_ROW = re.compile(r"^\| `fixtures/([^`]+)` \|", re.M)
V1_1_PREFIX = "v1_1-"


def load_fixtures(root):
    """Map each fixtures/*.json name to whether its credential carries
    declaredPurpose. Returns (fixtures, failures)."""
    fixtures = {}
    failures = []
    for path in sorted((root / "fixtures").glob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except ValueError as exc:
            failures.append(f"fixtures/{path.name} is not valid JSON ({exc})")
            fixtures[path.name] = False
            continue
        atx = doc.get("atx") if isinstance(doc, dict) else None
        fixtures[path.name] = isinstance(atx, dict) and "declaredPurpose" in atx
    return fixtures, failures


def read_readme(root):
    """README.md and then each of README_PAGES, joined into one text. A page
    that is missing is left out, so each section it held is reported as not
    found."""
    texts = [(root / README.relative_to(ROOT)).read_text(encoding="utf-8")]
    texts += [(root / rel).read_text(encoding="utf-8")
              for rel in README_PAGES if (root / rel).exists()]
    return "\n".join(texts)


def front_page_failures(front_page):
    """One failure per line of README.md, read alone, that states a version or
    a date."""
    failures = []
    if not VERSION_OR_DATE.search(RETRACTED_DATE_LINE):
        failures.append(
            "version-or-date pattern no longer matches the README.md line it "
            "was written for; the gate cannot fire"
        )
    for number, line in enumerate(front_page.splitlines(), 1):
        found = VERSION_OR_DATE.search(line)
        if found:
            failures.append(
                f"README.md:{number} states {found.group(0)!r}; move the "
                f"passage to the page README.md links for it, or to "
                f"CHANGELOG.md, and keep the link"
            )
    return failures


# With its reference sections moved to the pages it links, README.md's
# longest paragraph was 47 words at d8887e6, and none was over 60. No check
# read that length: passages added since took one paragraph to 168 words at
# 579e811, and at 5f260e1 four paragraphs were over 60 words, the longest
# RETRACTED_PARAGRAPH at 83. README.md, read alone, may hold one paragraph of
# more than PARAGRAPH_WORDS words and none of more than PARAGRAPH_MAX_WORDS.
# A paragraph is a run of lines between blank lines outside fenced blocks (a
# block opened by ``` closes at the next ```, and one opened by ~~~ at the
# next ~~~): a heading (one to six `#`, then whitespace), a table row, an
# HTML line or a line of three or more `-` or `=` ends one and is not part of
# it, and a list item (`-`, `*`, `+` or `N.`, then whitespace) starts one. Its
# words are what whitespace separates, list markers and link targets included.
PARAGRAPH_WORDS = 60
PARAGRAPH_MAX_WORDS = 69
PARAGRAPHS_OVER = 1
PARAGRAPH_FENCE = re.compile(r"\s*(```|~~~)")
PARAGRAPH_BREAK = re.compile(r"\s*(?:#{1,6}\s|[|<]|(?:-{3,}|={3,})\s*$)")
PARAGRAPH_ITEM = re.compile(r"\s*(?:[-*+]|\d+\.)\s")
# The README.md paragraph the gate was written for, as it was wrapped.
RETRACTED_PARAGRAPH = (
    "The commands expect a virtual environment: the second and third lines\n"
    "create one in `verifiers/python/.venv` and activate it, and\n"
    "`python3 -m pip install` downloads the packages `requirements.txt` names,\n"
    "and their dependencies, into it. `--disable-pip-version-check` stops pip\n"
    "from looking up whether a newer release of pip exists; without it, pip\n"
    "writes a notice to standard error suggesting an upgrade of pip when there is\n"
    "one. Outside a virtual environment a system may provide `python3` and\n"
    "`pip3` only, with no `python` or `pip` on `PATH`.\n")
RETRACTED_PARAGRAPH_WORDS = 83


def paragraph_words(text):
    """(first line, words) for each paragraph of `text`, in order."""
    paragraphs = []
    start, words, fence = None, 0, None
    for number, line in enumerate((text or "").splitlines(), 1):
        marker = PARAGRAPH_FENCE.match(line)
        fenced = fence is not None or marker is not None
        if marker and fence in (None, marker.group(1)):
            fence = None if fence else marker.group(1)
        prose = not (fenced or not line.strip() or PARAGRAPH_BREAK.match(line))
        if start is not None and (not prose or PARAGRAPH_ITEM.match(line)):
            paragraphs.append((start, words))
            start, words = None, 0
        if prose:
            start = number if start is None else start
            words += len(line.split())
    if start is not None:
        paragraphs.append((start, words))
    return paragraphs


def paragraph_failures(front_page):
    """One failure per paragraph of README.md, read alone, of more than
    PARAGRAPH_MAX_WORDS words, and one naming each paragraph of more than
    PARAGRAPH_WORDS when there are more than PARAGRAPHS_OVER of them."""
    failures = []
    read = paragraph_words(RETRACTED_PARAGRAPH)
    if read != [(1, RETRACTED_PARAGRAPH_WORDS)]:
        failures.append(
            f"the paragraph reader reads the README.md paragraph it was written "
            f"for as {read}, not as one paragraph of {RETRACTED_PARAGRAPH_WORDS} "
            f"words; the gate cannot fire")
    paragraphs = paragraph_words(front_page)
    for line, words in paragraphs:
        if words > PARAGRAPH_MAX_WORDS:
            failures.append(
                f"README.md:{line} opens a paragraph of {words} words, more than "
                f"{PARAGRAPH_MAX_WORDS}; move the sentences a first run does not "
                f"need to the page README.md links for them and keep the link, or "
                f"split the paragraph where its subject changes")
    over = [(line, words) for line, words in paragraphs if words > PARAGRAPH_WORDS]
    if len(over) > PARAGRAPHS_OVER:
        failures.append(
            f"README.md holds {len(over)} paragraphs of more than {PARAGRAPH_WORDS} "
            f"words, more than {PARAGRAPHS_OVER}: "
            + ", ".join(f"README.md:{line} ({words} words)" for line, words in over))
    return failures


# The bounty ran in November 2026 and is closed. README.md keeps the heading,
# so that links to `#bounty` land on the paragraph that says so, and no line
# of README.md offers a donation or states the amount it was capped at.
BOUNTY_SECTION = "## Bounty"
BOUNTY_OFFER = re.compile(r"donat|\$?1,500", re.IGNORECASE)


def bounty_failures(front_page):
    """One failure per line of README.md, read alone, that BOUNTY_OFFER
    matches, and one when BOUNTY_SECTION, up to the next `## ` heading, is
    missing or is not one paragraph: a list, a table, a fenced block, a
    heading below it or a second paragraph fails it."""
    lines = (front_page or "").splitlines()
    failures = [
        f"README.md:{number} holds {found.group(0)!r}; the bounty is closed, so "
        f"README.md offers no donation and no amount"
        for number, line in enumerate(lines, 1)
        for found in [BOUNTY_OFFER.search(line)] if found]
    if BOUNTY_SECTION not in lines:
        return failures + [f"README.md has no `{BOUNTY_SECTION}` section; links to "
                           f"`#bounty` need the paragraph that says it is closed"]
    body = []
    for line in lines[lines.index(BOUNTY_SECTION) + 1:]:
        if line.startswith("## "):
            break
        body.append(line)
    blocks = re.split(r"\n\s*\n", "\n".join(body).strip())
    if len(blocks) != 1 or not blocks[0] or any(
            PARAGRAPH_BREAK.match(line) or PARAGRAPH_ITEM.match(line)
            or PARAGRAPH_FENCE.match(line) for line in blocks[0].splitlines()):
        failures.append(f"README.md section `{BOUNTY_SECTION}` is not one paragraph; "
                        f"it says the bounty is closed and holds no list or rules")
    return failures


# README.md opened with `go run <module>/cmd/atx-verify@latest` and said
# nothing above it about the toolchain the command needs, so on a machine
# without Go the first thing a reader saw was the shell reporting that `go`
# was not found; the minimums, Go 1.22 or later and Python 3.11 or later,
# stood two links away, in the dependency lists of
# docs/running-the-verifiers.md. README.md, read alone, must state above its
# first fenced block each minimum a list item of the README text states
# (`- Go 1.22 or later`), in the words of the item (`Go 1.22 or later`). A
# minimum written in two parts is not a version VERSION_OR_DATE matches.
TOOLCHAIN_MINIMUM = re.compile(r"^- ((?:Go|Python) \d+\.\d+ or later)\b", re.M)
PREREQUISITE_SITE = "README.md text above its first command"


def toolchain_minimums(readme):
    """Each toolchain minimum a list item of the README text states
    (`- Go 1.22 or later`), as `Go 1.22 or later`, once each and in order."""
    return list(dict.fromkeys(TOOLCHAIN_MINIMUM.findall(readme or "")))


def _phrase_at(phrase, text):
    """The first match in `text` of `phrase` whole, any run of whitespace
    standing for each blank in it so a phrase wrapped across lines is found,
    or None."""
    words = r"\s+".join(map(re.escape, phrase.split()))
    return re.search(rf"(?<!\w){words}(?!\w)", text)


def prerequisite_failures(readme, front_page):
    """README.md read alone (`front_page`) must state above its first fenced
    block each minimum toolchain_minimums() reads from the README text. With
    no minimum listed, or no fenced block in README.md, the check fails
    rather than pass having compared nothing."""
    minimums = toolchain_minimums(readme)
    if not minimums:
        return [f"no toolchain minimum (`- Go 1.22 or later`) found in a list "
                f"item of the README or its pages; the {PREREQUISITE_SITE} "
                f"cannot be held to one"]
    block = FENCED.search(front_page or "")
    if block is None:
        return [f"README.md has no fenced block, so no first command; the "
                f"{PREREQUISITE_SITE} cannot be held to the toolchain minimums"]
    above = front_page[:block.start()]
    return [f"{PREREQUISITE_SITE} does not state `{minimum}`, a toolchain "
            f"minimum the README text lists; a reader without that toolchain "
            f"meets the command first"
            for minimum in minimums if _phrase_at(minimum, above) is None]


# README.md, docs/running-the-verifiers.md and COSIGNERS.md installed the
# Python verifier's packages with `python3 -m pip install -r
# requirements.txt`. In a new virtual environment whose pip was older than
# the newest release, that command also wrote two `[notice]` lines to
# standard error, that a new release of pip was available and how to upgrade
# it: the only text on README.md's first-time path a reader did not ask for,
# and one a reader may take for a missed step. Each line of a fenced block in
# the README text or COSIGNERS.md that runs `pip install` must pass
# --disable-pip-version-check, which skips that lookup; a line ending in a
# backslash is read with the line it continues onto.
PIP_INSTALL = re.compile(r"\bpip3?\s+install\b")
PIP_VERSION_CHECK = "--disable-pip-version-check"
PIP_SITE = "fenced `pip install` command"
# The install line the check was written for, as README.md published it.
RETRACTED_PIP_INSTALL = "python3 -m pip install -r requirements.txt"


def pip_install_lines(text):
    """Each line of a fenced block of `text` that runs `pip install`, stripped,
    a line ending in a backslash joined to the line it continues onto."""
    return [line.strip() for block in FENCED.findall(text or "")
            for line in re.sub(r"\\\n", " ", block).splitlines()
            if PIP_INSTALL.search(line)]


def pip_notice_failures(readme, cosigners):
    """Each line pip_install_lines() reads from the README text and from
    COSIGNERS.md (None when the file is missing) must pass
    --disable-pip-version-check. With no such line in the README text the
    check fails rather than pass having read none."""
    readme_lines = pip_install_lines(readme)
    failures = []
    if not readme_lines:
        failures.append(f"no {PIP_SITE} found in a fenced block of the README or "
                        f"its pages; the Python verifier's install line cannot be "
                        f"held to {PIP_VERSION_CHECK}")
    for name, lines in (("README", readme_lines),
                        ("COSIGNERS.md", pip_install_lines(cosigners))):
        for line in dict.fromkeys(lines):
            if PIP_VERSION_CHECK not in line.split():
                failures.append(
                    f"{name} {PIP_SITE} `{line}` does not pass {PIP_VERSION_CHECK}; "
                    f"in a new virtual environment whose pip is older than the "
                    f"newest release, pip writes a notice to standard error "
                    f"suggesting an upgrade of pip")
    return failures


# README.md said each fixture bundles "an Agent Trust Credential", a name the
# specification does not give the credential: conformance.json names the
# specification the Agent Trust eXtension, and the vendored copy of its
# core.md calls the credential the Agent Trust eXtension (ATX) and the
# protocol the Agent Trust Protocol. The words of a name are separated by
# whitespace, a line break included, so the HTTP header core.md names,
# Agent-Trust-Credential, written with hyphens, is not a name here.
SPEC_TEXT_NAME = "schemas/vendor/atx-spec/core.md"
SPEC_TEXT = ROOT / SPEC_TEXT_NAME
AGENT_TRUST_NAME = re.compile(r"\bAgent\s+Trust\s+[A-Za-z]+")
RETRACTED_CREDENTIAL_NAME = "Agent Trust Credential"


def agent_trust_names(text):
    """Each `Agent Trust <word>` name in `text`, its whitespace collapsed."""
    return {" ".join(m.group(0).split()) for m in AGENT_TRUST_NAME.finditer(text or "")}


def spec_name_failures(readme, spec_text):
    """Each `Agent Trust <word>` name in the README text must be one the
    vendored specification text (None when the file is missing) uses. With
    no such name in that text the check fails rather than pass having read
    none."""
    if spec_text is None:
        return [f"{SPEC_TEXT_NAME} not found; the names the README text gives "
                f"the credential cannot be checked"]
    names = agent_trust_names(spec_text)
    if not names:
        return [f"{SPEC_TEXT_NAME} uses no `Agent Trust <word>` name; refusing "
                f"to pass the names in the README text vacuously"]
    return [f"README names `{name}`, a name {SPEC_TEXT_NAME} does not use; it "
            f"calls the credential the ATX and uses {' and '.join(sorted(names))}"
            for name in sorted(agent_trust_names(readme) - names)]


# README.md's interop kit section said "The kit sends each of the 41 fixtures
# to your verifier" and "It exits 0 only when all 41 agree" (#345). Both came
# in when the suite held 41 fixtures, and the check passed them with
# fixtures/ holding 44. The kit sends each fixture built into it: the kit its
# install line pins, built from commit 4f70281, sends 41, and one built from
# a tree holding 44 sends 44. So the two sentences state no count, and a
# number either states in digits must be the number of fixtures/*.json. The
# words each sentence is found by, the exit status 0 among them, and link
# targets are not read. The section's other counts (`9 agree`) are what the
# pinned kit reports for `true` and are not held here. A count written after
# `e.g.` or `i.e.` in either sentence is read with it (#352): statements()
# split a sentence at the `.` closing either, and the check passed `The kit
# sends each fixture, i.e. 41 of them, to your verifier`. So is one written
# after `incl.`, `approx.`, `ca.`, `cf.` or `viz.` (#354), where the check
# passed `It exits 0 only when every fixture agrees (approx. 41).`
KIT_SECTION = "## Try your verifier in two minutes"
# (what the sentence says, the words it is found by)
KIT_SENTENCES = (
    ("what the kit sends", re.compile(r"\bthe\s+kit\s+sends\b", re.I)),
    ("when the kit exits 0", re.compile(r"\bexits\s+0\s+only\s+when\b", re.I)),
)
# A whole number in digits: not joined to a letter, a digit or `_`, as the
# digits of the commit id 9740950b are, and not part of a dotted version such
# as Go 1.23 or ATX v1.1.
WHOLE_NUMBER = re.compile(r"(?<![\w.])\d+(?!\w|\.\d)")
# The target of a Markdown link: `(conformance.json)` in `[text](conformance.json)`.
LINK_TARGET = re.compile(r"(?<=\])\([^()\s]*\)")


def kit_count_failures(readme, fixtures):
    """Each number stated in digits in the README kit section's sentences on
    what the kit sends and on when it exits 0 must be the number of
    fixtures/*.json (`fixtures` is the map load_fixtures returns). A missing
    section, or either sentence missing from it, fails the check rather than
    pass having read none."""
    body = section(readme, KIT_SECTION)
    if body is None:
        return [f"no `{KIT_SECTION}` section found in the README; what it says "
                f"the kit sends cannot be held to fixtures/"]
    sentences = list(statements(body))
    failures, held = [], {}
    for site, words in KIT_SENTENCES:
        found = [s for s in sentences if words.search(s)]
        if not found:
            failures.append(f"no sentence on {site} found in the README "
                            f"`{KIT_SECTION}` section; the count it states cannot "
                            f"be held to fixtures/")
        held.update(dict.fromkeys(found))
    actual = len(fixtures)
    for sentence in held:
        prose = sentence
        for _, words in KIT_SENTENCES:
            prose = words.sub(" ", prose)
        for stated in dict.fromkeys(WHOLE_NUMBER.findall(LINK_TARGET.sub("", prose))):
            if int(stated) != actual:
                failures.append(
                    f"README `{KIT_SECTION}` sentence states {stated}, but fixtures/ "
                    f"holds {actual}; a number there reads as the count of fixtures "
                    f"the kit sends, so state {actual} or no number: {sentence!r}")
    return failures


# README.md's kit section said, under its install line, "This commit carries
# 41 of the 52 fixtures on main; the Hackathon kit release carries 47" (#374),
# and the check held none of the three counts: with the 52 taken to 51, or
# the 41 to 40, it exited 0 (#377). The count for main goes stale as soon as
# a fixture is added, so each `N fixtures on main` the section states must be
# the number of fixtures/*.json. The N of each `This commit carries N` must be
# the number of fixtures/*.json in the tree of the commit named by the last
# `go install <path>@<commit>` above it in the section: fixtures.go embeds
# fixtures/*.json, so that is the set the kit built from that commit sends.
# pinned_fixture_counts() reads that tree; where the checkout does not hold
# the commit, the count is not held, and the closing line says so. A count in
# a code span, or wrapped onto the next line, is read. The kit release's count
# names no tag, so it is not held. No count for main, no `This commit carries
# N`, or one with no install line above it fails the check rather than pass
# having read none.
INSTALL_PIN = re.compile(r"\bgo\s+install\s+\S+?@([0-9a-f]{7,40})(?![0-9A-Za-z_])")
PINNED_CLAIM = re.compile(r"\bthis\s+commit\s+carries\s+`?(\d+)(?!\w)", re.I)
MAIN_CLAIM = re.compile(r"(?<![\w.`])`?(\d+)`?\s+fixtures\s+on\s+`?main(?!\w)", re.I)
PINNED_SITE = f"README `{KIT_SECTION}` sentence"
# A fixture of a commit's tree: a file directly under fixtures/ named *.json,
# as `ls-tree` prints its path.
TREE_FIXTURE = re.compile(r"fixtures/[^/]+\.json")


def install_line_claims(body):
    """Each `This commit carries N` in `body`, the README kit section, as
    (the commit id the last `go install <path>@<commit>` above it names, or
    None, N, the sentence on one line), in the order the section states them."""
    claims, commit = [], None
    for sentence in statements(body):
        found = sorted([(m.start(), True, m.group(1)) for m in INSTALL_PIN.finditer(sentence)]
                       + [(m.start(), False, m.group(1))
                          for m in PINNED_CLAIM.finditer(sentence)])
        for _, pin, value in found:
            if pin:
                commit = value
            else:
                claims.append((commit, value, sentence))
    return claims


def install_pins(readme):
    """Each commit id a `go install <path>@<commit>` of the README kit section
    names, in order, or [] when the README has no such section."""
    body = section(readme, KIT_SECTION)
    return [] if body is None else [m.group(1) for sentence in statements(body)
                                    for m in INSTALL_PIN.finditer(sentence)]


def pinned_fixture_counts(root, commits):
    """The number of fixtures/*.json in the tree of each commit of `commits`
    the repository at `root` holds, by the id as given. A commit git cannot
    read there is left out: git cannot run, `root` is not a repository's top
    level, or the clone does not hold the commit (a shallow clone cut after
    it). git runs as _history_git() runs it, so a copy of the tree outside
    the repository reads as holding no commit."""
    git = _history_git(root)
    counts = {}
    for commit in dict.fromkeys(commits):
        try:
            listed = git("ls-tree", "-z", f"{commit}^{{commit}}", "--", "fixtures/")
        except OSError:
            return {}
        if listed.returncode != 0:
            continue
        entries = (entry.partition("\t") for entry in listed.stdout.split("\0") if entry)
        counts[commit] = sum(1 for meta, _, path in entries
                             if meta.split()[1:2] == ["blob"] and TREE_FIXTURE.fullmatch(path))
    return counts


def pinned_count_failures(readme, fixtures, pinned):
    """The counts the README kit section states under its install line: each
    `N fixtures on main` must be the number of fixtures/*.json (`fixtures`
    is the map load_fixtures returns), and the N of each `This commit
    carries N` the count `pinned` (pinned_fixture_counts()) gives the commit
    of the last `go install <path>@<commit>` above it, where it gives one. A
    missing section, no count for main, no `This commit carries N`, or one
    with no install line above it, fails the check rather than pass having
    read none."""
    body = section(readme, KIT_SECTION)
    if body is None:
        return [f"no `{KIT_SECTION}` section found in the README; the fixture "
                f"counts stated under its install line cannot be held"]
    failures, actual = [], len(fixtures)
    mains = [(m.group(1), sentence) for sentence in statements(body)
             for m in MAIN_CLAIM.finditer(sentence)]
    if not mains:
        failures.append(f"no `N fixtures on main` count found in the README "
                        f"`{KIT_SECTION}` section; the count of fixtures on main "
                        f"stated under its install line cannot be held to fixtures/")
    for stated, sentence in mains:
        if int(stated) != actual:
            failures.append(
                f"{PINNED_SITE} states {stated} fixtures on main, but fixtures/ "
                f"holds {actual}; state {actual}: {sentence!r}")
    claims = install_line_claims(body)
    if not claims:
        failures.append(f"no `This commit carries N` sentence found in the README "
                        f"`{KIT_SECTION}` section; the count of fixtures stated for "
                        f"the commit its install line pins cannot be held to that commit")
    for commit, stated, sentence in claims:
        if commit is None:
            failures.append(
                f"{PINNED_SITE} says what this commit carries, but no `go install "
                f"<path>@<commit>` above it in the section names a commit: {sentence!r}")
        elif commit in pinned and int(stated) != pinned[commit]:
            failures.append(
                f"{PINNED_SITE} says {commit[:7]}, the commit the install line above "
                f"it pins, carries {stated} fixtures, but that commit's tree holds "
                f"{pinned[commit]} fixtures/*.json; state {pinned[commit]}: {sentence!r}")
    return failures


def pinned_count_line(readme, fixtures, pinned):
    """How the closing line names what the README kit section's counts under
    its install line were held to."""
    body = section(readme, KIT_SECTION) or ""
    held = []
    for commit in dict.fromkeys(c for c, _, _ in install_line_claims(body)):
        if commit in pinned:
            held.append(f"{pinned[commit]} for {commit[:7]}, the commit its install line "
                        f"pins, as that commit's tree holds")
        else:
            held.append(f"a count for {commit[:7]}, the commit its install line pins, "
                        f"not held to the history: that commit could not be read in "
                        f"this checkout")
    return (f"the README kit section states {len(fixtures)} fixtures on main, and "
            f"{', '.join(held)}")


# CHANGELOG.md's #325 entry said the Python unit tests step runs the 2 tests of
# docs/demo/test_record_atx_verify.py, and its #327 entry said 319 altered count
# sites, where a3ead8a, the commit that carried both, held 8 tests in that file
# and printed 324 sites; its parent held 2 and printed 321. So a sentence of the
# top section states no total another change of the release can add to. Saying
# what a change adds (`adds 3 cases`) or what a run held before it (`held 3
# tests`) stays true, a run of no test or of one (`Ran 0 tests`, `Ran 1 test`)
# says what that run did, and `the three tests that held the old reading`, as
# the `v0.1.0` section says, names a set of tests rather than counting a file.
# That exemption is the `the` form's alone: `holds 8 tests that check the
# script`, `runs 8 tests that ...` and `Ran 14 tests that ...` still count the
# file or the run, so a `that` after those verbs exempts nothing. `all 8
# tests`, and `has`, `contains` or `includes` before `8 tests`, count them as
# `holds 8 tests` does, and a `that` after them exempts nothing either.
# top_section() puts a sentence on one line, so each blank here is one space.
# `Ran` is the capital unittest prints.
COUNTED_TESTS = rf"(?:[1-9]\d*|{'|'.join(COUNT_WORDS[2:])}) tests\b"
RUNNING_TOTAL = re.compile(
    rf"\b(?:[Tt]he {COUNTED_TESTS}(?! that\b)"
    rf"|(?:[Aa]ll|has|have|contains?|includes?|holds?|runs?|Ran) {COUNTED_TESTS})"
    r"|\b\d+ (?:altered count sites\b|cases green\b|cases, from \d+)")
# The entry for the two did:web fixtures said the capture's summary line
# `counts 43`, that docs/scope.md `counts 34 of 43 fixtures` reaching
# signature verification and that the kit's self-tests `count 43 fixtures`,
# and the kit entry above it sent `each of the 44 embedded fixtures`; the
# entry for fixtures/expired-beyond-skew.json took each of those totals to 44
# while the did:web sentences stayed as they were. So a sentence of the top
# section states no fixture total either. Saying how a count went (`go from
# 41 to 43`), what it was before the change (`where they counted 41`) or what
# a change adds (`adds two fixtures`) stays true, and so does naming the
# fixtures there were before it or that it adds (`the 41 existing fixtures`,
# `the two new fixtures`, `the 43 fixtures before this one`, `the two
# fixtures that it adds`), `the` again being the one form `that` exempts. A
# count reached in a sentence on how it went (`from 32 of 41 to 34 of 43
# fixtures`) is not held either. `counts? N` holds a present-tense count of
# anything, as `its summary line counts 43` gave one with no noun after it.
# `all 44 fixtures` is held as `the 44 fixtures` is, `existing` or `new` after
# the count and `before` after `fixtures` exempting it too, but a `that` after
# it does not: `all 44 fixtures that the kit embeds` counts them. `has`,
# `contains` and `includes` count fixtures as `holds` does, and `(N fixtures)`
# is how the summary line that ends docs/captures/go-verifier.txt gives the
# total.
COUNTED = rf"(?:[1-9]\d*|{'|'.join(COUNT_WORDS[2:])})\b"
FIXTURE_TOTAL = re.compile(
    rf"\bcounts? {COUNTED}(?: of {COUNTED})?(?: [A-Za-z]+)? fixtures\b"
    rf"|\bcounts? {COUNTED}"
    rf"|(?<!\bto )\b{COUNTED} of {COUNTED}(?: [A-Za-z]+)? fixtures\b"
    rf"|\b[Tt]he {COUNTED}(?! (?:existing|new)\b)(?: [A-Za-z]+)? fixtures\b"
    rf"(?! (?:before|that)\b)"
    rf"|\b[Aa]ll {COUNTED}(?! (?:existing|new)\b)(?: [A-Za-z]+)? fixtures\b"
    rf"(?! before\b)"
    rf"|\b(?:has|have|contains?|includes?|holds?|embeds?|runs?) {COUNTED}"
    rf"(?: [A-Za-z]+)? fixtures\b"
    rf"|\({COUNTED} fixtures\)")
# The forms of total RUNNING_TOTAL and FIXTURE_TOTAL hold, as the success
# line names them. The self-test reads each with its N as 44 and its M as 45
# and fails when the check passes one, so the line names no form the check
# passes. A total in a form not named here passes the check, a count opening
# a sentence (`44 fixtures pass in both verifiers.`) and `keeps 41 fixtures`
# among them.
TOTAL_FORMS = (
    "the N tests", "all N tests", "has N tests", "contains N tests",
    "includes N tests", "holds N tests", "runs N tests", "Ran N tests",
    "N altered count sites", "N cases green", "N cases, from M", "counts N",
    "N of M fixtures", "the N fixtures", "all N fixtures", "has N fixtures",
    "contains N fixtures", "includes N fixtures", "holds N fixtures",
    "embeds N fixtures", "runs N fixtures", "(N fixtures)")
TOTAL_SITE = f"{CHANGELOG_NAME} top-section sentence"
# The sentences the check was written for, as they were wrapped.
RETRACTED_TEST_TOTAL = (
    "- The Python unit tests step of `conformance.yml` runs the 2 tests of\n"
    "  `docs/demo/test_record_atx_verify.py`, which hold\n"
    "  `docs/demo/record-atx-verify.sh` to refusing a Dockerfile that references an\n"
    "  image it does not read (#325).")
RETRACTED_SITE_TOTAL = (
    "The self-test adds three discover steps (319\n"
    "  altered count sites, from 316): an empty argument before `-s` and `-p`,\n"
    "  which `-s` replaces as the start directory; the empty pattern `-p ''`;\n"
    "  and an empty argument after `-s` and `-p`, which unittest reads as the\n"
    "  start directory, the directory it is run from.")


def changelog_total_failures(changelog):
    """Each sentence of CHANGELOG.md's top section (top_section()) must state no
    total RUNNING_TOTAL or FIXTURE_TOTAL reads. A CHANGELOG.md that is missing
    or has no `## ` heading has no top section to hold here; the first-command
    check reports it."""
    top = top_section(changelog) if changelog is not None else None
    if top is None:
        return []
    return [f"{TOTAL_SITE} states `{total}`, a total another change of the release "
            f"can add to while this sentence stays as it is; say what the change adds "
            f"or how the count went, as `adds 3 cases` and `go from 41 to 43` do: "
            f"{sentence!r}"
            for sentence in top[1]
            for total in dict.fromkeys(RUNNING_TOTAL.findall(sentence)
                                       + FIXTURE_TOTAL.findall(sentence))]


def count_vectors(root):
    return len(sorted((root / "jcs-vectors" / "vectors").glob("*.json")))


def _claims(failures, text, pattern, actual, missing, wrong):
    """Every number `pattern` captures in `text` must equal `actual`; at least
    one must be present. `wrong` formats the failure for a stated number."""
    found = re.findall(pattern, text)
    if not found:
        failures.append(missing)
    for stated in found:
        if int(stated) != actual:
            failures.append(wrong(stated))


def check(readme, cosigners, fixtures, vectors, signing):
    """Return the failures for README text, COSIGNERS text (None when the
    file is missing), the fixture map from load_fixtures, the JCS vector
    count and the generator reading from generator_signing."""
    actual = len(fixtures)
    if actual == 0:
        return ["no fixtures found; refusing to pass vacuously"]
    v1_1 = [n for n in fixtures if n.startswith(V1_1_PREFIX)]
    v1_0 = actual - len(v1_1)
    purpose = sum(1 for n in v1_1 if fixtures[n])
    failures = []

    # Required, not optional. Guarding on existence meant deleting or renaming
    # the file made the whole block vanish while the success line still printed
    # "README and COSIGNERS counts match" -- a gate that reports on a file it
    # never opened.
    if cosigners is None:
        failures.append(
            "COSIGNERS.md is missing; it states the count an external cosigner "
            "is asked to observe and cannot go unchecked"
        )
    else:
        cos = re.findall(r"(\d+) pass, (\d+) fail", cosigners)
        if not cos:
            failures.append("no `N pass, 0 fail` claim found in COSIGNERS.md")
        for stated, failed in cos:
            if int(stated) != actual:
                failures.append(
                    f"COSIGNERS.md claims `{stated} pass` but fixtures/ holds {actual}"
                )
            if int(failed) != 0:
                failures.append(f"COSIGNERS.md claims `{failed} fail`, expected 0")
        for n in re.findall(r"\((\d+) fixtures\)", cosigners):
            if int(n) != actual:
                failures.append(
                    f"COSIGNERS.md claims ({n} fixtures) but fixtures/ holds {actual}"
                )
        failures.extend(criterion_c_failures(readme, cosigners))

    failures.extend(trust_score_failures(readme))

    # "must report `24 pass, 0 fail`" in the continuous-verification list and
    # "summary: 24 pass, 0 fail (24 fixtures)" under Expected output. Matching
    # only the backquoted form left the second one unchecked.
    pass_fail = re.findall(r"(\d+) pass, (\d+) fail", readme)
    if not pass_fail:
        failures.append("no `N pass, 0 fail` claim found in README")
    for stated, failed in pass_fail:
        if int(stated) != actual:
            failures.append(
                f"README claims `{stated} pass` but fixtures/ holds {actual}"
            )
        if int(failed) != 0:
            failures.append(f"README claims `{failed} fail`, expected 0")
    for n in re.findall(r"\((\d+) fixtures\)", readme):
        if int(n) != actual:
            failures.append(f"README claims ({n} fixtures) but fixtures/ holds {actual}")

    # "24 / 24 PASS" rows in the implementations table.
    table = re.findall(r"(\d+)\s*/\s*(\d+)\s+PASS", readme)
    if not table:
        failures.append("no `N / N PASS` row found in README")
    for got, total in table:
        if int(total) != actual:
            failures.append(
                f"README implementations table claims {got} / {total} PASS "
                f"but fixtures/ holds {actual}"
            )
        if got != total:
            failures.append(f"README table row {got} / {total} PASS is not a full pass")

    expected_output = section(readme, EXPECTED_OUTPUT)
    if expected_output is None:
        failures.append(f"no `{EXPECTED_OUTPUT}` section found in README")
    elif BYTE_CHECK not in expected_output:
        failures.append(
            f"README `{EXPECTED_OUTPUT}` does not name the byte check "
            f"`{BYTE_CHECK}`; the verifiers check verdicts, not bytes"
        )

    # "fixtures/   the 24 conformance fixtures" in the repository layout.
    _claims(
        failures, readme, r"\b(\d+) conformance fixtures\b", actual,
        "no `the N conformance fixtures` line found in the README repository layout",
        lambda n: f"README layout claims the {n} conformance fixtures "
                  f"but fixtures/ holds {actual}",
    )

    # "24 fixtures (10 v1.0, 14 v1.1 JCS incl. 6 declaredPurpose), ...
    # (8 vectors, Go/Python/TS)" in the sibling-repositories table.
    rows = THIS_REPO_ROW.findall(readme)
    if not rows:
        failures.append(
            "no `| `atx-conformance` (this repo) |` row found in the README "
            "sibling-repositories table"
        )
    where = "README sibling-repositories row for this repo"
    for row in rows:
        _claims(
            failures, row, r"\b(\d+) fixtures\b", actual,
            f"{where} states no `N fixtures` count",
            lambda n: f"{where} claims {n} fixtures but fixtures/ holds {actual}",
        )
        _claims(
            failures, row, r"\b(\d+) v1\.0\b", v1_0,
            f"{where} states no `N v1.0` count",
            lambda n: f"{where} claims {n} v1.0 fixtures but fixtures/ holds "
                      f"{v1_0} not named {V1_1_PREFIX}*.json",
        )
        _claims(
            failures, row, r"\b(\d+) v1\.1\b", len(v1_1),
            f"{where} states no `N v1.1` count",
            lambda n: f"{where} claims {n} v1.1 fixtures but fixtures/ holds "
                      f"{len(v1_1)} named {V1_1_PREFIX}*.json",
        )
        _claims(
            failures, row, r"\b(\d+) declaredPurpose\b", purpose,
            f"{where} states no `N declaredPurpose` count",
            lambda n: f"{where} claims {n} declaredPurpose fixtures but {purpose} "
                      f"v1.1 fixtures carry a declaredPurpose member",
        )
        _claims(
            failures, row, r"\b(\d+) vectors\b", vectors,
            f"{where} states no `N vectors` count",
            lambda n: f"{where} claims {n} vectors but jcs-vectors/vectors/ "
                      f"holds {vectors}",
        )

    # The fixture table: exactly one row per fixtures/*.json.
    listed = FIXTURE_ROW.findall(readme)
    if not listed:
        failures.append("no `| `fixtures/<name>` |` row found in the README fixture table")
    for name, times in sorted(collections.Counter(listed).items()):
        if times > 1:
            failures.append(f"README fixture table lists fixtures/{name} {times} times")
        if name not in fixtures:
            failures.append(
                f"README fixture table has a row for fixtures/{name}, "
                f"which is not in fixtures/"
            )
    for name in sorted(set(fixtures) - set(listed)):
        failures.append(f"README fixture table has no row for fixtures/{name}")

    failures.extend(version_pin_failures(readme))
    failures.extend(reproduction_failures(readme, signing))
    failures.extend(tracker_failures(readme, cosigners))
    return failures


# Everything the check reads from the tree, so one altered input can be run
# through the same checks main() runs.
Tree = collections.namedtuple("Tree", (
    "readme cosigners fixtures vectors signing fixture_paths workflow "
    "key_vectors used_key_ids versions go_mod verify_go py_requirements "
    "py_dependency_texts jcs_sites tbs_sites tbs_canonical jcs_readme "
    "gate_sites gate_libraries profile outcomes suites scripts front_page "
    "readme_pages module_start nested_modules changelog release_tags "
    "verify_go_test spec_text pinned_fixtures source_comments top_directories "
    "format_names"))

# One check tree_failures() runs: its name, the call (`run(tree)` returns
# failures) and the alteration the self-test makes to prove the call is still
# made. `wiring(tree)` returns the text a new failure must contain and the
# Tree fields to replace, or a sentence saying why the site to alter was not
# found. Both halves sit in one CHECKS entry, below the alterations, so a
# check cannot be added without a wiring case or lose its case and then its
# call: the case list once fell three checks behind the calls.
Check = collections.namedtuple("Check", "name run wiring")


def tree_failures(tree, checks=None):
    """Every failure the check reports for `tree`: one call per entry of
    `checks`, CHECKS unless the self-test passes an altered list. main() and
    the self-test's wiring cases both call this, so a check dropped from
    CHECKS fails a case instead of going unrun."""
    failures = []
    for entry in CHECKS if checks is None else checks:
        failures.extend(entry.run(tree))
    return failures


# --- self-test ---------------------------------------------------------------
#
# Each case alters one site of the published text and runs the real check() on
# it. The sites are located by how a reader finds them, not by the patterns
# check() uses, so a count the check cannot see fails its case instead of
# passing unnoticed. A case is green only when the altered text yields a
# failure the unaltered text does not, so a README that is already stale does
# not make every case look red-as-expected.

# (label, file, pattern locating the site; group 1 is the number to alter)
NUMBER_SITES = (
    ("continuous verification `N pass, 0 fail`", "README.md",
     r"must report\s+`(\d+) pass"),
    ("expected output `summary: N pass`", "README.md", r"report\s+`summary: (\d+) pass"),
    ("expected output `(N fixtures)`", "README.md", r"0 fail \((\d+) fixtures\)`"),
    ("start-block capture `summary: N pass`", "README.md", r"^summary: (\d+) pass"),
    ("start-block capture `(N fixtures)`", "README.md",
     r"^summary: \d+ pass, 0 fail \((\d+) fixtures\)$"),
    ("implementations table passed count", "README.md", r"\| (\d+) / \d+ PASS"),
    ("implementations table total", "README.md", r"\| \d+ / (\d+) PASS"),
    ("repository layout fixture count", "README.md", r"^fixtures/\s+the (\d+) "),
    ("sibling row fixture count", "README.md",
     r"^\| `atx-conformance` \(this repo\) \|[^|\n]*\| (\d+) "),
    ("sibling row v1.0 count", "README.md", r"\((\d+) v1\.0, "),
    ("sibling row v1.1 count", "README.md", r", (\d+) v1\.1 JCS"),
    ("sibling row declaredPurpose count", "README.md", r"incl\. (\d+) declaredPurpose"),
    ("sibling row JCS vector count", "README.md", r"\((\d+) vectors"),
    ("COSIGNERS observed `summary: N pass`", "COSIGNERS.md", r"summary: (\d+) pass"),
    ("COSIGNERS observed `(N fixtures)`", "COSIGNERS.md", r"0 fail \((\d+) fixtures\)"),
    ("COSIGNERS log `N pass, 0 fail`", "COSIGNERS.md", r"\| `(\d+) pass, 0 fail` \|"),
)


def _number_case(index, label, name, pattern, texts, run):
    match = re.search(pattern, texts[name], re.M)
    if match is None:
        return False, label, (f"site not found in {name}: a count stated there "
                              f"is not covered by this self-test")
    bad = str(9001 + index)
    altered = dict(texts)
    altered[name] = texts[name][:match.start(1)] + bad + texts[name][match.end(1):]
    new = run(altered)
    if any(bad in f for f in new):
        return True, label, ""
    return False, label, f"{name} stating {bad} instead of {match.group(1)} still passes"


def _row_case(label, texts, run, edit, expect):
    rows = list(FIXTURE_ROW.finditer(texts["README.md"]))
    if not rows:
        return False, label, "no fixture-table row found in README.md"
    readme = texts["README.md"]
    start = rows[0].start()
    end = readme.index("\n", start) + 1
    name = rows[0].group(1)
    altered = dict(texts)
    altered["README.md"] = readme[:start] + edit(readme[start:end], name) + readme[end:]
    new = run(altered)
    want = expect(name)
    if any(want in f for f in new):
        return True, label, ""
    return False, label, f"expected a failure containing {want!r}, got {new}"


def _trigger_cases(readme, workflow):
    """Alter the README trigger sentence or the workflow's `on:` block in
    memory; ci_trigger_failures() must report each one."""
    baseline = set(ci_trigger_failures(readme, workflow))

    def case(label, altered_readme, altered_workflow, want):
        new = [f for f in ci_trigger_failures(altered_readme, altered_workflow)
               if f not in baseline]
        if any(want in f for f in new):
            return True, label, ""
        return False, label, f"expected a failure containing {want!r}, got {new}"

    cases = []
    label = "README trigger sentence restored to the retracted wording"
    phrase = None
    if workflow is not None and workflow_triggers(workflow):
        phrase = trigger_phrase(workflow_triggers(workflow))[0]
    site = phrase and re.search(r"\s+".join(map(re.escape, phrase.split())), readme)
    if not site:
        missing = f"no trigger sentence ({phrase!r}) found in README.md"
        cases.append((False, label, missing))
        cases.append((False, "README trigger sentence overclaiming beside the right one",
                      missing))
    else:
        altered = readme[:site.start()] + RETRACTED_TRIGGERS + readme[site.end():]
        cases.append(case(label, altered, workflow, "does not say the gates run"))
        # The same sentence with the correct phrase appended after it: the
        # overclaim alone must still fail.
        altered = readme[:site.end()] + ", and " + RETRACTED_TRIGGERS + readme[site.end():]
        cases.append(case("README trigger sentence overclaiming beside the right one",
                          altered, workflow, "says \"each push\""))

    label = "workflow push trigger without a branch filter"
    branches = workflow and re.search(r"^(\s+push:[ \t]*\n)\s+branches:.*\n", workflow, re.M)
    if not branches:
        cases.append((False, label, f"no `push:` branch filter found in {WORKFLOW_NAME}"))
    else:
        altered = workflow[:branches.start()] + branches.group(1) + workflow[branches.end():]
        cases.append(case(label, readme, altered, "does not say the gates run"))

    label = "workflow triggering on an event the check cannot phrase"
    on = workflow and re.search(r"^on:[ \t]*\n", workflow, re.M)
    if not on:
        cases.append((False, label, f"no block `on:` key found in {WORKFLOW_NAME}"))
    else:
        altered = workflow[:on.end()] + "  workflow_dispatch:\n" + workflow[on.end():]
        cases.append(case(label, readme, altered, "cannot phrase"))

    cases.append(case(f"{WORKFLOW_NAME} missing", readme, None, "is missing"))
    return cases


def _key_source_cases(readme, vectors, used_key_ids):
    """Drop a key source from each README site, restore the retracted §7.3
    label, name an unknown key and empty vectors/ in memory;
    key_source_failures() must report each one."""
    baseline = set(key_source_failures(readme, vectors, used_key_ids))

    def case(label, altered_readme, altered_vectors, altered_ids, want):
        new = [f for f in key_source_failures(altered_readme, altered_vectors,
                                              altered_ids) if f not in baseline]
        if any(want in f for f in new):
            return True, label, ""
        return False, label, f"expected a failure containing {want!r}, got {new}"

    ed25519 = [v for v in vectors if v["algorithm"] == "Ed25519"
               and isinstance(v["source"], str)]
    derived = next((v for v in ed25519 if not RFC8032_SOURCE.match(v["source"])), None)
    rfc = max((v for v in ed25519 if RFC8032_SOURCE.match(v["source"])),
              key=lambda v: int(RFC8032_SOURCE.match(v["source"]).group(2)),
              default=None)

    cases = []
    for site_label, pattern in KEY_SOURCE_SITES:
        site = pattern.search(readme)
        for kind, v in (("derived", derived), ("RFC 8032", rfc)):
            label = f"{site_label} omitting the {kind} key source"
            if site is None or v is None:
                cases.append((False, label, f"no {site_label} row in README.md"
                              if site is None else f"no {kind} Ed25519 vector in vectors/"))
                continue
            line = site.group(0)
            if v is derived:
                cut = line.replace(v["source"], "")
            else:
                cut = re.sub(rf"\b{RFC8032_SOURCE.match(v['source']).group(2)}\b", "", line)
            altered = readme[:site.start()] + cut + readme[site.end():]
            cases.append(case(label, altered, vectors, used_key_ids,
                              f"{site_label} does not name the key source of "
                              f"vectors/{v['name']}"))

    label = "Test 1024 vector restored to the retracted §7.3 label"
    target = next((v for v in ed25519 if v["source"].startswith("RFC 8032")
                   and " Test 1024" in v["source"]), None)
    if target is None:
        cases.append((False, label, "no RFC 8032 Test 1024 vector in vectors/"))
    else:
        altered = [dict(v, source=RETRACTED_KEY_SOURCE) if v is target else v
                   for v in vectors]
        cases.append(case(label, readme, altered, used_key_ids,
                          f"vectors/{target['name']} cites RFC 8032 §7.3 but its "
                          "ref links §7.1"))

    cases.append(case("fixture naming a key no vector provides", readme, vectors,
                      used_key_ids | {"did:opena2a:authority:nobody.example#key-1"},
                      "nobody.example#key-1, which no vectors/*.json provides"))
    cases.append(case("vectors/ holding no Ed25519 keypair", readme,
                      [v for v in vectors if v["algorithm"] != "Ed25519"],
                      set(), "no Ed25519 keypair found in vectors/"))
    return cases


# (site name, pattern locating the site; group 1 is the text naming versions)
VERSION_SITES = (
    (INTRO_SITE, r"\A# [^\n]*\n+(.+?)(?=\n\s*\n)"),
    (PIN_SITE, r"^\| ATX schema \| ([^|\n]*) \|"),
)


def _version_cases(readme, versions):
    """Narrow each version label to its first version, then widen it with a
    version no fixture accepts; each must add a failure naming the site."""
    baseline = set(version_label_failures(readme, versions))
    cases = []
    for where, pattern in VERSION_SITES:
        match = re.search(pattern, readme, re.M | re.S)
        tokens = list(ATX_VERSION.finditer(match.group(1))) if match else []
        edits = (
            ("names only its first version",
             lambda s, t: s[:t[0].end()] + s[t[-1].end():]),
            ("names a version no fixture accepts",
             lambda s, t: s[:t[-1].end()] + ", v9.9" + s[t[-1].end():]),
        )
        for what, edit in edits:
            label = f"{where} {what}"
            if not tokens:
                cases.append((False, label, "site not found in README.md, or "
                              "it names no ATX version"))
                continue
            site = edit(match.group(1), tokens)
            altered = readme[:match.start(1)] + site + readme[match.end(1):]
            new = [f for f in version_label_failures(altered, versions)
                   if f not in baseline]
            cases.append((any(f.startswith(where) for f in new), label,
                          f"README.md reading {site!r} there still passes"))
    return cases


# A module and a version no go.mod here states, for the cases that invent one.
GO_INVENTED = "example.com/not/required"
GO_ALTERED_VERSION = "v9.9.9"


def _go_dependency_cases(readme, go_mod, verify_go):
    """Drop and restate each direct requirement at each site that states the
    Go verifier's dependencies, list a module go.mod does not require, and add
    a requirement no site names; each must add a failure naming the site."""
    if go_mod is None or verify_go is None:
        return [(False, "Go verifier dependency sites",
                 f"{GO_MOD_NAME} or verifiers/go/verifier/verify.go is missing")]
    baseline = set(go_dependency_failures(readme, go_mod, verify_go))
    cases = []

    def case(label, where, needle, readme=readme, go_mod=go_mod, verify_go=verify_go):
        new = [f for f in go_dependency_failures(readme, go_mod, verify_go)
               if f not in baseline]
        cases.append((any(f.startswith(where) and needle in f for f in new), label,
                      f"expected a {where} failure naming {needle}, got {new}"))

    def missing(label, name):
        cases.append((False, label, f"site not found in {name}: a dependency "
                                    f"stated there is not covered by this self-test"))

    parsed = direct_requirements(
        "require (\n\ta.example/m v1.0.0\n\tb.example/n v2.0.0 // indirect\n)\n"
        "require c.example/o v3.0.0\nrequire d.example/p v4.0.0 // indirect\n")
    cases.append((parsed == {"a.example/m": "v1.0.0", "c.example/o": "v3.0.0"},
                  "go.mod direct requirements, block and single-line forms",
                  f"read {parsed}"))

    go_at = readme.find("\n### Go")
    pin_at = readme.find(f"\n{VERSION_PINNING}\n")
    header = verify_go.partition("\npackage ")[0]
    for module in sorted(direct_requirements(go_mod)):
        name = re.escape(module)

        item = re.search(rf"^- `{name} ([^`\n]*)`[^\n]*\n", readme, re.M)
        if item is None:
            missing(f"{GO_LIST_SITE} entry for {module}", "README.md")
        else:
            case(f"{GO_LIST_SITE} without {module}", GO_LIST_SITE, module,
                 readme=readme[:item.start()] + readme[item.end():])
            case(f"{GO_LIST_SITE} stating another {module} version",
                 GO_LIST_SITE, GO_ALTERED_VERSION,
                 readme=readme[:item.start(1)] + GO_ALTERED_VERSION + readme[item.end(1):])

        row = re.compile(rf"^\|[^|\n]*\| ([^|\n]*) \|[^\n]*{name}[^\n]*\n", re.M)
        row = row.search(readme, pin_at + 1) if pin_at >= 0 else None
        if row is None:
            missing(f"{GO_PIN_SITE} row for {module}", "README.md")
        else:
            case(f"{GO_PIN_SITE} without the {module} row", GO_PIN_SITE, module,
                 readme=readme[:row.start()] + readme[row.end():])
            case(f"{GO_PIN_SITE} stating another {module} version",
                 GO_PIN_SITE, GO_ALTERED_VERSION,
                 readme=readme[:row.start(1)] + GO_ALTERED_VERSION + readme[row.end(1):])

        if module not in header:
            missing(f"{GO_HEADER_SITE} naming {module}", "verifiers/go/verifier/verify.go")
        else:
            case(f"{GO_HEADER_SITE} without {module}", GO_HEADER_SITE, module,
                 verify_go=verify_go.replace(module, "a module", 1))

    first = (re.compile(r"^- `[^\n]*\n", re.M).search(readme, go_at + 1)
             if go_at >= 0 else None)
    if first is None:
        missing(f"{GO_LIST_SITE}", "README.md")
    else:
        case(f"{GO_LIST_SITE} listing a module go.mod does not require",
             GO_LIST_SITE, GO_INVENTED,
             readme=(readme[:first.start()] + f"- `{GO_INVENTED} {GO_ALTERED_VERSION}`\n"
                     + readme[first.start():]))

    grown = go_mod + f"\nrequire {GO_INVENTED} {GO_ALTERED_VERSION}\n"
    for where in (GO_LIST_SITE, GO_PIN_SITE, GO_HEADER_SITE):
        case(f"{where} when go.mod gains a requirement", where, GO_INVENTED,
             go_mod=grown)
    return cases


# The sentence as the README published it, with its line wrap: no first commit.
RETRACTED_START = ("`@<commit>` in its place runs the verifier and fixtures of\n"
                   "that commit.")
INVENTED_START = "0" * 40


def _module_start_cases(readme):
    """Restate the retracted sentence, drop the first commit from the live
    one, and hold the live one to a first commit other than the one it names;
    each must add a failure naming the README `@<commit>` sentence. Then read
    first_module_commit() off temporary repositories."""
    sentences = [s for s in statements(readme) if COMMIT_FORM in s]
    named = [m.group(1) for m in map(START_CLAIM.search, sentences) if m]
    if not named:
        return [(False, f"{START_SITE} naming its first commit",
                 f"no sentence offering {COMMIT_FORM} with \"for `<commit>` or a "
                 f"later commit\" found in README.md or its pages")]
    held = named[0] + "0" * (40 - len(named[0]))
    baseline = set(module_start_failures(readme, held))
    cases = [(not baseline, f"{START_SITE} held to the commit it names",
              f"it fails against {held}: {sorted(baseline)}")]

    def case(label, needle, text=readme, start=held):
        new = [f for f in module_start_failures(text, start) if f not in baseline]
        cases.append((any(f.startswith(START_SITE) and needle in f for f in new),
                      label, f"expected a {START_SITE} failure naming {needle!r}, "
                             f"got {new}"))

    case("README restating `@<commit>` with no first commit",
         "names no first commit", text=readme + "\n\n" + RETRACTED_START + "\n")
    site = START_CLAIM.search(readme)
    case(f"{START_SITE} with its first commit dropped", "names no first commit",
         text=readme[:site.start()] + "for a commit" + readme[site.end():])
    case(f"{START_SITE} naming a commit other than the first with go.mod at the root",
         f"is {INVENTED_START[:7]}", start=INVENTED_START)
    cases.extend(_first_module_commit_cases())
    return cases


def _passing_latest_runs(readme, go_mod, nested):
    """`readme` with each line of a fenced block that latest_run_failures()
    fails against `nested` removed, and the lines removed. A command sits on
    one line (`go run` holds a space, the path none), so what is left
    passes."""
    removed = []

    def keep(block):
        kept = []
        for line in block.group(0).split("\n"):
            failing = latest_run_failures(f"```\n{line}\n```\n", go_mod, nested)
            (removed if failing else kept).append(line)
        return "\n".join(kept)
    return FENCED.sub(keep, readme), removed


def _latest_run_cases(readme, go_mod, nested):
    """The published README passes against the directories whose go.mod is in
    the history (verifiers/go where none can be read). Held to verifiers/go,
    the retracted first command `go run <module>/verifiers/go@latest` and a
    package below verifiers/go, each in a fenced block, add a failure naming
    it; the retracted command in prose adds none. _first_module_commit_cases()
    reads nested_module_dirs() off temporary repositories.

    The cases run on the README less each fenced line the check fails against
    those directories and verifiers/go, and when any was removed the first
    case's label says how many: a README that fails the check is reported by
    the check, and not as cases that fail for its reason."""
    module = GO_MODULE.search(go_mod or "")
    if module is None:
        return [(False, f"{LATEST_SITE} cases", f"{GO_MOD_NAME} declares no module")]
    go_mod_module = module.group(1)
    held = nested if nested is not None else ["verifiers/go"]
    readme, removed = _passing_latest_runs(readme, go_mod,
                                           sorted({*held, "verifiers/go"}))
    baseline = latest_run_failures(readme, go_mod, held)
    cases = [(not baseline,
              f"{LATEST_SITE}s held to the directories whose {GO_MOD_NAME} is in "
              f"the history ({', '.join(held)})"
              + (f"; the cases below run without the {len(removed)} fenced "
                 f"line(s) the check fails" if removed else ""),
              f"they fail: {baseline}")]

    def case(label, text, want):
        new = latest_run_failures(text, go_mod, ["verifiers/go"])
        named = any(f.startswith(LATEST_SITE) and "under verifiers/go," in f for f in new)
        cases.append((named == want, label,
                      f"expected {'a' if want else 'no'} {LATEST_SITE} failure "
                      f"naming verifiers/go, got {new}"))

    def fenced(command):
        return f"\n\n```bash\n{command}\n```\n"

    retracted = f"go run {go_mod_module}/verifiers/go@latest"
    case(f"README restating the retracted first command `{retracted}` in a fenced block",
         readme + fenced(retracted), True)
    case("a fenced `go run ...@latest` of a package below verifiers/go",
         readme + fenced(f"go run {go_mod_module}/verifiers/go/cmd/x@latest path/to/fixtures"),
         True)
    case(f"`{retracted}` in prose, outside a fenced block",
         readme + f"\n\n`{retracted}` exits 1.\n", False)
    return cases


def _failing_latest_run_cases(tree):
    """The README of 265c96b opened with the retracted command in a fenced
    block. The check failed it, and so did three self-test cases, for the
    README's reason and not their own: the cases above appended to it, and
    the `@latest` wiring case held it to verifiers/go, which it already
    failed on. Over the published README with a fenced block holding that
    command before its first line, the check must name the command and
    verifiers/go, and every case above and the wiring case must stay
    green."""
    module = GO_MODULE.search(tree.go_mod or "")
    if module is None:
        return [(False, f"{LATEST_SITE} cases over a README the check fails",
                 f"{GO_MOD_NAME} declares no module")]
    retracted = f"go run {module.group(1)}/verifiers/go@latest"
    readme = f"```bash\n{retracted}\n```\n\n" + tree.readme
    held = sorted({*(tree.nested_modules or []), "verifiers/go"})
    label = f"a README opening with `{retracted}` in a fenced block"
    failures = latest_run_failures(readme, tree.go_mod, held)
    cases = [(any(f"`{retracted}` names a package under verifiers/go," in f
                  for f in failures),
              f"{label} fails the check, naming the command and verifiers/go",
              f"got {failures}")]
    red = [case_label for ok, case_label, _ in
           _latest_run_cases(readme, tree.go_mod, held) if not ok]
    cases.append((not red, f"{LATEST_SITE} cases over {label}",
                  f"red for the README's failure, not their own: {red}"))
    entry = next((e for e in CHECKS if e.wiring is _wire_latest_run), None)
    if entry is None:
        cases.append((False, f"the `@latest` wiring case over {label}",
                      "no entry of CHECKS has the `@latest` wiring"))
    else:
        ok, _, detail = _wiring_case(tree._replace(readme=readme, nested_modules=held),
                                     entry)
        cases.append((ok, f"the {entry.name} wiring case over {label}", detail))
    return cases


# A command no README.md here opens with.
INVENTED_FIRST_COMMAND = "go run example.invalid/not-the-first-command@latest"
# The retracted sentence with a clause between its span and the words that
# name README.md's first command, the clause opening with an abbreviation
# whose `.` top_section() read as a sentence end (#355): the clause after an
# abbreviation left to fill in, restated with each of KIT_ABBREVIATIONS, and
# the clause `e.g. the Go one`.
ABBREVIATED_FIRST_COMMAND = (
    "- `go run github.com/opena2a-standards/atx-conformance/verifiers/go@latest`\n"
    "  runs the Go verifier, {abbreviation} with nothing cloned, and is README.md's first\n"
    "  command.")
EXAMPLE_FIRST_COMMAND = (
    "- `go run github.com/opena2a-standards/atx-conformance/verifiers/go@latest`\n"
    "  runs a verifier, e.g. the Go one, with nothing cloned, and is README.md's first\n"
    "  command.")


def _top_section_with(changelog, text):
    """`changelog` with `text` as a paragraph opening its top section, the
    first `## ` section whatever its heading says; one headed `## Unreleased`
    is added at the top when it has none."""
    lines = changelog.split("\n")
    at = top_heading_at(lines)
    if at is None:
        return f"{SECTION_HEADING}Unreleased\n\n{text}\n\n{changelog}"
    return "\n".join(lines[:at + 1] + ["", text, ""] + lines[at + 1:])


def _changelog_first_command_cases(tree):
    """Sentences added to the top section of the published CHANGELOG.md, its
    first `## ` section. Against the published README.md, the retracted
    sentence and one naming an invented command as README's first command
    each add a failure naming the command, the second also once the top
    section is retitled `## v9.9.9` and under `### Added` in a CHANGELOG.md
    whose one section is `## v0.1.0`; one naming README.md's first command
    adds none, nor does it in the list item after one naming another command
    with no closing period, and it adds a failure once README.md opens with
    another command. The retracted sentence restated with a clause between
    its span and the words naming README.md's first command adds a failure
    naming the command, with the clause after each of KIT_ABBREVIATIONS, on
    the line after `i.e.` and as `e.g. the Go one`; restated with the clause
    after `i.e.` and README.md's first command as its span, it adds none.
    The retracted sentence in a section below the top one adds none, nor
    does a form of command (`go run <import path>@<version>`).
    Against a README.md opening with `cd verifiers/go && go run .
    ../../fixtures`, that command with or without its `cd` prefix adds none,
    and the command with another path adds a failure naming the span whole;
    `<module>` reads as the module go.mod declares. A missing CHANGELOG.md is
    reported, and so is one whose `## ` headings are made `### `. Each case
    counts only the failures the text it adds brings, so over the
    CHANGELOG.md of 20799e3, which the check fails, each case stays green."""
    changelog = tree.changelog or ""
    if top_heading_at(changelog.split("\n")) is None:
        # The check fails a CHANGELOG.md with no `## ` heading itself; the
        # cases run on it with a top section added, so a sentence placed
        # below that section stays below.
        changelog = f"{SECTION_HEADING}Unreleased\n\n{changelog}"
    first = first_command(tree.front_page)
    if first is None:
        return [(False, f"{FIRST_COMMAND_SITE} cases", "README.md has no fenced block")]
    cases = []

    def case(label, text, want, page=tree.front_page, go_mod=tree.go_mod):
        before = collections.Counter(
            changelog_first_command_failures(changelog, page, go_mod))
        after = collections.Counter(changelog_first_command_failures(text, page, go_mod))
        new = list((after - before).elements())
        if want is None:
            cases.append((not new, label, f"it adds {new}"))
        else:
            want = f"names `{want}` as README.md's first command"
            cases.append((any(f.startswith(FIRST_COMMAND_SITE) and want in f for f in new),
                          label, f"expected a {FIRST_COMMAND_SITE} failure that "
                                 f"{want}, got {new}"))

    def opening(sentence):
        return _top_section_with(changelog, sentence)

    retracted = CODE_SPAN.search(RETRACTED_FIRST_COMMAND).group(1)
    case(f"CHANGELOG.md restoring the retracted sentence on `{retracted}`",
         opening(RETRACTED_FIRST_COMMAND), retracted)
    restated = f"CHANGELOG.md restating the retracted sentence on `{retracted}`"
    for abbreviation in KIT_ABBREVIATIONS:
        case(f"{restated} with a clause after `{abbreviation}`",
             opening(ABBREVIATED_FIRST_COMMAND.format(abbreviation=abbreviation)),
             retracted)
    case(f"{restated} with a clause on the line after `i.e.`",
         opening(ABBREVIATED_FIRST_COMMAND.format(abbreviation="i.e.")
                 .replace("i.e. ", "i.e.\n  ")), retracted)
    case(f"{restated} with the clause `e.g. the Go one`", opening(EXAMPLE_FIRST_COMMAND),
         retracted)
    invented = f"`{INVENTED_FIRST_COMMAND}` is README's first command."
    case(f"CHANGELOG.md naming `{INVENTED_FIRST_COMMAND}` as README's first command",
         opening(invented), INVENTED_FIRST_COMMAND)
    # The check found its section by the heading `## Unreleased` alone, and
    # read no sentence once the section was retitled `## v0.1.0`.
    lines = changelog.split("\n")
    lines[top_heading_at(lines)] = f"{SECTION_HEADING}v9.9.9"
    case(f"CHANGELOG.md whose top section is retitled `## v9.9.9`, naming "
         f"`{INVENTED_FIRST_COMMAND}` as README's first command",
         _top_section_with("\n".join(lines), invented), INVENTED_FIRST_COMMAND)
    case(f"CHANGELOG.md whose one section is `## v0.1.0`, naming "
         f"`{INVENTED_FIRST_COMMAND}` as README's first command under `### Added`",
         f"# Changelog\n\n{SECTION_HEADING}v0.1.0\n\n### Added\n\n- {invented}\n",
         INVENTED_FIRST_COMMAND)
    holds = f"README.md's first command is `{first}`."
    case(f"CHANGELOG.md naming `{first}` as README.md's first command",
         opening(holds), None)
    case(f"CHANGELOG.md naming `{first}` as README.md's first command in a sentence "
         f"with a clause after `i.e.`",
         opening(ABBREVIATED_FIRST_COMMAND.format(abbreviation="i.e.")
                 .replace(retracted, first)), None)
    case("CHANGELOG.md naming README.md's first command in the list item after "
         "one naming another command with no closing period",
         opening(f"- `{INVENTED_FIRST_COMMAND}` exits 1\n- {holds}"), None)
    block = FENCED.search(tree.front_page)
    other = (tree.front_page[:block.start(1)]
             + block.group(1).replace(first, INVENTED_FIRST_COMMAND, 1)
             + tree.front_page[block.end(1):])
    case(f"README.md opening with `{INVENTED_FIRST_COMMAND}` under a CHANGELOG.md "
         f"naming `{first}` as its first command", opening(holds), first, page=other)
    case("the retracted sentence in a CHANGELOG.md section below the top one",
         f"{changelog}\n## 0000000: a past commit\n\n{RETRACTED_FIRST_COMMAND}\n", None)
    case("a form of command, `go run <import path>@<version>`, in a sentence on "
         "README.md's first command",
         opening("`scripts/capture_go_verifier.py` reads README.md's first command and "
                 "runs `go run <import path>@<version>` as `go run ./<dir>`."), None)
    cd_page = "```bash\ncd verifiers/go && go run . ../../fixtures\n```\n"
    for label, sentence, want in (
            ("that command",
             "README.md's first command is `cd verifiers/go && go run . ../../fixtures`.",
             None),
            ("`go run . ../../fixtures` in `verifiers/go`",
             "README.md's first command, `go run . ../../fixtures` in `verifiers/go`, "
             "writes 93 lines.", None),
            ("`cd verifiers/go && go run . ../../other`, a span holding `. `",
             "README.md's first command is `cd verifiers/go && go run . ../../other`.",
             "cd verifiers/go && go run . ../../other")):
        case(f"README.md opening with `cd verifiers/go && go run . ../../fixtures`: "
             f"CHANGELOG.md naming {label} as its first command", opening(sentence), want,
             page=cd_page)
    case("CHANGELOG.md naming `go run <module>/cmd/x@latest` as README.md's first "
         "command, which is `go run example.invalid/m/cmd/x@latest` in module "
         "example.invalid/m",
         opening("README.md's first command is `go run <module>/cmd/x@latest`."), None,
         page="```bash\ngo run example.invalid/m/cmd/x@latest\n```\n",
         go_mod="module example.invalid/m\n")
    missing = changelog_first_command_failures(None, tree.front_page, tree.go_mod)
    cases.append((any(f"{CHANGELOG_NAME} is missing" in f for f in missing),
                  "CHANGELOG.md missing", f"got {missing}"))
    demoted = re.sub(r"^## ", "### ", changelog, flags=re.M)
    headless = changelog_first_command_failures(demoted, tree.front_page, tree.go_mod)
    cases.append((any(f"{CHANGELOG_NAME} has no `{SECTION_HEADING}` heading" in f
                      for f in headless),
                  "CHANGELOG.md with each `## ` heading made `### `", f"got {headless}"))
    return cases


def _first_module_commit_cases():
    """first_module_commit() over a repository whose first commit holds a
    nested verifiers/go module, whose second adds go.mod at the root and whose
    third edits it: the second commit, or None for another module, a shallow
    clone and a directory that is no repository. A git command that fails is a
    red case."""
    label = "first_module_commit() over a temporary repository"
    env = {name: value for name, value in os.environ.items()
           if not name.startswith("GIT_")}
    config = ("-c", "user.name=self-test", "-c", "user.email=self-test@example.invalid",
              "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null")

    def git(cwd, *args):
        return subprocess.run(["git", *config, *args], cwd=cwd, env=env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(repo, files, message):
        for rel, text in files.items():
            (repo / rel).parent.mkdir(parents=True, exist_ok=True)
            (repo / rel).write_text(text, encoding="utf-8")
        git(repo, "add", "--", *files)
        git(repo, "commit", "-q", "-m", message)
        return git(repo, "rev-parse", "HEAD")

    module = "module example.com/m\n\ngo 1.22.0\n"
    with tempfile.TemporaryDirectory(prefix="readme-counts-git-") as tmp:
        repo = pathlib.Path(tmp) / "repo"
        repo.mkdir()
        try:
            git(repo, "-c", "init.defaultBranch=main", "init", "-q")
            commit(repo, {"verifiers/go/go.mod": "module example.com/m/verifiers/go\n"},
                   "nested module")
            first = commit(repo, {GO_MOD_NAME: module}, "go.mod at the root")
            commit(repo, {GO_MOD_NAME: module + "\nrequire a.example/x v1.0.0\n"},
                   "edit go.mod")
            shallow = pathlib.Path(tmp) / "shallow"
            git(tmp, "clone", "-q", "--depth", "1", repo.resolve().as_uri(), str(shallow))
            plain = pathlib.Path(tmp) / "plain"
            plain.mkdir()
        except (OSError, subprocess.CalledProcessError) as exc:
            detail = getattr(exc, "stderr", None) or exc
            return [(False, label, f"git failed building the repository: {detail}")]
        return [
            (first_module_commit(repo, module) == first,
             f"{label}: the commit that added go.mod at the root",
             f"expected {first}, got {first_module_commit(repo, module)}"),
            (first_module_commit(repo, "module example.com/other\n") is None,
             f"{label}: a module no commit's go.mod declares",
             "expected None"),
            (first_module_commit(shallow, module) is None,
             f"{label}: a shallow clone of it",
             f"expected None, got {first_module_commit(shallow, module)}"),
            (first_module_commit(plain, module) is None,
             f"{label}: a directory that is no repository",
             f"expected None, got {first_module_commit(plain, module)}"),
            (nested_module_dirs(repo) == ["verifiers/go"],
             "nested_module_dirs() over the same repository: verifiers/go, whose "
             "go.mod is in the history, and not the root",
             f"expected ['verifiers/go'], got {nested_module_dirs(repo)}"),
            (nested_module_dirs(shallow) is None,
             "nested_module_dirs() over a shallow clone of it",
             f"expected None, got {nested_module_dirs(shallow)}"),
            (nested_module_dirs(plain) is None,
             "nested_module_dirs() over a directory that is no repository",
             f"expected None, got {nested_module_dirs(plain)}"),
        ]


def _opening_with(changelog, text):
    """`changelog` with `text` as the last paragraph of its opening, above its
    first `## ` heading; appended when it has none."""
    lines = changelog.split("\n")
    at = top_heading_at(lines)
    if at is None:
        return f"{changelog}\n\n{text}\n"
    return "\n".join(lines[:at] + [text, ""] + lines[at:])


TAGGED = ["v0.1.0"]
# The tag the repository carried while docs/running-the-verifiers.md and
# CHANGELOG.md's opening still said it has no tag. It names no version.
KIT_TAGGED = ["kit-2026-11-14"]
# The clauses that said so, each cut to the sentence a case needs: the first
# three stood in docs/running-the-verifiers.md, the last in CHANGELOG.md's
# opening.
RETRACTED_NO_RELEASE_TAG = (
    "This repository has no release tag, so `@latest` resolves to a\n"
    "pseudo-version of a commit on `main`, the one the Go module proxy reports\n"
    "as latest.")
RETRACTED_UNTAGGED_COMMIT = (
    "`go run` resolves the commit to its release tag, or to a pseudo-version when\n"
    "the commit has no tag.")
RETRACTED_NO_TAGS = (
    "Run through the module proxy, it names the version `go run` resolved, a\n"
    "pseudo-version naming the commit while the repository has no tags.")
RETRACTED_NO_TAG_YET = (
    "This repository carries no tag yet: the section `v0.1.0` lists the changes\n"
    "its first tag, `v0.1.0`, is to carry.")
# Two README sentences release_tag_failures() fails while the repository
# carries a tag that names no version: one opening with the word
# UNTAGGED_COMMIT_CLAIM opens with, one with the pseudo-version that function
# looks for, each capitalized and the other in lower case (#389). The first is
# the sentence #389 names.
OPENING_WORD_SENTENCES = (
    ("`Commits`, the word UNTAGGED_COMMIT_CLAIM opens with",
     "Commits that carry no tag resolve to a pseudo-version."),
    (f"`Pseudo-versions`, holding the {PSEUDO_VERSION} the rule looks for",
     "Pseudo-versions name commits that have no tag."),
)


def _sentence_files(tree, sentence):
    """The files of `tree` whose text holds `sentence`, a sentence as
    statements() reads it, among README.md, its pages and CHANGELOG.md's
    opening, joined with ` and `; "README.md or one of its pages" when none
    of them holds it."""
    texts = {"README.md": tree.front_page, **(tree.readme_pages or {}),
             CHANGELOG_NAME: changelog_opening(tree.changelog)}
    files = [name for name, text in texts.items() if sentence in statements(text or "")]
    return " and ".join(files) or "README.md or one of its pages"


def _release_tag_cases(tree, published=None):
    """Held to no version tag, the retracted README sentence appended to the
    README adds a failure naming the pseudo-version, as does the README's own
    `@latest` sentence with its pseudo-version made a version, and the
    retracted CHANGELOG.md sentence made the last paragraph of its opening
    adds one naming `v0.1.0`. Held to a `v0.1.0` tag, that sentence adds none
    and one naming `v9.9.9` adds a failure, the retracted README sentence
    adds none, and a README sentence saying the repository has no release tag
    adds a failure, as does one saying it has no Go version tag, one saying a
    commit has no tag none. With the tags unread
    both retracted sentences add none, and the retracted CHANGELOG.md
    sentence in the top section, below the opening, adds none.

    Held to the tag `kit-2026-11-14`, which names no version, each of the four
    retracted clauses adds a failure, as do a sentence giving a pseudo-version
    to a commit that carries no tag and the retracted README sentence, while
    the same sentences saying no Go version tag add none, and one sentence
    saying the repository has no Go version tag and has no release tag adds
    one. Held to that tag, the sentences of OPENING_WORD_SENTENCES, each
    opening with a word the rule reads, capitalized, add a failure each, and
    one opening with `Commits` that says the commits carry no Go version tag
    adds none. Held to `v0.1.0` and that tag, the commit clause adds a failure;
    with no tag, the no-release-tag clause adds none. carried_tags() names no
    tag, one tag that names no version, one version tag, and a mix. Then
    version_tags() and repository_tags() are read off temporary
    repositories.

    A case counts the failures that name a sentence its text adds, the
    sentences of the README and of CHANGELOG.md counted with repeats. It
    counted the failures absent from those of the published text held to
    the same tags, so a sentence the published text already held added
    none, and the case was reported as not caught by the check, which fails
    that sentence (#385). Where this checkout's tags cannot be read and
    `published` is a list, each failure a case expects that the published
    text held to the case's tags yields too is appended to it once, opening
    with the file that holds the sentence: main() reports it with the
    check's failures, which hold no sentence to the tags there."""
    readme, changelog = tree.readme, tree.changelog or ""
    cases = []
    reported = set()

    def sentences(text, log):
        return collections.Counter(statements(text)) + collections.Counter(statements(log))

    held = sentences(readme, changelog)

    def case(label, needle, text=readme, log=changelog, tags=()):
        tags = None if tags is None else list(tags)
        added = sentences(text, log) - held
        # Each failure ends with the sentence it is for, quoted.
        named = {f: s for f in release_tag_failures(text, log, tags)
                 for s in added if f.endswith(f": {s!r}")}
        if needle is None:
            cases.append((not named, label,
                          f"expected no failure naming a sentence it adds, got {list(named)}"))
            return
        caught = [f for f in named if f.startswith(TAG_SITE) and needle in f]
        cases.append((bool(caught), label, f"expected a {TAG_SITE} failure naming "
                                           f"{needle!r}, got {list(named)}"))
        if published is None or tree.release_tags is not None:
            return
        already = set(release_tag_failures(readme, changelog, tags))
        for f in caught:
            if f in already and f not in reported:
                reported.add(f)
                published.append(
                    f"{_sentence_files(tree, named[f])}: held to the tags of the self-test "
                    f"case {label!r}, which adds the same sentence, as this checkout's "
                    f"tags cannot be read: {f}")

    with_latest = readme + "\n\n" + RETRACTED_LATEST + "\n"
    with_first_tag = _opening_with(changelog, RETRACTED_FIRST_TAG)
    case("README restating the retracted `@latest` sentence with no version tag",
         f"names no {PSEUDO_VERSION}", text=with_latest)
    site = LATEST_RESOLVES.search(readme)
    at = readme.find(PSEUDO_VERSION, site.end()) if site else -1
    if at < 0:
        cases.append((False, f"README's `@latest` sentence with its {PSEUDO_VERSION} "
                             f"made a version",
                      f"no sentence saying what `@latest` resolves to, followed by "
                      f"{PSEUDO_VERSION!r}, found in README.md or its pages"))
    else:
        case(f"README's `@latest` sentence with its {PSEUDO_VERSION} made a version, "
             f"with no version tag", f"names no {PSEUDO_VERSION}",
             text=readme[:at] + "version" + readme[at + len(PSEUDO_VERSION):])
    case(f"{CHANGELOG_NAME} opening restating the retracted `v0.1.0` sentence with "
         f"no version tag", "names `v0.1.0`", log=with_first_tag)
    case(f"{CHANGELOG_NAME} opening restating the retracted `v0.1.0` sentence held "
         f"to a `v0.1.0` tag", None, log=with_first_tag, tags=TAGGED)
    case(f"{CHANGELOG_NAME} opening naming `v9.9.9` as this repository's first tag "
         f"held to a `v0.1.0` tag", "names `v9.9.9`",
         log=_opening_with(changelog, "`v9.9.9` is this repository's first tag."),
         tags=TAGGED)
    case("README restating the retracted `@latest` sentence held to a `v0.1.0` tag",
         None, text=with_latest, tags=TAGGED)
    case("README saying the repository has no release tag held to a `v0.1.0` tag",
         "says the repository has no tag",
         text=readme + "\n\nThis repository has no release tag.\n", tags=TAGGED)
    case("README saying the repository has no Go version tag held to a `v0.1.0` tag",
         "says the repository has no tag",
         text=readme + "\n\nThis repository has no Go version tag.\n", tags=TAGGED)
    case("README saying a commit has no tag held to a `v0.1.0` tag", None,
         text=readme + "\n\n`go run` resolves the commit to a version, or to a "
                       "pseudo-version when the commit has no tag.\n", tags=TAGGED)
    case("both retracted sentences with the tags unread", None,
         text=with_latest, log=with_first_tag, tags=None)
    case(f"the retracted `v0.1.0` sentence in the {CHANGELOG_NAME} top section, "
         f"below its opening, with no version tag", None,
         log=_top_section_with(changelog, RETRACTED_FIRST_TAG))
    untagged = "says the repository has no tag"
    untagged_commit = f"gives a {PSEUDO_VERSION} to a commit with no tag"
    for label, clause in (("no-release-tag", RETRACTED_NO_RELEASE_TAG),
                          ("no-tags", RETRACTED_NO_TAGS)):
        case(f"README restating the {label} clause held to the tag `kit-2026-11-14`",
             untagged, text=readme + "\n\n" + clause + "\n", tags=KIT_TAGGED)
    case(f"{CHANGELOG_NAME} opening restating the no-tag-yet clause held to the tag "
         f"`kit-2026-11-14`", untagged,
         log=_opening_with(changelog, RETRACTED_NO_TAG_YET), tags=KIT_TAGGED)
    case("README restating the clause giving a pseudo-version to a commit with no "
         "tag, held to the tag `kit-2026-11-14`", untagged_commit,
         text=readme + "\n\n" + RETRACTED_UNTAGGED_COMMIT + "\n", tags=KIT_TAGGED)
    case("README giving a pseudo-version to a commit that carries no tag, held to "
         "the tag `kit-2026-11-14`", untagged_commit,
         text=readme + "\n\nA pseudo-version is the version Go gives a commit that "
                       "carries no tag.\n", tags=KIT_TAGGED)
    for reads, sentence in OPENING_WORD_SENTENCES:
        case(f"README sentence opening with {reads}, held to the tag "
             f"`kit-2026-11-14`: {sentence!r}", untagged_commit,
             text=readme + "\n\n" + sentence + "\n", tags=KIT_TAGGED)
    case("README restating the clause giving a pseudo-version to a commit with no "
         "tag, held to `v0.1.0` and `kit-2026-11-14`", untagged_commit,
         text=readme + "\n\n" + RETRACTED_UNTAGGED_COMMIT + "\n",
         tags=TAGGED + KIT_TAGGED)
    case("README restating the retracted `@latest` sentence held to the tag "
         "`kit-2026-11-14`, which names no version", f"names no {PSEUDO_VERSION}",
         text=with_latest, tags=KIT_TAGGED)
    for clause in (
            "This repository has no Go version tag, so `@latest` resolves to a "
            "pseudo-version of a commit on `main`.",
            "A pseudo-version naming the commit while the repository has no Go "
            "version tag.",
            "`go run` resolves the commit to its Go version tag, or to a "
            "pseudo-version when the commit has no Go version tag.",
            "A pseudo-version is the version Go gives a commit that carries no Go "
            "version tag.",
            "Commits that carry no Go version tag resolve to a pseudo-version."):
        case(f"README clause {clause!r} held to the tag `kit-2026-11-14`", None,
             text=readme + "\n\n" + clause + "\n", tags=KIT_TAGGED)
    case(f"{CHANGELOG_NAME} opening saying the repository carries no Go version tag "
         f"yet, held to the tag `kit-2026-11-14`", None,
         log=_opening_with(changelog, "This repository carries no Go version tag yet."),
         tags=KIT_TAGGED)
    case("README sentence saying the repository has no Go version tag and has no "
         "release tag, held to the tag `kit-2026-11-14`", untagged,
         text=readme + "\n\nThis repository has no Go version tag, and the "
                       "repository has no release tag.\n", tags=KIT_TAGGED)
    case("README restating the no-release-tag clause with no tag", None,
         text=readme + "\n\n" + RETRACTED_NO_RELEASE_TAG + "\n")
    for tags, want in (
            ([], "no tag"),
            (KIT_TAGGED, "the tag kit-2026-11-14 and no version tag"),
            (TAGGED, "the version tag v0.1.0"),
            (["kit-2026-11-14", "v0.1.0", "v0.2.0"],
             "the tags kit-2026-11-14, v0.1.0, v0.2.0, of which v0.1.0, v0.2.0 "
             "name a version")):
        cases.append((carried_tags(tags) == want, f"carried_tags({tags})",
                      f"expected {want!r}, got {carried_tags(tags)!r}"))
    cases.extend(_version_tags_cases())
    return cases


# Clauses #375 retracted, each with the file _held_sentence_cases() places it
# in, so that the published text holds the sentence a release-tag case adds;
# the failure reported for it opens with that file.
HELD_CLAUSES = (
    ("docs/running-the-verifiers.md", RETRACTED_NO_RELEASE_TAG),
    ("README.md", RETRACTED_NO_TAGS),
    (CHANGELOG_NAME, RETRACTED_NO_TAG_YET),
)
# A sentence a case adds that the check passes held to the tag `kit-2026-11-14`.
HELD_PASSING = ("This repository has no Go version tag, so `@latest` resolves to a "
                "pseudo-version of a commit on `main`.")


def _held_sentence_cases(tree):
    """With docs/running-the-verifiers.md saying the repository has no
    release tag in the words the no-release-tag case adds, the self-test
    reported that case as not caught by the check, which fails the sentence;
    with the tags unread, as in a shallow clone, no line named the page or
    the sentence (#385). Over the published text with the clauses of HELD_CLAUSES
    placed in their files (appended to the page and to README.md, made the
    last paragraph of CHANGELOG.md's opening) and HELD_PASSING appended to
    the page: with the tags unread, each release-tag case is green and one
    failure is reported for each clause, naming its file and its sentence,
    and none for HELD_PASSING; with the tag `kit-2026-11-14` read, each case
    is green, none is reported, and the check names each clause."""
    label = "release-tag cases over a published text holding the sentences three of them add"
    pages = dict(tree.readme_pages or {})
    page = HELD_CLAUSES[0][0]
    if page not in pages:
        return [(False, label, f"{page} is missing")]
    if tree.readme != "\n".join([tree.front_page, *pages.values()]):
        return [(False, label, "the README text is not README.md and its pages, joined")]
    pages[page] += f"\n{HELD_CLAUSES[0][1]}\n\n{HELD_PASSING}\n"
    front = f"{tree.front_page}\n{HELD_CLAUSES[1][1]}\n"
    held = tree._replace(readme="\n".join([front, *pages.values()]), front_page=front,
                         readme_pages=pages,
                         changelog=_opening_with(tree.changelog or "", HELD_CLAUSES[2][1]))
    unread = []
    red = [name for ok, name, _ in
           _release_tag_cases(held._replace(release_tags=None), unread) if not ok]
    cases = [(not red, f"{label}, with the tags unread", f"red: {red}")]
    for where, clause in HELD_CLAUSES:
        sentence = " ".join(clause.split())
        cases.append((
            sum(line.startswith(f"{where}: held to the tags of the self-test case ")
                and "says the repository has no tag" in line
                and line.endswith(f": {sentence!r}") for line in unread) == 1,
            f"one failure reported for {where} holding the sentence a case adds, with "
            f"the tags unread", f"got {unread}"))
    cases.append((len(unread) == len(HELD_CLAUSES),
                  "no other failure reported, none for a held sentence the check "
                  "passes, with the tags unread", f"got {unread}"))
    read = []
    red = [name for ok, name, _ in
           _release_tag_cases(held._replace(release_tags=list(KIT_TAGGED)), read) if not ok]
    cases.append((not red and not read, f"{label}, with the tag `kit-2026-11-14` read",
                  f"red: {red}; reported: {read}"))
    failures = release_tag_failures(held.readme, held.changelog, list(KIT_TAGGED))
    unnamed = [where for where, clause in HELD_CLAUSES
               if not any(f.endswith(f": {' '.join(clause.split())!r}") for f in failures)]
    cases.append((not unnamed, "the check over that text held to the tag "
                               "`kit-2026-11-14` naming each held clause",
                  f"names none in {unnamed}: {failures}"))
    return cases


def _version_tags_cases():
    """version_tags() over a repository with one commit: [] untagged; once the
    commit carries `v0.1.0`, `v0.2.0-rc.1` and `not-a-version`, the two
    version tags; None for a shallow clone of it and a directory that is no
    repository. repository_tags() over the same three: [] untagged, then all
    three tags, and None for each of the other two. A git command that fails
    is a red case."""
    label = "version_tags() over a temporary repository"
    env = {name: value for name, value in os.environ.items()
           if not name.startswith("GIT_")}
    config = ("-c", "user.name=self-test", "-c", "user.email=self-test@example.invalid",
              "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false",
              "-c", "core.hooksPath=/dev/null")

    def git(cwd, *args):
        return subprocess.run(["git", *config, *args], cwd=cwd, env=env, check=True,
                              capture_output=True, text=True).stdout.strip()

    with tempfile.TemporaryDirectory(prefix="readme-counts-tags-") as tmp:
        repo = pathlib.Path(tmp) / "repo"
        repo.mkdir()
        try:
            git(repo, "-c", "init.defaultBranch=main", "init", "-q")
            (repo / "README.md").write_text("x\n", encoding="utf-8")
            git(repo, "add", "--", "README.md")
            git(repo, "commit", "-q", "-m", "one commit")
            untagged = version_tags(repo)
            untagged_all = repository_tags(repo)
            git(repo, "tag", "v0.1.0")
            git(repo, "tag", "-a", "-m", "rc", "v0.2.0-rc.1")
            git(repo, "tag", "not-a-version")
            shallow = pathlib.Path(tmp) / "shallow"
            git(tmp, "clone", "-q", "--depth", "1", repo.resolve().as_uri(), str(shallow))
            plain = pathlib.Path(tmp) / "plain"
            plain.mkdir()
        except (OSError, subprocess.CalledProcessError) as exc:
            detail = getattr(exc, "stderr", None) or exc
            return [(False, label, f"git failed building the repository: {detail}")]
        return [
            (untagged == [], f"{label}: a commit with no tag",
             f"expected [], got {untagged}"),
            (version_tags(repo) == ["v0.1.0", "v0.2.0-rc.1"],
             f"{label}: `v0.1.0`, `v0.2.0-rc.1` (annotated) and `not-a-version`",
             f"expected ['v0.1.0', 'v0.2.0-rc.1'], got {version_tags(repo)}"),
            (version_tags(shallow) is None, f"{label}: a shallow clone of it",
             f"expected None, got {version_tags(shallow)}"),
            (version_tags(plain) is None, f"{label}: a directory that is no repository",
             f"expected None, got {version_tags(plain)}"),
            (untagged_all == [], "repository_tags() over the same repository: a "
                                 "commit with no tag",
             f"expected [], got {untagged_all}"),
            (repository_tags(repo) == ["not-a-version", "v0.1.0", "v0.2.0-rc.1"],
             "repository_tags() over the same repository: `v0.1.0`, `v0.2.0-rc.1` "
             "(annotated) and `not-a-version`, which names no version",
             f"expected ['not-a-version', 'v0.1.0', 'v0.2.0-rc.1'], got "
             f"{repository_tags(repo)}"),
            (repository_tags(shallow) is None,
             "repository_tags() over a shallow clone of it",
             f"expected None, got {repository_tags(shallow)}"),
            (repository_tags(plain) is None,
             "repository_tags() over a directory that is no repository",
             f"expected None, got {repository_tags(plain)}"),
        ]


# The two comments source_tag_failures() was written for (#386), each cut to
# the sentence a case needs and wrapped as it stood: the first above versionLine
# in verifiers/go/verifier/verify.go, the second above version_line() in
# scripts/kit/assemble.sh.
RETRACTED_GO_VERSION_COMMENT = (
    "// the highest release tag for @latest, and for @<commit> the commit's release\n"
    "// tag, or a pseudo-version naming the commit when it has no tag.")
RETRACTED_ASSEMBLE_COMMENT = (
    "  # Go stamps a build from a clean clone of an untagged commit with the version\n"
    "  # v0.0.0-<committer time, UTC, %Y%m%d%H%M%S>-<first 12 hex of the commit>.")
# One comment sentence for each pattern source_tag_failures() reads, opening
# with that pattern's word capitalized, each other word a pattern needs in
# lower case (#389). The first four are the comments #389 names. The second
# opens with the word of two patterns, so the last two hold each of those
# alone: the fifth says untagged in lower case, and the sixth names the commit
# again in lower case.
OPENING_WORD_COMMENTS = (
    ("UNTAGGED_WORD_CLAIM", "Untagged commits resolve to a pseudo-version."),
    ("NAMES_A_COMMIT and UNTAGGED_COMMIT_CLAIM",
     "Commits that carry no tag resolve to a pseudo-version."),
    ("PSEUDO_VERSION_FORM", "Pseudo-versions name untagged commits."),
    ("UNTAGGED_PRONOUN_CLAIM",
     "It has no tag, so Go resolves the commit to a pseudo-version."),
    ("NAMES_A_COMMIT", "Commits resolve to a pseudo-version while untagged."),
    ("UNTAGGED_COMMIT_CLAIM",
     "Commits that carry no tag resolve to a pseudo-version naming the commit."),
)


def _source_tag_cases(tree):
    """Each retracted comment appended to the file it stood in adds a failure
    naming that file; the sentence each was corrected to adds none, and so does
    one saying a commit has no tag that names no pseudo-version, and the
    retracted sentence written as a Go string literal rather than a comment. A
    claim wrapped so the pseudo-version and the untagged words fall on
    different comment lines of one run adds a failure; the same two lines with
    a line of code between them add none. Each comment of OPENING_WORD_COMMENTS
    adds a failure, and one opening with `Commits` that says the commits carry
    no Go version tag adds none. A site that is missing is reported. Each case
    counts only the failures its text adds over the published text."""
    comments = tree.source_comments
    cases = []

    def case(label, needle, site, text):
        baseline = set(source_tag_failures(comments))
        new = [f for f in source_tag_failures({**comments, site: text})
               if f not in baseline]
        if needle is None:
            cases.append((not new, label, f"expected no new failure, got {new}"))
        else:
            cases.append((any(needle in f for f in new), label,
                          f"expected a failure naming {needle!r}, got {new}"))

    def gives_pseudo(site):
        return f"{site} gives a {PSEUDO_VERSION} to a commit with no tag"

    for site, retracted in ((GO_TAG_SITE, RETRACTED_GO_VERSION_COMMENT),
                            (ASSEMBLE_TAG_SITE, RETRACTED_ASSEMBLE_COMMENT)):
        case(f"{site} restating the comment it was corrected from",
             gives_pseudo(site), site, (comments[site] or "") + "\n" + retracted + "\n")
    case(f"{GO_TAG_SITE} saying the commit carries no Go version tag", None,
         GO_TAG_SITE, (comments[GO_TAG_SITE] or "")
         + "\n// or a pseudo-version naming the commit when the commit carries\n"
           "// no Go version tag.\n")
    case(f"{ASSEMBLE_TAG_SITE} saying the commit carries no Go version tag", None,
         ASSEMBLE_TAG_SITE, (comments[ASSEMBLE_TAG_SITE] or "")
         + "\n  # Go stamps a build from a clean clone of the commit with the version\n"
           "  # v0.0.0-<date>-<sha12> while the commit carries no Go version tag.\n")
    case(f"{GO_TAG_SITE} saying a commit has no tag and naming no "
         f"{PSEUDO_VERSION}", None, GO_TAG_SITE, (comments[GO_TAG_SITE] or "")
         + "\n// A commit that has no tag is named by its hash.\n")
    case(f"{GO_TAG_SITE} holding the retracted sentence as a string literal, not "
         f"a comment", None, GO_TAG_SITE, (comments[GO_TAG_SITE] or "")
         + "\nvar retracted = \"a pseudo-version naming the commit when it has no "
           "tag\"\n")
    case(f"{GO_TAG_SITE} wrapping the claim over two lines of one comment run",
         gives_pseudo(GO_TAG_SITE), GO_TAG_SITE, (comments[GO_TAG_SITE] or "")
         + "\n// Go gives the commit a pseudo-version\n// when it has no tag.\n")
    case(f"{GO_TAG_SITE} wrapping the same claim over two comment runs with a "
         f"line of code between them", None, GO_TAG_SITE,
         (comments[GO_TAG_SITE] or "")
         + "\n// Go gives the commit a pseudo-version\nvar between = 1\n"
           "// when it has no tag.\n")
    for patterns, comment in OPENING_WORD_COMMENTS:
        case(f"{GO_TAG_SITE} comment opening with the word of {patterns}, "
             f"capitalized: {comment!r}", gives_pseudo(GO_TAG_SITE), GO_TAG_SITE,
             (comments[GO_TAG_SITE] or "") + f"\n// {comment}\n")
    case(f"{GO_TAG_SITE} comment opening with `Commits` that says the commits carry "
         f"no Go version tag", None, GO_TAG_SITE, (comments[GO_TAG_SITE] or "")
         + "\n// Commits that carry no Go version tag resolve to a pseudo-version.\n")
    case(f"{GO_TAG_SITE} missing", f"{GO_TAG_SITE} is missing", GO_TAG_SITE, None)
    return cases


# A timestamp the published verify_test.go does not write. The wiring case
# writes it there and quotes it, so the failure it adds is new over a
# CHANGELOG.md that still carries the retracted sentence.
INVENTED_DIFFERENCE_TIMESTAMP = "1999-01-01T00:00:00+25:00x"
# The retracted sentence as it was amended: the difference is one a later
# change closed.
AMENDED_RELEASE_DIFFERENCE = (
    "Outside the RFC 3339 layout the\n"
    "  error still differed by release: built with Go 1.22.12 the verifier\n"
    "  named the extra text in an `issuedAt` of `2099-12-31T23:59:59+25:00x`,\n"
    "  and built with Go 1.23.0 or Go 1.26.3 the offset; the #266 entry above\n"
    "  makes it name the offset built with Go 1.22.12 too.")


def _release_difference_cases(tree):
    """Sentences added to the top section of the published CHANGELOG.md, its
    first `## ` section, held to the published verify_test.go. The retracted
    sentence adds a failure naming `2099-12-31T23:59:59+25:00x`, as does one
    saying the verdict on it still differs between Go releases, and one
    saying the error can still differ by release with the timestamp quoted
    after `e.g.` or after `i.e.`; the sentence as amended, saying the error
    still differed until a later change, adds none, nor does one saying the
    error on it cannot differ by release, nor the retracted sentence in a
    section below the top one. With each string
    literal of verify_test.go that is the timestamp emptied, the retracted
    sentence adds none, nor with the timestamp then written there in a
    comment; written there as a raw string literal, it adds a failure. A
    missing verify_test.go is reported. Each case counts only the failures
    the text it adds brings over the published CHANGELOG.md held to the same
    verify_test.go."""
    changelog, go_test = tree.changelog or "", tree.verify_go_test
    if top_heading_at(changelog.split("\n")) is None:
        # As in the first-command cases: with a top section added, a sentence
        # placed below that section stays below.
        changelog = f"{SECTION_HEADING}Unreleased\n\n{changelog}"
    stamp = RETRACTED_DIFFERENCE_TIMESTAMP
    if stamp not in go_test_timestamps(go_test):
        return [(False, f"{RELEASE_DIFFERENCE_SITE} cases",
                 f"{VERIFY_GO_TEST_NAME} writes no `{stamp}` as a string literal")]
    cases = []

    def case(label, text, want, source=go_test):
        before = collections.Counter(release_difference_failures(changelog, source))
        after = collections.Counter(release_difference_failures(text, source))
        new = list((after - before).elements())
        if want is None:
            cases.append((not new, label, f"it adds {new}"))
        else:
            want = f"result on `{want}` can still differ by release"
            cases.append((any(f.startswith(RELEASE_DIFFERENCE_SITE) and want in f
                              for f in new),
                          label, f"expected a {RELEASE_DIFFERENCE_SITE} failure saying the "
                                 f"{want}, got {new}"))

    def opening(sentence):
        return _top_section_with(changelog, sentence)

    retracted = opening(RETRACTED_RELEASE_DIFFERENCE)
    case(f"CHANGELOG.md restoring the retracted sentence on `{stamp}`", retracted, stamp)
    case(f"CHANGELOG.md saying the verdict on `{stamp}` still differs between Go releases",
         opening(f"The verdict on `{stamp}` still differs between Go releases."), stamp)
    # top_section() ended a sentence at the `.` closing `e.g.` or `i.e.`, so a
    # timestamp quoted after either fell outside the claim's sentence (#355).
    for abbreviation in ("e.g.", "i.e."):
        case(f"CHANGELOG.md saying the error can still differ by release, with "
             f"`{stamp}` after `{abbreviation}`",
             opening(f"The error can still differ by release ({abbreviation} on "
                     f"`{stamp}`)."), stamp)
    case("CHANGELOG.md stating the retracted sentence as amended, a difference a later "
         "change closed", opening(AMENDED_RELEASE_DIFFERENCE), None)
    case(f"CHANGELOG.md saying the error on `{stamp}` cannot differ by release",
         opening(f"The error on `{stamp}` cannot differ by release."), None)
    case("the retracted sentence in a CHANGELOG.md section below the top one",
         f"{changelog}\n## 0000000: a past commit\n\n{RETRACTED_RELEASE_DIFFERENCE}\n", None)
    emptied = go_test.replace(f'"{stamp}"', '""').replace(f"`{stamp}`", "``")
    case(f"the retracted sentence with each string literal `{stamp}` of "
         f"{VERIFY_GO_TEST_NAME} emptied", retracted, None, source=emptied)
    case(f"the retracted sentence with `{stamp}` then written in a comment of "
         f"{VERIFY_GO_TEST_NAME}", retracted, None,
         source=f'{emptied}\n// "{stamp}" and `{stamp}`\n')
    case(f"the retracted sentence with `{stamp}` then written as a raw string literal "
         f"of {VERIFY_GO_TEST_NAME}", retracted, stamp,
         source=f"{emptied}\nvar _ = `{stamp}`\n")
    missing = release_difference_failures(changelog, None)
    cases.append((any(f"{VERIFY_GO_TEST_NAME} is missing" in f for f in missing),
                  f"{VERIFY_GO_TEST_NAME} missing", f"got {missing}"))
    return cases


# A total no CHANGELOG.md here states.
INVENTED_TOTAL = "9999 altered count sites"
# The sentences the check was written for, as CHANGELOG.md came to state them.
AMENDED_TEST_TOTAL = (
    "- The Python unit tests step of `conformance.yml` runs the tests of\n"
    "  `docs/demo/test_record_atx_verify.py`, among them the ones that hold\n"
    "  `docs/demo/record-atx-verify.sh` to refusing a Dockerfile that references an\n"
    "  image it does not read (#325).")
AMENDED_SITE_TOTAL = (
    "The self-test adds three discover steps: an\n"
    "  empty argument before `-s` and `-p`, which `-s` replaces as the start\n"
    "  directory; the empty pattern `-p ''`; and an empty argument after `-s`\n"
    "  and `-p`, which unittest reads as the start directory, the directory it\n"
    "  is run from.")
# The fixture totals the check was extended for, as they were wrapped: the
# close of the entry for the two did:web fixtures, and the kit entry's opening
# as the entry for fixtures/expired-beyond-skew.json left it.
RETRACTED_FIXTURE_TOTAL = (
    "The 41 existing fixtures and their `MANIFEST.sha256` lines are\n"
    "  byte-identical; the manifest gains two lines. `conformance.json` and the\n"
    "  capture under `docs/captures/` are regenerated; the capture gains the\n"
    "  fixtures' eight lines, and its summary line counts 43. The fixture counts\n"
    "  in README.md (the first command's summary line, the expected output and\n"
    "  the implementation table), COSIGNERS.md, CONTRIBUTING.md,\n"
    "  `docs/continuous-verification.md` and `docs/sibling-repositories.md` go\n"
    "  from 41 to 43 (the sibling row's v1.0 count from 12 to 14),\n"
    "  `docs/scope.md` counts 34 of 43 fixtures reaching signature verification\n"
    "  and 10 ACCEPT fixtures, and `docs/fixtures.md` gains a row for each. The\n"
    "  kit's self-tests in `interop/run_test.go` count 43 fixtures, 10 to accept\n"
    "  and 33 to reject, where they counted 41, 9 and 32, and the kit entry above\n"
    "  counts 43 embedded fixtures.")
RETRACTED_KIT_TOTAL = (
    "- `atx-verify --verifier \"<command>\"` and `atx-verify --verifier-url <url>`\n"
    "  send each of the 44 embedded fixtures to an outside verifier and compare its\n"
    "  verdicts with the answer key in `conformance.json`.")
# The same sentences as CHANGELOG.md came to state them.
AMENDED_FIXTURE_TOTAL = (
    "The 41 existing fixtures and their `MANIFEST.sha256` lines are\n"
    "  byte-identical; the manifest gains two lines. `conformance.json` and the\n"
    "  capture under `docs/captures/` are regenerated; the capture gains the\n"
    "  fixtures' eight lines, and its summary line's pass and fixture counts go\n"
    "  from 41 to 43. The fixture counts in README.md (the first command's\n"
    "  summary line, the expected output and the implementation table),\n"
    "  COSIGNERS.md, CONTRIBUTING.md, `docs/continuous-verification.md` and\n"
    "  `docs/sibling-repositories.md` go from 41 to 43 (the sibling row's v1.0\n"
    "  count from 12 to 14), the count of fixtures reaching signature\n"
    "  verification in `docs/scope.md` goes from 32 of 41 to 34 of 43 and its\n"
    "  count of ACCEPT fixtures from 9 to 10, and `docs/fixtures.md` gains a row\n"
    "  for each. The fixture, accept and reject counts of the kit's self-tests\n"
    "  in `interop/run_test.go` go from 41, 9 and 32 to 43, 10 and 33.")
AMENDED_KIT_TOTAL = (
    "- `atx-verify --verifier \"<command>\"` and `atx-verify --verifier-url <url>`\n"
    "  send each embedded fixture to an outside verifier and compare its\n"
    "  verdicts with the answer key in `conformance.json`.")


def _unheld_total_forms(changelog, forms):
    """Each of `forms`, its N read as 44 and its M as 45, that adds no failure
    naming it when it is a sentence opening the top section of `changelog`."""
    before = collections.Counter(changelog_total_failures(changelog))
    unheld = []
    for form in forms:
        total = re.sub(r"\bM\b", "45", re.sub(r"\bN\b", "44", form))
        after = collections.Counter(
            changelog_total_failures(_top_section_with(changelog, f"{total}.")))
        if not any(f.startswith(TOTAL_SITE) and f"states `{total}`" in f
                   for f in (after - before).elements()):
            unheld.append(total)
    return unheld


def _changelog_total_cases(tree):
    """Sentences added to the top section of the published CHANGELOG.md, its
    first `## ` section. The #325 and #327 sentences as they were wrapped each
    add a failure naming the total they state, the second also once the top
    section is retitled `## v9.9.9`, and so does each other form of total,
    `holds 8 tests that ...`, `runs 8 tests that ...` and `Ran 14 tests that
    ...` among them. The two sentences as amended, `adds 21 cases`, `adds 2
    tests`, what a run held before a change, a run of no test or of one and a
    set of tests named by what they did (`the three tests that ...`) add none,
    nor do the retracted sentences in a section below the top one. A missing
    CHANGELOG.md and one with no `## ` heading add none here; the
    first-command check reports them. Each form TOTAL_FORMS names, which the
    success line prints, adds a failure naming it, and `adds N fixtures`, a
    form the check passes, is reported as one. Each case counts only the
    failures the text it adds brings, so over a published CHANGELOG.md the
    check fails each case stays green."""
    changelog = tree.changelog or ""
    if top_heading_at(changelog.split("\n")) is None:
        # As in the first-command cases: with a top section added, a sentence
        # placed below that section stays below.
        changelog = f"{SECTION_HEADING}Unreleased\n\n{changelog}"
    cases = []

    def case(label, text, want):
        before = collections.Counter(changelog_total_failures(changelog))
        after = collections.Counter(changelog_total_failures(text))
        new = list((after - before).elements())
        if want is None:
            cases.append((not new, label, f"it adds {new}"))
        else:
            want = f"states `{want}`"
            cases.append((any(f.startswith(TOTAL_SITE) and want in f for f in new),
                          label, f"expected a {TOTAL_SITE} failure that {want}, got {new}"))

    def opening(sentence):
        return _top_section_with(changelog, sentence)

    case("CHANGELOG.md restoring the #325 sentence on the tests of a file",
         opening(RETRACTED_TEST_TOTAL), "the 2 tests")
    case("CHANGELOG.md restoring the #327 sentence on the self-test's total",
         opening(RETRACTED_SITE_TOTAL), "319 altered count sites")
    lines = changelog.split("\n")
    lines[top_heading_at(lines)] = f"{SECTION_HEADING}v9.9.9"
    case("CHANGELOG.md whose top section is retitled `## v9.9.9`, restoring the #327 "
         "sentence", _top_section_with("\n".join(lines), RETRACTED_SITE_TOTAL),
         "319 altered count sites")
    for total, sentence in (
            ("the 2 tests", "`x.py`, which that run matches, adds the 2 tests."),
            ("The 8 tests", "The 8 tests of `x.py` hold the script to it."),
            ("the eight tests", "It reads the eight tests of `x.py`."),
            ("holds 8 tests", "`x.py` holds 8 tests."),
            ("hold 8 tests", "The two files hold 8 tests."),
            ("runs 8 tests", "The step runs 8 tests."),
            ("run 8 tests", "The two steps run 8 tests."),
            ("Ran 14 tests", "The step prints `Ran 14 tests`."),
            ("293 cases green", "Its self-test adds 21 cases (293 cases green, from 272)."),
            ("68 cases, from 67", "It reads the module (self-test 68 cases, from 67).")):
        case(f"CHANGELOG.md stating `{total}`", opening(sentence), total)
    for total, sentence in (
            ("holds 8 tests", "`x.py` holds 8 tests that check the script."),
            ("runs 8 tests", "The step runs 8 tests that check the script."),
            ("Ran 14 tests", "The step printed Ran 14 tests that morning.")):
        case(f"CHANGELOG.md stating `{total}` with `that` after it, which exempts "
             f"the `the` form alone", opening(sentence), total)
    for label, sentence in (
            ("the #325 sentence as amended", AMENDED_TEST_TOTAL),
            ("the #327 sentence as amended", AMENDED_SITE_TOTAL),
            ("`adds 21 cases`", "Its self-test adds 21 cases."),
            ("`adds 2 tests`", "`x.py` adds 2 tests to that run."),
            ("what a run held before the change, `held 3 tests`",
             "The run held 3 tests, none from `docs/demo`."),
            ("`Ran 0 tests`", "An empty pattern prints `Ran 0 tests`."),
            ("`runs zero tests`", "An empty pattern runs zero tests."),
            ("`Ran 1 test`", "A run narrowed by `-k` prints `Ran 1 test`."),
            ("a set of tests, `the three tests that held the old reading`",
             "The three tests that held the old reading hold the new one.")):
        case(f"CHANGELOG.md stating {label}", opening(sentence), None)
    for total in ("counts 43", "counts 34 of 43 fixtures", "count 43 fixtures",
                  "counts 43 embedded fixtures"):
        case(f"CHANGELOG.md restoring the did:web fixtures' sentences, which state "
             f"`{total}`", opening(RETRACTED_FIXTURE_TOTAL), total)
    case("CHANGELOG.md restoring the kit entry's fixture total",
         opening(RETRACTED_KIT_TOTAL), "the 44 embedded fixtures")
    for total, sentence in (
            ("count 44", "The kit's self-tests count 44, 10 to accept and 34 to reject."),
            ("count two fixtures", "The two files count two fixtures."),
            ("34 of 44 fixtures", "`docs/scope.md` says 34 of 44 fixtures reach step 5."),
            ("The 44 fixtures", "The 44 fixtures pass in both verifiers."),
            ("the ten ACCEPT fixtures", "It reads the ten ACCEPT fixtures."),
            ("holds 44 fixtures", "`fixtures/` holds 44 fixtures."),
            ("hold 44 fixtures", "The two directories hold 44 fixtures."),
            ("embeds 44 fixtures", "The kit embeds 44 fixtures."),
            ("runs 44 fixtures", "The tour runs 44 fixtures."),
            ("holds 44 fixtures", "`fixtures/` holds 44 fixtures that the kit embeds.")):
        case(f"CHANGELOG.md stating `{total}` in {sentence!r}", opening(sentence), total)
    for label, sentence in (
            ("the did:web fixtures' sentences as amended", AMENDED_FIXTURE_TOTAL),
            ("the kit entry as amended", AMENDED_KIT_TOTAL),
            ("how a count went, `go from 41 to 43`",
             "The fixture counts in README.md go from 41 to 43."),
            ("what a count was before the change, `counted 41`",
             "The self-tests counted 41 fixtures, 9 to accept and 32 to reject."),
            ("`adds two fixtures`", "The change adds two fixtures."),
            ("a count opening the sentence on what the change adds",
             "Two fixtures built by the generator name the subject under `did:web`."),
            ("the fixtures before the change, `the 41 existing fixtures`",
             "The 41 existing fixtures are byte-identical."),
            ("the fixtures the change adds, `the two new fixtures`",
             "`docs/fixtures.md` gains a row for each of the two new fixtures."),
            ("`the 43 fixtures before this one`",
             "The 43 fixtures before this one passed in both verifiers."),
            ("a set of fixtures, `the two fixtures that it adds`",
             "The two fixtures that it adds expect `ACCEPT`."),
            ("the count a change reaches, `to 34 of 43 fixtures`",
             "Its count goes from 32 of 41 to 34 of 43 fixtures."),
            ("`counts as a pass`", "Each copy now counts as a pass.")):
        case(f"CHANGELOG.md stating {label}", opening(sentence), None)
    # The first five are the sentences, as they were reported, that the check
    # was extended for: `all` and `has` before a count, and a summary line's
    # `(N fixtures)`.
    for total, sentence in (
            ("All 44 fixtures", "All 44 fixtures pass in both verifiers."),
            ("all 44 embedded fixtures",
             "`atx-verify --verifier` sends all 44 embedded fixtures to an outside "
             "verifier."),
            ("has 44 fixtures", "`fixtures/` has 44 fixtures."),
            ("(44 fixtures)", "The capture ends `summary: 44 pass, 0 fail (44 fixtures)`."),
            ("All 8 tests", "All 8 tests pass."),
            ("all ten ACCEPT fixtures", "It reads all ten ACCEPT fixtures."),
            ("have 44 fixtures", "The two directories have 44 fixtures."),
            ("contain 44 fixtures", "The two directories contain 44 fixtures."),
            ("include 44 fixtures", "The two suites include 44 fixtures."),
            ("all eight tests", "The step runs all eight tests."),
            ("have 8 tests", "The two files have 8 tests."),
            ("contain 8 tests", "The two files contain 8 tests."),
            ("include 8 tests", "The two steps include 8 tests.")):
        case(f"CHANGELOG.md stating `{total}` in {sentence!r}", opening(sentence), total)
    for total, sentence in (
            ("All 44 fixtures", "All 44 fixtures that the kit embeds pass."),
            ("All 8 tests", "All 8 tests that check the script pass.")):
        case(f"CHANGELOG.md stating `{total}` with `that` after it, which exempts "
             f"the `the` form alone", opening(sentence), total)
    for label, sentence in (
            ("the fixtures before the change, `all 41 existing fixtures`",
             "All 41 existing fixtures are byte-identical."),
            ("the fixtures the change adds, `all three new fixtures`",
             "All three new fixtures expect `REJECT`."),
            ("`all 43 fixtures before this one`",
             "All 43 fixtures before this one passed in both verifiers."),
            ("what the change adds in parentheses, `(two new fixtures)`",
             "The manifest gains two lines (two new fixtures).")):
        case(f"CHANGELOG.md stating {label}", opening(sentence), None)
    unheld = _unheld_total_forms(changelog, TOTAL_FORMS)
    cases.append((not unheld, "CHANGELOG.md stating a total in each form the success "
                              "line names, its N read as 44 and its M as 45",
                  f"the check passes {unheld}, which the success line names"))
    # A form the check passes is reported, so the case above is not green
    # having held no form.
    passed = _unheld_total_forms(changelog, ("adds N fixtures",))
    cases.append((passed == ["adds 44 fixtures"],
                  "`adds N fixtures`, a form the check passes, reported by the "
                  "success-line form case", f"got {passed}"))
    case("the #325 and #327 sentences and the did:web fixtures' sentences in a "
         "CHANGELOG.md section below the top one",
         f"{changelog}\n## 0000000: a past commit\n\n{RETRACTED_TEST_TOTAL}\n\n"
         f"{RETRACTED_SITE_TOTAL}\n\n{RETRACTED_FIXTURE_TOTAL}\n\n"
         f"{RETRACTED_KIT_TOTAL}\n", None)
    missing = changelog_total_failures(None)
    cases.append((not missing, "CHANGELOG.md missing, which the first-command check "
                               "reports", f"got {missing}"))
    demoted = re.sub(r"^## ", "### ", opening(RETRACTED_SITE_TOTAL), flags=re.M)
    headless = changelog_total_failures(demoted)
    cases.append((not headless, "CHANGELOG.md with each `## ` heading made `### `, which "
                                "the first-command check reports", f"got {headless}"))
    return cases


# The two forms the zero-dependency claim was published in, with their
# original line wraps: the jcs-vectors README row and the serializer docstring.
RETRACTED_PY_CLAIMS = (
    "| Python | vendored `python/rfc8785.py` (stdlib only) | keeps the Python "
    "verifier zero-dependency |",
    "Standard-library only, so the Python ATX verifier keeps its zero-dependency\n"
    "offline promise.",
)


def _python_dependency_cases(requirements, texts):
    """Append each retracted zero-dependency claim to each site; each must add
    a failure naming the site. The same claim must pass when requirements.txt
    names no package, and a zero-dependency statement about the serializer
    alone must pass, so the check holds the claim to the file."""
    missing = [PY_REQUIREMENTS_NAME] if requirements is None else []
    missing += [s for s in PY_DEPENDENCY_SITES if texts.get(s) is None]
    if missing:
        return [(False, "Python verifier dependency sites",
                 f"{', '.join(missing)} missing")]
    baseline = collections.Counter(python_dependency_failures(requirements, texts))
    cases = []

    def appended(site, sentence):
        altered = dict(texts)
        altered[site] = texts[site] + "\n\n" + sentence + "\n"
        return altered

    def added(failures):
        # A multiset difference: a site that already states the claim reports
        # the appended copy as a second, identical failure.
        return list((collections.Counter(failures) - baseline).elements())

    parsed = python_requirements(
        "# pinned\ncryptography>=42.0.0\n\n-r more.txt\ndilithium-py>=1.1.0  # FIPS 204\n")
    cases.append((parsed == ["cryptography", "dilithium-py"],
                  "requirements.txt package names, comments and options aside",
                  f"read {parsed}"))

    for site in PY_DEPENDENCY_SITES:
        for claim in RETRACTED_PY_CLAIMS:
            new = added(python_dependency_failures(requirements, appended(site, claim)))
            cases.append((any(f.startswith(f"{site} calls the Python verifier") for f in new),
                          f"{site} calling the Python verifier zero-dependency: "
                          f"{claim.splitlines()[0][:40]}...",
                          f"appending the claim still passes: {new}"))

    site = PY_DEPENDENCY_SITES[0]
    for claim in RETRACTED_PY_CLAIMS:
        new = python_dependency_failures("# no packages\n", appended(site, claim))
        cases.append((not new, f"{site} zero-dependency claim with no package required: "
                               f"{claim.splitlines()[0][:40]}...",
                      f"expected no failure when {PY_REQUIREMENTS_NAME} names no "
                      f"package, got {new}"))
    serializer = "The vendored serializer itself is zero-dependency."
    new = added(python_dependency_failures(requirements, appended(site, serializer)))
    cases.append((not new, f"{site} calling the serializer alone zero-dependency",
                  f"a true statement about the serializer fails: {new}"))
    other = "The TypeScript verifier is zero-dependency."
    new = added(python_dependency_failures(requirements, appended(site, other)))
    cases.append((not new, f"{site} calling a verifier other than the Python one "
                           f"zero-dependency",
                  f"a statement that does not name the Python verifier fails: {new}"))

    new = python_dependency_failures(None, texts)
    cases.append((any(f.startswith(f"{PY_REQUIREMENTS_NAME} is missing") for f in new),
                  f"{PY_REQUIREMENTS_NAME} missing",
                  f"a missing {PY_REQUIREMENTS_NAME} still passes: {new}"))
    return cases


def _jcs_library_cases(sites):
    """Restore each file's retracted reference claim beside its Appendix G
    citation, drop the citation, and remove the file; each must add a failure
    naming the file."""
    baseline = set(jcs_library_failures(sites))
    cases = []

    def case(label, altered, needle):
        new = [f for f in jcs_library_failures(altered) if f not in baseline]
        cases.append((any(needle in f for f in new), label,
                      f"expected a failure containing {needle!r}, got {new}"))

    for path, retracted in JCS_LIBRARY_SITES:
        text = sites.get(path)
        if text is None or JCS_APPENDIX_G not in text:
            cases.append((False, f"{path} citing {JCS_APPENDIX_G}",
                          f"no `{JCS_APPENDIX_G}` found in {path}"))
            continue
        case(f"{path} restored to the retracted reference claim",
             dict(sites, **{path: text + "\n" + retracted + "\n"}),
             f"{path} calls an RFC 8785 library")
        case(f"{path} not citing {JCS_APPENDIX_G}",
             dict(sites, **{path: text.replace(JCS_APPENDIX_G, "RFC 8785")}),
             f"{path} does not say canonicalize is listed in")
        case(f"{path} missing",
             {p: t for p, t in sites.items() if p != path},
             f"{path} is missing")

    cited = [path for path, _ in JCS_LIBRARY_SITES]
    for path, retracted in JCS_PORT_SITES:
        label = f"{path} restored to the retracted reference-port claim"
        if path not in sites:
            cases.append((False, label, f"{path} not found"))
            continue
        case(label, dict(sites, **{path: sites[path] + "\n" + retracted + "\n"}),
             f"{path} calls an RFC 8785 library")
        if path not in cited:
            case(f"{path} missing",
                 {p: t for p, t in sites.items() if p != path},
                 f"{path} is missing")
    return cases


def _outside_code_cases(sites, libraries):
    """Restore each file's retracted claim and remove the file; each must add
    a failure naming the file. The same claim must pass when the legs run no
    third-party library, so the check holds the claim to what they run."""
    baseline = set(outside_code_failures(sites, libraries))
    cases = [(bool(libraries),
              "libraries the gate's Go and TypeScript legs run can be read",
              f"read none from {GATE_GO_MOD_NAME} and {GATE_PACKAGE_NAME}")]
    for path, retracted in OUTSIDE_CODE_SITES:
        label = f"{path} restored to the retracted no-outside-code claim"
        if path not in sites:
            cases.append((False, label, f"{path} not found"))
            continue
        restored = dict(sites, **{path: sites[path] + "\n" + retracted + "\n"})
        new = [f for f in outside_code_failures(restored, libraries) if f not in baseline]
        cases.append((any(f.startswith(f"{path} says the gate") for f in new), label,
                      f"appending its published wording still passes: {new}"))
        new = outside_code_failures(restored, [])
        cases.append((not any(f.startswith(f"{path} says the gate") for f in new),
                      f"{path} no-outside-code claim when the legs run no library",
                      f"expected no failure with no library to run, got {new}"))
        new = [f for f in outside_code_failures(
            {p: t for p, t in sites.items() if p != path}, libraries) if f not in baseline]
        cases.append((any(f.startswith(f"{path} is missing") for f in new),
                      f"{path} missing, where it says what the gate runs",
                      f"a missing {path} still passes: {new}"))
    return cases


# A verifier leg banner no gate script here carries, for the cases that add one.
INVENTED_LEG = "verifiers/invented"


def _gate_leg_cases(readme, profile, gate_script):
    """Restore each retracted description of the gate, give the gate script a
    verifier leg no description names, and remove the script and the profile;
    each must add a failure naming the site."""
    if gate_script is None or profile is None:
        return [(False, "byte-agreement gate descriptions",
                 f"{GATE_SCRIPT_NAME} or {PROFILE_NAME} is missing")]
    baseline = set(gate_leg_failures(readme, profile, gate_script))
    legs = verifier_legs(gate_script)
    sites = [site for site, _ in gate_descriptions(readme, profile)]
    cases = [(bool(legs), f"{GATE_SCRIPT_NAME} verifier leg banners can be read",
              "no `=== [verifier/<name>] verifiers/<dir> ` banner found")]
    for site in (README_GATE_SITE, PROFILE_GATE_SITE):
        cases.append((site in sites, f"{site} found",
                      "site not found: a description of the gate is not covered "
                      "by this self-test"))

    def case(label, where, needle, readme=readme, profile=profile, gate_script=gate_script):
        new = [f for f in gate_leg_failures(readme, profile, gate_script)
               if f not in baseline]
        cases.append((any(f.startswith(where) and needle in f for f in new), label,
                      f"expected a failure opening {where!r} and naming {needle!r}, "
                      f"got {new}"))

    first = legs[0] if legs else INVENTED_LEG
    for claim in RETRACTED_GATE_CLAIMS:
        case(f"README describing the gate as canonicalizers alone: "
             f"{claim.splitlines()[0][:40]}...",
             README_GATE_SITE, f"does not name {first}",
             readme=readme + "\n\n" + claim + "\n")
    label = f"{PROFILE_NAME} describing the gate as canonicalizers alone"
    try:
        doc = json.loads(profile)
        for gate in doc["additionalGates"]:
            if gate["path"] == GATE_SCRIPT_NAME:
                gate["description"] = RETRACTED_PROFILE_GATE
    except (ValueError, KeyError, TypeError):
        cases.append((False, label, f"{PROFILE_NAME} has no additionalGates entry to alter"))
    else:
        case(label, PROFILE_GATE_SITE, f"does not name {first}", profile=json.dumps(doc))
    grown = gate_script + f'\necho "=== [verifier/invented] {INVENTED_LEG} check ==="\n'
    for site in (README_GATE_SITE, PROFILE_GATE_SITE):
        case(f"{site} when the gate script gains a verifier leg",
             site, f"does not name {INVENTED_LEG}", gate_script=grown)
    case(f"{GATE_SCRIPT_NAME} missing, where its legs are read",
         GATE_SCRIPT_NAME, "is missing", gate_script=None)
    case(f"{PROFILE_NAME} missing, where it describes the gate",
         PROFILE_NAME, "is missing", profile=None)
    return cases


def _pin_case(label, texts, run, edit, expect):
    """Alter the first link at a commit in the Version pinning table."""
    readme = texts["README.md"]
    start = readme.find(VERSION_PINNING + "\n")
    if start < 0:
        return False, label, f"no `{VERSION_PINNING}` section found in README.md"
    end = re.compile(r"^#{1,6} ", re.M).search(readme, start + len(VERSION_PINNING))
    link = PINNED_LINK.search(readme, start, end.start() if end else len(readme))
    if link is None:
        return False, label, f"no link at a commit found under `{VERSION_PINNING}` in README.md"
    url = edit(link.group(0))
    altered = dict(texts)
    altered["README.md"] = readme[:link.start()] + url + readme[link.end():]
    new = run(altered)
    want = expect(url)
    if any(want in f for f in new):
        return True, label, ""
    return False, label, f"expected a failure containing {want!r}, got {new}"


def _repro_case(label, texts, run, edit, expect):
    """Alter the body of the Reproducing the fixtures section."""
    readme = texts["README.md"]
    start = readme.find(REPRODUCING + "\n")
    if start < 0:
        return False, label, f"no `{REPRODUCING}` section found in README.md"
    start += len(REPRODUCING) + 1
    end = re.compile(r"^#{1,6} ", re.M).search(readme, start)
    end = end.start() if end else len(readme)
    body = edit(readme[start:end])
    if body == readme[start:end]:
        return False, label, f"nothing to alter under `{REPRODUCING}` in README.md"
    altered = dict(texts)
    altered["README.md"] = readme[:start] + body + readme[end:]
    new = run(altered)
    if any(expect in f for f in new):
        return True, label, ""
    return False, label, f"expected a failure containing {expect!r}, got {new}"


# The Scope row that states how many fixtures reach signature verification, as
# a reader finds it: group 1 is its covered-by cell, group 2 the count that
# reach step 5 and group 3 the fixture total.
SIGNATURE_COUNT_SITE = re.compile(
    r"^\| [^|\n]*signature verification[^|\n]*\| ([^|\n]*?\b(\d+) of (\d+)\b[^|\n]*?) \|$",
    re.M | re.I)
# Counts no fixture set here holds, and not ones the other cases write.
SIGNATURE_BAD_REACHED = "9101"
SIGNATURE_BAD_TOTAL = "9102"


def _signature_coverage_cases(readme, outcomes):
    """Alter each count in the Scope row that states how many fixtures reach
    signature verification, put the row back to "every fixture", and change
    one fixture's expected outcome in memory; each must add a failure. With
    no fixture rejecting before step 5, "every fixture" must pass."""
    labels = (
        "Scope signature row count of fixtures that reach step 5",
        "Scope signature row fixture total",
        "Scope signature row saying every fixture while one rejects before step 5",
        "Scope signature row saying every fixture while none rejects before step 5",
        "fixture expected to reject before step 5 where it was expected to reach it",
        "fixture whose reject category is placed at no step",
    )
    site = SIGNATURE_COUNT_SITE.search(readme)
    names = sorted(outcomes)
    if site is None or not names:
        why = ("no fixture found, so no expected outcome can be altered"
               if site is not None else
               "no Scope row stating `N of M` for signature verification found "
               "in README.md: a count stated there is not covered by this "
               "self-test")
        return [(False, label, why) for label in labels]
    baseline = set(signature_coverage_failures(readme, outcomes))

    def new(text, altered):
        return [f for f in signature_coverage_failures(text, altered)
                if f not in baseline]

    def stating(group, text):
        return readme[:site.start(group)] + text + readme[site.end(group):]

    cases = []
    for label, group, bad, want in (
            (labels[0], 2, SIGNATURE_BAD_REACHED,
             f"covered by {SIGNATURE_BAD_REACHED} of"),
            (labels[1], 3, SIGNATURE_BAD_TOTAL,
             f"of {SIGNATURE_BAD_TOTAL} fixtures, but")):
        got = new(stating(group, bad), outcomes)
        cases.append((any(want in f for f in got), label,
                      f"README.md stating {bad} instead of {site.group(group)} "
                      f"still passes: {got}"))

    every = stating(1, "every fixture")
    early = {**outcomes, names[0]: ("REJECT", "EXPIRED")}
    got = new(every, early)
    cases.append((any("as covered by every fixture, but" in f for f in got),
                  labels[2], f"the row reading `every fixture` still passes: {got}"))
    got = signature_coverage_failures(every, {n: ("ACCEPT", None) for n in names})
    cases.append((not got, labels[3],
                  f"the row reading `every fixture` fails with every fixture "
                  f"expected to ACCEPT: {got}"))

    reaching = [n for n in names if reaches_signature_step(outcomes[n])]
    if not reaching:
        cases.append((False, labels[4], "no fixture is expected to reach step 5"))
    else:
        want = f"but {len(reaching) - 1} of {len(names)} reach signature verification"
        got = new(readme, {**outcomes, reaching[0]: ("REJECT", "EXPIRED")})
        cases.append((any(want in f for f in got), labels[4],
                      f"expected a failure containing {want!r}, got {got}"))

    want = f"fixtures/{names[0]}: expected outcome is neither ACCEPT"
    got = new(readme, {**outcomes, names[0]: ("REJECT", "NOT_A_CATEGORY")})
    cases.append((any(want in f for f in got), labels[5],
                  f"expected a failure containing {want!r}, got {got}"))
    return cases


# Counts no fixture set here holds, and not ones the other cases write.
ED25519_BAD_ONLY = "9201"
ED25519_BAD_ACCEPT = "9202"


def _ed25519_only_cases(readme, suites):
    """Alter each count in the statement of how many ACCEPT fixtures carry
    Ed25519 signatures only, then change the fixtures in memory: one
    Ed25519-only ACCEPT fixture given an ML-DSA-65 signature, one REJECT
    fixture expected to ACCEPT, one fixture that cannot be read. Each must
    add a failure."""
    labels = (
        "scope count of ACCEPT fixtures that carry Ed25519 signatures only",
        "scope count of ACCEPT fixtures",
        "Ed25519-only ACCEPT fixture given an ML-DSA-65 signature",
        "REJECT fixture expected to ACCEPT",
        "fixture whose expected object or signatures cannot be read",
    )
    site = ED25519_ONLY_CLAIM.search(readme)
    names = sorted(n for n in suites if suites[n] is not None)
    if site is None or not names:
        why = ("no fixture found whose expected outcome and signatures can be read"
               if site is not None else
               "no `N of its M ACCEPT fixtures` statement found in README.md or "
               "its pages: a count stated there is not covered by this self-test")
        return [(False, label, why) for label in labels]
    baseline = set(ed25519_only_failures(readme, suites))

    def new(text, altered):
        return [f for f in ed25519_only_failures(text, altered) if f not in baseline]

    cases = []
    for label, group, bad, want in (
            (labels[0], 1, ED25519_BAD_ONLY, f"states {ED25519_BAD_ONLY} of its"),
            (labels[1], 2, ED25519_BAD_ACCEPT, f"of its {ED25519_BAD_ACCEPT} ACCEPT")):
        got = new(readme[:site.start(group)] + bad + readme[site.end(group):], suites)
        cases.append((any(want in f for f in got), label,
                      f"README stating {bad} instead of {site.group(group)} "
                      f"still passes: {got}"))

    accept = [n for n in names if suites[n][0] == "ACCEPT"]
    only = [n for n in accept if set(suites[n][1]) == {ED25519}]
    rejected = [n for n in names if suites[n][0] != "ACCEPT"]
    for label, pool, altered, want in (
            (labels[2], only,
             lambda n: (suites[n][0], suites[n][1] + ("ML-DSA-65",)),
             f"but {len(only) - 1} of the {len(accept)} fixtures expected"),
            (labels[3], rejected,
             lambda n: ("ACCEPT", suites[n][1]),
             f"of the {len(accept) + 1} fixtures expected to ACCEPT")):
        if not pool:
            cases.append((False, label, "no fixture found to alter"))
            continue
        got = new(readme, {**suites, pool[0]: altered(pool[0])})
        cases.append((any(want in f for f in got), label,
                      f"expected a failure containing {want!r}, got {got}"))

    want = f"fixtures/{names[0]}: no expected object or atx.signatures list"
    got = new(readme, {**suites, names[0]: None})
    cases.append((any(want in f for f in got), labels[4],
                  f"expected a failure containing {want!r}, got {got}"))
    return cases


INVENTED_SCRIPT = "check_invented.py"
INVENTED_DIRECTORY = "invented-directory"
INVENTED_FORMAT = "invented-v1"
INVENTED_TEST_MODULE = "test_invented_case.py"


def _ci_gate_label_cases(readme, workflow, scripts):
    """Add a script no workflow step runs, stop the workflow naming this
    script, then name it again only in a YAML comment, only in shell comments
    of a `run:` step, only in a shell comment that starts right after a `;`,
    only in a step name and an action input, only in the name of a step
    written as a flow mapping, and only in a YAML comment between a step's
    `run:` key and the command on the lines after it, run an
    invented helper only through an import and then cut the import, and give
    a script that is not run its own layout line, once calling it a CI gate
    and once not. Each but the last must add a failure. Then run this script
    from a step whose command starts on the line after `run:`, from a step
    written as a flow mapping on one line, from one whose command is on its
    second line, from steps whose `run:` key is double-quoted, single-quoted
    or double-quoted with a `\\x` escape, from a flow-mapping step whose
    keys are double-quoted, from steps whose `run` key, plain or
    double-quoted, has a space before its `:`, and from a `run: |` step
    whose path a trailing backslash splits: none of the ten may add a
    failure. Last, name
    it under the single-quoted key `'ru''n'`, which reads as `ru'n`: that
    must add a failure. Then give an invented script a layout line calling
    it a CI gate and run `python3 -m unittest discover` from an added step.
    Over scripts/ with -s and -p; over scripts/ with the directory and
    pattern given by position; with -s and -p after -k NAME, and after
    --durations N; with -s and -p written with their values attached; with
    -s scripts after another directory given by position; with
    --start=scripts and --pat, two shortened long options; and with an
    empty argument, written `""`, before -s and -p, so that -s replaces it
    as the start directory: none may add a failure. Over another
    directory; over scripts/ with a pattern that does not match the script;
    with scripts/ and the pattern given by position, then -s naming another
    directory; with them given by position, then -p naming a pattern that
    does not match; with an option unittest refuses; with -h; with the
    empty pattern `-p ''`, which matches no file; and with -s and -p
    followed by an empty argument, written `''`, which unittest reads as
    the start directory, the directory it is run from: each must. With
    `discover` written DISCOVER and Discover, which unittest reads as that
    word, neither may. With it written with U+0130, U+0131 or U+017F, which
    `(?i)` alone reads as that word and unittest does not, and with the
    module named UNITTEST, each must. Then run it from added `run: |`
    steps: a run whose arguments a trailing backslash puts on the next
    line, a run continued by a backslash before `discover`, and a run over
    scripts/ after another on the same line, past `&&` and past `;`, may
    add no failure; a run whose arguments stand on the next line with no
    backslash before them must. A run whose -s value a trailing backslash
    splits, both lines at the block's indentation, may add no failure with
    the value in double quotes or outside quotes, and neither may a run in
    a folded `run: >` block whose arguments stand on its next line. A run
    whose -s value a trailing backslash joins to a next line `#x`, and a
    run whose split -s value a `run: |1` block leaves a space in, must.
    Last, run it from steps whose plain `run:` scalar goes on to a second
    line indented past the key: with the arguments on the line after
    `run: python3 -m unittest discover`, with the command starting on the
    line under `run:` and its arguments on the line after that, and from a
    flow-mapping step written so, none may add a failure; with an empty
    line between the run and its arguments, which YAML reads as a line
    break, and with a backslash ending the first line, which YAML keeps
    before the space it folds the line break into, each must. Then run it
    from steps whose `run:` scalar is quoted: double-quoted, single-quoted
    with its `'` written `''`, double-quoted with the arguments on a second
    line indented past the key, in a block-style step and in a flow
    mapping, double-quoted with a backslash ending its first line,
    double-quoted with a `\\t` escape between the run and its arguments,
    and double-quoted with a comment after its closing quote: none may add
    a failure. Double-quoted with an empty line between the run and its
    arguments, which YAML reads as a line break, and double-quoted with
    the escape `\\q`, which YAML does not define, each must. A
    double-quoted run whose first line ends in a backslash and a space,
    which YAML reads as an escaped space before the space it folds the line
    break into, on the key's line or on the line under `run:`, and one
    whose first line ends in a backslash and a tab, which YAML reads as an
    escaped tab, may add no failure."""
    labels = (
        "scripts/*.py script that no workflow step runs",
        "script the workflow stops naming",
        "script the workflow names only in a YAML comment",
        "script named only in shell comments of a run: step",
        "script named only in a step name and an action input",
        "script run only through an import, with the import cut",
        "own layout line calling a script that is not run a CI gate",
        "own layout line saying a script that is not run is run by hand",
        "script named only in the name of a flow-mapping step",
        "script named only in a YAML comment after a run: key",
        "script run by a step whose command starts on the line after run:",
        "script run by a step written as a flow mapping",
        "script run by a flow-mapping step whose command is on its second line",
        "script run by a step whose run: key is double-quoted",
        "script run by a step whose run: key is single-quoted",
        "script run by a step whose double-quoted run: key holds an escape",
        "script run by a flow-mapping step whose keys are double-quoted",
        "script named only under a quoted key that reads as ru'n",
        "script run by a step with a space between its run key and the colon",
        "script run by a step with a space after its double-quoted run key",
        "script run by a unittest discover step over scripts/ by -s and -p",
        "script run by a unittest discover step over scripts/ by position",
        "script matched by a unittest discover step over another directory",
        "script a unittest discover step over scripts/ does not match",
        "script run by a unittest discover step with -k NAME before -s and -p",
        "script run by a unittest discover step with --durations N before -s and -p",
        "script run by a unittest discover step with -s and -p values attached",
        "script run by a unittest discover step whose -s follows another directory",
        "script matched by position in a unittest discover step, then -s elsewhere",
        "script matched by position in a unittest discover step, then not by -p",
        "script run by a unittest discover step with abbreviated long options",
        "script a unittest discover step with an option unittest refuses does not run",
        "script a unittest discover step with -h does not run",
        "script run by a unittest discover step continued by a trailing backslash",
        "script run by a unittest discover step continued before discover",
        "script run by a second unittest discover run on its line, after &&",
        "script run by a second unittest discover run on its line, after ;",
        "script named on the line after a unittest discover run, with no backslash",
        "script run by a unittest discover step with an empty argument before -s and -p",
        "script a unittest discover step with the empty pattern -p '' does not run",
        "script a unittest discover step ending in an empty start directory does not run",
        "script run by a unittest discover step written DISCOVER",
        "script run by a unittest discover step written Discover",
        "script a unittest step writing discover with U+0130 does not run",
        "script a unittest step writing discover with U+0131 does not run",
        "script a unittest step writing discover with U+017F does not run",
        "script a step naming the unittest module UNITTEST does not run",
        "script run by a run: | step whose path a trailing backslash splits",
        "script named only in a shell comment that starts right after a ;",
        "script run by a unittest discover step whose quoted -s value a backslash splits",
        "script run by a unittest discover step whose -s value a backslash splits",
        "script a unittest discover step does not run when a backslash joins #x to -s",
        "script run by a unittest discover step in a folded run: > block on two lines",
        "script a unittest discover step does not run when a |1 block keeps a space in -s",
        "script run by a unittest discover step whose plain run: scalar spans two lines",
        "script run by a unittest discover step under run: whose plain scalar spans two lines",
        "script a unittest discover step whose arguments an empty line sets apart does not run",
        "script run by a flow-mapping unittest discover step whose plain run: scalar spans two lines",
        "script a unittest discover step does not run when its plain run: scalar ends a line in a backslash",
        "script run by a unittest discover step whose run: scalar is double-quoted",
        "script run by a unittest discover step whose run: scalar is single-quoted",
        "script run by a unittest discover step whose double-quoted run: scalar spans two lines",
        "script run by a flow-mapping unittest discover step whose double-quoted run: scalar spans two lines",
        "script run by a unittest discover step whose double-quoted run: scalar a backslash continues",
        "script run by a unittest discover step whose double-quoted run: scalar holds a \\t escape",
        "script run by a unittest discover step whose double-quoted run: scalar a comment follows",
        "script a unittest discover step does not run when an empty line splits its double-quoted run: scalar",
        "script a unittest discover step does not run when its double-quoted run: scalar holds an undefined escape",
        "script run by a unittest discover step whose double-quoted run: scalar ends a line in an escaped space",
        "script run by a unittest discover step under run: whose double-quoted scalar ends a line in an escaped space",
        "script run by a unittest discover step whose double-quoted run: scalar ends a line in an escaped tab",
    )
    if not CI_GATE_GLOB.search(readme):
        why = ("no `scripts/*.py  CI gates` layout line found in README.md or its "
               "pages: the label is not covered by this self-test")
        return [(False, label, why) for label in labels]
    baseline = set(ci_gate_label_failures(readme, workflow, scripts))

    def new(text, flow, files):
        return [f for f in ci_gate_label_failures(text, flow, files) if f not in baseline]

    cases = []
    want = f"does not run scripts/{INVENTED_SCRIPT}"
    got = new(readme, workflow, {**scripts, INVENTED_SCRIPT: ""})
    cases.append((any(want in f for f in got), labels[0],
                  f"expected a failure containing {want!r}, got {got}"))

    this = pathlib.Path(__file__).name
    if f"scripts/{this}" not in (workflow or ""):
        why = f"{WORKFLOW_NAME} does not name scripts/{this}"
        cases.extend((False, label, why) for label in labels[1:5] + labels[8:])
    else:
        want = f"does not run scripts/{this}"
        renamed = workflow.replace(f"scripts/{this}", "scripts/renamed.py")
        # Each text is appended after the workflow's last step.
        named_not_run = (
            (labels[1], ""),
            (labels[2], f"\n# scripts/{this} is not run here\n"),
            (labels[3], f"\n      - run: |\n          # python3 scripts/{this}\n"
                        f"          echo done # scripts/{this}\n"),
            (labels[4], f"\n      - name: python3 scripts/{this}\n"
                        f"        uses: actions/checkout@v4\n"
                        f"        with:\n          run: python3 scripts/{this}\n"),
            (labels[8], f"\n      - {{name: python3 scripts/{this}, "
                        f"uses: actions/checkout@v4}}\n"),
            (labels[9], f"\n      - run:\n          # python3 scripts/{this}\n"
                        f"          echo done\n"),
            (labels[17], f"\n      - 'ru''n': python3 scripts/{this}\n"),
            (labels[48], f"\n      - run: echo done;# python3 scripts/{this}\n"),
        )
        for label, text in named_not_run:
            got = new(readme, renamed + text, scripts)
            cases.append((any(want in f for f in got), label,
                          f"expected a failure containing {want!r}, got {got}"))
        run = (
            (labels[10], f"\n      - run:\n          python3 scripts/{this}\n"),
            (labels[11], f"\n      - {{name: a, run: python3 scripts/{this}}}\n"),
            (labels[12], f"\n      - {{name: a, run:\n          "
                         f"'python3 scripts/{this}'}}\n"),
            (labels[13], f"\n      - \"run\": python3 scripts/{this}\n"),
            (labels[14], f"\n      - 'run': python3 scripts/{this}\n"),
            (labels[15], f"\n      - \"r\\x75n\": python3 scripts/{this}\n"),
            (labels[16], f"\n      - {{\"name\": a, \"run\": \"python3 scripts/{this}\"}}\n"),
            (labels[18], f"\n      - run : python3 scripts/{this}\n"),
            (labels[19], f"\n      - \"run\" : python3 scripts/{this}\n"),
            (labels[47], f"\n      - run: |\n          python3 scripts/{this[:6]}\\\n"
                         f"          {this[6:]}\n"),
        )
        for label, text in run:
            got = new(readme, renamed + text, scripts)
            cases.append((not any(want in f for f in got), label,
                          f"the step is not read as running it: {got}"))

    flow = (workflow or "") + "\n        run: python3 scripts/invented_runner.py\n"
    files = {**scripts, "invented_runner.py": "import invented_helper  # noqa\n",
             "invented_helper.py": ""}
    want = "does not run scripts/invented_helper.py"
    reached = not any(want in f for f in new(readme, flow, files))
    cut = new(readme, flow, {**files, "invented_runner.py": ""})
    cases.append((reached and any(want in f for f in cut), labels[5],
                  f"with the import: {'not ' if reached else ''}reported; "
                  f"with it cut: {cut}"))

    line = f"\nscripts/{INVENTED_SCRIPT}            CI gate: an invented check\n"
    want = f"calls scripts/{INVENTED_SCRIPT} a CI gate"
    got = new(readme + line, workflow, {**scripts, INVENTED_SCRIPT: ""})
    cases.append((any(want in f for f in got), labels[6],
                  f"expected a failure containing {want!r}, got {got}"))
    line = f"\nscripts/{INVENTED_SCRIPT}\n                       an invented check (run by hand)\n"
    got = new(readme + line, workflow, {**scripts, INVENTED_SCRIPT: ""})
    cases.append((not got, labels[7], f"the line still fails: {got}"))

    # A script the workflow runs only through a unittest discovery run, named
    # so that no pattern the workflow already discovers matches it.
    name = "invented_discovered_case.py"
    line = f"\nscripts/{name}       CI gate: an invented discovered test\n"
    files = {**scripts, name: ""}
    want = f"calls scripts/{name} a CI gate"

    def discover_case(label, command, reported):
        flow = (workflow or "") + f"\n      - run: {command}\n"
        got = new(readme + line, flow, files)
        cases.append((any(want in f for f in got) == reported, label,
                      f"expected {'a' if reported else 'no'} failure containing "
                      f"{want!r}, got {got}"))

    for label, step, reported in (
            (labels[20], "-v -s scripts -t scripts -p 'invented_*.py' 2>&1 | tee x.log",
             False),
            (labels[21], "scripts invented_*.py", False),
            (labels[22], "-s verifiers/python -p 'invented_*.py'", True),
            (labels[23], "-s scripts -p 'test_*.py'", True),
            (labels[24], "-k invented -s scripts -p 'invented_*.py'", False),
            (labels[25], "-v --durations 5 -s scripts -p 'invented_*.py'", False),
            (labels[26], "-sscripts '-pinvented_*.py'", False),
            (labels[27], "verifiers/python -s scripts -p 'invented_*.py'", False),
            (labels[28], "scripts 'invented_*.py' -s verifiers/python", True),
            (labels[29], "scripts 'invented_*.py' -p 'test_*.py'", True),
            (labels[30], "--start=scripts --pat 'invented_*.py'", False),
            (labels[31], "-s scripts -p 'invented_*.py' --bogus", True),
            (labels[32], "-h -s scripts -p 'invented_*.py'", True),
            (labels[38], "\"\" -s scripts -p 'invented_*.py'", False),
            (labels[39], "-s scripts -p ''", True),
            (labels[40], "-s scripts -p 'invented_*.py' ''", True)):
        discover_case(label, f"python3 -m unittest discover {step}", reported)
    for label, words, reported in (
            (labels[41], "unittest DISCOVER", False),
            (labels[42], "unittest Discover", False),
            (labels[43], f"unittest D{chr(0x130)}SCOVER", True),
            (labels[44], f"unittest d{chr(0x131)}scover", True),
            (labels[45], f"unittest di{chr(0x17f)}cover", True),
            (labels[46], "UNITTEST DISCOVER", True)):
        discover_case(label, f"python3 -m {words} -s scripts -p 'invented_*.py'",
                      reported)

    # The same script, run from a block scalar step (`run: |` unless the
    # header says otherwise) whose command goes on past the end of a line or
    # holds a second discovery run on a line. YAML removes the block's
    # indentation before bash joins a line that ends in a backslash.
    discover = "python3 -m unittest discover"
    rest = "-t scripts -p 'invented_*.py' 2>&1 | tee x.log"
    over_scripts = f"-s scripts {rest}"
    for label, header, command, reported in (
            (labels[33], "|", (f"{discover} -v \\", f"  {over_scripts}"), False),
            (labels[34], "|", ("python3 -m unittest \\", f"  discover -v {over_scripts}"),
             False),
            (labels[35], "|",
             (f"{discover} -s verifiers/python && {discover} -v {over_scripts}",), False),
            (labels[36], "|",
             (f"{discover} -s verifiers/python; {discover} scripts invented_*.py",), False),
            (labels[37], "|", (f"{discover} -v", f"  {over_scripts}"), True),
            (labels[49], "|", (f'{discover} -v -s "scr\\', f'ipts" {rest}'), False),
            (labels[50], "|", (f"{discover} -v -s scr\\", f"ipts {rest}"), False),
            (labels[51], "|", (f"{discover} -v -p 'invented_*.py' -s scripts\\", "#x"),
             True),
            (labels[52], ">", (f"{discover} -v", over_scripts), False),
            (labels[53], "|1", (f"{discover} -v -s scr\\", f"ipts {rest}"), True)):
        flow = (workflow or "") + f"\n      - run: {header}\n" + "".join(
            f"          {part}\n" for part in command)
        got = new(readme + line, flow, files)
        cases.append((any(want in f for f in got) == reported, label,
                      f"expected {'a' if reported else 'no'} failure containing "
                      f"{want!r}, got {got}"))

    # The same script, run from a step whose plain `run:` scalar goes on to
    # a second line, indented past the key. YAML folds the line break into
    # a space, and an empty line between the two into a line break, before
    # bash reads the command (plain_scalar()), so a backslash that ends the
    # first line stays a backslash before a space and joins no line.
    # A quoted `run:` scalar is read as YAML reads it (quoted_scalar()): its
    # quotes removed, `''` read as `'`, its escapes undone and its line breaks
    # folded, before bash reads the command. Its arguments end the scalar, so
    # a closing quote read as part of the command would follow them.
    quoted = "-s scripts -t scripts -p 'invented_*.py'"
    # Inside a single-quoted YAML scalar each `'` is written `''`.
    single_quoted = quoted.replace("'", "''")
    for label, step, reported in (
            (labels[54], f"- run: {discover}\n          {over_scripts}", False),
            (labels[55], f"- run:\n          {discover}\n          {over_scripts}", False),
            (labels[56], f"- run: {discover} -v\n\n          {over_scripts}", True),
            (labels[57], f"- {{name: a, run: {discover}\n          {over_scripts}}}", False),
            (labels[58], f"- run: {discover} \\\n          {over_scripts}", True),
            (labels[59], f'- run: "{discover} {quoted}"', False),
            (labels[60], f"- run: '{discover} {single_quoted}'", False),
            (labels[61], f'- run: "{discover}\n          {quoted}"', False),
            (labels[62], f'- {{name: a, run: "{discover}\n          {quoted}"}}', False),
            (labels[63], f'- run: "{discover} -v \\\n          {quoted}"', False),
            (labels[64], f'- run: "{discover}\\t{quoted}"', False),
            (labels[65], f'- run: "{discover} {quoted}" # a comment', False),
            (labels[66], f'- run: "{discover} -v\n\n          {quoted}"', True),
            # YAML defines no `\q`, so the scalar is kept with its quotes and
            # the closing one stands unbalanced after the run's arguments; read
            # as `q`, it would be a start directory -s replaces.
            (labels[67], f'- run: "{discover} \\q {quoted}"', True),
            # A backslash before the white space that ends a line escapes a
            # space or tab; the line break after it is still folded into a
            # space, so `-v` stands apart from the pattern.
            (labels[68], f'- run: "{discover} {quoted}\\ \n          -v"', False),
            (labels[69], f'- run:\n          "{discover} {quoted}\\ \n          -v"', False),
            (labels[70], f'- run: "{discover} {quoted}\\\t\n          -v"', False)):
        flow = (workflow or "") + f"\n      {step}\n"
        got = new(readme + line, flow, files)
        cases.append((any(want in f for f in got) == reported, label,
                      f"expected {'a' if reported else 'no'} failure containing "
                      f"{want!r}, got {got}"))
    return cases


def _test_import_cases(readme, workflow, scripts):
    """Add a step running `python3 -m unittest discover` over scripts/ with a
    pattern that matches one invented test module, the module importing an
    invented helper no step names: the helper must be reported as not run.
    Then add a step naming an invented runner that imports the same helper:
    that must add no failure naming the helper."""
    labels = ("script only a test module imports",
              "script a test module and a script a step names both import")
    if not CI_GATE_GLOB.search(readme):
        why = ("no `scripts/*.py  CI gates` layout line found in README.md or its "
               "pages: the label is not covered by this self-test")
        return [(False, label, why) for label in labels]
    baseline = set(ci_gate_label_failures(readme, workflow, scripts))

    def new(flow, files):
        return [f for f in ci_gate_label_failures(readme, flow, files) if f not in baseline]

    flow = ((workflow or "")
            + "\n      - run: python3 -m unittest discover -s scripts -p 'invented_case.py'\n")
    files = {**scripts, "invented_case.py": "import helper_invented  # noqa\n",
             "helper_invented.py": ""}
    want = "does not run scripts/helper_invented.py"
    got = new(flow, files)
    cases = [(any(want in f for f in got), labels[0],
              f"expected a failure containing {want!r}, got {got}")]
    flow += "\n      - run: python3 scripts/runner_invented.py\n"
    got = new(flow, {**files, "runner_invented.py": "import helper_invented  # noqa\n"})
    cases.append((not any(want in f for f in got), labels[1],
                  f"the helper is not read as run: {got}"))
    return cases


def _layout_cases(readme, directories, formats, test_modules):
    """Give the tree a top-level directory the layout has no line for, a
    format schema its schemas/*.schema.json line does not name, and a test
    module with no line of its own: each must add a failure naming it. Then
    give the directory a line opening with a path under it, name the format
    on that line and give the test module a line of its own: none may add a
    failure. A line for the directory in a fenced block of a section after
    the layout's, the format written only as the start of a longer name, and
    the test module named only in another line's text must each add the
    failure still. Last, rename the layout's section heading: that must add
    a failure saying the layout was not found."""
    labels = (
        "top-level directory the layout has no line for",
        "top-level directory a layout line opens with a path under it",
        "top-level directory with a line only in a later section's block",
        "format the schemas/*.schema.json line does not name",
        "format the schemas/*.schema.json line names",
        "format written on that line only as the start of a longer name",
        "test module with no layout line of its own",
        "test module with a layout line of its own",
        "test module named only in another layout line's text",
        "layout section heading renamed",
    )
    heading = LAYOUT_HEADING.search(readme)
    block = FENCED.search(readme, heading.end()) if heading else None
    entry = (re.compile(rf"^{re.escape(FORMAT_ENTRY)}[^\n]*", re.M)
             .search(readme, block.start(1), block.end(1)) if block else None)
    if layout_entries(readme) is None or entry is None:
        why = (f"no `## Repository layout` block with a `{FORMAT_ENTRY}` line found "
               f"in README.md or its pages")
        return [(False, label, why) for label in labels]
    directories = list(directories or ())
    test_modules = set(test_modules)
    baseline = set(layout_failures(readme, directories, formats, test_modules))

    def new(text=readme, dirs=directories, names=formats, tests=test_modules):
        return [f for f in layout_failures(text, dirs, names, tests) if f not in baseline]

    def in_block(line):
        return readme[:block.start(1)] + line + "\n" + readme[block.start(1):]

    def on_format_line(text):
        return readme[:entry.end()] + text + readme[entry.end():]

    cases = []
    dirs = directories + [INVENTED_DIRECTORY]
    want = f"has no line for {INVENTED_DIRECTORY}/"
    for label, text, reported in (
            (labels[0], readme, True),
            (labels[1], in_block(f"{INVENTED_DIRECTORY}/sub/     an invented path"), False),
            (labels[2], readme + (f"\n\n## Another section\n\n```\n{INVENTED_DIRECTORY}/"
                                  f"     an invented directory\n```\n"), True)):
        got = new(text, dirs=dirs)
        cases.append((any(want in f for f in got) == reported, label,
                      f"expected {'a' if reported else 'no'} failure containing "
                      f"{want!r}, got {got}"))
    names = [*formats, INVENTED_FORMAT]
    want = f"does not name {INVENTED_FORMAT},"
    for label, text, reported in (
            (labels[3], readme, True),
            (labels[4], on_format_line(f" and {INVENTED_FORMAT}"), False),
            (labels[5], on_format_line(f" and {INVENTED_FORMAT}0"), True)):
        got = new(text, names=names)
        cases.append((any(want in f for f in got) == reported, label,
                      f"expected {'a' if reported else 'no'} failure containing "
                      f"{want!r}, got {got}"))
    tests = test_modules | {INVENTED_TEST_MODULE}
    want = f"has no line of its own for scripts/{INVENTED_TEST_MODULE}"
    for label, text, reported in (
            (labels[6], readme, True),
            (labels[7], in_block(f"scripts/{INVENTED_TEST_MODULE}   CI gate: an invented "
                                 f"test"), False),
            (labels[8], on_format_line(f" (see scripts/{INVENTED_TEST_MODULE})"), True)):
        got = new(text, tests=tests)
        cases.append((any(want in f for f in got) == reported, label,
                      f"expected {'a' if reported else 'no'} failure containing "
                      f"{want!r}, got {got}"))
    renamed = readme[:heading.start()] + "## Layout" + readme[heading.end():]
    want = "no `## Repository layout` section"
    got = new(renamed)
    cases.append((any(want in f for f in got), labels[9],
                  f"expected a failure containing {want!r}, got {got}"))
    return cases


def _front_page_cases(front_page):
    """Append one line to README.md alone: the line the version-or-date gate
    was written for, a version and a date must each fail it on that line
    number, and the two-part ATX labels the intro names must not."""
    baseline = set(front_page_failures(front_page))
    cases = []
    for label, line, value in (
            ("README.md restoring the date A2A#1876 closed", RETRACTED_DATE_LINE,
             "2026-06-15"),
            ("README.md stating a toolchain minimum", "Requires Go 1.22.0 or later.",
             "1.22.0"),
            ("README.md stating a pinned release", "Pin the suite at v0.4.1.",
             "v0.4.1"),
            ("README.md stating a date", "Last checked 2026-10-01.", "2026-10-01"),
            ("README.md naming ATX v1.0 and v1.1", "Fixtures for ATX v1.0 and v1.1.",
             None)):
        altered = front_page + "\n" + line + "\n"
        new = [f for f in front_page_failures(altered) if f not in baseline]
        if value is None:
            cases.append((not new, label, f"the gate fired on it: {new}"))
            continue
        want = f"README.md:{len(altered.splitlines())} states {value!r}"
        cases.append((any(f.startswith(want) for f in new), label,
                       f"expected a failure starting {want!r}, got {new}"))
    return cases


def _paragraph_cases(front_page):
    """Append text to README.md alone, after a blank line. The paragraph the
    gate was written for, one of PARAGRAPH_MAX_WORDS + 1 words, and as many
    words on two lines with no blank line between them must each fail it on
    their first line; one of PARAGRAPH_MAX_WORDS words must not.
    PARAGRAPHS_OVER + 1 paragraphs of PARAGRAPH_WORDS + 1 words must fail it
    naming each. A paragraph of PARAGRAPH_WORDS words, and words a fenced
    block or a table row holds, or that list items or a heading separate,
    must not fail it."""
    baseline = set(paragraph_failures(front_page))
    page = front_page.rstrip("\n") + "\n\n"
    first = len(page.splitlines()) + 1

    def words(count):
        return " ".join(["word"] * count)

    longest = PARAGRAPH_MAX_WORDS + 1
    half = longest // 2
    opens = f"README.md:{first} opens a paragraph of"
    over = [words(PARAGRAPH_WORDS + 1)] * (PARAGRAPHS_OVER + 1)
    cases = []
    for label, added, want, reported in (
            ("README.md restoring the virtual-environment paragraph the gate was "
             "written for", RETRACTED_PARAGRAPH,
             f"{opens} {RETRACTED_PARAGRAPH_WORDS} words", True),
            (f"README.md with a paragraph of {longest} words", words(longest),
             f"{opens} {longest} words", True),
            (f"README.md with {longest} words on two lines and no blank line "
             f"between them", words(half) + "\n" + words(longest - half),
             f"{opens} {longest} words", True),
            (f"README.md with {len(over)} more paragraphs of {PARAGRAPH_WORDS + 1} "
             f"words", "\n\n".join(over),
             ", ".join(f"README.md:{first + 2 * i} ({PARAGRAPH_WORDS + 1} words)"
                       for i in range(len(over))), True),
            (f"README.md with a paragraph of {PARAGRAPH_MAX_WORDS} words",
             words(PARAGRAPH_MAX_WORDS), opens, False),
            (f"README.md with a paragraph of {PARAGRAPH_WORDS} words",
             words(PARAGRAPH_WORDS), "", False),
            (f"README.md with {longest} words in a fenced block",
             f"```text\n{words(longest)}\n```", "", False),
            (f"README.md with {longest} words in a table row",
             f"| {words(longest)} |", "", False),
            (f"README.md with two list items of {PARAGRAPH_WORDS} words and no "
             f"blank line between them",
             f"- {words(PARAGRAPH_WORDS - 1)}\n- {words(PARAGRAPH_WORDS - 1)}", "",
             False),
            (f"README.md with a heading between two lines of {half} words",
             f"{words(half)}\n## Heading\n{words(half)}", "", False)):
        new = [f for f in paragraph_failures(page + added + "\n") if f not in baseline]
        cases.append((any(want in f for f in new) == reported, label,
                      f"expected {'a' if reported else 'no'} failure containing "
                      f"{want!r}, got {new}"))
    return cases


def _bounty_cases(front_page):
    """Put text under README.md's `## Bounty` heading, above its paragraph: a
    line offering a donation, one stating the amount, a second paragraph, a
    list item and a heading below it must each fail the gate, and so must
    README.md without the heading. A line more of the paragraph must not."""
    baseline = set(bounty_failures(front_page))
    heading = BOUNTY_SECTION + "\n\n"
    shape = f"`{BOUNTY_SECTION}` is not one paragraph"
    cases = []
    for label, text, want in (
            ("README.md offering a donation", heading + "A donation is offered.\n",
             "holds 'donat'"),
            ("README.md stating the bounty's cap", heading + "Up to $1,500.\n",
             "holds '$1,500'"),
            ("README.md with a second bounty paragraph", heading + "It ran.\n\n", shape),
            ("README.md with a bounty list item", heading + "- It ran.\n", shape),
            ("README.md with bounty rules", heading + "### Rules\n", shape),
            ("README.md with no bounty section", "", f"has no `{BOUNTY_SECTION}` section"),
            ("README.md with one more line of the bounty paragraph",
             heading + "It ran.\n", None)):
        if heading not in front_page:
            cases.append((False, label, f"README.md holds no {heading!r} to alter"))
            continue
        new = [f for f in bounty_failures(front_page.replace(heading, text, 1))
               if f not in baseline]
        wanted = "no failure" if want is None else f"a failure containing {want!r}"
        cases.append((any(want in f for f in new) if want else not new, label,
                      f"expected {wanted}, got {new}"))
    return cases


def _prerequisite_cases(tree):
    """README.md with each paragraph above its first command that states a
    toolchain minimum removed, the opening it published, adds a failure
    naming each minimum; so does each minimum stated there with the next
    minor version, or stated below the first command alone. A minimum a list
    item of the pages adds is held too, list items that state no minimum add
    the failure saying so, and so does a README.md with no fenced block."""
    readme, front_page = tree.readme, tree.front_page or ""
    baseline = set(prerequisite_failures(readme, front_page))
    cases = [(not baseline, f"{PREREQUISITE_SITE} stating each toolchain minimum",
              f"the published text fails: {sorted(baseline)}")]

    def case(label, needle, text=readme, page=front_page):
        new = [f for f in prerequisite_failures(text, page) if f not in baseline]
        cases.append((any(needle in f for f in new), label,
                      f"expected a failure naming {needle!r}, got {new}"))

    minimums = toolchain_minimums(readme)
    block = FENCED.search(front_page)
    if not minimums or block is None:
        cases.append((False, f"{PREREQUISITE_SITE} held to the toolchain minimums",
                      "no toolchain minimum in a list item of the README text, or "
                      "no fenced block in README.md"))
        return cases
    above, rest = front_page[:block.start()], front_page[block.start():]
    published = "".join(part for part in re.split(r"(?<=\n\n)", above)
                        if not any(_phrase_at(m, part) for m in minimums))
    for minimum in minimums:
        case(f"{PREREQUISITE_SITE} with no paragraph stating a toolchain minimum, "
             f"as published: `{minimum}`", f"does not state `{minimum}`",
             page=published + rest)
        site = _phrase_at(minimum, above)
        if site is None:
            continue
        major, minor = re.search(r"(\d+)\.(\d+)", minimum).groups()
        other = minimum.replace(f"{major}.{minor}", f"{major}.{int(minor) + 1}", 1)
        case(f"{PREREQUISITE_SITE} stating `{other}` where a list item states "
             f"`{minimum}`", f"does not state `{minimum}`",
             page=above[:site.start()] + other + above[site.end():] + rest)
        case(f"{PREREQUISITE_SITE} with `{minimum}` stated below the first "
             f"command alone", f"does not state `{minimum}`",
             page=(above[:site.start()] + "a toolchain" + above[site.end():] + rest
                   + f"\nThe command needs {minimum}.\n"))
    case("a list item of the README text adding a toolchain minimum",
         "does not state `Python 9.9 or later`",
         text=readme + "\n- Python 9.9 or later\n")
    case("list items of the README text stating no toolchain minimum",
         "no toolchain minimum",
         text=TOOLCHAIN_MINIMUM.sub(
             lambda m: m.group(0).replace(" or later", " or newer"), readme))
    case("README.md with no fenced block", "README.md has no fenced block",
         page=above)
    return cases


def _pip_notice_cases(tree):
    """README.md's install line as it published it, with no
    --disable-pip-version-check, adds a failure naming it, as does
    COSIGNERS.md's install line with the flag removed and an install line
    continued with a backslash onto a line that does not pass it. The flag
    on the line an install line continues onto adds none, nor does a `pip
    install` named in prose outside a fenced block; a README text with no
    fenced `pip install` adds the failure saying so."""
    readme, cosigners = tree.readme, tree.cosigners
    baseline = set(pip_notice_failures(readme, cosigners))
    cases = [(not baseline, f"each {PIP_SITE} passing {PIP_VERSION_CHECK}",
              f"the published text fails: {sorted(baseline)}")]

    def case(label, needle, text=readme, cos=cosigners):
        new = [f for f in pip_notice_failures(text, cos) if f not in baseline]
        if needle is None:
            cases.append((not new, label, f"expected no new failure, got {new}"))
        else:
            cases.append((any(needle in f for f in new), label,
                          f"expected a failure naming {needle!r}, got {new}"))

    flagged = f"pip install {PIP_VERSION_CHECK} "
    for name, text in (("README", readme), ("COSIGNERS.md", cosigners or "")):
        label = f"{name} install line with {PIP_VERSION_CHECK} removed"
        if flagged not in text:
            cases.append((False, label, f"no `{flagged.strip()}` found in {name}"))
        elif name == "README":
            case(f"{label}, as README.md published it",
                 f"`{RETRACTED_PIP_INSTALL}` does not pass",
                 text=text.replace(flagged, "pip install ", 1))
        else:
            case(label, f"COSIGNERS.md {PIP_SITE}",
                 cos=text.replace(flagged, "pip install ", 1))
    case(f"an install line continued onto a line passing {PIP_VERSION_CHECK}", None,
         text=(readme + "\n```bash\npython3 -m pip install \\\n    "
               + PIP_VERSION_CHECK + " -r requirements.txt\n```\n"))
    case(f"an install line continued onto a line that does not pass "
         f"{PIP_VERSION_CHECK}", f"does not pass {PIP_VERSION_CHECK}",
         text=readme + "\n```bash\npython3 -m pip install \\\n    -r requirements.txt\n```\n")
    case("a `pip install` named in prose outside a fenced block", None,
         text=readme + f"\nRun `{RETRACTED_PIP_INSTALL}` first.\n")
    case(f"a README text with no {PIP_SITE}", f"no {PIP_SITE} found",
         text=FENCED.sub(lambda m: PIP_INSTALL.sub("pip download", m.group(0)), readme))
    return cases


def _spec_name_cases(tree):
    """The README text with the credential name README.md published added,
    on one line and wrapped across two, adds a failure naming it; the header
    name Agent-Trust-Credential and a name the specification text uses add
    none. A missing specification text, or one using no `Agent Trust <word>`
    name, adds the failure saying so."""
    readme, spec_text = tree.readme, tree.spec_text
    baseline = set(spec_name_failures(readme, spec_text))
    cases = [(not baseline, f"the README text using only names {SPEC_TEXT_NAME} uses",
              f"the published text fails: {sorted(baseline)}")]

    def case(label, needle, text=readme, spec=spec_text):
        new = [f for f in spec_name_failures(text, spec) if f not in baseline]
        if needle is None:
            cases.append((not new, label, f"expected no new failure, got {new}"))
        else:
            cases.append((any(needle in f for f in new), label,
                          f"expected a failure naming {needle!r}, got {new}"))

    named = f"README names `{RETRACTED_CREDENTIAL_NAME}`"
    case(f"the README text calling the credential an {RETRACTED_CREDENTIAL_NAME}, "
         f"as README.md published it", named,
         text=readme + f"\nEach fixture bundles an {RETRACTED_CREDENTIAL_NAME}.\n")
    case(f"the README text with `{RETRACTED_CREDENTIAL_NAME}` wrapped across a "
         f"line break", named,
         text=readme + "\nEach fixture bundles an Agent Trust\nCredential.\n")
    case("the README text naming the Agent-Trust-Credential header", None,
         text=readme + "\nThe ATX travels in the Agent-Trust-Credential header.\n")
    used = sorted(agent_trust_names(spec_text))
    if not used:
        cases.append((False, f"a name {SPEC_TEXT_NAME} uses, added to the README text",
                      f"{SPEC_TEXT_NAME} is missing or uses no `Agent Trust <word>` name"))
    else:
        case(f"the README text naming the {used[0]}, a name {SPEC_TEXT_NAME} uses",
             None, text=readme + f"\nThe {used[0]} is named here.\n")
    case(f"a missing {SPEC_TEXT_NAME}", f"{SPEC_TEXT_NAME} not found", spec=None)
    case(f"a {SPEC_TEXT_NAME} using no `Agent Trust <word>` name",
         "refusing to pass", spec=AGENT_TRUST_NAME.sub("ATX", spec_text or ""))
    return cases


# Counts no fixture set here holds, and not ones the other cases write.
KIT_BAD_SENDS = "9301"
KIT_BAD_EXIT = "9302"
KIT_BAD_SPAN = "9303"
KIT_BAD_LINK = "9304"
KIT_BAD_OTHER = "9305"
# The kit section's two sentences on the whole fixture set as README.md
# published them, as they were wrapped, and the opening words a reader finds
# each by.
RETRACTED_KIT_SENDS = (
    "The kit sends each of the 41 fixtures to your verifier and compares its\n"
    "verdicts with the answer key in [`conformance.json`](conformance.json).")
RETRACTED_KIT_EXIT = "It exits 0 only when all 41 agree."
KIT_OPENINGS = ("The kit sends", "It exits 0 only when")
# Each of the two sentences with its count after an abbreviation whose `.`
# statements() read as a sentence end (#352, #354), in the order of
# KIT_OPENINGS, and the abbreviations each is restated with.
KIT_ABBREVIATED = (
    "The kit sends each fixture built into it ({abbreviation} all {count}) to "
    "your verifier and compares its\nverdicts with the answer key in "
    "[`conformance.json`](conformance.json).",
    "It exits 0 only when every fixture agrees ({abbreviation} all {count}).")
KIT_ABBREVIATIONS = ("e.g.", "i.e.", "E.g.", "I.e.",
                     "incl.", "approx.", "ca.", "cf.", "viz.",
                     "Incl.", "Approx.", "Ca.", "Cf.", "Viz.")
# Endings of the sentence on when the kit exits 0 whose `.` still ends it: a
# word ending in the letters of an abbreviation, and a dotted name whose last
# part is one.
KIT_NOT_ABBREVIATED = ("its replica.", "example.ca.")


def _kit_sentence(readme, opening):
    """(start, end) of the sentence `opening` starts in the README kit
    section, up to the first `.`, `!` or `?` that ends a sentence, as
    statements() reads one, or None."""
    heading = re.search(rf"^{re.escape(KIT_SECTION)}$", readme, re.M)
    if heading is None:
        return None
    end = readme.find("\n## ", heading.end())
    end = len(readme) if end < 0 else end
    at = readme.find(opening, heading.end(), end)
    if at < 0:
        return None
    stop = re.compile(rf"[.!?]{NOT_AN_ABBREVIATION}(?=\s|$)").search(readme, at, end)
    return at, (stop.end() if stop else end)


def _kit_count_cases(tree):
    """Each of the README kit section's sentences on what the kit sends and
    on when it exits 0, put back as README.md published it, stating 41, adds
    a failure naming 41; so does that sentence stating a count no fixture set
    holds, inline, on the line after its opening words and after each of
    KIT_ABBREVIATIONS, while stating the number of fixtures/*.json adds none.
    A count is read with the opening words wrapped across a line break, in a
    code span and on the line after `e.g.`; the exit status alone, a number
    in a link target, a count in another sentence of the section, after
    `e.g.` or not, and a count in the sentence after the one on when the kit
    exits 0, with that one ending in each of KIT_NOT_ABBREVIATED, add none.
    Either sentence removed, or the section heading renamed, adds the
    failure saying so."""
    readme, fixtures = tree.readme, tree.fixtures
    actual = str(len(fixtures))
    baseline = set(kit_count_failures(readme, fixtures))
    cases = [(not baseline, f"the README `{KIT_SECTION}` sentences on the fixture "
                            f"set stating no count but the fixture count",
              f"the published text fails: {sorted(baseline)}")]

    def case(label, needle, text):
        new = [f for f in kit_count_failures(text, fixtures) if f not in baseline]
        if needle is None:
            cases.append((not new, label, f"expected no new failure, got {new}"))
        else:
            cases.append((any(needle in f for f in new), label,
                          f"expected a failure naming {needle!r}, got {new}"))

    spans = {}
    for (site, _), opening, published, bad, abbreviated in zip(
            KIT_SENTENCES, KIT_OPENINGS,
            (RETRACTED_KIT_SENDS, RETRACTED_KIT_EXIT), (KIT_BAD_SENDS, KIT_BAD_EXIT),
            KIT_ABBREVIATED):
        span = spans[opening] = _kit_sentence(readme, opening)
        label = f"the kit section sentence on {site}"
        if span is None:
            cases.append((False, label,
                          f"no sentence opening `{opening}` found in the README "
                          f"`{KIT_SECTION}` section: a count stated there is not "
                          f"covered by this self-test"))
            continue

        def put(sentence, span=span):
            return readme[:span[0]] + sentence + readme[span[1]:]

        case(f"{label} as README.md published it, stating 41",
             None if actual == "41" else "sentence states 41,", put(published))
        case(f"{label} stating {bad}", f"sentence states {bad},",
             put(published.replace(" 41 ", f" {bad} ")))
        case(f"{label} stating {bad} on the line after its opening words",
             f"sentence states {bad},", put(published.replace(" 41 ", f"\n{bad} ")))
        for abbreviation in KIT_ABBREVIATIONS:
            case(f"{label} stating {bad} after `{abbreviation}`", f"sentence states {bad},",
                 put(abbreviated.format(abbreviation=abbreviation, count=bad)))
        case(f"{label} stating {actual}, the number of fixtures/*.json", None,
             put(published.replace(" 41 ", f" {actual} ")))
        case(f"{label} removed", f"no sentence on {site} found", put(""))

    sends, exits = (spans[opening] for opening in KIT_OPENINGS)
    if sends is not None:
        def put_sends(sentence):
            return readme[:sends[0]] + sentence + readme[sends[1]:]

        case("the kit section sentence on what the kit sends with its opening "
             "words wrapped across a line break", f"sentence states {KIT_BAD_SENDS},",
             put_sends(RETRACTED_KIT_SENDS.replace("The kit sends", "The kit\nsends")
                       .replace(" 41 ", f" {KIT_BAD_SENDS} ")))
        case("the kit section sentence on what the kit sends stating a count in a "
             "code span", f"sentence states {KIT_BAD_SPAN},",
             put_sends(RETRACTED_KIT_SENDS.replace(" 41 ", f" `{KIT_BAD_SPAN}` ")))
        case("the kit section sentence on what the kit sends stating a count on the "
             "line after `e.g.`", f"sentence states {KIT_BAD_SENDS},",
             put_sends(KIT_ABBREVIATED[0].format(abbreviation="e.g.", count=KIT_BAD_SENDS)
                       .replace("e.g. ", "e.g.\n")))
        case("the kit section sentence on what the kit sends with a number in a "
             "link target", None,
             put_sends("The kit sends each fixture built into it to your verifier and "
                       "compares its verdicts with the answer key in [`conformance.json`]"
                       f"(https://example.invalid/{KIT_BAD_LINK}/conformance.json)."))
    if exits is not None:
        def put_exits(sentence):
            return readme[:exits[0]] + sentence + readme[exits[1]:]

        case("the kit section sentence on when the kit exits 0 stating its exit "
             "status alone", None, put_exits("It exits 0 only when every fixture agrees."))
        case("a count in another sentence of the kit section, as `9 agree` is", None,
             readme[:exits[1]] + f" Of the fixtures, {KIT_BAD_OTHER} must fail."
             + readme[exits[1]:])
        case("a count after `e.g.` in another sentence of the kit section", None,
             readme[:exits[1]] + f" Of the fixtures, e.g. {KIT_BAD_OTHER} must fail."
             + readme[exits[1]:])
        for ending in KIT_NOT_ABBREVIATED:
            case(f"a count in the sentence after the kit section sentence on when the "
                 f"kit exits 0, that sentence ending in `{ending}`", None,
                 readme[:exits[0]] + f"It exits 0 only when every fixture agrees with "
                 f"{ending} Of the fixtures, {KIT_BAD_OTHER} must fail."
                 + readme[exits[1]:])
    case(f"the README with its `{KIT_SECTION}` heading renamed",
         f"no `{KIT_SECTION}` section found",
         re.sub(rf"^{re.escape(KIT_SECTION)}$", "## Try a verifier", readme, flags=re.M))
    return cases


# Counts no fixture set or commit here holds, and not ones the other cases write.
PINNED_BAD_MAIN = "9306"
PINNED_BAD_COMMIT = "9307"
PINNED_BAD_RELEASE = "9308"
# A commit id no install line here names.
PINNED_OTHER_COMMIT = "1" * 40
# The sentence under the kit section's install line as README.md published it
# (#374), as it was wrapped, with its three counts as fields; the counts it
# published; and the opening words a reader finds it by.
PINNED_SENTENCE = ("This commit carries {pinned} of the {main} fixtures on main; the "
                   "Hackathon kit release\ncarries {release}.")
PUBLISHED_PINNED = PINNED_SENTENCE.format(pinned=41, main=52, release=47)
PINNED_OPENING = "This commit carries"


def _install_pin(readme):
    """(start, end) of what the first `go install ` line of the README kit
    section names after its `@`, up to the end of that line, or None."""
    heading = re.search(rf"^{re.escape(KIT_SECTION)}$", readme, re.M)
    if heading is None:
        return None
    end = readme.find("\n## ", heading.end())
    end = len(readme) if end < 0 else end
    at = readme.find("go install ", heading.end(), end)
    if at < 0:
        return None
    eol = readme.find("\n", at, end)
    eol = end if eol < 0 else eol
    pin = readme.find("@", at, eol)
    return None if pin < 0 else (pin + 1, eol)


def _pinned_count_cases(tree):
    """The README kit section's sentence under its install line, put back as
    README.md published it, adds no failure while fixtures/ holds 52 and the
    tree of the commit the install line pins is read as holding 41. Stating
    for main a count no fixture set holds, inline, on the line after `of
    the`, wrapped before `fixtures on main`, in a code span or in another
    sentence of the section, adds a failure naming it; stating the number of
    fixtures/*.json adds none. Stating for the commit a count no tree holds,
    inline, on the line after its opening words or in a code span, adds a
    failure naming it, and adds none while the commit cannot be read; the
    install line naming another commit, read as holding 40, adds a failure
    naming that commit. The kit release's count stated as another adds none.
    The install line pinning no commit, the sentence moved above it, the
    sentence removed, its count for main removed and the section heading
    renamed each add the failure saying so."""
    readme, fixtures = tree.readme, tree.fixtures
    actual = str(len(fixtures))
    baseline = set(pinned_count_failures(readme, fixtures, tree.pinned_fixtures))
    cases = [(not baseline, f"the README `{KIT_SECTION}` counts under its install line, "
                            f"as this checkout reads them",
              f"the published text fails: {sorted(baseline)}")]
    cases.extend(_pinned_fixture_counts_cases())
    label = "the kit section sentence on what the pinned commit carries"
    span, pin = _kit_sentence(readme, PINNED_OPENING), _install_pin(readme)
    if span is None or pin is None or pin[1] > span[0]:
        missing = (f"no sentence opening `{PINNED_OPENING}`" if span is None
                   else "no `go install ` line naming an `@` version" if pin is None
                   else f"no `go install ` line above the sentence opening `{PINNED_OPENING}`")
        cases.append((False, label, f"{missing} found in the README `{KIT_SECTION}` "
                                    f"section: a count stated there is not covered by "
                                    f"this self-test"))
        return cases
    commit = readme[pin[0]:pin[1]]
    reading = {commit: 41}

    def case(label, needle, text, pinned=reading):
        base = set(pinned_count_failures(readme, fixtures, pinned))
        new = [f for f in pinned_count_failures(text, fixtures, pinned) if f not in base]
        if needle is None:
            cases.append((not new, label, f"expected no new failure, got {new}"))
        else:
            cases.append((any(needle in f for f in new), label,
                          f"expected a failure naming {needle!r}, got {new}"))

    def put(sentence):
        return readme[:span[0]] + sentence + readme[span[1]:]

    def pinned_to(text, version):
        # The install line stands above the sentence, so put() leaves its offsets.
        return text[:pin[0]] + version + text[pin[1]:]

    held = PINNED_SENTENCE.format(pinned=41, main=actual, release=47)
    bad_main = PINNED_SENTENCE.format(pinned=41, main=PINNED_BAD_MAIN, release=47)
    bad_commit = PINNED_SENTENCE.format(pinned=PINNED_BAD_COMMIT, main=actual, release=47)
    on_main = f"states {PINNED_BAD_MAIN} fixtures on main"
    on_commit = f"carries {PINNED_BAD_COMMIT} fixtures, but"
    no_commit = "above it in the section names a commit"
    case(f"{label} as README.md published it, stating 41 for {commit[:7]} and 52 for main",
         None if actual == "52" else "states 52 fixtures on main", put(PUBLISHED_PINNED))
    case(f"{label} stating {PINNED_BAD_MAIN} for main", on_main, put(bad_main))
    case(f"{label} stating {PINNED_BAD_MAIN} for main on the line after `of the`", on_main,
         put(bad_main.replace(f" {PINNED_BAD_MAIN} ", f"\n{PINNED_BAD_MAIN} ")))
    case(f"{label} stating {PINNED_BAD_MAIN} for main wrapped before `fixtures on main`",
         on_main,
         put(bad_main.replace(f"{PINNED_BAD_MAIN} fixtures", f"{PINNED_BAD_MAIN}\nfixtures")))
    case(f"{label} stating {PINNED_BAD_MAIN} for main in a code span", on_main,
         put(bad_main.replace(f" {PINNED_BAD_MAIN} ", f" `{PINNED_BAD_MAIN}` ")))
    case(f"another sentence of the kit section stating {PINNED_BAD_MAIN} fixtures on main",
         on_main, readme[:span[1]] + f" Main holds {PINNED_BAD_MAIN} fixtures on main."
         + readme[span[1]:])
    case(f"{label} stating {actual} for main, the number of fixtures/*.json", None, put(held))
    case(f"{label} stating {PINNED_BAD_COMMIT} for {commit[:7]}", on_commit, put(bad_commit))
    case(f"{label} stating {PINNED_BAD_COMMIT} for {commit[:7]} on the line after its "
         f"opening words", on_commit,
         put(bad_commit.replace(f"carries {PINNED_BAD_COMMIT} ",
                                f"carries\n{PINNED_BAD_COMMIT} ")))
    case(f"{label} stating {PINNED_BAD_COMMIT} for {commit[:7]} in a code span", on_commit,
         put(bad_commit.replace(f" {PINNED_BAD_COMMIT} ", f" `{PINNED_BAD_COMMIT}` ")))
    case(f"{label} stating {PINNED_BAD_COMMIT} for {commit[:7]}, a commit this checkout "
         f"cannot read", None, put(bad_commit), pinned={})
    case(f"{label}, with the install line above it naming {PINNED_OTHER_COMMIT[:7]}, read "
         f"as holding 40",
         f"says {PINNED_OTHER_COMMIT[:7]}, the commit the install line above it pins, "
         f"carries 41 fixtures, but that commit's tree holds 40",
         pinned_to(put(held), PINNED_OTHER_COMMIT), pinned={**reading, PINNED_OTHER_COMMIT: 40})
    case(f"{label} stating {PINNED_BAD_RELEASE} for the kit release, which names no tag",
         None, put(PINNED_SENTENCE.format(pinned=41, main=actual, release=PINNED_BAD_RELEASE)))
    case(f"{label}, with the install line above it pinning `@latest`", no_commit,
         pinned_to(put(held), "latest"))
    heading = re.search(rf"^{re.escape(KIT_SECTION)}$", readme, re.M)
    moved = put("")
    case(f"{label} moved above the install line", no_commit,
         moved[:heading.end()] + "\n\n" + held + moved[heading.end():])
    case(f"{label} removed", "no `This commit carries N` sentence found", put(""))
    case(f"{label} with its count for main removed", "no `N fixtures on main` count found",
         put("This commit carries 41 fixtures; the Hackathon kit release\ncarries 47."))
    case(f"the README with its `{KIT_SECTION}` heading renamed",
         f"no `{KIT_SECTION}` section found",
         re.sub(rf"^{re.escape(KIT_SECTION)}$", "## Try a verifier", readme, flags=re.M))
    return cases


def _pinned_fixture_counts_cases():
    """pinned_fixture_counts() over a repository whose first commit holds
    fixtures/a.json and fixtures/b.json beside fixtures/README.md,
    fixtures/sub/c.json and a directory fixtures/d.json, and whose second
    adds fixtures/f.json: 2 for the first, by its id and by its first 7
    characters, 3 for the second, and a commit the repository does not hold
    left out; a shallow clone of it holds the second alone, and a directory
    that is no repository holds none. A git command that fails is a red case."""
    label = "pinned_fixture_counts() over a temporary repository"
    env = {name: value for name, value in os.environ.items()
           if not name.startswith("GIT_")}
    config = ("-c", "user.name=self-test", "-c", "user.email=self-test@example.invalid",
              "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null")

    def git(cwd, *args):
        return subprocess.run(["git", *config, *args], cwd=cwd, env=env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(repo, files, message):
        for rel, text in files.items():
            (repo / rel).parent.mkdir(parents=True, exist_ok=True)
            (repo / rel).write_text(text, encoding="utf-8")
        git(repo, "add", "--", *files)
        git(repo, "commit", "-q", "-m", message)
        return git(repo, "rev-parse", "HEAD")

    with tempfile.TemporaryDirectory(prefix="readme-counts-pinned-") as tmp:
        repo = pathlib.Path(tmp) / "repo"
        repo.mkdir()
        try:
            git(repo, "-c", "init.defaultBranch=main", "init", "-q")
            first = commit(repo, {"fixtures/a.json": "{}\n", "fixtures/b.json": "{}\n",
                                  "fixtures/README.md": "x\n", "fixtures/sub/c.json": "{}\n",
                                  "fixtures/d.json/e.json": "{}\n"}, "two fixtures")
            second = commit(repo, {"fixtures/f.json": "{}\n"}, "a third fixture")
            shallow = pathlib.Path(tmp) / "shallow"
            git(tmp, "clone", "-q", "--depth", "1", repo.resolve().as_uri(), str(shallow))
            plain = pathlib.Path(tmp) / "plain"
            plain.mkdir()
        except (OSError, subprocess.CalledProcessError) as exc:
            detail = getattr(exc, "stderr", None) or exc
            return [(False, label, f"git failed building the repository: {detail}")]
        want = {first: 2, first[:7]: 2, second: 3}
        got = pinned_fixture_counts(repo, [first, first[:7], second, "0" * 40])
        shallow_got = pinned_fixture_counts(shallow, [first, second])
        plain_got = pinned_fixture_counts(plain, [first])
        return [
            (got == want, f"{label}: two commits, the first also by 7 characters, and "
                          f"one it does not hold",
             f"expected {want}, got {got}"),
            (shallow_got == {second: 3}, f"{label}: a shallow clone of it",
             f"expected {{{second!r}: 3}}, got {shallow_got}"),
            (plain_got == {}, f"{label}: a directory that is no repository",
             f"expected {{}}, got {plain_got}"),
        ]


def _wire_count(tree):
    row = FIXTURE_ROW.search(tree.readme)
    if row is None:
        return "no fixture-table row found in README.md"
    end = tree.readme.index("\n", row.start()) + 1
    return (f"has no row for fixtures/{row.group(1)}",
            {"readme": tree.readme[:row.start()] + tree.readme[end:]})


def _wire_threshold(tree):
    scope = re.search(r"^## Scope\n.*?^\|[-| ]+\|\n", tree.readme, re.M | re.S)
    if scope is None:
        return "no `## Scope` table found in README.md"
    claim = "Threshold 2-of-3 cosignature path"
    return (f"lists {claim!r} as covered",
            {"readme": (tree.readme[:scope.end()] + f"| {claim} | every fixture |\n"
                        + tree.readme[scope.end():]),
             "fixture_paths": [p for p in tree.fixture_paths
                               if not declares_threshold(p)]})


def _wire_signature_coverage(tree):
    scope = re.search(r"^## Scope\n.*?^\|[-| ]+\|\n", tree.readme, re.M | re.S)
    if scope is None:
        return "no `## Scope` table found in README.md"
    stated = f"{SIGNATURE_BAD_REACHED} of {SIGNATURE_BAD_TOTAL}"
    return (f"covered by {stated} fixtures",
            {"readme": (tree.readme[:scope.end()]
                        + f"| Ed25519 signature verification | {stated} |\n"
                        + tree.readme[scope.end():])})


def _wire_behavioral_profile(tree):
    return ("behavioralProfile is omitted",
            {"readme": tree.readme.replace(
                "- Behavioral profile validation.",
                "- Behavioral profile validation. It is omitted.", 1)})


def _wire_ci_trigger(tree):
    return f"{WORKFLOW_NAME} is missing", {"workflow": None}


def _wire_key_source(tree):
    return ("nobody.example#key-1, which no vectors/*.json provides",
            {"used_key_ids": tree.used_key_ids
             | {"did:opena2a:authority:nobody.example#key-1"}})


def _wire_version_label(tree):
    return f"{INTRO_SITE} omits v9.9", {"versions": set(tree.versions) | {"9.9"}}


def _wire_go_dependency(tree):
    if tree.go_mod is None:
        return f"{GO_MOD_NAME} is missing"
    return GO_INVENTED, {"go_mod": (tree.go_mod
                                    + f"\nrequire {GO_INVENTED} {GO_ALTERED_VERSION}\n")}


def _wire_module_start(tree):
    if not any(COMMIT_FORM in s for s in statements(tree.readme)):
        return f"no sentence offering {COMMIT_FORM} found in README.md or its pages"
    return f"is {INVENTED_START[:7]}", {"module_start": INVENTED_START}


def _wire_latest_run(tree):
    module = GO_MODULE.search(tree.go_mod or "")
    paths = [path for block in FENCED.findall(tree.readme)
             for path in LATEST_RUN.findall(block)
             if module is not None and path.startswith(module.group(1) + "/")]
    if not paths:
        return (f"no fenced `go run <module>/<dir>@latest` command found in "
                f"README.md or its pages")
    # A directory already listed adds no failure, so a command the check
    # already fails (verifiers/go@latest under verifiers/go) is held to a
    # directory above its package (verifiers) instead.
    nested = tree.nested_modules or []
    for path in paths:
        parts = path[len(module.group(1)) + 1:].split("/")
        for directory in ("/".join(parts[:i]) for i in range(len(parts), 0, -1)):
            if directory and directory not in nested:
                return (f"names a package under {directory},",
                        {"nested_modules": [*nested, directory]})
    return (f"each directory holding the package of a fenced `go run "
            f"<module>/<dir>@latest` command is already listed as one whose "
            f"{GO_MOD_NAME} is in HEAD's history")


def _wire_changelog_first_command(tree):
    return (f"names `{INVENTED_FIRST_COMMAND}` as README.md's first command",
            {"changelog": _top_section_with(
                tree.changelog or "",
                f"`{INVENTED_FIRST_COMMAND}` is README.md's first command.")})


def _wire_release_tag(tree):
    return (f"names no {PSEUDO_VERSION}",
            {"readme": tree.readme + "\n\n" + RETRACTED_LATEST + "\n", "release_tags": []})


def _wire_source_tag(tree):
    return (f"{GO_TAG_SITE} gives a {PSEUDO_VERSION} to a commit with no tag",
            {"source_comments": {
                **tree.source_comments,
                GO_TAG_SITE: ((tree.source_comments[GO_TAG_SITE] or "")
                              + "\n" + RETRACTED_GO_VERSION_COMMENT + "\n")}})


def _wire_release_difference(tree):
    stamp = INVENTED_DIFFERENCE_TIMESTAMP
    return (f"result on `{stamp}` can still differ by release",
            {"changelog": _top_section_with(
                tree.changelog or "", f"The error on `{stamp}` can still differ by release."),
             "verify_go_test": (tree.verify_go_test or "") + f'\nvar _ = "{stamp}"\n'})


def _wire_changelog_total(tree):
    return (f"states `{INVENTED_TOTAL}`",
            {"changelog": _top_section_with(
                tree.changelog or "", f"The self-test stands at {INVENTED_TOTAL}.")})


def _wire_python_dependency(tree):
    site = PY_DEPENDENCY_SITES[0]
    if tree.py_dependency_texts.get(site) is None:
        return f"{site} is missing"
    return (f"{site} calls the Python verifier zero-dependency",
            {"py_requirements": (tree.py_requirements or "") + "\ncryptography\n",
             "py_dependency_texts": {
                 **tree.py_dependency_texts,
                 site: (tree.py_dependency_texts[site]
                        + "\n\nThe Python verifier is zero-dependency.\n")}})


def _wire_jcs_library(tree):
    path, retracted = JCS_LIBRARY_SITES[0]
    return (f"{path} calls an RFC 8785 library",
            {"jcs_sites": {**tree.jcs_sites,
                           path: tree.jcs_sites.get(path, "") + "\n" + retracted + "\n"}})


def _wire_tbs_number(tree):
    site, retracted = TBS_NUMBER_SITES[0]
    return (f"{site} says `trustLevel` is the only JSON number",
            {"tbs_sites": {**tree.tbs_sites,
                           site: (tree.tbs_sites.get(site) or "") + "\n" + retracted + "\n"}})


def _wire_signing_scope(tree):
    return ("is signed, but the TBS is an explicit projection",
            {"jcs_readme": (tree.jcs_readme or "") + "\n" + RETRACTED_FUTURE_CLAIM + ".\n"})


def _wire_outside_code(tree):
    path, retracted = OUTSIDE_CODE_SITES[0]
    if not tree.gate_libraries:
        return f"no library read from {GATE_GO_MOD_NAME} or {GATE_PACKAGE_NAME}"
    return (f"{path} says the gate",
            {"gate_sites": {**tree.gate_sites,
                            path: tree.gate_sites.get(path, "") + "\n" + retracted + "\n"}})


def _wire_gate_leg(tree):
    script = tree.gate_sites.get(GATE_SCRIPT_NAME)
    if script is None:
        return f"{GATE_SCRIPT_NAME} is missing"
    banner = f'\necho "=== [verifier/invented] {INVENTED_LEG} check ==="\n'
    return (f"does not name {INVENTED_LEG}",
            {"gate_sites": {**tree.gate_sites, GATE_SCRIPT_NAME: script + banner}})


def _wire_ed25519_only(tree):
    site = ED25519_ONLY_CLAIM.search(tree.readme)
    if site is None:
        return "no `N of its M ACCEPT fixtures` statement found in README.md or its pages"
    return (f"states {ED25519_BAD_ONLY} of its",
            {"readme": (tree.readme[:site.start(1)] + ED25519_BAD_ONLY
                        + tree.readme[site.end(1):])})


def _wire_ci_gate_label(tree):
    return (f"does not run scripts/{INVENTED_SCRIPT}",
            {"scripts": {**tree.scripts, INVENTED_SCRIPT: ""}})


def _wire_layout(tree):
    return (f"does not name {INVENTED_FORMAT},",
            {"format_names": [*tree.format_names, INVENTED_FORMAT]})


def _wire_front_page(tree):
    return ("README.md:1 states '9.9.9'",
            {"front_page": "Requires Go 9.9.9 or later.\n" + tree.front_page})


def _wire_paragraph(tree):
    return (f"opens a paragraph of {RETRACTED_PARAGRAPH_WORDS} words",
            {"front_page": tree.front_page.rstrip("\n") + "\n\n" + RETRACTED_PARAGRAPH})


def _wire_bounty(tree):
    return ("README.md:1 holds 'donat'",
            {"front_page": "A donation is offered.\n" + tree.front_page})


def _wire_prerequisite(tree):
    return ("does not state `Go 9.9 or later`",
            {"readme": (tree.readme or "") + "\n- Go 9.9 or later\n"})


def _wire_pip_notice(tree):
    return (f"`{RETRACTED_PIP_INSTALL}` does not pass",
            {"readme": (tree.readme or "") + f"\n```bash\n{RETRACTED_PIP_INSTALL}\n```\n"})


def _wire_spec_name(tree):
    return (f"README names `{RETRACTED_CREDENTIAL_NAME}`",
            {"readme": (tree.readme or "") + f"\n{RETRACTED_CREDENTIAL_NAME}\n"})


def _wire_kit_count(tree):
    span = _kit_sentence(tree.readme, KIT_OPENINGS[0])
    if span is None:
        return (f"no sentence opening `{KIT_OPENINGS[0]}` found in the README "
                f"`{KIT_SECTION}` section")
    return (f"sentence states {KIT_BAD_SENDS},",
            {"readme": (tree.readme[:span[0]]
                        + RETRACTED_KIT_SENDS.replace(" 41 ", f" {KIT_BAD_SENDS} ")
                        + tree.readme[span[1]:])})


def _wire_pinned_count(tree):
    span = _kit_sentence(tree.readme, PINNED_OPENING)
    if span is None:
        return (f"no sentence opening `{PINNED_OPENING}` found in the README "
                f"`{KIT_SECTION}` section")
    return (f"states {PINNED_BAD_MAIN} fixtures on main",
            {"readme": (tree.readme[:span[0]]
                        + PINNED_SENTENCE.format(pinned=41, main=PINNED_BAD_MAIN, release=47)
                        + tree.readme[span[1]:])})


CHECKS = (
    Check("count",
          lambda t: check(t.readme, t.cosigners, t.fixtures, t.vectors, t.signing),
          _wire_count),
    Check("threshold", lambda t: threshold_claims(t.readme, t.fixture_paths),
          _wire_threshold),
    Check("signature coverage",
          lambda t: signature_coverage_failures(t.readme, t.outcomes),
          _wire_signature_coverage),
    Check("behavioralProfile",
          lambda t: behavioral_profile_failures(t.readme, t.fixture_paths),
          _wire_behavioral_profile),
    Check("CI trigger", lambda t: ci_trigger_failures(t.readme, t.workflow),
          _wire_ci_trigger),
    Check("key source",
          lambda t: key_source_failures(t.readme, t.key_vectors, t.used_key_ids),
          _wire_key_source),
    Check("version label", lambda t: version_label_failures(t.readme, t.versions),
          _wire_version_label),
    Check("Go dependency",
          lambda t: go_dependency_failures(t.readme, t.go_mod, t.verify_go),
          _wire_go_dependency),
    Check("`@<commit>` first commit",
          lambda t: module_start_failures(t.readme, t.module_start),
          _wire_module_start),
    Check("`@latest` package path",
          lambda t: latest_run_failures(t.readme, t.go_mod, t.nested_modules),
          _wire_latest_run),
    Check("CHANGELOG.md first command",
          lambda t: changelog_first_command_failures(t.changelog, t.front_page, t.go_mod),
          _wire_changelog_first_command),
    Check("release tag",
          lambda t: release_tag_failures(t.readme, t.changelog, t.release_tags),
          _wire_release_tag),
    Check("source comment on the version `go run` resolves",
          lambda t: source_tag_failures(t.source_comments),
          _wire_source_tag),
    Check("Go release difference",
          lambda t: release_difference_failures(t.changelog, t.verify_go_test),
          _wire_release_difference),
    Check("CHANGELOG.md running total", lambda t: changelog_total_failures(t.changelog),
          _wire_changelog_total),
    Check("Python dependency",
          lambda t: python_dependency_failures(t.py_requirements, t.py_dependency_texts),
          _wire_python_dependency),
    Check("RFC 8785 library", lambda t: jcs_library_failures(t.jcs_sites),
          _wire_jcs_library),
    Check("TBS number", lambda t: tbs_number_failures(t.tbs_sites, t.tbs_canonical),
          _wire_tbs_number),
    Check("signing scope", lambda t: jcs_scope_failures(t.jcs_readme),
          _wire_signing_scope),
    Check("outside code",
          lambda t: outside_code_failures(t.gate_sites, t.gate_libraries),
          _wire_outside_code),
    Check("gate leg",
          lambda t: gate_leg_failures(t.readme, t.profile,
                                      t.gate_sites.get(GATE_SCRIPT_NAME)),
          _wire_gate_leg),
    Check("Ed25519-only count", lambda t: ed25519_only_failures(t.readme, t.suites),
          _wire_ed25519_only),
    Check("CI gate label",
          lambda t: ci_gate_label_failures(t.readme, t.workflow, t.scripts),
          _wire_ci_gate_label),
    Check("repository layout",
          lambda t: layout_failures(t.readme, t.top_directories, t.format_names,
                                    ci_test_modules(t.workflow, t.scripts)),
          _wire_layout),
    Check("README.md toolchain minimum",
          lambda t: prerequisite_failures(t.readme, t.front_page),
          _wire_prerequisite),
    Check("pip version check", lambda t: pip_notice_failures(t.readme, t.cosigners),
          _wire_pip_notice),
    Check("specification name", lambda t: spec_name_failures(t.readme, t.spec_text),
          _wire_spec_name),
    Check("kit fixture count", lambda t: kit_count_failures(t.readme, t.fixtures),
          _wire_kit_count),
    Check("kit install-line fixture counts",
          lambda t: pinned_count_failures(t.readme, t.fixtures, t.pinned_fixtures),
          _wire_pinned_count),
    Check("README.md version or date", lambda t: front_page_failures(t.front_page),
          _wire_front_page),
    Check("README.md paragraph length", lambda t: paragraph_failures(t.front_page),
          _wire_paragraph),
    Check("README.md closed bounty", lambda t: bounty_failures(t.front_page),
          _wire_bounty),
)


def _wiring_case(tree, entry, checks=None):
    """Make `entry`'s alteration and run tree_failures() whole over `checks`
    (CHECKS when None); the altered tree must add the failure that check
    reports."""
    label = f"tree_failures() running the {entry.name} check"
    if entry.wiring is None:
        return False, label, f"the {entry.name} check has no wiring case"
    wired = entry.wiring(tree)
    if isinstance(wired, str):
        return False, label, wired
    want, altered = wired
    baseline = set(tree_failures(tree, checks))
    new = [f for f in tree_failures(tree._replace(**altered), checks)
           if f not in baseline]
    return (any(want in f for f in new), label,
            f"expected a failure containing {want!r}, got {new}")


def _wiring_cases(tree):
    """One case per entry of CHECKS: alter the one input the check reads and
    run tree_failures() whole. The cases above call each check directly, so
    they stay green when tree_failures() stops running one; these fail
    instead. Then each case is run again with its own check's call replaced
    by one that reports nothing, and must go red: a case that stays green
    there does not hold the call it is named for. An entry with no alteration
    is itself a red case."""
    cases = [_wiring_case(tree, entry) for entry in CHECKS]
    for index, entry in enumerate(CHECKS):
        silent = (CHECKS[:index] + (entry._replace(run=lambda t: []),)
                  + CHECKS[index + 1:])
        green, _, _ = _wiring_case(tree, entry, silent)
        cases.append((not green,
                      f"the {entry.name} wiring case is red once tree_failures() "
                      f"stops running that check",
                      "it stays green with the check's call replaced by one "
                      "that reports nothing"))
    green, _, detail = _wiring_case(tree, Check("unwired", lambda t: [], None))
    cases.append((not green and "has no wiring case" in detail,
                  "a check listed with no wiring case is reported",
                  f"got {detail!r}"))
    unrun = _unrun_checks(CHECKS)
    cases.append((not unrun, "every function that reports failures is run from CHECKS",
                  f"no entry of CHECKS, nor check(), calls {', '.join(unrun)}"))
    cases.append((bool(_unrun_checks(CHECKS[:-1])),
                  "an entry dropped from CHECKS leaves its function reported as unrun",
                  f"CHECKS without its {CHECKS[-1].name} entry still calls every function"))
    return cases


def _unrun_checks(checks):
    """The functions of this module that report failures (check(),
    threshold_claims() and every `*_failures`) and that neither an entry of
    `checks` nor check() calls. An entry carries its own wiring case, so one
    deleted whole takes its case with it; this is what still names it."""
    called = set(check.__code__.co_names)
    for entry in checks:
        called.update(entry.run.__code__.co_names)
    reporting = {"check", "threshold_claims"} | {
        name for name, value in globals().items()
        if name.endswith("_failures") and callable(value)}
    return sorted(reporting - called - {"tree_failures"})


# Set for the child run below, which skips that one case so the runs do not nest.
CHILD_ENV = "CHECK_README_COUNTS_CHILD"
CHILD_TIMEOUT = 120
# A count no fixture set here holds, and not one the self-test writes itself.
CHILD_COUNT = "7777"
# Left out of the copy: nothing the script reads, and the bulk of a checkout.
UNCOPIED = (".git", "node_modules", "__pycache__", ".venv", "venv")
# The line main() prints above the failures. Most checks hold a claim, not a
# count: the header read "README counts do not match the tree" for a criterion
# (c), threshold or behavioralProfile failure too.
FAILURE_HEADER = "Counts and claims stated in the README and the files it describes do not match the tree:"


def _whole_script_case(tree):
    """Run this script in a child process on a copy of the tree whose README
    states one wrong count; it must exit 1 and name that count. Every other
    case calls the checks directly, so they hold tree_failures() to each check
    and only this run holds main() to tree_failures()."""
    label = "main() exiting 1 on a copy of the tree with one README count altered"
    pattern = re.compile(r"must report\s+`(\d+) pass")
    if pattern.search(tree.readme) is None:
        return False, label, "no `must report `N pass`` site found in README.md or its pages"
    want = f"README claims `{CHILD_COUNT} pass` but fixtures/ holds {len(tree.fixtures)}"
    with tempfile.TemporaryDirectory(prefix="readme-counts-") as tmp:
        copy = pathlib.Path(tmp) / "tree"
        try:
            # The temporary directory is left out by name too, so a TMPDIR
            # inside the repository is not copied into itself.
            shutil.copytree(
                ROOT, copy, ignore_dangling_symlinks=True,
                ignore=shutil.ignore_patterns(*UNCOPIED, pathlib.Path(tmp).name))
            # The count is altered in the file that states it.
            for rel in (pathlib.Path("README.md"), *README_PAGES):
                page = copy / rel
                text = page.read_text(encoding="utf-8") if page.exists() else ""
                site = pattern.search(text)
                if site is not None:
                    page.write_text(text[:site.start(1)] + CHILD_COUNT + text[site.end(1):],
                                    encoding="utf-8")
                    break
            else:
                return False, label, "the copied tree states no `must report `N pass`` site"
        except (OSError, shutil.Error) as exc:
            return False, label, f"could not copy the tree to run it: {exc}"
        script = copy / pathlib.Path(__file__).resolve().relative_to(ROOT)
        try:
            child = subprocess.run(
                [sys.executable, str(script)], capture_output=True, text=True,
                timeout=CHILD_TIMEOUT, check=False, env={**os.environ, CHILD_ENV: "1"})
        except subprocess.TimeoutExpired:
            return False, label, f"the child run did not end within {CHILD_TIMEOUT} s"
    return (child.returncode == 1 and want in child.stderr
            and FAILURE_HEADER in child.stderr, label,
            f"expected exit 1 and {want!r} under {FAILURE_HEADER!r} on stderr, got "
            f"exit {child.returncode} and {child.stderr.strip()[-300:]!r}")


def _cpu_time_cases(scans):
    """One case per (label, scan, bound, why) in `scans`: green when scan()
    takes under `bound` seconds of this process's CPU time, read from
    time.process_time(). Wall-clock time also counts the time the process
    waits for a CPU, so on a loaded machine a scan went over its bound with
    no change to the README, the tree or the patterns."""
    cases = []
    for label, scan, bound, why in scans:
        started = time.process_time()
        scan()
        took = time.process_time() - started
        cases.append((took < bound, label, f"took {took:.1f} s of CPU time; {why}"))
    return cases


def self_test(tree, verbose):
    readme, cosigners, fixtures, vectors, signing = (
        tree.readme, tree.cosigners, tree.fixtures, tree.vectors, tree.signing)
    texts = {"README.md": readme, "COSIGNERS.md": cosigners or ""}
    baseline = set(check(readme, cosigners, fixtures, vectors, signing))

    def run(altered, cos=True, sig=signing):
        cos_text = altered["COSIGNERS.md"] if cos and cosigners is not None else None
        got = check(altered["README.md"], cos_text, fixtures, vectors, sig)
        return [f for f in got if f not in baseline]

    cases = [_number_case(i, label, name, pattern, texts, run)
             for i, (label, name, pattern) in enumerate(NUMBER_SITES)]

    cases.append(_row_case(
        "fixture table missing a row", texts, run,
        lambda row, name: "",
        lambda name: f"has no row for fixtures/{name}"))
    cases.append(_row_case(
        "fixture table listing a row twice", texts, run,
        lambda row, name: row + row,
        lambda name: f"lists fixtures/{name} 2 times"))
    cases.append(_row_case(
        "fixture table row for a fixture that does not exist", texts, run,
        lambda row, name: row.replace(f"`fixtures/{name}`", "`fixtures/not-a-fixture.json`", 1),
        lambda name: "row for fixtures/not-a-fixture.json, which is not in fixtures/"))

    row = THIS_REPO_ROW.search(readme)
    if row is None:
        cases.append((False, "sibling row removed", "no this-repo row found in README.md"))
    else:
        altered = dict(texts)
        altered["README.md"] = readme[:row.start()] + readme[row.end():]
        new = run(altered)
        cases.append((any("(this repo) |` row found" in f for f in new),
                      "sibling row removed", f"removing the row still passes: {new}"))

    layout = re.search(r"^fixtures/\s+.*\n", readme, re.M)
    if layout is None:
        cases.append((False, "layout count removed", "no `fixtures/` layout line in README.md"))
    else:
        altered = dict(texts)
        altered["README.md"] = (readme[:layout.start()] + "fixtures/  the fixtures\n"
                                + readme[layout.end():])
        new = run(altered)
        cases.append((any("conformance fixtures` line found" in f for f in new),
                      "layout count removed", f"a layout line with no count still passes: {new}"))

    new = run(texts, cos=False)
    cases.append((any("COSIGNERS.md is missing" in f for f in new),
                  "COSIGNERS.md missing", f"a missing COSIGNERS.md still passes: {new}"))

    if TRUST_HEADING not in readme:
        cases.append((False, "trustScore called algorithm output",
                      f"no `{TRUST_HEADING}` heading in README.md"))
        cases.append((False, "trustScore not called illustrative",
                      f"no `{TRUST_HEADING}` heading in README.md"))
    else:
        start = readme.index(TRUST_HEADING) + len(TRUST_HEADING)
        altered = dict(texts)
        altered["README.md"] = (readme[:start] + "\n\nThe value " + RETRACTED_TRUST_CLAIM
                                + ".\n" + readme[start:])
        new = run(altered)
        cases.append((any("trustScore is" in f for f in new),
                      "trustScore called algorithm output",
                      f"the retracted trustScore sentence still passes: {new}"))
        body = section(readme, TRUST_HEADING)
        altered = dict(texts)
        altered["README.md"] = readme.replace(
            body, body.replace(TRUST_PLACEHOLDER, "computed"), 1)
        new = run(altered)
        cases.append((any(f"trustScore {TRUST_PLACEHOLDER}" in f for f in new),
                      "trustScore not called illustrative",
                      f"a section that drops `{TRUST_PLACEHOLDER}` still passes: {new}"))

    for wording in (RETRACTED_CLAIM,) + CRITERION_C_SYNONYMS:
        altered = dict(texts)
        altered["README.md"] = readme + "\n" + wording + ".\n"
        new = run(altered)
        cases.append((any(f.startswith("README states \"") and "criterion" in f
                          for f in new),
                      f"README stating {' '.join(wording.split())!r} with no "
                      f"second-party cosignature",
                      f"appending it to README.md still passes: {new}"))

    cases.extend(_signature_coverage_cases(readme, tree.outcomes))
    cases.extend(_ed25519_only_cases(readme, tree.suites))
    cases.extend(_ci_gate_label_cases(readme, tree.workflow, tree.scripts))
    cases.extend(_test_import_cases(readme, tree.workflow, tree.scripts))
    cases.extend(_layout_cases(readme, tree.top_directories, tree.format_names,
                               ci_test_modules(tree.workflow, tree.scripts)))
    cases.extend(_trigger_cases(readme, tree.workflow))
    cases.extend(_key_source_cases(readme, tree.key_vectors, tree.used_key_ids))
    cases.extend(_version_cases(readme, tree.versions))
    cases.extend(_go_dependency_cases(readme, tree.go_mod, tree.verify_go))
    cases.extend(_module_start_cases(readme))
    cases.extend(_latest_run_cases(readme, tree.go_mod, tree.nested_modules))
    cases.extend(_failing_latest_run_cases(tree))
    cases.extend(_changelog_first_command_cases(tree))
    # Where this checkout's tags cannot be read, each sentence the published
    # text holds that a release-tag case adds and expects the check to fail,
    # and that the check fails held to the case's tags, is named here; main()
    # reports it with the check's failures.
    published = []
    cases.extend(_release_tag_cases(tree, published))
    cases.extend(_held_sentence_cases(tree))
    cases.extend(_source_tag_cases(tree))
    cases.extend(_release_difference_cases(tree))
    cases.extend(_changelog_total_cases(tree))
    cases.extend(_python_dependency_cases(tree.py_requirements, tree.py_dependency_texts))
    cases.extend(_jcs_library_cases(tree.jcs_sites))
    cases.extend(_outside_code_cases(tree.gate_sites, tree.gate_libraries))
    cases.extend(_gate_leg_cases(readme, tree.profile,
                                 tree.gate_sites.get(GATE_SCRIPT_NAME)))
    cases.extend(_wiring_cases(tree))

    cases.append(_pin_case(
        "version pinning link on a branch instead of a commit", texts, run,
        lambda url: re.sub(r"/blob/[0-9a-f]{40}/", "/blob/main/", url),
        lambda url: f"links {url} at no commit"))
    cases.append(_pin_case(
        "version pinning link to a repository instead of a document", texts, run,
        lambda url: url.split("/blob/")[0],
        lambda url: f"links {url} at no commit"))
    altered = dict(texts)
    altered["README.md"] = readme.replace(VERSION_PINNING + "\n", "## Versions\n", 1)
    new = run(altered)
    cases.append((any(f"no `{VERSION_PINNING}` section" in f for f in new),
                  "version pinning section removed",
                  f"a README without the section still passes: {new}"))

    funcs, vecs, _ = signing
    for name in funcs:
        cases.append(_repro_case(
            f"reproduction steps not naming `{name}`", texts, run,
            lambda body, n=name: body.replace(f"`{n}`", "the payload function"),
            f"does not name `{name}`"))
    for path in vecs:
        cases.append(_repro_case(
            f"reproduction steps not naming {path}", texts, run,
            lambda body, p=path: body.replace(p, "a jcs-vectors vector"),
            f"does not name {path}"))
    if vecs:
        cases.append(_repro_case(
            "reproduction steps naming a vector the generator does not cross-check",
            texts, run,
            lambda body: body.replace(vecs[0], "jcs-vectors/vectors/99-not-a-vector.json"),
            "names jcs-vectors/vectors/99-not-a-vector.json, which"))
    else:
        cases.append((False, "reproduction steps naming a vector the generator does not cross-check",
                      f"{GENERATOR.as_posix()} cross-checks against no jcs-vectors vector"))
    new = run(texts, sig=(funcs + ["canonicalPayloadV12"], vecs, []))
    cases.append((any("does not name `canonicalPayloadV12`" in f for f in new),
                  "generator signing form missing from the reproduction steps",
                  f"a generator form the README does not name still passes: {new}"))
    cases.append(_repro_case(
        "reproduction steps naming a signing form the generator does not define",
        texts, run,
        lambda body: body + "\nThe generator also signs over `canonicalPayloadV99`.\n",
        "names `canonicalPayloadV99`, which"))
    altered = dict(texts)
    altered["README.md"] = readme.replace(REPRODUCING + "\n", "## Regenerating\n", 1)
    new = run(altered)
    cases.append((any(f"no `{REPRODUCING}` section" in f for f in new),
                  "reproduction section removed",
                  f"a README without the section still passes: {new}"))

    label = "implementations section with no open tracker link"
    impl = readme.find(IMPLEMENTATIONS)
    nxt = readme.find("\n## ", impl + 1) if impl >= 0 else -1
    if impl < 0 or nxt < 0 or OPEN_TRACKER not in readme[impl:nxt]:
        cases.append((False, label, f"no `{OPEN_TRACKER}` link in the README "
                                    f"`{IMPLEMENTATIONS}` section"))
    else:
        altered = dict(texts)
        altered["README.md"] = (readme[:impl]
                                + readme[impl:nxt].replace(OPEN_TRACKER, "https://example.invalid/")
                                + readme[nxt:])
        new = run(altered)
        cases.append((any("does not link this repository's issue tracker" in f for f in new),
                      label, f"removing the link still passes: {new}"))

    for label, sentence in (
            ("README sending readers to closed A2A#1876 to track implementations",
             RETRACTED_TRACKING),
            ("README sending readers to closed A2A#1876 for coordination",
             RETRACTED_COORDINATION),
            ("README saying implementations are tracked on A2A#1876 while noting it closed",
             "Second-party implementations are tracked on\n"
             "[a2aproject/A2A#1876](https://github.com/a2aproject/A2A/issues/1876)\n"
             "(closed as not planned on 2026-06-15).")):
        altered = dict(texts)
        altered["README.md"] = readme + "\n" + sentence + "\n"
        new = run(altered)
        cases.append((any("sends readers to a2aproject/A2A#1876, which is closed" in f
                          for f in new),
                      label, f"appending it to README.md still passes: {new}"))

    citation = ("Criterion (c) was stated on\n"
                "[a2aproject/A2A#1885](https://github.com/a2aproject/A2A/issues/1885).")
    for name in ("README.md", "COSIGNERS.md"):
        altered = dict(texts)
        altered[name] = texts[name] + "\n" + citation + "\n"
        new = run(altered)
        cases.append((any(f"{name} cites a2aproject/A2A#1885 without saying it is closed" in f
                          for f in new),
                      f"{name} citing closed A2A#1885 with no `(closed` note",
                      f"appending the citation to {name} still passes: {new}"))

    # Unbounded link text took 3.5 s or more, and each of the other five took
    # 1.5 s or more while its pattern rescanned the run from every position in
    # it. Bounded, in ten runs on a 16-CPU machine at load averages of 20 to
    # 23, each took 0.08 s of CPU time or less.
    blank = "\n" * 20000
    rescans = "the pattern rescans the run from every position in it"
    cases.extend(_cpu_time_cases((
        ("closed-tracker scan over a 40,000-character run of `[`",
         lambda: closed_tracker_mentions("README.md", "[" * 40000), 1.5,
         "the link-text match backtracks over the run"),
        ("line-leading comment markers stripped from 20,000 blank lines (_flat_prose)",
         lambda: _flat_prose(blank), 0.5, rescans),
        ("line-leading comment markers stripped from 20,000 blank lines (_prose)",
         lambda: _prose(blank), 0.5, rescans),
        ("requirements.txt package names read from 20,000 blank lines",
         lambda: python_requirements(blank), 0.5, rescans),
        ("only-number claim scan over one 16,000-character word",
         lambda: list(ONLY_NUMBER_CLAIM.finditer("a" * 16000)), 0.5, rescans),
        ("only-number claim scan over 40,000 unclosed parentheses",
         lambda: list(ONLY_NUMBER_CLAIM.finditer("a (" * 40000)), 0.5, rescans))))
    # A loaded machine holds this process off the CPU while a scan runs. A
    # sleep stands for that wait: 0.6 s, more than the 0.5 s bound, in which
    # the process does not run, so the case it is timed in must be green.
    cases.extend(_cpu_time_cases((
        ("a scan held off the CPU for 0.6 s, under a 0.5 s bound",
         lambda: time.sleep(0.6), 0.5,
         "the bound counts the time the process waits for a CPU"),)))
    cases.extend(_tbs_number_cases(tree.tbs_sites, tree.tbs_canonical))
    cases.extend(_front_page_cases(tree.front_page))
    cases.extend(_paragraph_cases(tree.front_page))
    cases.extend(_bounty_cases(tree.front_page))
    cases.extend(_prerequisite_cases(tree))
    cases.extend(_pip_notice_cases(tree))
    cases.extend(_spec_name_cases(tree))
    cases.extend(_kit_count_cases(tree))
    cases.extend(_pinned_count_cases(tree))

    jcs_readme = tree.jcs_readme
    jcs_text = jcs_readme or ""
    jcs_baseline = set(jcs_scope_failures(jcs_readme))
    rule = JCS_PROJECTION_RULE.search(jcs_text)
    for label, altered, want in (
            (f"{JCS_README_NAME} saying every future field is signed",
             jcs_text + "\n" + RETRACTED_FUTURE_CLAIM + ".\n",
             "is signed, but the TBS is an explicit projection"),
            (f"{JCS_README_NAME} dropping the TBS projection rule",
             jcs_text[:rule.start()] + "field" + jcs_text[rule.end():] if rule else None,
             "does not say a field is signed once the spec adds it")):
        if altered is None:
            cases.append((False, label, f"no projection rule found in {JCS_README_NAME}"))
            continue
        new = [f for f in jcs_scope_failures(altered) if f not in jcs_baseline]
        cases.append((any(want in f for f in new), label,
                      f"the altered {JCS_README_NAME} still passes: {new}"))

    if not os.environ.get(CHILD_ENV):
        cases.append(_whole_script_case(tree))

    failed = 0
    for ok, label, detail in cases:
        if verbose or not ok:
            print(f"  [{'GREEN' if ok else 'RED  '}] {label}")
        if not ok:
            print(f"          {detail}")
            failed += 1
    return failed, len(cases), published


def main():
    usage = f"usage: {pathlib.Path(sys.argv[0]).name} [--self-test]"
    # An unrecognised flag must not fall through to the default check and exit 0.
    unknown = [a for a in sys.argv[1:] if a not in ("--self-test", "-h", "--help")]
    if unknown:
        print(f"unknown argument(s): {' '.join(unknown)}", file=sys.stderr)
        print(usage, file=sys.stderr)
        return 2
    if "-h" in sys.argv[1:] or "--help" in sys.argv[1:]:
        print(usage)
        return 0
    only_self_test = "--self-test" in sys.argv

    fixtures, failures = load_fixtures(ROOT)
    key_vectors, vector_failures = load_key_vectors(ROOT)
    failures += vector_failures
    fixture_paths = sorted(FIXTURES.glob("*.json"))
    go_mod = GO_MOD.read_text(encoding="utf-8") if GO_MOD.exists() else None
    readme = read_readme(ROOT)
    tree = Tree(
        readme=readme,
        cosigners=COSIGNERS.read_text(encoding="utf-8") if COSIGNERS.exists() else None,
        fixtures=fixtures,
        vectors=count_vectors(ROOT),
        signing=generator_signing(ROOT),
        fixture_paths=fixture_paths,
        workflow=WORKFLOW.read_text(encoding="utf-8") if WORKFLOW.exists() else None,
        key_vectors=key_vectors,
        used_key_ids=fixture_key_ids(fixture_paths),
        versions=accepted_versions(fixture_paths),
        go_mod=go_mod,
        verify_go=VERIFY_GO.read_text(encoding="utf-8") if VERIFY_GO.exists() else None,
        py_requirements=(PY_REQUIREMENTS.read_text(encoding="utf-8")
                         if PY_REQUIREMENTS.exists() else None),
        py_dependency_texts={
            site: (ROOT / site).read_text(encoding="utf-8") if (ROOT / site).exists() else None
            for site in PY_DEPENDENCY_SITES},
        jcs_sites={path: (ROOT / path).read_text(encoding="utf-8")
                   for path, _ in JCS_LIBRARY_SITES + JCS_PORT_SITES
                   if (ROOT / path).exists()},
        tbs_sites={site: (ROOT / site).read_text(encoding="utf-8")
                   if (ROOT / site).exists() else None
                   for site, _ in TBS_NUMBER_SITES},
        tbs_canonical=load_canonical_strings(ROOT),
        jcs_readme=JCS_README.read_text(encoding="utf-8") if JCS_README.exists() else None,
        gate_sites={path: (ROOT / path).read_text(encoding="utf-8")
                    for path, _ in OUTSIDE_CODE_SITES if (ROOT / path).exists()},
        gate_libraries=gate_libraries(*(
            (ROOT / name).read_text(encoding="utf-8") if (ROOT / name).exists() else None
            for name in (GATE_GO_MOD_NAME, GATE_PACKAGE_NAME))),
        profile=PROFILE.read_text(encoding="utf-8") if PROFILE.exists() else None,
        outcomes=expected_outcomes(fixture_paths),
        suites=signature_suites(fixture_paths),
        scripts={path.name: path.read_text(encoding="utf-8")
                 for path in sorted(SCRIPTS.glob("*.py"))},
        front_page=README.read_text(encoding="utf-8"),
        readme_pages={rel.as_posix(): (ROOT / rel).read_text(encoding="utf-8")
                      for rel in README_PAGES if (ROOT / rel).exists()},
        module_start=first_module_commit(ROOT, go_mod),
        nested_modules=nested_module_dirs(ROOT),
        changelog=CHANGELOG.read_text(encoding="utf-8") if CHANGELOG.exists() else None,
        release_tags=repository_tags(ROOT),
        verify_go_test=(VERIFY_GO_TEST.read_text(encoding="utf-8")
                        if VERIFY_GO_TEST.exists() else None),
        spec_text=SPEC_TEXT.read_text(encoding="utf-8") if SPEC_TEXT.exists() else None,
        pinned_fixtures=pinned_fixture_counts(ROOT, install_pins(readme)),
        source_comments={site: (ROOT / site).read_text(encoding="utf-8")
                         if (ROOT / site).exists() else None
                         for site in SOURCE_TAG_SITES},
        top_directories=tracked_top_directories(ROOT),
        format_names=format_names(ROOT),
    )

    failed, total, published = self_test(tree, only_self_test)
    if failed:
        print(f"self-test FAILED: {failed} of {total} case(s) not caught by the check",
              file=sys.stderr)
    else:
        print(f"self-test passed: the check fails on each of {total} altered count sites")
    if only_self_test:
        return 1 if failed else 0

    # The check runs even when the self-test failed: a site the self-test
    # cannot find is often a count the README dropped, and the check names it.
    # A sentence the self-test found the published text holding, where the
    # tags cannot be read, follows the check's own failures.
    failures += tree_failures(tree) + published

    if failures:
        sys.stdout.flush()
        print(f"{FAILURE_HEADER}\n", file=sys.stderr)
        for f in failures:
            print(f"  - {f}", file=sys.stderr)
        return 1
    if failed:
        return 1

    first = first_command(tree.front_page)
    # The CHANGELOG.md check passed, so the file has a top section.
    heading = top_section(tree.changelog)[0]
    totals = ", ".join(f"`{form}`" for form in TOTAL_FORMS[:-1])
    print(f"README and COSIGNERS counts match the tree: {len(fixtures)} fixtures "
          f"(each with one fixture-table row), {tree.vectors} JCS vectors, all stated "
          f"as passing; README names the MANIFEST.sha256 byte check; "
          f"each signature-verification Scope row that claims a set of "
          f"fixtures states the count that reach step 5; "
          f"behavioralProfile scope note matches; criterion (c) claim matches "
          f"the cosignature registry; trustScore is called illustrative; "
          f"CI trigger sentence matches {WORKFLOW_NAME}; "
          f"both README key-source lists name every Ed25519 key in vectors/; "
          f"intro and version-pinning row name ATX {_versions(tree.versions)}; "
          f"Go verifier dependency list, version-pinning rows and verify.go "
          f"header name every direct requirement of {GO_MOD_NAME}; "
          f"each sentence offering {COMMIT_FORM} names its first commit"
          + (f", {tree.module_start[:7]}, the first in HEAD's history whose "
             f"{GO_MOD_NAME} at the root declares the module; "
             if tree.module_start else
             f" (not held to the history: none could be read in this checkout); ")
          + (f"each fenced `go run <module>/<dir>@latest` command names a package "
             f"under none of the {len(tree.nested_modules)} directories whose "
             f"{GO_MOD_NAME} is in HEAD's history; "
             if tree.nested_modules is not None else
             f"fenced `go run <module>/<dir>@latest` commands not held to the "
             f"history: none could be read in this checkout; ")
          + (f"each `go run` command the {CHANGELOG_NAME} top section, `{heading}`, "
             f"names as README.md's first command is `{first}`; "
             if first is not None else
             f"the {CHANGELOG_NAME} top section, `{heading}`, names no `go run` "
             f"command as README.md's first command; ")
          + (f"each README and {CHANGELOG_NAME} opening-paragraph sentence on this "
             f"repository's tags matches its carrying {carried_tags(tree.release_tags)}; "
             if tree.release_tags is not None else
             f"sentences on this repository's tags not held to them: none could be "
             f"read in this checkout; ")
          + f"no whole-line comment of the {len(SOURCE_TAG_SITES)} files that say "
          f"what version `go run` resolves gives a {PSEUDO_VERSION} to a commit "
          f"with no tag; "
          f"no {CHANGELOG_NAME} top-section sentence saying a result can still "
          f"differ by release quotes a timestamp {VERIFY_GO_TEST_NAME} writes; "
          f"no {CHANGELOG_NAME} top-section sentence states a total of tests, of a "
          f"self-test or of fixtures as {totals} or `{TOTAL_FORMS[-1]}`; "
          f"no jcs-vectors README or RFC 8785 serializer docstring calls the "
          f"Python verifier zero-dependency; "
          f"each jcs-vectors file describing canonicalize cites "
          f"{JCS_APPENDIX_G} and none calls an RFC 8785 library a reference "
          f"implementation or port; "
          f"neither {JCS_README_NAME} nor {GATE_SCRIPT_NAME} says the gate runs "
          f"no code from another repository; "
          f"every description of the byte-agreement gate names each verifier "
          f"leg {GATE_SCRIPT_NAME} runs; "
          f"every Version pinning link names a commit; "
          f"the reproduction steps name every signing form and jcs-vectors "
          f"cross-check in the generator; coordination links point at an open "
          f"issue tracker; every statement of the JSON numbers in the TBS "
          f"matches the {len(tree.tbs_canonical)} JCS vectors, all of them integers; "
          f"{JCS_README_NAME} scopes v1.1 signing to the TBS projection; "
          f"the Ed25519-only ACCEPT count matches the fixtures; "
          f"{WORKFLOW_NAME} runs each scripts/*.py the layout calls a CI gate; "
          + (f"the repository layout opens a line with each of the "
             f"{len(tree.top_directories)} top-level directories holding tracked "
             f"files; "
             if tree.top_directories is not None else
             "the repository layout not held to the top-level directories: git "
             "could not list the tracked files in this checkout; ")
          + f"its `{FORMAT_ENTRY}` line names each of the {len(tree.format_names)} "
          f"formats that glob matches, and each test module {WORKFLOW_NAME} runs "
          f"has a layout line of its own; "
          f"README.md states no version or date; "
          f"README.md holds no paragraph over {PARAGRAPH_MAX_WORDS} words and at "
          f"most {PARAGRAPHS_OVER} over {PARAGRAPH_WORDS}; "
          f"README.md offers no donation and its section `{BOUNTY_SECTION}` is one "
          f"paragraph; "
          f"README.md states {' and '.join(toolchain_minimums(tree.readme))} above "
          f"its first command; each {PIP_SITE} in the README and COSIGNERS.md "
          f"passes {PIP_VERSION_CHECK}; each `Agent Trust <word>` name in the "
          f"README is one {SPEC_TEXT_NAME} uses; the README kit section's sentences "
          f"on what the kit sends and when it exits 0 state no fixture count but "
          f"{len(fixtures)}; "
          + pinned_count_line(tree.readme, fixtures, tree.pinned_fixtures))
    return 0


if __name__ == "__main__":
    sys.exit(main())
