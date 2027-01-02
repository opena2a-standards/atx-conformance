# Changelog

This repository carries `v0.1.0`, its first Go version tag, on commit
`da800d0`. The two sections headed `v0.1.0` list the changes it carries:
the first those that landed from commit `88615df` (#316) on, the second
those before it. The section above them, headed Unreleased, lists changes
that landed after the tag and are not part of it. The section below them,
named for commit `e2f9dc4`, lists the fixtures that commit changed. A
consumer pins this repository at the tag or at a commit. `go run` resolves
`@latest` to `v0.1.0`, and `@<commit>` to a pseudo-version naming the
commit when the commit carries no Go version tag; until the tag, `@latest`
resolved to a pseudo-version too. Changes to an existing fixture's
credential, signatures, verifier state or expected outcome are listed here
whenever one lands; [`docs/versioning.md`](docs/versioning.md) "Versioning
and stability" says they should not.

## Unreleased

### Added

- `README.md` shows a picture, `docs/demo/atx-verify-run.svg`, above its
  first command: what `atx-verify` prints at the newest Go version tag,
  `v0.1.0`. `docs/demo/draw_atx_verify.py` makes it from a real run. It
  clones the tag into a temporary directory, builds `atx-verify` there, and
  runs `./atx-verify --version` and `./atx-verify fixtures/`. It writes the
  capture of the run, `docs/demo/atx-verify-run.txt`, the picture drawn from
  the capture, and a record, `docs/demo/atx-verify-run.json`, in the form of
  `docs/demo/atx-verify.json`, that names the version the run reported and
  the commit. The picture is a still SVG file of text on a card: the
  commands, the version line, and the summary line. It holds no script, no
  link, no font, no time and no path, so the same capture gives the same
  bytes. The script needs git and go, and no container service or network.
  `docs/demo/test_record_atx_verify.py`, which the workflow's Python unit
  tests step already runs, gains four cases: the picture is the capture
  drawn again, each output line it shows is a whole line of the capture,
  the record names the newest version tag the repository carries (said as
  not held where the tags cannot be read), and a run in a clone of the tag
  prints the capture. `docs/demo/atx-verify.gif`, its tape, its record and
  `docs/demo/record-atx-verify.sh` stay as they were;
  `docs/demo/README.md` says that script needs a container service.
- `scripts/test_check_fixture_immutability.py` holds
  `scripts/check_fixture_immutability.py` to what a run of it tells a
  contributor. The script had no test module of its own: its `--self-test`
  holds its comparison, and `scripts/test_script_options.py` its `-h`,
  `--help` and unknown-argument handling, and nothing held the exit status
  and the lines of a run. Each case builds a git repository in a temporary
  directory, with fixtures the case writes and a copy of the script, and
  runs the copy as its own process. A tree that keeps its fixtures exits 0
  and names the three members and the first twelve characters of the commit
  compared with; a name that is gone is a note, and the run still exits 0.
  A changed `atx`, `verifierState` or `expected` member exits 1, with one
  line for each member giving the fixture's name, its path (both paths when
  the file moved) and where in the member the change is: a member added,
  removed or repeated, a number spelled another way, a boolean replaced by
  a number, and five paths listed with the rest counted. A fixture that is
  not JSON, two fixtures with one name, and a base commit or a tree with no
  fixture exit 1 too. A `--base` or `--head` that is no commit, a clone
  without `origin/main`, no merge base with it, and HEAD as the merge base
  with no parent exit 2 with one line saying why. The cases read no file of
  `fixtures/` and no `MANIFEST.sha256`, write nothing outside their
  temporary directories, and read no network. The repository layout in
  `CONTRIBUTING.md` gains the module's line, which
  `scripts/check_readme_counts.py` requires of each test module the
  workflow's Python unit tests step runs; the module's last case reads that
  line and fails without it. No fixture, script or workflow file changes.
- `scripts/test_schema_validation.py` holds `scripts/schema_validation.py`
  to what a run of it tells a contributor. The script had no test module of
  its own: its self-test holds the format pass to altered copies it builds
  in memory, and `scripts/test_script_options.py` its `-h`, `--help` and
  unknown-argument handling, and nothing held the exit status and the lines
  of a run. Each case but those on the repository as it is copies the
  script, `schemas/`, `fixtures/` and `conformance.json` into a temporary
  directory, alters the copies and runs the copied script as its own
  process. The repository as it is exits 0, and `--self-test` stops before
  the two passes. A fixture or a profile with a required member removed, a
  member of the wrong type or a `$schema` no tracked file defines exits 1
  and is named with the schema error; so is a credential outside the
  vendored schema, a fixture with no `atx` member, and a fixture pinned to
  the schema errors it carries by design once its credential validates
  cleanly or carries another error. A format schema whose `$id` is not the
  address its file is served from, or whose `$schema` const is not its
  `$id`, exits 1 and is counted apart from the documents. A self-test that
  is red exits 1 with both passes clean. A file the script cannot read (a
  fixture or a schema that is not JSON, a missing fixture, profile or
  vendored schema) ends the run in an exception the script does not catch:
  the cases hold the nonzero exit status and that no summary of the
  unfinished pass is printed. One case is marked as an expected failure: a
  fixture pinned to one `additionalProperties` error still passes when a
  second member the schema does not define sits beside the pinned one,
  since jsonschema reports both in one error; the script is not changed
  here. The cases write nothing outside their temporary directories and
  read no network. The repository layout in `CONTRIBUTING.md` gains the
  module's line, which `scripts/check_readme_counts.py` requires of each
  test module the workflow's Python unit tests step runs; the module's last
  case reads that line and fails without it. No fixture, schema, script or
  workflow file changes.
- `scripts/test_check_no_implementation_status.py` holds
  `scripts/check_no_implementation_status.py` to what a run of it tells a
  contributor. The script had no test module of its own: its `--self-test`
  holds its rule, and `scripts/test_script_options.py` its `-h`, `--help`
  and unknown-argument handling, and nothing held the exit status and the
  lines of a run. Each case builds a tree in a temporary directory, with
  the files the case writes and a copy of the script, and runs the copy as
  its own process. A tree whose generated artifacts name no other codebase
  exits 0, counts the artifacts read and says what the check does not
  cover. Each identifier the script lists, written into a file under
  `fixtures/`, `vectors/` or `jcs-vectors/vectors/` or into
  `conformance.json`, exits 1 with a failure giving the file, the
  identifier, the text around it and what to do: in any letter case, inside
  a longer word, and in a file that is not JSON; two identifiers in one
  file are two failures, and one identifier twice is one. The same text
  passes in hand-maintained source and prose, in a JSON file outside those
  places, in a directory under one of them, and in a file there whose name
  does not end in `.json`; an artifact may name what the script does not
  list. The module writes the identifiers and the places out, so one
  dropped from the script fails a case. Two cases run the script on this
  repository and only read it; none writes outside its temporary directory
  or reads the network. The repository layout in `CONTRIBUTING.md` gains
  the module's line, which `scripts/check_readme_counts.py` requires of
  each test module the workflow's Python unit tests step runs; the module's
  last case reads that line and fails without it. No fixture, script or
  workflow file changes.
- `scripts/test_check_circl_pin.py` holds `scripts/check_circl_pin.sh` to
  what a run of it tells a contributor. The script had no test module of its
  own: `scripts/test_script_options.py` holds its `-h`, `--help` and
  unknown-argument handling, and nothing held the exit status and the lines
  of a run, so a change that let two `github.com/cloudflare/circl` versions
  pass would have gone unnoticed until the workflow step ran on a tree with
  two. Each case runs the script as it is, under bash. On this repository it
  exits 0, and the version it names is the one `go.mod` at the root
  requires. Every other case writes its `go.mod` files into a temporary
  directory and names that directory as `<root>`, or copies the script into
  `scripts/` of it and runs the copy with no argument. One version across
  the files exits 0 with a `PIN` line for each in path order and a `PASS`
  line giving the version and the count; a requirement on a `require` line,
  in a block or marked indirect is read, a `go.mod` without the requirement
  is a `SKIP` line and is not counted, and one under `node_modules/` or
  `.git/` is not read. Different versions exit 1 with each file's version
  and a `FAIL` line counting the versions, as does a copy of this
  repository's `go.mod` files with one pin changed. No `go.mod`, or none
  that requires the module, exits 1 with `FAIL  no go.mod requires` it; a
  module whose path only opens with the module's path, a comment and a
  `replace` line are not requirements. A second `<root>` exits 2 and is
  named above the usage. The cases need no Go toolchain and no network, and
  change no file of this repository. The repository layout in
  `CONTRIBUTING.md` gains the module's line; the module's last case reads
  that line and fails without it. No fixture, script or workflow file
  changes.
- `scripts/test_check_spec_refs.py` holds `scripts/check_spec_refs.py` to
  what a run of it tells a contributor. The script had no test module of its
  own: its `--self-test` holds the function that finds the failures, and
  `scripts/test_script_options.py` its `-h`, `--help` and unknown-argument
  handling, and nothing held the exit status and the lines of a run. Each
  case builds a tree in a temporary directory, with copies of the vendored
  `core.md` and of the workflow that pins its commit, a fixture and a JCS
  vector the case writes and a copy of the script, and runs the copy as its
  own process. A tree whose ATX citations each name a heading of `core.md`
  exits 0 and prints one line; so do copies of the fixtures, the JCS
  vectors, `conformance.json` and the pages that link `core.md`. A citation
  of a section `core.md` does not hold exits 1, with a `FAIL` line naming
  the file and the section, in a fixture, in a JCS vector and in the
  `specRefs` of a requirement of `conformance.json`, and a last line that
  counts the failures; adding the heading to the copy of `core.md` fails on
  its digest instead. A citation list that is no list of objects, an id
  that is `ATX` but for case or blanks or is no string, a list with no ATX
  citation, a `ref` that is not `core.md` at the pinned commit, a section
  that is no string, a file that is not JSON or has no `spec` member, a
  `conformance.json` with no `requirements` list and a link to `core.md` at
  another commit each exit 1 with their own line. So do a tree with no
  `core.md`, which is then the one failure, one with no workflow or a
  workflow that pins another commit, and a citation directory that is
  missing or holds no `*.json` file. The script's docstring says it does
  not read prose such as a `notCovered` item of `conformance.json`, and a
  case holds it to that: an item naming section 1.6, which the pinned
  `core.md` does not hold, passes this check, and
  `scripts/test_not_covered_sections.py` is what reads those items. The
  cases change no file of the repository and read no network. The
  repository layout in `CONTRIBUTING.md` gains the module's line, which
  `scripts/check_readme_counts.py` requires of each test module the
  workflow's Python unit tests step runs; the module's last case reads that
  line and fails without it. No fixture, script or workflow file changes.
- `scripts/test_conformance_profile.py` holds
  `scripts/conformance_profile.py` to what a run of it tells a contributor.
  The script had no test module of its own: its `--self-test` holds that a
  broken fixture fails by name, and `scripts/test_script_options.py` its
  `-h`, `--help` and unknown-argument handling, and nothing held the exit
  status and the lines of a run. `--check` on this repository's files exits
  0, and a run on a copy of the committed fixtures writes the committed
  `conformance.json`. Every other run of the script is on a tree built
  in a temporary directory, with copies of the script and of the two it
  imports, each run its own process. A fixture that cannot be read into a
  requirement exits 1 with the line that says why, and `conformance.json`
  stays as it was. `--check` exits 1 on a missing or stale profile, a
  `docs/version-pinning.md` that is gone or does not link the pinned
  `AIP-SPEC.md`, a citation that is no heading of `core.md`, a `notCovered`
  list without step 7, and a red self-test case. Two options together exit 2
  with the usage. The cases write nothing outside their temporary
  directories and read no network. The repository layout in
  `CONTRIBUTING.md` gains the module's line, which the module's last case
  reads. No fixture, script or workflow file changes.
- `scripts/test_capture_go_verifier.py` holds
  `scripts/capture_go_verifier.py` to what a run of it writes and tells a
  contributor. The script had no test module of its own: its `--self-test`
  alters copies of the published `README.md` and capture, and
  `scripts/test_script_options.py` holds its `-h`, `--help` and
  unknown-argument handling, and nothing held a run on any other output.
  Each case builds a git repository in a temporary directory, with a
  `README.md`, a `go.mod` and the files the command reads, all written by
  the case. No case runs the Go verifier: a stub stands in for the function
  that runs the command, or the `README.md` names a shell script of that
  tree and a `go` the case writes answers `go env`. The capture is the
  command's standard output byte for byte, and the sidecar gives the
  command, what it ran as, the input paths and their tree ids, the count of
  standard error lines, the summary line and the capture's hash, byte count
  and line count. A command that exits non-zero, does not start, prints no
  summary line last or prints bytes that are not UTF-8 exits 1 with the
  line that says why, and an earlier capture stays as it was; so does a
  tree whose Go release or tree ids cannot be read. A change to an input
  not yet committed is listed in the sidecar and named on the last line.
  The check passes on what a run wrote, and fails with one named line for a
  changed, shortened or missing capture, a missing or malformed sidecar,
  each member it compares, an input changed after the capture, and an
  excerpt that is not runs of the capture's lines in order. `--check` exits
  with a red self-test's status before it reads the tree, runs no command,
  and writes nothing. The cases read no file of `docs/captures/` and not
  this repository's `README.md`, write nothing outside their temporary
  directories, and read no network. The repository layout in
  `CONTRIBUTING.md` gains the module's line, which
  `scripts/check_readme_counts.py` requires of each test module the
  workflow's Python unit tests step runs; the module's last case reads that
  line and fails without it. No fixture, script or workflow file changes.
- `scripts/test_check_readme_counts.py` holds
  `scripts/check_readme_counts.py` to what a run of it tells a contributor.
  The script had no test module of its own: its self-test alters the sites
  of the published README, and `scripts/test_script_options.py` holds its
  `-h`, `--help` and unknown-argument handling, and nothing held its exit
  status and its lines on a tree other than this one. Each case of the
  module's class `Counts` calls `main()` of a copy of the script on a tree
  built in a temporary directory, and a case that ends without a call fails.
  The tree is a small `README.md` and the pages read with it, `COSIGNERS.md`,
  `CHANGELOG.md`, a fixture folder, a JCS vector, a key vector, a workflow,
  a `go.mod`, the sources and descriptions the script reads beside them,
  and a git repository of two commits that the tag cases tag. Counts that
  agree exit 0 with the line that says so. A
  pass, fail or fixture count the folder does not hold, an implementations
  row that is short or not a full pass, a layout or sibling-row count that
  is wrong or left out, a fixture-table row that is missing, repeated or
  for no fixture, a fixture or vector added or removed under a README that
  stays, and a `COSIGNERS.md` that is wrong or gone each exit 1 with the
  failure as its line reads. So does a count of
  the kit section that the fixtures do not hold, a count under its install
  line that `fixtures/` or the tree of the pinned commit does not hold, a
  Scope count of the fixtures that reach signature verification or of the
  ACCEPT fixtures with Ed25519 signatures only, and each of those sentences
  or sections left out. So does a criterion (c) claim the registry does not
  bear out, a trustScore called the algorithm's output, a version-pinning
  link at no commit, reproduction steps that differ from the generator, and
  a link that sends readers to a closed issue or leaves out the open
  tracker. So does a sentence on the repository's tags that the tags of the
  temporary repository do not bear out, and a tree with no repository is
  not held to it. Unless it is given `--self-test`, `main()` runs each check
  the script lists, and the cases hold the exit status and the line of what
  the checks report: a threshold row no fixture declares, a
  behavioralProfile note the fixtures do not bear out, a trigger sentence or a workflow that
  differs from the other, a key source, version label or Go requirement a
  site leaves out or misstates, a first commit of `@<commit>` the history
  does not bear out, an `@latest` command under a directory that held a
  `go.mod`, a first command, a difference by Go release or a running total
  `CHANGELOG.md` states, a source comment on a commit with no tag, a
  zero-dependency Python verifier, an RFC 8785 reference implementation, a
  TBS number that is no integer, a future field called signed, a gate said
  to run no outside code, a verifier leg a description leaves out, a script
  called a CI gate that no step runs, a directory, format or test module
  the layout leaves out, a toolchain minimum below the first command, a
  `pip install` line without its flag, a name the specification does not
  use, a version or date in `README.md` and a paragraph of it that is too
  long, and a file those checks read that is missing. The order in which a
  run lists its failures is not held. The module names,
  for a check of the script, one case that lists a failure of it, and one
  case runs each of those with its check reporting nothing, where it must
  fail. The script's list of checks is not held to the module's: a check
  with no case named for it that reports nothing on the tree, a check under
  another name and the checks in another order fail no case, and one case
  runs the script's list so changed to show it. A fixture that is not JSON never has `main()` say the counts
  match: as the script stands, the call ends on a `JSONDecodeError` one of
  its checks does not catch, with no list of failures, and the case passes
  on that or on an exit status 1 with the fixture named. The self-test
  alters the sites of the published README and builds git repositories of
  its own in the system's temporary directory. The module replaces it in the
  copy, before any case, by one that runs nothing; no case runs the copy as
  a program, and a case that gives `subprocess.run` a program other than git
  fails. Three
  cases hold what `main()` makes of the self-test's result, one of them
  under `--self-test`, where `main()` returns before it runs a check. The
  cases of `Counts` read none of this repository's README, fixtures or tags
  and none reaches the network; the files they write and the repository git
  keeps are in that temporary directory. The repository layout in
  `CONTRIBUTING.md` gains the module's line. The module's last case, of its
  class `TheLayout`, calls no `main()`: it reads that line from this
  repository's `CONTRIBUTING.md` and fails without it. No fixture, script
  or workflow file changes.
- `fixtures_test.go` and `answerkey_test.go` test the module's root package,
  which had no test file of its own. `Fixtures` holds each
  `fixtures/*.json` file on disk, byte for byte, and no other file.
  `AnswerKey` parses and has exactly one entry for each file in `Fixtures`
  and none for a file it lacks, and each entry expects `ACCEPT` or
  `REJECT[<category>]`. The list of fixtures is read from the folder, so
  adding a fixture needs no change to the tests.
  `scripts/capture_go_verifier.py` no longer counts a `_test.go` file at the
  module root among the paths `README.md`'s first command reads, since
  `go run` compiles none; `scripts/test_capture_go_verifier.py` holds that.
  No fixture, answer key or workflow file changes.

### Changed

- `README.md` says the bounty is closed. The section `## Bounty` keeps its
  heading, so links to it still work, and is one paragraph in place of the
  offer and its rules. `scripts/check_readme_counts.py` fails a `README.md`
  that offers a donation or an amount, or whose bounty section is missing or
  more than one paragraph. No fixture, verifier or workflow file changes.
- This file's opening paragraph, `docs/running-the-verifiers.md` and
  `docs/versioning.md` say the repository carries `v0.1.0`, its first Go
  version tag, on commit `da800d0`, where they said it has no Go version
  tag. `@latest` resolves to `v0.1.0`; a commit with no Go version tag
  still resolves to a pseudo-version. Three entries under `v0.1.0` that
  gave the repository's tags of their day in the present tense give them in
  the past. The comment on `versionLine` in
  `verifiers/go/verifier/verify.go` says the same, where it said what
  `@latest` and `@<commit>` resolve to until the tag.
  `docs/captures/go-verifier.txt` is unchanged byte for byte; its sidecar,
  `docs/captures/go-verifier.json`, records the new tree id of
  `verifiers/go/verifier`, so `scripts/capture_go_verifier.py --check`
  passes. No fixture or script changes, and nothing in a verifier but that
  comment.

### Fixed

- `atx-export` reads a credential's `trustScore` from the number as the
  credential writes it, digit for digit, to the value the Go reference
  verifier reads for the same bytes, whatever Go release builds the command
  (part of #402). It read the member with `encoding/json`'s float64 decode,
  which does not read every number of more than 800 digits to the value
  written, and which numbers it misreads depends on the Go release. The
  `trustScore` of `fixtures/v1_1-trust-score-long-literal-hybrid.json` is
  87.5 plus 10^-901, written with 903 digits. Built with go1.22.12, the
  release `go.mod` names, and with go1.23.12, go1.24.13, go1.25.6 and
  go1.26.3, the command read it as 8.75e-102: the bytes it checks the
  native signatures over held `0.000000` where the signed bytes hold
  `87.500000`, and neither of the fixture's two native signatures verified
  over them. Built with go1.27.4 it read that number as 87.5, and read the
  largest float64, written as 309 digits, 1000 zeros and `e-1000`, as about
  1.8e-201.

  What a person who exports a credential sees does not change. For a
  `trustScore` written this long, `atx-export --form vc` exited 3 and said
  the credential cannot hold the number as written, with the form RFC 8785
  writes it in, and it still does: that refusal comes before a native
  signature is read, and a number written in RFC 8785's form is short
  enough that every Go release reads it to its value. A number outside the
  IEEE 754 double range still exits 1 with the same message, and so does a
  `trustScore` that is not a number. What changes is the value inside the
  command, which its tests read: built with Go 1.22,
  `TestNativeSignaturesVerifyOverNativeBytes` failed with `native signature
  0 (Ed25519) does not verify` and `native signature 1 (ML-DSA-65) does not
  verify` for that fixture, and it passes now.

  `cmd/atx-export/trustscore_test.go` holds the reading: the fixture's two
  native signatures verify over the bytes of the v1.1 hybrid baseline, and
  each literal of a table (short, 903 digits, with an exponent, just inside
  and just outside the float64 range, the last two written long as well) is
  read to the float64 the reference verifier reads, shown by that verifier
  verifying a signature made over the command's bytes, or is refused where
  the verifier refuses it. `scripts/test_atx_export_trust_score.py` runs
  those tests with the `go` command on the PATH, so the repository's unit
  tests fail without the change; `CONTRIBUTING.md` gains its line. No
  fixture, schema, verifier or workflow file changes.

## v0.1.0

### Added

- A MUST-ACCEPT fixture built by the generator,
  `fixtures/v1_1-trust-score-long-literal-hybrid.json`, pins how a verifier
  reads a `trustScore` written with more digits than a float64 holds (#308).
  It is the `v1_1-baseline-valid-hybrid.json` credential, both signatures
  byte for byte, with its 87.5 written as `875`, 899 zeros, `1` and
  `e-901`: 903 digits whose value is 87.5 plus 10^-901. The signed payload
  carries `trustScore` with six fractional digits (core.md §1.3a.2 rule 3),
  `87.500000` whether that value is rounded to a float64 first or formatted
  from every digit written. Both reference verifiers accept it and print the
  same bytes. `strconv.ParseFloat` in go1.26.3 reads the literal as
  8.75e-102, which formats to `0.000000`, so a verifier that reads
  `trustScore` with it rejects the credential as `SIGNATURE_INVALID`.
  No existing fixture's bytes change; the manifest
  gains one line, and `conformance.json` and the capture under
  `docs/captures/` are regenerated. The fixture counts in README.md,
  COSIGNERS.md, CONTRIBUTING.md, `docs/` and the interop kit's tests go up
  by one. `atx-export --form vc` refuses to re-sign the fixture's
  credential, since RFC 8785 writes its `trustScore` as 87.5, and a test
  pins that reason. `scripts/test_trust_score_long_literal.py` holds the
  fixture to the literal and to the baseline, and its lines in
  `MANIFEST.sha256` and `conformance.json` to the fixture, and runs both
  reference verifiers on it.
- Both reference verifiers reject a credential whose `atcVersion` is 1.1
  and that declares no ML-DSA-65 signature, as `SIGNATURE_INVALID`, whether
  or not the signatures it declares verify
  (opena2a-standards/atx-spec#44; core.md §1.3 step 5 and §13,
  Cryptographic agility). `signatures` is outside the signed bytes, so
  until now deleting the ML-DSA-65 entry of a hybrid credential left a
  credential both verifiers accepted. `atcVersion` 1.0 is not constrained.
  The rule changes the verdict ten fixtures pinned, and a fixture whose
  expected outcome changes ships under a new name, so ten fixture names
  leave the suite and ten enter it; the count stays at 58, with 12 pinned
  ACCEPT where there were 13:
  - `fixtures/v1_1-ed25519-only.json`, MUST-REJECT, is the
    `v1_1-baseline-valid-hybrid.json` credential with its ML-DSA-65 entry
    deleted. It carries the credential and the Ed25519 signature of
    `v1_1-baseline-valid.json`, which pinned ACCEPT and is removed.
  - `v1_1-declared-purpose-valid-hybrid.json`,
    `v1_1-declared-purpose-empty-whitespace-hybrid.json`,
    `v1_1-declared-purpose-integer-signed-hybrid.json`,
    `v1_1-no-transparency-log-index-hybrid.json` and
    `v1_1-two-authority-cosignature-hybrid.json`, MUST-ACCEPT, are the
    fixtures of those names without `-hybrid`, which are removed, each
    with an ML-DSA-65 signature over the same `JCS(TBS)` beside its
    Ed25519 signatures and the ML-DSA-65 key in its verifier state.
  - `v1_1-cosigner-named-not-signed-hybrid.json`,
    `v1_1-one-authority-threshold-keys-hybrid.json`,
    `v1_1-one-key-under-two-dids-hybrid.json` and
    `v1_1-own-key-labelled-as-cosigner-hybrid.json`, MUST-REJECT as
    `INSUFFICIENT_SIGNER_AUTHORITIES`, replace the fixtures of those names
    without `-hybrid` the same way, so step 5 passes them and they still
    pin the count of §1.3 step 7.

  `fixtures/threshold-2of3-cosignature.json` changes in its `description`
  only, which names one of the renamed fixtures. The other `v1_1-*`
  fixtures that pin a rejection still carry Ed25519 signatures only. Each
  is rejected with the category it pins, at a rule that comes before the
  new one, but a verifier that lacks the rule such a fixture pins now
  still rejects it for declaring no ML-DSA-65 entry; hybrid versions of
  those fixtures are not in this change. `cmd/atx-export` still signs a
  native 1.1 credential with Ed25519 alone. The benchmarks time three
  fixtures, there being no accepted 1.1 credential signed with Ed25519
  alone.
- A MUST-ACCEPT fixture built by the generator,
  `fixtures/threshold-2of3-required-met.json`, pins a signature threshold
  that its credential meets (#409). It is the credential of
  `fixtures/threshold-2of3-cosignature.json` cut to its first two
  signatures, the primary's (`#key-1`) and the first cosigner's (`#key-2`),
  each that fixture's signature byte for byte, under the verifier state of
  `fixtures/threshold-1of3-cosignature.json`: the issuer's three Ed25519 keys
  and `"requiredSignatures": 2`. Both reference verifiers accept it and
  print the same bytes. With `threshold-1of3-cosignature.json`, the
  negative case of the pair, the suite now fails a verifier that rejects
  every credential whose verifier state sets `requiredSignatures` as well as
  one that reads no threshold. No existing fixture's bytes change; the
  manifest gains one line, and `conformance.json` and the capture under
  `docs/captures/` are regenerated. The `notCovered` entry for core.md §3.1
  step 8 now names the gap that remains: no fixture carries one key's
  signature twice under a threshold, which the unit tests of both reference
  verifiers pin. The fixture counts in README.md, COSIGNERS.md,
  CONTRIBUTING.md, `docs/continuous-verification.md`,
  `docs/sibling-repositories.md` and the interop kit's tests go up by one
  (the sibling row's v1.0 count with them), as do the counts `docs/scope.md`
  gives for fixtures that reach signature verification and for ACCEPT
  fixtures signed with Ed25519 alone. `docs/fixtures.md` lists the fixture
  and records, one line each, the decisions the pair rests on.
  `scripts/test_threshold_pair.py` holds the pair and the `notCovered`
  entry to each other and runs both reference verifiers on the pair.

- `.github/workflows/conformance.yml` runs
  `scripts/check_fixture_immutability.py --self-test` and then
  `scripts/check_fixture_immutability.py`, before the fixture byte-pin, and
  its checkout fetches full history (`fetch-depth: 0`) so the merge base of
  `HEAD` and `origin/main`, or on a push to `main` the parent of `HEAD`, is
  in the clone. A pull request that changes the `atx`, `verifierState` or
  `expected` member of an existing fixture name now fails CI, where the
  check was run by hand (#153). No fixture changes.
- `python3 scripts/kit/test/test_kit.py --offline` measures on macOS and on
  Linux, on the commit checked out, whether the reference verifiers run
  with the network denied, as `docs/network.md` says they do. It denies the
  network with `sandbox-exec` on macOS, and on Linux with
  `unshare --user --net`, which runs each command in a new user and network
  namespace. It checks that a listener on 127.0.0.1 is reachable outside the
  denial and refused inside it, and that inside it a UDP socket cannot be
  connected to 192.0.2.1 or to 2001:db8::1; builds `atx-verify` and the Go
  verifier from a copy of the commit with `go build`, and installs the
  Python verifier from the wheels `requirements.lock` pins; then runs
  `atx-verify` over its embedded fixtures and over `fixtures/`, the kit's
  `./verify` launcher, the Go verifier and the Python verifier with the
  network denied and with it allowed. Each run must exit 0 with the network
  denied, end with the summary line of every fixture passing, and print the
  same standard output both ways; the same checks refuse three stand-in
  verifiers, one of them a verifier that exits 1 when it cannot connect to
  127.0.0.1. With `--log <folder>`, a new or empty folder, it keeps the
  record of the run there: `offline.log` names the commit it copied, the
  time and the system, and holds the line of each cell and the command of
  each run, and beside it each run's standard output and standard error,
  with the network denied and with it allowed. It then reads the folder
  back, and refuses altered copies of it. The control's line says how the
  connection to 127.0.0.1 was refused inside the denial. With
  `--commit <commit>`, a tag, a branch or a sha of this repository, it
  measures that commit's verifiers over that commit's fixtures with the
  checks of the commit checked out, and `offline.log` names both commits;
  `--commit` without `--offline`, with no commit after it, or naming no
  commit of this repository exits 2 before any check runs. Run so on the
  commit the kit release `kit-2026-11-14` carries, a38e000, each of its
  five verifier runs passed every fixture of that commit with the network
  denied, on macOS and on Linux. With `--kit <folder>`, an unpacked
  interop day kit, it measures the kit's own files instead, with neither
  git nor Go: it installs the Python verifier from the kit's wheels with
  the network denied, then runs the kit's `atx-verify` for the machine,
  its `./verify` launcher and the Python verifier with the network denied
  and allowed, and with the network denied `./verify` must print the
  kit's capture for that machine when the kit holds one. Run so on the kit
  of the release `kit-2026-11-14`, it passed 14 of 14 cells on macOS on
  arm64, in containers on Linux on arm64 and on amd64, and in a virtual
  machine on Linux on arm64 that had no network adapter, each of the four
  runs passing every fixture of the kit with the network denied.
  `docs/network.md` names the check. No fixture, verifier or module
  dependency changed.
- `atx-verify` with no argument, run at a terminal, ends with a `Next:` line
  below the summary line when every fixture passes. The line links to the
  README section "Try your verifier in two minutes", which installs the
  interop kit and points it at a verifier of the reader's own. It is written
  to standard error, and only when standard error is a terminal: the report
  on standard output is unchanged, and a run whose standard error is a pipe
  or a file writes nothing it did not write before.
  `cmd/atx-verify/main_test.go` holds the line, its link to that README
  heading, and the output of a piped run. `docs/captures/go-verifier.json`
  is taken again for the new `cmd/atx-verify` tree, and
  `docs/captures/go-verifier.txt` is unchanged. No fixture, verifier result
  or module dependency changed.
- `docs/network.md` names what building the Go verifier and installing the
  Python verifier's packages fetch: the modules `go.mod` requires
  (`github.com/cloudflare/circl v1.6.2`, `github.com/gowebpki/jcs v1.0.1`
  and `golang.org/x/sys v0.28.0`), the atx-conformance module itself and the
  checksum database lookups when `go run` or `go install` names a version,
  and the Python packages `cryptography`, `dilithium-py`, `cffi` and
  `pycparser`, with the releases `requirements.lock` pins for the kit. It
  says running a reference verifier makes no network request, and lists the
  runs on macOS and Linux that measured it with the network denied; Windows
  is listed as not measured. The kit's first-run screen names the page in
  its network sentence, and `scripts/kit/test/test_kit.py --ci` holds the
  page to `go.mod` and the lock, and the reference verifiers' sources to
  importing no network package. No fixture, verifier or module dependency
  changed.
- `conformance.json` lists resource attestation statements under
  `notCovered`, generated from the new entry in
  `scripts/conformance_profile.py`: no fixture is a resource attestation
  statement, and the fixture format has no member that carries one. The
  entry first cited them as ATX `core.md` §1.6. `core.md` at the pinned
  atx-spec commit has no §1.6 and states no requirement on them, so the
  entry now says that instead of citing the section (#392). It stays,
  naming the number, because the Coverage paragraph of `core.md` on the
  atx-spec main branch names §1.6 as the section this list cites, and the
  family's spec-drift check holds the section numbers of the two equal;
  the list and that paragraph drop the number together.
  `scripts/test_not_covered_sections.py` holds each section number a
  `notCovered` item names to a heading of the vendored `core.md`, unless
  the item says `core.md` has no such section.
- `atx-verify --verifier "<command>"` and `atx-verify --verifier-url <url>`
  send each embedded fixture to an outside verifier and compare its
  verdicts with the answer key in `conformance.json`; `--report <dir>` writes
  `atx-interop-report.json` and `atx-interop-report.md`. With none of the new
  options, atx-verify's output is unchanged. On macOS 26, a binary built with
  Go 1.22 stops at start with a dyld error, also with none of the new options,
  because the kit's `net/http` import links system frameworks; built with
  Go 1.23 or later it runs. `atx-tour` stops the same way under Go 1.22 on
  macOS 26, `go run ./cmd/atx-tour` included, and runs under Go 1.23 or later.
  `answerkey.go` embeds
  `conformance.json` and `MANIFEST.sha256` in the module's root package. No
  fixture, expected verdict, verifier logic, schema or module dependency changed.
- `examples/wrap-verifier.sh` and `examples/serve_verifier.py` put a verifier
  behind the kit's contract without editing it.
- `cmd/atx-tour` is a guided tour of the suite, run from a clone. Its pre-flight
  (`--check`) runs every step with the network blocked and decides which steps
  the tour shows.
- `atx-tour --demo <path>` runs steps 6 and 7 against a checkout of the
  delegation demo, and `--matrix <path>` runs step 8 against a checkout of the
  agent threat matrix; each is hidden with its reason when the checkout is not ready.
  The demo's launcher runs outside the tour's sandbox; the steps check its
  connection log.
- Two fixtures built by the generator name the credential subject under
  the `did:web` DID method. `fixtures/foreign-did-method-valid.json` is the
  `baseline-valid-hybrid.json` credential (ATX v1.0) with `agentDid`
  `did:web:platform.example:agents:billing-agent` and `publisherDid`
  `did:web:platform.example`, signed with both suites by the trusted
  issuer `did:opena2a:authority:opena2a.org`, and expects `ACCEPT`.
  `fixtures/foreign-did-method-altered-after-signing.json` is the same
  credential with `agentDid` changed after signing to
  `did:web:platform.example:agents:other-agent`, and expects
  `REJECT [SIGNATURE_INVALID]` with a reason containing `signature`. Both
  reference verifiers report the expected outcome on each with no change to
  them. The 41 existing fixtures and their `MANIFEST.sha256` lines are
  byte-identical; the manifest gains two lines. `conformance.json` and the
  capture under `docs/captures/` are regenerated; the capture gains the
  fixtures' eight lines, and its summary line's pass and fixture counts go
  from 41 to 43. The fixture counts in README.md (the first command's
  summary line, the expected output and the implementation table),
  COSIGNERS.md, CONTRIBUTING.md, `docs/continuous-verification.md` and
  `docs/sibling-repositories.md` go from 41 to 43 (the sibling row's v1.0
  count from 12 to 14), the count of fixtures reaching signature
  verification in `docs/scope.md` goes from 32 of 41 to 34 of 43 and its
  count of ACCEPT fixtures from 9 to 10, and `docs/fixtures.md` gains a row
  for each. The fixture, accept and reject counts of the kit's self-tests
  in `interop/run_test.go` go from 41, 9 and 32 to 43, 10 and 33.
  README.md's kit section keeps 9 agree and 32 accepted what must fail:
  those are the counts of the kit at commit `4f70281`, which its install
  line pins.
- `fixtures/expired-beyond-skew.json`, built by the generator, is the
  `baseline-valid.json` credential (ATX v1.0) with `expiresAt`
  `2026-05-23T23:58:59Z`, 61 seconds before the pinned verifier clock
  `2026-05-24T00:00:00Z`, signed over that value, and expects
  `REJECT [EXPIRED]` with a reason containing `expired`. core.md §1.3 step 2
  evaluates expiry within the family clock-skew bound of ATP §10.2, under
  which a verifier tolerates at most 60 seconds of skew, so the credential
  is expired at every tolerance the bound allows. Both reference verifiers
  read the clock at the expiry step alone, so moving a fixture's clock back
  stands in for a verifier that tolerates that much skew: moved back 61
  seconds, and 3600, the 43 fixtures before this one passed in both
  verifiers, and this one fails in both; moved back 60 seconds, every
  fixture passes in both. A test in `verifiers/go/verifier` runs the fixture
  at its clock moved back by each whole second from 0 to 61: rejected as
  `EXPIRED` from 0 to 60, accepted at 61, where the clock equals
  `expiresAt`. Both reference verifiers report the expected outcome with no
  change to them. The 43 existing fixtures and their `MANIFEST.sha256` lines
  are byte-identical; the manifest gains one line. The fixture cites
  ATP-SPEC.md §10.2 at commit `e6b4e29`, which `docs/version-pinning.md`
  gains a row for. `conformance.json` and the capture under `docs/captures/`
  are regenerated; the capture gains the fixture's three lines, and its
  summary line's pass and fixture counts go from 43 to 44. The fixture
  counts in README.md (the first command's summary line, the expected
  output and the implementation table), COSIGNERS.md, CONTRIBUTING.md,
  `docs/continuous-verification.md` and `docs/sibling-repositories.md` go
  from 43 to 44 (the sibling row's v1.0 count from 14 to 15), the count of
  fixtures reaching signature verification in `docs/scope.md` goes from 34
  of 43 to 34 of 44, `docs/scope.md` gains a row for the bound, and
  `docs/fixtures.md` gains a row. The fixture, accept and reject counts of
  the kit's self-tests in `interop/run_test.go` go from 43, 10 and 33 to
  44, 10 and 34.
- Three fixtures, built by the generator, hold a v1.1 `scanSummary` to the
  six members the credential schema of core.md §1.1 gives it.
  `fixtures/v1_1-scan-summary-extra-member.json` is the v1.1 baseline with
  a seventh `scanSummary` member, `extra` `"x"`, written after signing.
  `fixtures/v1_1-scan-summary-extra-member-signed.json` carries the same
  member with an Ed25519 signature over `JCS(TBS)` holding it as written,
  so a verifier that writes every `scanSummary` member it reads into
  `JCS(TBS)` verifies that signature.
  `fixtures/v1_1-scan-summary-case-variant-member.json` is the v1.1
  baseline with `scanSummary.criticalFindings` renamed `CriticalFindings`
  after signing, the value 0 unchanged. Each expects
  `REJECT [SIGNATURE_INVALID]` with a reason containing `signature`. Before
  the change to the verifiers under Changed, both reference verifiers
  accepted the first and the third, and rejected the second because its
  signature did not verify over the six members they project. The 44
  existing fixtures and their `MANIFEST.sha256` lines are byte-identical;
  the manifest gains three lines. `scripts/schema_validation.py` pins the
  schema errors each fails on: one `additionalProperties` error at
  `scanSummary` naming `extra` for the first two, and for the third that
  error naming `CriticalFindings` and the `required` error for
  `criticalFindings`. `conformance.json` and the capture under
  `docs/captures/` are regenerated; the capture gains the fixtures' nine
  lines, and its summary line's pass and fixture counts go from 44 to 47.
  The fixture counts in README.md (the first command's summary line, the
  expected output and the implementation table), COSIGNERS.md,
  CONTRIBUTING.md, `docs/continuous-verification.md` and
  `docs/sibling-repositories.md` go from 44 to 47 (the sibling row's v1.1
  count from 29 to 32), the count of fixtures reaching signature
  verification in `docs/scope.md` goes from 34 of 44 to 37 of 47,
  `docs/fixtures.md` gains a row for each, and the reproduction steps in
  `docs/reproducing-the-fixtures.md` name the payload the second is signed
  over, `canonicalPayloadV11WithScanSummaryMember`. The fixture, accept and
  reject counts of the kit's self-tests in `interop/run_test.go` go from
  44, 10 and 34 to 47, 10 and 37 (#277).
- A benchmark for each reference verifier. `BenchmarkVerify` in
  `verifiers/go/verifier/verify_bench_test.go` and
  `verifiers/python/bench_verify.py` time the verification of one
  credential on the baseline credential of ATX v1.0 and of v1.1, each
  signed with Ed25519 alone and with Ed25519 plus ML-DSA-65.
  `scripts/bench_report.py` runs both and prints each figure on a line of
  its own with the benchmark's name, the commit of the checkout, the CPU
  model and the number of logical CPUs; no exit status depends on a figure.
  `docs/running-the-verifiers.md` gains a section, "Benchmarks". No
  fixture, expected verdict, verifier logic, schema or module dependency
  changed.
- Five fixtures, built by the generator, exercise the distinct
  signer-authority count of atx-spec `core.md` §1.3 step 7. The fixture
  format gains `verifierState.requiredTrustLevel`, the trust level the
  relying party requires (`schemas/fixture-v1.schema.json`: an integer from
  0 to 4, absent meaning none), and the reject category
  `INSUFFICIENT_SIGNER_AUTHORITIES`. Each fixture carries one ATX v1.1
  credential at `trustLevel` 3 whose signed `issuerChain` names the partner
  authority and the primary authority, under a verifier state that trusts
  both and sets `requiredTrustLevel` 3.
  `fixtures/v1_1-two-authority-cosignature.json`, signed by both
  authorities, expects `ACCEPT`.
  `fixtures/v1_1-cosigner-named-not-signed.json` (the primary's signature
  alone), `fixtures/v1_1-one-authority-threshold-keys.json` (three keys of
  the primary), `fixtures/v1_1-one-key-under-two-dids.json` (the primary
  key's signature under its own `keyId` and under a partner `keyId` that
  publishes the same key) and
  `fixtures/v1_1-own-key-labelled-as-cosigner.json` (a second primary key's
  signature carrying the partner's `keyId`) each expect
  `REJECT [INSUFFICIENT_SIGNER_AUTHORITIES]` with a reason containing
  `distinct signer authorities`. Before the change to the verifiers under
  Changed, both reference verifiers accepted each of the four.
  `vectors/issuer-primary-under-partner-did.json` holds the primary's
  public key as `partner.example` publishes it, and no seed. The 47
  existing fixtures keep their credential, signatures, verifier
  state and expected outcome; the description of
  `fixtures/threshold-2of3-cosignature.json` is corrected (under Changed),
  so its `MANIFEST.sha256` line changes, and the manifest gains five lines.
  `conformance.json` and the capture under `docs/captures/` are
  regenerated; the capture's summary line's pass and fixture counts go from
  47 to 52. The fixture counts in README.md (the first command's summary
  line, the expected output and the implementation table), COSIGNERS.md,
  CONTRIBUTING.md, `docs/continuous-verification.md` and
  `docs/sibling-repositories.md` go from 47 to 52 (the sibling row's v1.1
  count from 32 to 37), the count of fixtures reaching signature
  verification in `docs/scope.md` goes from 37 of 47 to 42 of 52 and its
  count of ACCEPT fixtures signed with Ed25519 alone from 7 of 10 to 8 of
  11, `docs/fixtures.md` gains a row for each and a section, "Required
  trust level: the distinct signer-authority count", and the reproduction
  steps in `docs/reproducing-the-fixtures.md` name the vector that holds no
  seed and the two fixtures that relabel a signature entry after signing.
  The fixture, accept and reject counts of the kit's self-tests in
  `interop/run_test.go` go from 47, 10 and 37 to 52, 11 and 41.
- `scripts/check_step7_coverage.py` fails when `conformance.json` lists
  §1.3 step 7 under `notCovered` and the Coverage paragraph of the vendored
  `core.md` does not list it among the requirements no fixture exercises,
  or the other way round, and, once neither lists it, unless a fixture with
  `verifierState.requiredTrustLevel` 3 or higher expects `ACCEPT` and
  another expects `REJECT [INSUFFICIENT_SIGNER_AUTHORITIES]`.
  `scripts/conformance_profile.py --check` runs its self-test and check
  after those of `scripts/check_spec_refs.py`.
- Five fixtures, built by the generator, exercise the revocation list a
  verifier holds (atx-spec `core.md` §1.3 step 6): its dates, read within
  the family clock-skew bound of ATP §10.2, at most 60 seconds; the order of
  its entries and its dates; and a list required and not held. Each carries
  the `fixtures/v1_1-baseline-valid-hybrid.json` credential byte for byte,
  and only its verifier state differs from that fixture's.
  `fixtures/v1_1-crl-fresh-agent-absent-hybrid.json`, a current list that
  names another agent, expects `ACCEPT`.
  `fixtures/v1_1-crl-past-nextupdate-beyond-skew-hybrid.json`, a list whose
  `nextUpdate` is 61 seconds before the verifier clock, and
  `fixtures/v1_1-crl-issued-after-clock-beyond-skew-hybrid.json`, a list
  whose `issuedAt` is 61 seconds after it, each naming another agent, expect
  `REJECT [REVOCATION_UNKNOWN]` with a reason containing `nextUpdate` and
  `issuedAt` respectively.
  `fixtures/v1_1-crl-past-nextupdate-lists-agent-hybrid.json`, the first of
  those lists naming the credential's agent, expects `REJECT [REVOKED]` with
  a reason containing `CRL`.
  `fixtures/v1_1-crl-required-none-held-hybrid.json`, a verifier state that
  holds no list and sets `revocationListRequired`,
  expects `REJECT [REVOCATION_UNKNOWN]` with a reason containing
  `no revocation list`. `schemas/fixture-v1.schema.json` gains two members
  and one enum value, a minor version of the fixture format
  (`docs/versioning.md`): `verifierState.revocationListRequired`, a boolean
  that, absent or false, leaves a fixture with no `crl` outside step 6; a
  `description` of `verifierState.crl.signature`, which says the reference
  verifiers do not verify it; and the reject category `REVOCATION_UNKNOWN`.
  The 52 existing fixtures and their `MANIFEST.sha256` lines are
  byte-identical; the manifest gains five lines. `conformance.json` and the
  capture under `docs/captures/` are regenerated; the capture's summary
  line's pass and fixture counts go from 52 to 57, and the reason of the
  `notCovered` entry for `core.md` §3.3 names the fixture that pins a
  list's `nextUpdate` and the window counted from the verifier's own fetch,
  which no fixture exercises. The fixture counts in README.md (the first
  command's summary line, the count beside the pinned install command, the
  expected output and the implementation table), COSIGNERS.md,
  CONTRIBUTING.md, `docs/continuous-verification.md` and
  `docs/sibling-repositories.md` go from 52 to 57 (the sibling row's v1.1
  count from 37 to 42), the count of fixtures reaching signature
  verification in `docs/scope.md` goes from 42 of 52 to 43 of 57 and its
  count of ACCEPT fixtures signed with Ed25519 alone from 8 of 11 to 8 of
  12, `docs/scope.md` gains two rows and lists the list's `signature` among
  what the suite does not verify, and `docs/fixtures.md` gains a row for
  each, a sentence on the `revoked.json` row and a section, "Revocation
  lists: freshness and a list required". The fixture, accept and reject
  counts of the kit's self-tests in `interop/run_test.go` go from 52, 11 and
  41 to 57, 12 and 45.
- `atx-export --form vc <fixture>` writes the credential of a native fixture
  as a W3C Verifiable Credential 2.0 with one `eddsa-jcs-2022` Data Integrity
  proof, signed with the suite's published test keys, the same bytes on every
  run; `--mldsa65-proof` adds a second proof with the experimental
  `mldsa65-jcs-2024` suite, as the 2026-03-01 revision of the W3C
  Quantum-Resistant Cryptosuites Editor's Draft defines it (later revisions
  leave the ML-DSA-65 suites out). This is a draft form, and its description
  is not yet published. It signs nothing, and exits 3, when a native
  signature does not verify over the native bytes, or when an ATX v1.1
  credential's `behavioralProfile` or `scanSummary` holds a member those
  bytes leave out (a `scanSummary` member named `techniques` is one, even
  when it is null or an empty array), or when an ATX v1.1 credential writes
  a number those bytes do not hold as written: an integer of the signed
  members whose magnitude is above 2^53-1, or a `declaredPurpose` number
  written with a fraction or an exponent part. RFC 8785 writes such a number
  as the double nearest it (9007199254740993 as 9007199254740992, `1e3` as
  1000), so the native signatures verify whichever of the two the credential
  writes; both reference verifiers reject such a credential as
  `SIGNATURE_INVALID`, and the command's message names the member and the
  number as the Go verifier's reason does. A number outside the IEEE 754
  double range, `1e400` for one, makes a fixture the command cannot read,
  and it exits 1 naming the member and the number. The range is decided on
  the digits as written, so 1 followed by 1000 zeros and `e-650`, whose
  value is 10^350, is outside it whatever Go release builds the command;
  the RFC 8785 library reads that literal as 1e+149 built with Go 1.22.0 or
  Go 1.26.3. It signs nothing, and exits 3, when the credential, of either
  atcVersion, holds a number that RFC 8785, the form the credential is
  written in, writes in another form: RFC 8785 writes each number as the
  IEEE 754 double nearest it, so an ATX v1.0 `trustLevel` of
  9007199254740993, which the native signature covers digit for digit,
  would be written as 9007199254740992, a `trustScore` of -0 as 0, and a
  `declaredPurpose` number `1e3` as 1000. Its message names the number, its
  member and the form RFC 8785 writes it in. `issuedAt` and `expiresAt` are
  read as the Go reference verifier reads a timestamp, whatever Go release
  builds the command: one written with a JSON escape, which encoding/json
  reads into a plain `time.Time` built with Go 1.27.0, or with a time zone
  offset hour above 24 or minute above 60, which it reads built with Go
  1.22.0, makes a fixture the command cannot read, and it exits 1 with that
  verifier's reason.
  So does the `declaredPurpose` of an ATX v1.1 credential that holds an
  unpaired UTF-16 surrogate escape. RFC 8785 refuses a string that holds a
  lone surrogate, and the library that computes the native bytes reads such
  an escape and a `\u` escape directly after it as a single U+FFFD, so a
  native signature made over a `declaredPurpose` that holds U+FFFD verifies
  a credential that writes the two escapes in its place, where another JSON
  reader reads U+FFFD and the second escape's character; both reference
  verifiers reject such a credential as `VERIFIER_CONFIG_ERROR`, and the
  command's message names the escape as the Go verifier's reason does.
  It signs nothing, and exits 3, as well when an ATX v1.1 credential's
  `behavioralProfile` holds null for `checksum`, `generatedAt` or
  `observationDays`, or lacks one of them. The native bytes hold that
  member's zero value (an empty `checksum`, the `generatedAt`
  `0001-01-01T00:00:00Z`, the `observationDays` 0), so a native signature
  made over the zero value verifies a credential that does not write it;
  both reference verifiers reject such a credential as `SIGNATURE_INVALID`,
  and the command's message describes the profile as the Go verifier's
  reason does. The same refusal meets a `generatedAt` that the build of the
  command reads and the reference verifiers do not read as a timestamp: a
  time zone offset with an hour above 24 or a minute above 60, which a
  build with Go 1.22 reads, and a timestamp written with a JSON escape,
  which a build with Go 1.27 reads.
  `@digitalbazaar/vc` 7.3.0 with
  `@digitalbazaar/eddsa-jcs-2022-cryptosuite` 1.0.0 verified the output for
  each ACCEPT fixture; on the output with `--mldsa65-proof` it checked the
  Ed25519 proof only. No fixture, expected verdict, verifier, schema or
  module dependency changed.

### Changed

- Both reference verifiers read a revocation list entry that names the
  agent by `agentDid`, and look it up by the credential's `agentDid`, the
  key core.md §1.3 step 6 names (atx-spec#49). That is the entry of
  ATP-SPEC §8.1, whose members are `agentDid`, `revokedAt`, `reason`,
  `revokedByKeyId` and, optionally, `transparencyLogIndex`; the verifiers
  decode all five, so one outside its type fails to load the fixture, and
  an entry without a `transparencyLogIndex` revokes as one with it does.
  They read an entry that names the agent by `agentId` as before, compared
  with the credential's `agentId`: each fixture whose verifier state holds
  a list writes its entries that way, and none of their bytes or verdicts
  changes. Until now the verifiers read `agentId`
  alone, so a credential whose agent an `agentDid` entry lists was
  accepted. A list with an entry that names the agent by neither member
  (absent, null or `""`), or by both, is refused as `VERIFIER_CONFIG_ERROR`
  before any step reads the credential, with a reason that gives the
  entry's index (`bad crl entry 0: it names neither agentDid nor agentId`):
  an entry a verifier cannot match to an agent is not skipped, since
  skipping it keeps a revoked agent trusted. Such an entry was skipped
  before, unless the credential's `agentId` was empty too.
  `schemas/fixture-v1.schema.json` allows a `verifierState.crl` entry in
  either form and no other; the format stays `fixture-v1`, a field added.
  `TestRevocationEntryNamesTheAgentByDID`,
  `RevocationEntryNamesTheAgentByDid` in `test_verify.py` and
  `scripts/test_revocation_entry_agent_did.py` build their fixtures from
  `fixtures/revoked-crl-only.json` in the test: listed by `agentDid`
  rejects as `REVOKED`, a list naming another `agentDid` does not revoke,
  and an entry naming neither is refused; the last runs both verifiers and
  holds their output to the same bytes. `scripts/schema_validation.py`'s
  self-test adds five cases. The sidecar of the capture under
  `docs/captures/` records the Go verifier's tree as it now is; the capture
  itself is unchanged. No file under `fixtures/` changes: a fixture
  whose list is written in the `agentDid` form is still to be added, under
  a new name.
- `docs/versioning.md` "Versioning and stability" says the fixture format
  is stable between commits, and that the patch, minor and major version
  bumps it names apply from the repository's first Go version tag,
  `v0.1.0` (#153). It said the format is stable across patch revisions of
  this repository, and that adding a field is a minor and renaming or
  removing one a major version bump, while this file said the repository
  carried no Go version tag and a consumer pins it at a commit. Until that
  tag, a field added kept the format `fixture-v1`, and a field renamed or
  removed was to ship it as `fixture-v2` under its own schema file and
  `$schema` URI. The fixtures' `$schema` already names an address that
  resolves, the schema file on `main` (#154). No fixture, verifier or
  script changes.
- Both reference verifiers print fixture fields and file names with control characters escaped.
- Reason lines write the credential's `issuerDid`, signature `algorithm` and
  `keyId` in double quotes, escaped as Go's `strconv.QuoteToASCII` escapes
  them, so both verifiers print the same bytes.
- README.md states above its first command the toolchain each verifier
  needs, Go 1.22 or later and Python 3.11 or later, the minimums the
  dependency lists of `docs/running-the-verifiers.md` state (#305). Its
  paragraph on how `@latest` and the `@<commit>` forms resolve through the
  Go module proxy moved to that page, under "Which version `go run`
  fetches", which also says what a pseudo-version is; README.md keeps a
  sentence on what `@latest` resolves to and a link to that section. The
  Python verifier's install line in README.md, that page and COSIGNERS.md
  passes `--disable-pip-version-check`: in a new virtual environment with
  pip 26.0, the line without it wrote two `[notice]` lines to standard
  error, that pip 26.3 was available and how to upgrade, and with it wrote
  nothing there. `scripts/check_readme_counts.py` holds the text above
  README.md's first command to the minimums those lists state, and each
  `pip install` line in a fenced block of the README, its pages and
  COSIGNERS.md to the flag. Its self-test adds 21 cases. No fixture or
  verifier changes.
- README.md says each fixture bundles an ATX, the name the vendored
  specification text `schemas/vendor/atx-spec/core.md` gives the
  credential, where it said an Agent Trust Credential, a name core.md does
  not use (#315). The wire names `atcVersion` and the
  `Agent-Trust-Credential` header are unchanged.
  `scripts/check_readme_counts.py` holds each `Agent Trust <word>` name in
  the README and its pages to the names core.md uses, Agent Trust
  eXtension and Agent Trust Protocol; a name written with hyphens is not
  held. Its self-test adds 9 cases. No fixture or verifier changes.
- Both reference verifiers reject a v1.1 credential whose `scanSummary`
  holds a member under a name other than `hma`, `criticalFindings`,
  `highFindings`, `secretless`, `cryptoServe` and `oasbLevel`, the names
  compared exactly, as `SIGNATURE_INVALID` before they read a signature,
  with the reason
  `no signature covers scanSummary, which holds a member other than its six`
  (#277). The credential schema core.md §1.1 points to gives `scanSummary`
  those six members (`additionalProperties` false), so `JCS(TBS)` has no
  value for any other. The Go verifier decoded `scanSummary` with
  `encoding/json`, which matches a member name to its field
  case-insensitively and drops a member it has no field for, and the
  Python verifier read the names the same way, so the v1.1 baseline
  verified carrying a seventh member or `criticalFindings` under the name
  `CriticalFindings`. A `scanSummary` holding only the six names keeps the
  reason
  `no signature covers scanSummary, which holds a member outside its type or is not an object`
  for a member outside its type, as does one that is not an object; one
  holding a name outside the six and a member outside its type reports the
  name. The projection into `JCS(TBS)` is unchanged: the baseline with a
  seventh member or with `CriticalFindings` still projects the six members
  it signs, and the refusal comes before a signature over it is read. At
  this pin of the vendored specification a member under any other name is
  refused, `techniques` included; the set of names widens to admit
  `techniques` when the vendored specification is re-pinned at a revision
  that defines it. `verifiers/python/test_verify.py` held `scanSummary.hma`
  renamed `HMA` on the v1.1 baseline to `ACCEPT`, the Go verdict before
  this change, and now holds it to `SIGNATURE_INVALID`.
- Both reference verifiers perform the distinct signer-authority count of
  atx-spec `core.md` §1.3 step 7. Once a credential's declared signatures
  have verified and the Ed25519 companion and `requiredSignatures` checks
  have passed, they count the authorities that produced a signature they
  verified: a signature counts for the DID its `keyId` names only when that
  DID is a trusted issuer eligible for the credential and publishes the
  verifying key, and signatures that share an authority or a public key
  count once. With `verifierState.requiredTrustLevel` 3 or higher, a count
  below 2 rejects as `INSUFFICIENT_SIGNER_AUTHORITIES`. Under each fixture
  that reaches step 7 they print `distinct signer authorities (step 7): N;
  trustLevel T asserted`, where they printed `trustLevel T asserted;
  distinct-authority count (step 7) not performed by this verifier` under
  each accepted fixture at trust level 3 or higher: in the capture under
  `docs/captures/`, lines of the first form go from 0 to 15 and lines of the
  second from 10 to 0. The coverage of each verifier in `conformance.json`
  names the count; its step 7 `notCovered` entry stays, with a reason that
  says the Coverage paragraph of `core.md` at the pinned atx-spec commit
  still lists step 7 and that the two drop it together.
  `verifiers/python/test_verify.py` held the Python verifier's coverage list
  to claiming no step 7 check, and now holds it to claiming the count it
  performs.
- The description of `fixtures/threshold-2of3-cosignature.json` is
  corrected in place: it said a verifier must validate at least two of the
  three signatures for trust level 4, while every declared signature must
  verify and the three keys belong to one authority, which §1.3 step 7
  counts once. Its credential, signatures, verifier state and expected
  outcome are unchanged.
- Both reference verifiers read a held CRL's dates at their step 3
  (atx-spec `core.md` §1.3 step 6), after the credential's `revoked` flag
  and the agent's entry on the list, which revokes whatever the list's
  dates: a list whose `nextUpdate` is more than 60 seconds before the
  verifier clock, or whose `issuedAt` is more than 60 seconds after it,
  rejects as `REVOCATION_UNKNOWN`, and so does no list where the verifier
  state sets `revocationListRequired`. The 60 seconds is one constant in each
  verifier, `atpMaxSkew` in Go and `ATP_MAX_SKEW_SECONDS` in Python, named
  for ATP §10.2. Each reason opens with `revocation unknown:` and names the
  date and the verifier clock, or the missing list. Neither verifier reads
  the list's `signature`. The Python verifier type-checks
  `verifierState.revocationListRequired` as the Go verifier decodes it: a
  value that is not a JSON boolean fails to load. In the capture under
  `docs/captures/`, the lines of the 52 existing fixtures are unchanged.
  `go test` in `verifiers/go` holds
  `fixtures/v1_1-crl-past-nextupdate-beyond-skew-hybrid.json` and
  `fixtures/v1_1-crl-issued-after-clock-beyond-skew-hybrid.json` to
  rejecting at every tolerance from 0 to 60 seconds and accepting at 61,
  and each of the five to carrying the baseline credential byte for byte;
  rows added to `verifiers/python/test_verify.py` hold the Python
  verifier's reading of `revocationListRequired` and of the list's dates to
  the Go verifier's.
  `scripts/check_readme_counts.py` places `REVOCATION_UNKNOWN` at step 3,
  before signature verification.
- The interop day kit's `README-START-HERE.md` ends with
  `Not in this kit: github.com/opena2a-standards/{atp,aip,aap}-conformance`,
  one line that names the sibling suites atp-conformance, aip-conformance
  and aap-conformance by URL and says none of the three is in the kit. The
  line takes the place of a blank line, so the screen keeps its line count
  and its anchors within line 30: without the terminal-safety lines, the
  blank line above `In this folder:`; with them, the blank line above
  `Check before you run`. `scripts/kit/test/test_kit.py --ci` adds two
  cells: one fails unless a line of each render names the three by URL and
  says they are not in the kit, and one drops that line and must be
  refused. No fixture or verifier changes.
- README.md's kit section, `Try your verifier in two minutes`, installs the
  kit at commit `a38e000`, the commit the kit release `kit-2026-11-14`
  carries, where it installed the kit at `4f70281`, and the count of
  fixtures it gives for the commit it installs goes from 41 to 47. Its two
  sentences on what the kit reports for `true`, which answers ACCEPT to
  everything, said 9 agree and 32 accepted what must fail, the counts of
  the kit at `4f70281`. They now say 10 agree and 37 accepted what must
  fail: the fixtures at `a38e000` hold 10 that must pass and 37 that must
  fail. Built from `a38e000` and run with `--verifier true`, and with
  `--verifier-url` against `examples/serve_verifier.py` serving `true`, the
  kit answers 47 of 47 credentials, agrees with the answer key on 10 and
  accepts 37 that must fail. `scripts/check_readme_counts.py` does not hold
  these two counts. No fixture or verifier changes.
- `docs/version-pinning.md` notes where atx-spec `main` governs until this
  suite re-pins.

### Fixed

- Both reference verifiers reject a credential whose `issuedAt`,
  `expiresAt` or `behavioralProfile.generatedAt` is an instant outside the
  years 0000 to 9999 in UTC (opena2a-standards/atx-spec#109; core.md
  §1.3a.2 rule 7 as of atx-spec commit `dff12365`). The signed bytes carry
  each of the three in UTC to whole seconds, `YYYY-MM-DDTHH:MM:SSZ`, and a
  numeric offset carries a value that parses outside the years that form
  writes: `9999-12-31T23:59:59-01:00` is 10000-01-01T00:59:59 in UTC, and
  `0000-01-01T00:00:00+01:00` is an instant in the year before 0000. Both
  verifiers wrote `10000-01-01T00:59:59Z` and `-0001-12-31T23:00:00Z` into
  the signed bytes, and accepted a credential signed over them. An
  `issuedAt` or `expiresAt` that is such a value now does not parse: the
  credential rejects as `PARSE_ERROR`, under `atcVersion` 1.0 and 1.1,
  before the validity window is read and before a signed payload is built,
  with a reason that names the member, `issuedAt` first, and quotes the
  value as written, the same line in both verifiers. A v1.1
  `behavioralProfile` whose `generatedAt` is such a value is not well
  formed, and the credential rejects as `SIGNATURE_INVALID` with the reason
  of any other profile outside its form. The range is read on the instant
  in UTC, not on the year written: `9999-12-31T22:59:59-01:00` and
  `0000-01-01T01:00:00+01:00`, the last second of 9999 and the first of
  0000, parse and are signed as `9999-12-31T23:59:59Z` and
  `0000-01-01T00:00:00Z`. A CRL's timestamps and the verifier clock are
  read as before. No fixture carries such a value and none changes.
  `TestTimestampOutsideUTCYearsDoesNotParse`,
  `TestTimestampAtTheEdgesOfUTCYearsParses` and
  `TestGeneratedAtOutsideUTCYearsIsNotWellFormed` in
  `verifiers/go/verifier/verify_test.go`, `TimestampOutsideUTCYears` in
  `verifiers/python/test_verify.py` and
  `scripts/test_timestamp_utc_year_range.py`, which runs both verifiers on
  the credentials and compares their output, build each credential and sign
  it over the bytes that carry the rewritten member.
- The Python verifier names an unpaired UTF-16 surrogate escape in the
  `declaredPurpose` of an ATX v1.1 credential as the file writes it, as the
  Go verifier does (#421). It wrote the escape's hex digits in lower case:
  for a copy of `fixtures/v1_1-baseline-valid.json` whose `declaredPurpose`
  is `{"s": "\uD800A"}`, the Go verifier's reason named `\uD800` and
  the Python verifier's `\ud800`, so the two reports of one folder
  differed, with the same verdict and category, `REJECT` and
  `VERIFIER_CONFIG_ERROR`. It now reads the escape from the text of the
  file it loaded, and the two reports of that folder are the same bytes.
  `test_declared_purpose_escape_is_named_as_written` and
  `test_declared_purpose_escape_is_named_from_declared_purpose` in
  `verifiers/python/test_verify.py` pin the reason for escapes written with
  upper-case and mixed-case digits, in a member name, after a complete
  pair, under member names in another case, and after other strings that
  write an unpaired escape in lower case;
  `test_same_report_of_unpaired_surrogate_escapes` runs both verifiers over
  a folder of 10 such files and compares their reports byte for byte. No
  fixture, expected verdict or workflow file changes.
- The repository layout in `CONTRIBUTING.md` said the verifier wall lists
  the verifiers whose maintainers ran the interop kit at a released version
  and passed, naming no rule (#417). `wall/README.md`, the docstring and
  usage text of `scripts/check_wall.py` and the description of
  `schemas/wall-v1.schema.json` say that the wall's pass rule,
  `acceptedMustFail` is 0 and `couldNotRead` is below `fixtureCount`, is
  not the kit's exit status, which is 0 only when every fixture agrees.
  The layout's `wall/` line now says the runs passed by the wall's own
  rule, not the kit's exit status, and that `wall/README.md` says what
  passed means on the wall. `TheWallsOwnRule` in
  `scripts/test_check_wall.py` reads that line too, as
  `scripts/check_readme_counts.py` reads the layout, and fails when it
  lacks the phrase `passed by the wall's own rule` or
  `not the kit's exit status`; on the layout as it was, it failed, naming
  both. No fixture, expected verdict or workflow file changes.
- The repository layout in `CONTRIBUTING.md` names the verifier wall, and
  `scripts/check_readme_counts.py` holds the layout to the tree (#415). The
  layout gave no line to `wall/`; its `schemas/*.schema.json` line named the
  fixture-v1 and conformance-profile-v1 formats but not wall-v1; it gave no
  line to `scripts/test_check_wall.py`, while each other test module the
  workflow runs has one; and it gave none to `scripts/check_wall.py`, which
  no workflow step runs, while its `scripts/*.py` line labels the scripts CI
  gates. The script exited 0 on that layout. It counted `check_wall.py` as
  run because `scripts/test_check_wall.py`, a test module the Python unit
  tests step discovers, imports it; it now follows imports from the scripts
  a step names, and reports `check_wall.py` as not run. It also fails now
  when a top-level directory holding a file git tracks, other than one
  whose name opens with a dot, opens no line of the layout, when the
  `schemas/*.schema.json` line does not name the format of each file that
  glob matches, and when a test module the workflow's unittest discovery
  imports has no line of its own. On the layout as it stood, it exits 1 and
  lists four failures, one for each omission. The layout gains lines for
  `wall/`, `scripts/check_wall.py` (run by hand, with the command that runs
  it) and `scripts/test_check_wall.py`, and its `schemas/*.schema.json`
  line names wall-v1; with them the script exits 0. Its self-test adds 14
  cases. No fixture, expected verdict or workflow file changes.
- The self-test of `scripts/schema_validation.py` builds, for each schema
  `schemas/*.schema.json` matches, a copy identified by a path under the
  served prefix that no file has, and requires the address check to report
  it (#415). It altered copies of the fixture-v1 and conformance-profile-v1
  schemas alone, while `docs/continuous-verification.md` says the
  self-test proves the check fails "on copies of each schema that name
  another address": `schemas/wall-v1.schema.json` had no such case. The
  self-test adds two cases, a copy of the conformance-profile-v1 schema and
  a copy of the wall-v1 schema, and the fixture-v1 schema's case is built
  the same way. No fixture, expected verdict or workflow file changes.
- `python3 -I scripts/check_wall.py`, on a wall row whose `agree` and
  `rejectedMustPass` were each the digit 9 written 4300 times, ended in a
  Python traceback, `ValueError: Exceeds the limit (4300 digits) for
  integer string conversion`, and printed no refusal line (#413): the sum
  of the two has 4301 digits, which Python 3.14.3 refuses to write. It now
  prints one `sum` refusal line for the row, in which a count or sum of
  more than 80 digits is written as its first 77 digits and `...`, and
  exits 1. The `fixture-count` and `pass` refusals cut such a count the
  same way; a count of at most 80 digits is written in full, as before.
  Its self-test adds two cases. No fixture, verifier or expected verdict
  changes.
- `scripts/check_wall.py` called its rule that `acceptedMustFail` is 0 and
  `couldNotRead` is below `fixtureCount` the rule by which a run of the kit
  passes, and its usage text called it the pass rule; `wall/README.md` said
  the wall lists verifiers whose maintainers ran the kit and passed, and
  the descriptions in `schemas/wall-v1.schema.json` said each row's
  verifier version passed a run of the interop kit (#414). The kit exits 0
  only when every fixture agrees with the answer key, and 1 when any does
  not, while the check admits a row whose `agree` is below `fixtureCount`,
  0 included. Those texts now say that the pass rule is the wall's own, not
  the kit's exit status, and what passed means on the wall: `acceptedMustFail`
  is 0 and `couldNotRead` is below `fixtureCount`, the verifier accepting
  no fixture that must fail and the kit reading an ACCEPT or REJECT from it
  on at least one fixture. The refusal for an `acceptedMustFail` above 0
  now ends `a row is admitted only at 0`, where it ended
  `a run passes only at 0`. A new class of `scripts/test_check_wall.py`,
  `TheWallsOwnRule`, fails when the module docstring, the usage text, the
  README or the schema's description lacks one of the phrases
  `acceptedMustFail is 0 and couldNotRead is below fixtureCount`,
  `not the kit's exit status` and
  `the kit exits 0 only when every fixture agrees`, or when that refusal
  says a run passes; on the texts as they were, it failed on each of the
  four and on the refusal. It also holds the end of the kit's run in
  `interop/run.go`, and its usage text, to that exit status, and checks
  that the wall admits a row in which no fixture agreed. No rule or exit
  status of the check changes, and no fixture, verifier or expected
  verdict changes.
- `python3 scripts/kit/test/test_kit.py --offline`, with git not on PATH,
  ended in a Python traceback, `FileNotFoundError: [Errno 2] No such file
  or directory: 'git'`, exited 1 and left its `kit-test-*` scratch folder
  in `TMPDIR` (#405). Without `--kit`, it now exits 2 before any check
  runs, the first line of its standard error saying that `--offline`
  without `--kit` needs git, which is not on PATH, and that
  `--offline --kit KIT` needs neither git nor Go. The scratch folder that
  `test_kit.py` makes when it starts is now also removed when a run exits
  before its checks. Measured on this tree, none is left by each run the
  `--ci` cells make it refuse, by a run with an option it does not know,
  or by a run that ends in a traceback before its checks
  (`--offline --log /dev/null/x` was one until #408, below, made it
  exit 2); on the commit before, each of the refused runs left one. The
  `--ci` cells that run `test_kit.py` with options it refuses now also
  check that each run leaves no scratch folder in its
  `TMPDIR`, and add three runs with git not on PATH: `--offline`,
  `--offline --commit` with HEAD's sha, and `--offline --kit` naming a
  folder that holds each file the `--kit` checks read, which gets past the
  `--kit` check to the `--log` one. No fixture, verifier or expected
  verdict changes.
- `python3 scripts/kit/test/test_kit.py --offline --log /dev/null/x`, a
  `--log` path under a file that is not a folder (`/dev/null` is a
  character device), where no folder can be made, ended in a Python
  traceback, `NotADirectoryError: [Errno 20] Not a directory`,
  and exited 1 (#408). It now exits 2 before any check runs, the first line
  of its standard error reading
  `test_kit: --log /dev/null/x: no folder can be made there (Not a directory)`,
  as measured on macOS. The `--ci` cells that run `test_kit.py` with
  options it refuses add one such run, `--offline --log` naming a path
  under a regular file. No fixture, verifier or expected verdict changes.
- `python3 scripts/kit/test/test_kit.py --offline --log <path>` ended in a
  Python traceback and exited 1 before any check ran (#411): with Python
  3.9.6, 3.12.12 and 3.13.12, for a `--log` path in a folder with mode
  000, a path under a file in such a folder, or a path whose last name is
  300 bytes long, where `Path.exists()` raised `PermissionError` or
  `OSError` (File name too long); and with those and 3.14.3, for an
  existing empty folder with mode 000, which it could not list, or with
  mode 500, where it could not write `offline.log`. Each of these runs now
  exits 2 before any check runs, the first line of its standard error
  naming the reason: `no folder can be made there (Permission denied)`,
  `no folder can be made there (File name too long)`,
  `the folder cannot be listed (Permission denied)` or
  `offline.log cannot be written there (Permission denied)`, as measured
  on macOS with Python 3.9.6, 3.12.12, 3.13.12 and 3.14.3. The `--ci`
  cells that run `test_kit.py` with options it refuses add these five
  runs. Each first checks that the mode, or the name's length, denies the
  step to the user running the cells; when it does not, the cell fails
  and the run is not started. No fixture, verifier or expected verdict
  changes.
- README.md gives `docs/captures/go-verifier.txt` as the full output of
  `atx-verify` with no argument, and neither it nor
  `docs/running-the-verifiers.md` said that at a terminal a run in which
  every fixture passes writes one more line, the `Next:` line, to standard
  error, below the summary line where the capture ends (#403). Both now
  quote that line where they describe the run with no argument, say a run
  at a terminal writes it to standard error, and say the capture is the
  run's standard output; `docs/running-the-verifiers.md` adds that a run
  with an argument, `--` alone included, or one whose standard error is a
  pipe or a regular file writes no such line. `TestDocsQuoteTheNextStep` in
  `cmd/atx-verify/main_test.go` fails when either page has no paragraph
  outside a fenced block that quotes the line, or when that paragraph does
  not name the terminal, standard error, the summary line, standard output
  and the capture; on both pages as they were, it fails for the missing
  quote. `docs/captures/go-verifier.json` is taken again for the new
  `cmd/atx-verify` tree, and `docs/captures/go-verifier.txt` is unchanged.
  No verifier code, fixture or expected verdict changes.
- Three sentences of this file's top section, in the entries for #302 and
  #308, gave the go1.22 and go1.26 reading of `strconv.ParseFloat`, and of
  the Go verifier's JCS library that reads numbers with it, without naming
  a Go release (#399). Each now names the release whose reading it gives,
  and gives the go1.27 reading beside it.
  `GoReleaseOfEachParseFloatReading`, the test added for #397 in
  `verifiers/python/test_verify.py`, now also reads the top section of this
  file, and fails on a sentence there that names `strconv.ParseFloat`, or
  its go1.22 and go1.26 reading 1e+149, and no Go release; on this file as
  it was, it finds those three sentences and the one in the #397 entry that
  describes that test, which now names the two releases too. No verifier
  code, fixture or expected verdict changes.
- Five comments of the Python reference verifier, in
  `verifiers/python/verify.py` and `verifiers/python/test_verify.py`, gave
  the go1.22 and go1.26 reading of `strconv.ParseFloat`, and of the Go
  verifier's JCS library that reads numbers with it, for numbers written
  with more than 800 digits without naming a Go release. Each now names the
  release whose reading it gives, and gives the go1.27 reading beside it:
  built with go1.27, `strconv.ParseFloat` refuses 1 followed by 1000 zeros
  and e-650 as outside the float64 range, where go1.22 and go1.26 read it as
  1e+149, and reads 875 followed by 900 zeros and e-901 as 87.5, where they
  read it as 8.75e-102. A new test in `test_verify.py` fails on a comment or
  docstring sentence of either file that names `strconv.ParseFloat`, or its
  go1.22 and go1.26 reading 1e+149, and no Go release. No verifier code,
  fixture or expected verdict changes.
- The Go verifier's unit tests pass under go1.27 as under go1.22 and go1.26:
  two tests expected `strconv.ParseFloat`, and the JCS library that reads
  numbers with it, to read 1 followed by 1000 zeros and e-650, whose value is
  10^350, as 1e+149 with no error, which go1.26 does and go1.27, refusing it
  as outside the float64 range, does not. They now accept either reading and
  check the verdict, the same under both: a v1.1 `declaredPurpose` number
  outside the float64 range rejects as SIGNATURE_INVALID, with a reason that
  quotes it as written. `docs/captures/go-verifier.txt` is unchanged byte for
  byte; its sidecar, `docs/captures/go-verifier.json`, records the tree ids
  `verifiers/go/verifier` and `conformance.json` have now, both changed since
  it was taken, so `scripts/capture_go_verifier.py --check` passes, where it
  failed before. No fixture, expected verdict or workflow file changes.
- `scripts/check_readme_counts.py` reads in either letter case the words by
  which two of its rules find a sentence that gives a pseudo-version to a
  commit with no tag (#389): the rule on the whole-line comments of the four
  files that say what version `go run` resolves, and the rule on the README
  and this file's opening paragraph while the repository carries a tag that
  names no version. Both read those words in lower case only, so a sentence
  opening with one of them passed. Appended to
  `verifiers/go/verifier/verify.go` with a line of code after each, the
  comments `// Untagged commits resolve to a pseudo-version.`, `// Commits
  that carry no tag resolve to a pseudo-version.`, `// Pseudo-versions name
  untagged commits.` and `// It has no tag, so Go resolves the commit to a
  pseudo-version.` left the script at exit 0, with `Commits that carry no tag
  resolve to a pseudo-version.` and `Pseudo-versions name commits that have no
  tag.` appended to `README.md` as well. With the same six it now exits 1 and
  lists one failure quoting each, those for the comments naming `verify.go`.
  The self-test adds 10 cases: six comments, each opening with a word of the
  comment rule's patterns capitalized, the four above among them; the two
  README sentences; and a comment and a README sentence opening with
  `Commits` that say the commits carry no Go version tag, which pass. No
  fixture, expected verdict or workflow file changes.
- The comment above `versionLine` in `verifiers/go/verifier/verify.go` and the
  comment above `version_line()` in `scripts/kit/assemble.sh` say a commit
  resolves to a pseudo-version while the commit carries no Go version tag
  (#386). The first said "a pseudo-version naming the commit when it has no
  tag", the second "a clean clone of an untagged commit". This repository
  carried one tag, `kit-2026-11-14`, on commit `a38e000`, and it is not a Go
  version tag: `go list -m` of the module at that commit answers the
  pseudo-version `v0.0.0-20261112212443-a38e00017076`.
  `docs/running-the-verifiers.md` and this file's opening paragraph were
  corrected to this wording (#375); these two comments were not.
  `scripts/check_readme_counts.py` holds the whole-line comments of the four
  files that say what version `go run` resolves, `verify.go`,
  `interop/suite.go`, `assemble.sh` and `docs/demo/record-atx-verify.sh`, to
  it: a sentence of such a comment that names a pseudo-version, by that word
  or by the `v0.0.0-` form Go builds, names a commit, and says a commit has no
  tag, carries no tag or is untagged, fails. The rule reads none of the
  repository's tags, so a shallow clone is held to it too. Run against the two
  comments this change starts from, the script names both and exits 1. Its
  self-test adds 11 cases. The Go verifier and the kit script change in one
  comment each. `docs/captures/go-verifier.txt` is unchanged byte for byte;
  its sidecar, `docs/captures/go-verifier.json`, records the new tree id of
  `verifiers/go/verifier`, so `scripts/capture_go_verifier.py --check`
  passes. No fixture, expected verdict or workflow file changes.
- `scripts/check_readme_counts.py` fails a README sentence saying this
  repository has no Go version tag once the repository carries a version tag
  (#376). Its pattern allowed only `release` or `version` between `no` and
  `tag`, so the README sentence "This repository has no Go version tag, so
  `@latest` resolves to a pseudo-version ..." was not held: called with the
  tag `v0.1.0`, `release_tag_failures()` returned no failure for the README.
  It now allows up to two words there and returns one failure for that
  sentence. The self-test adds a case for the wording `no Go version tag`.
  No fixture changes.
- The Python unit tests step of `conformance.yml` runs the tests of
  `docs/demo/test_record_atx_verify.py`, among them the ones that hold
  `docs/demo/record-atx-verify.sh` to refusing a Dockerfile that references an
  image it does not read (#325). The step's `unittest discover` run reads
  `scripts/` and held 3 tests, none from `docs/demo`.
  `scripts/test_demo_recording.py`, which that run matches, adds that file's
  tests to the run, and that run now fails on a Dockerfile the script refuses
  and on a `docs/demo/test_record_atx_verify.py` that is gone. No workflow file
  changes.
- Both reference verifiers reject a v1.1 credential whose `declaredPurpose`
  holds a number outside the float64 range as `SIGNATURE_INVALID`, with a
  reason that quotes the number as written (#302). They rejected it as
  `VERIFIER_CONFIG_ERROR`, with the reason `v1.1 canonicalization failed:
  declaredPurpose holds a number outside the float64 range`, where they
  reject `1e3` and `2.5` as `SIGNATURE_INVALID`:
  `fixtures/v1_1-declared-purpose-number-injected.json` with its `1.5`
  replaced by `1e400`, or by `1` followed by 400 zeros, counted as a failure
  in each verifier, and a run over either copy exited 1. Each copy now counts
  as a pass, and that run exits 0. Such a number is written with a fraction
  or an exponent part, or is an integer outside the I-JSON exact range, so
  the scan that refuses each of those (`integerOutsideExactRangeV11` in the
  Go verifier, `_integer_outside_exact_range` in the Python one) refuses it
  too, with the reason it gives them: `no signature covers declaredPurpose:
  the number 1e400 is written with a fraction or an exponent part, not as an
  integer`, and, for an integer, `no signature covers declaredPurpose: the
  integer <digits> is outside the I-JSON exact range, -(2^53-1) to 2^53-1`.
  The first such number the credential writes decides, so `[1.5, 1e400]`
  quotes `1.5`. In the Go verifier the scan now runs before the JCS library
  reads the payload, which it ran after: the library refuses `1e400` and an
  integer of 401 digits, and writes `1` followed by 1000 zeros and `e-650`
  as `1e+149` built with go1.22 or go1.26 (built with go1.27, it refuses
  that number too). An unpaired surrogate escape in `declaredPurpose` is
  still refused first, as `VERIFIER_CONFIG_ERROR`. Neither verifier decides
  the float64 range now, so `numberOutsideFloat64Range`,
  `float64OverflowDigits`, `hasNumberOutsideFloat64RangeV11` and
  `_holds_number_outside_float64` are removed, and the Python scan now
  refuses an integer with more digits than `int()` converts, which the
  removed check refused before it. This replaces the category the `v0.1.0`
  entries for #151, #289 and #293 give such a number.
  `TestDeclaredPurposeNumberOutsideFloat64Range` in the Go verifier and
  `GO_PURPOSE_FORM_BESIDE_FLOAT64_EDGE` and
  `GO_PURPOSE_INTEGERS_BESIDE_FLOAT64_EDGE` in the Python one pin the verdict
  and reason on either side of 2^1024 - 2^970; built with Go 1.26.3 and run
  under Python 3.14.3, the two verifiers print the same lines over those
  tables' rows. Their reports over `fixtures/` are unchanged byte for byte,
  and no fixture carries such a number. `docs/captures/go-verifier.txt` is
  unchanged, and its sidecar, `docs/captures/go-verifier.json`, records the
  new tree id of `verifiers/go/verifier`, so
  `scripts/capture_go_verifier.py --check` passes. No fixture changes.
- `docs/demo/record-atx-verify.sh`, `--dry-run` included, reads
  `docs/demo/docker/Dockerfile` one instruction at a time and exits 1 on an
  image reference other than the FROM lines of the build stage and the
  render stage, the two images the sidecar's `recorder` records as
  `builderImage` and `baseImage` (#314). It read those two lines,
  `FROM <image> AS vhsbuild` and `FROM <image>`, and no other, so
  `--dry-run` exited 0 with a third FROM line
  (`FROM busybox:latest AS helper`, the same in lower case, or with
  `--platform=linux/amd64`), and with
  `COPY --from=busybox:latest /bin/busybox /bin/busybox` or
  `RUN --mount=type=bind,from=busybox:latest,target=/bb true` in the
  render stage, that COPY split over continuation lines included; a second
  FROM line of either form was refused as an image not named by digest,
  with both references in one message. The script joins a line that ends
  in a backslash to the next, skips comment and blank lines, and refuses: a
  FROM line in another form (`from` and `From` lines, and lines with
  `--platform`, among them), or either form twice; a `COPY --from` value,
  or a `from=` key of a `RUN --mount` value, other than `vhsbuild`; a
  flag of `COPY` or `RUN` written with a quote or a backslash; `ONBUILD`;
  a word that is not a Dockerfile instruction; `<<`, the form of a
  heredoc; a byte other than printable ASCII or a tab outside a comment; a
  NUL byte; and, above the first instruction, a comment in the form of a
  parser directive (`# syntax=` names an image of its own). Each of these
  refusals but the NUL byte's names its line. The two images it reads are
  still refused unless written as `<name>@sha256:<64 hex digits>`. On the
  committed Dockerfile, `--dry-run` prints what it printed before.
  `docs/demo/test_record_atx_verify.py` holds the script to each of these,
  with and without `--dry-run`. The committed outputs and sidecar are not
  re-rendered.
- The module docstring of `verifiers/python/verify.py` and the docstrings
  of `_say`, `_say_err` and `_write_surrogate_escapes_as_bytes` name a byte
  0x80 to 0x9f as the exception where they say a line writes an argument
  or a path that is not UTF-8 as its bytes, as
  `docs/running-the-verifiers.md` names it (#317). They said such an
  argument or path is written as its bytes, the module docstring "and not
  as a backslash escape", while `_escape_controls` writes a byte 0x80 to
  0x9f that is not UTF-8 as `\xHH` before the line is written: run in
  `verifiers/python`, `python3 verify.py "$(printf 'x\x9by.json')"` writes
  `error: x\x9by.json: no such file or directory`, the four characters
  `\x9b` where the docstrings said the byte is written. The module
  docstring now also names `_escape_controls` and says it writes each
  control character as a visible escape. With the byte between `x` and
  `y.json` each of the 128 bytes 0x80 to 0xff in turn, the Go verifier
  built with Go 1.26.3 writes the same error line as the Python verifier
  under Python 3.14.3: `\xHH` for the 32 bytes 0x80 to 0x9f and the byte
  itself for the 96 bytes 0xa0 to 0xff. On a Linux file system, which
  takes such a name, both verifiers write `PASS  d/\x9b.json` for `d`, a
  directory holding a copy of `fixtures/baseline-valid.json` named by the
  byte 0x9b then `.json`, and for that file named as an argument, and
  `FAIL  d/\x9b.json  (load error: open d/\x9b.json: permission denied)`
  for both once the file has mode 000, run as a user other than root.
  `DocstringsNameTheEscapedBytes` in `verifiers/python/test_verify.py`
  holds each of the four docstrings to name the bytes `_escape_controls`
  writes as an escape, each line they quote for the byte 0x9b to the line
  the verifier writes, and the load error of a fixture listed under that
  byte to write it as `\x9b`. `verify.py` changes in its docstrings alone,
  and no fixture changes.
- `scripts/check_readme_counts.py` holds each of the six scans its
  self-test times to its bound in its own process's CPU time, read from
  `time.process_time()`, where it read wall-clock time, which also counts
  the time the process waits for a CPU (#307). The bounds are unchanged:
  1.5 s for the closed-tracker scan and 0.5 s for each of the other five.
  On a 16-CPU machine at a load average above 20, the script exited 1 at
  the commit before this change, with no change to the tree, on
  `only-number claim scan over one 16,000-character word`, which took
  0.5 s. In ten runs there at load averages of 20 to 23, each of the six
  took 0.08 s of CPU time or less. The self-test adds one case: a 0.6 s
  sleep, in which the process does not run, held to a 0.5 s bound, which
  the wall-clock reading fails. No fixture changes.
- The Go reference verifier builds the v1.0 and v1.1 signed payloads from
  the `trustScore` value the credential writes, decided on every digit
  written, as the Python reference verifier's `float()` reads it (#308).
  It read `trustScore` with `strconv.ParseFloat`, which in go1.22 and
  go1.26 keeps at most 800 digits of a literal and places the decimal point
  by the digits it kept: built with either, it read `875` followed by 900
  zeros and `e-901`, whose value is 87.5, as 8.75e-102 (go1.27 reads 87.5),
  and refused the v1.0 and v1.1 baselines carrying it as
  `SIGNATURE_INVALID`, where the Python verifier accepts them. Built with
  go1.22 or go1.26, it read `1` followed by 1000 zeros and `e-650`, whose
  value is 10^350, as 1e+149 (go1.27 refuses it as outside the float64
  range), where the Python verifier refuses it as `PARSE_ERROR`; the Go
  verifier now refuses it as `PARSE_ERROR` too, with the reason it gives
  for `1e400`, built with go1.22, go1.26 or go1.27. It decides that range
  with `numberOutsideFloat64Range` and `float64OverflowDigits`, which
  the #302 entry above removes with the `declaredPurpose` check they
  served; they stay for `trustScore`, and `TestNumberOutsideFloat64Range`
  pins them at 2^1024 - 2^970 again. No fixture changes.
- `docs/demo/record-atx-verify.sh` gives the render container a
  `--pids-limit` of 512 plus 32 for each CPU `docker info` counts on the
  docker host, 768 with 8 CPUs and 1024 with 16, where it gave 256 whatever
  the CPU count (#311). The pids cgroup counts threads as well as processes,
  and the render's peak grows with the CPU count: read from the render
  container's `pids.peak` on Docker Desktop (linux/arm64), it was 254 tasks
  with 16 CPUs, 2 under the limit, and 211 with the render held to 8 of them
  by `--cpuset-cpus 0-7`. A render runs `docker info` before the build and
  stops there, with exit code 1, when it exits non-zero or prints no CPU
  count; `--dry-run` prints the rule in place of the number. The check
  inside the container counts `--pids-limit` as run when `RUN_FLAGS` gives
  it a positive whole number in digits with no leading zero (`4096` is
  taken; `0`, `-1` and no number are not), where it required
  `--pids-limit 256`. `docs/demo/test_record_atx_verify.py` runs the script
  with a stub in place of docker and holds the limit to at least twice each
  measured peak, and its growth a CPU to at least twice the peak's from 8
  CPUs to 16. The committed GIF, frames, capture and sidecar are not
  re-rendered.
- `scripts/check_readme_counts.py` reads an empty argument, written `''`
  or `""`, on a `python3 -m unittest discover` line of the workflow as an
  argument, as unittest reads it (#327). It had read such an argument as
  a shell operator and stopped with an `IndexError` traceback, printing
  no verdict. With the workflow's discover line given `-p ''`, on which
  unittest runs no test, it now reports `scripts/test_script_options.py`
  as not run and exits 1. The self-test adds three discover steps: an
  empty argument before `-s` and `-p`, which `-s` replaces as the start
  directory; the empty pattern `-p ''`; and an empty argument after `-s`
  and `-p`, which unittest reads as the start directory, the directory it
  is run from. Given to the check as it was before this change, each of
  the three raises `IndexError`. No fixture changes.
- `scripts/check_readme_counts.py` reads the word `discover` of a
  `python3 -m unittest discover` run in either case of each of its letters,
  as unittest does: `unittest/main.py` in Python 3.12.12, 3.13.12 and 3.14.3
  compares `argv[1].lower()` to `discover` (#328). The check matched the
  lowercase word alone. With that word of the workflow's discover line
  written `DISCOVER`, which ran the same three tests and exited 0, it
  reported `README layout calls scripts/test_script_options.py a CI gate,
  but .github/workflows/conformance.yml does not run it` and exited 1; it
  now exits 0. The match holds to the word's ASCII letters, as `(?i)` alone
  also reads the word written with U+0130, U+0131 or U+017F: given
  `-s scripts -p 'test_*.py'` after such a word, unittest exits 2 and runs
  no test. The self-test adds six cases: `DISCOVER` and `Discover` must
  count as a run, and those three spellings and a module named `UNITTEST`
  must not. No fixture changes.
- `docs/demo/record-atx-verify.sh` has the render write its output into the
  container's own file system instead of a bind-mounted directory of the
  caller's (#312). The container runs as root with `--cap-drop ALL`, so root
  has no `CAP_DAC_OVERRIDE` and gets the ordinary permission checks, and a
  rootful Linux Docker Engine without user-namespace remapping keeps a bind
  mount's host owner and mode. In the directory `mktemp -d` made (owned by
  the caller, mode 0700) and mounted at `/work/docs/demo`, the render's first
  write, `os.makedirs('docs/demo/out')`, was refused with
  `Permission denied`. The render now writes into `/work/docs/demo` in the
  container, where root owns `/work`. The script makes the container with
  `docker create`, runs it with `docker start --attach`, copies
  `/work/docs/demo` out with `docker cp` once it stops, the copies made as
  the caller's files, and removes the container with `docker rm --force`
  when it ends. `--cap-drop ALL`, `--security-opt no-new-privileges` and
  the `--pids-limit` the #311 entry above derives from the docker host's
  CPU count are unchanged, as are the sidecar's `runFlags`. `RenderOutput`
  in `docs/demo/test_record_atx_verify.py` runs the script against a
  stand-in for `docker` that refuses the render's calls as the kernel of
  such an engine refuses them, and the stub of its `PidsLimit` cases reads
  the limit from the arguments of `docker create` in place of `docker run`.
- `scripts/check_readme_counts.py` reads a `run:` command written as a
  plain YAML scalar on more than one line as YAML reads it, each line break
  folded into one space and each empty line into one line break, before it
  reads the command as bash does (#335). It joined the lines with the line
  break, which ends the arguments of a `python3 -m unittest discover` run.
  With the workflow's Python unit tests step written as
  `run: python3 -m unittest discover -v` with
  `-s scripts -t scripts -p 'test_*.py'` on the next line, indented past
  the key, which PyYAML 6.0.3 reads as the one line
  `python3 -m unittest discover -v -s scripts -t scripts -p 'test_*.py'`,
  it reported `README layout calls scripts/test_demo_recording.py a CI
  gate, but .github/workflows/conformance.yml does not run it`, the same
  for `scripts/test_script_options.py`, and exited 1; it now exits 0. The
  self-test adds five cases: the arguments on the line after
  `run: python3 -m unittest discover`, on the line after a command that
  starts on the line under `run:`, and on the second line of a step written
  as a flow mapping must each count as a run; arguments an empty line sets
  apart from the run, which YAML reads as a line break, and a run whose
  first line ends in a backslash, which YAML keeps before the space it
  folds the line break into, must not. All but the empty-line case failed
  before the change. No fixture changes.
- `scripts/check_readme_counts.py` reads a `run:` command written as a
  single- or double-quoted YAML scalar as YAML reads it, in a block-style
  step and in a step written as a flow mapping, before it reads the command
  as bash does (#339): the quotes are removed, `''` in single quotes is read
  as `'`, the escapes of double quotes are undone, and a line break is
  folded into one space, or into one line break for each empty line after
  it. It kept the quotes, so a closing quote that ended the arguments of a
  `python3 -m unittest discover` run was read as an unbalanced quote, and
  the run counted no script. A quoted scalar that does not close, holds an
  escape YAML does not define, or has text other than a comment after its
  closing quote is kept as it is written, as before. In a copy of the tree
  whose discovery run over `scripts/` is moved into a step of its own,
  written
  `run: "python3 -m unittest discover -v -s scripts -t scripts -p 'test_*.py'"`,
  which PyYAML 6.0.3 reads without the quotes, the check reported
  `README layout calls scripts/test_demo_recording.py a CI gate, but
  .github/workflows/conformance.yml does not run it`, the same for
  `scripts/test_script_options.py`, and exited 1; it now exits 0. The
  unaltered tree exits 0 before and after. The self-test adds nine cases: a
  run double-quoted, single-quoted with its `'` written `''`, double-quoted
  with its arguments on a second line indented past the key in a block-style
  step and in a flow mapping, double-quoted with a backslash ending its
  first line, double-quoted with a `\t` escape before its arguments, and
  double-quoted with a comment after the closing quote must each count as a
  run; a double-quoted run whose arguments an empty line sets apart, and one
  holding the escape `\q`, which YAML does not define, must not. All but
  those last two failed before the change. No fixture changes.
- The entries of this section for #305, #307, #315, #325, #327, #328, #335
  and #339 say what each change adds, with no running total, and
  `scripts/check_readme_counts.py` holds the top section of this file to
  stating none in the forms below (#333). In a3ead8a, the commit that
  carried the #325 and #327 entries, the first gave `docs/demo/test_record_atx_verify.py` 2 tests
  where `grep -c 'def test_'` printed 8, and the second gave the self-test
  319 sites where the script printed 324. A sentence of the top section now
  fails the check, which exits 1 and names the total, when it states how
  many tests a file or a run holds (`the N tests`, `holds N tests`,
  `runs N tests`, `Ran N tests`) or a self-test's total
  (`N altered count sites`, `N cases green`, `N cases, from M`).
  `adds 3 cases`, `held 3 tests`, `Ran 1 test`, `the N tests that` and a
  section below the top one are not held. Its self-test adds 30 cases. No
  fixture or verifier changes.
- `scripts/check_readme_counts.py` reads a double-quoted `run:` scalar whose
  first line ends in a backslash followed by a space or a tab as YAML reads
  it (#341): the backslash escapes the space or tab, and the line break
  after it is still folded into one space. It removed the white space that
  ends the line before it read the scalar, so it read a backslash that ends
  the line and joined the next line to the first with nothing between
  them. Given the step
  `- run: "python3 -m unittest discover -s scripts -t scripts -p 'test_*.py'\ `
  with `-v"` on the next line, indented past the key, it read the command
  as ending in `-p 'test_*.py'-v` and counted no script; it now reads
  `-p 'test_*.py'  -v`, with two spaces, as PyYAML 6.0.3 does, and counts
  `test_x.py`. The same holds for that step with the command starting on
  the line under `run:`, and for it with a tab after the backslash, which
  the check now reads, as PyYAML 6.0.3 does, as a tab followed by a space.
  A step written as a flow mapping was read so before. In a copy of the tree whose discovery run over `scripts/` is
  moved into a step of its own written so, the check reported
  `README layout calls scripts/test_demo_recording.py a CI gate, but
  .github/workflows/conformance.yml does not run it`, the same for
  `scripts/test_script_options.py`, and exited 1; it now exits 0. The
  unaltered tree exits 0 before and after. The self-test adds three cases:
  a double-quoted run whose first line ends in a backslash and a space, on
  the key's line and on the line under `run:`, and one whose first line
  ends in a backslash and a tab, must each count as a run. Each failed
  before the change. No fixture changes.
- The entries of this section for the two `did:web` fixtures and for
  `fixtures/expired-beyond-skew.json` say how each fixture count they name
  went, the `atx-verify --verifier` entry says it sends each embedded
  fixture, and `scripts/check_readme_counts.py` holds the top section of
  this file to stating no fixture total in the forms below (#347). The
  `did:web` entry said that the capture's summary line, the kit's
  self-tests and the
  `atx-verify --verifier` entry counted 43 fixtures and `docs/scope.md`
  34 of 43; the entry for `fixtures/expired-beyond-skew.json` took each of
  those to 44 while the `did:web` entry stayed as it was. A sentence of the
  top section now fails the check, which exits 1 and names the total, when
  it states one (`counts N`, `count N fixtures`, `N of M fixtures`,
  `the N fixtures`, `the N embedded fixtures`, `holds N fixtures`,
  `embeds N fixtures`, `runs N fixtures`). `go from N to M`, `counted N`,
  `adds two fixtures`, `the N existing fixtures`, `the N new fixtures`,
  `the N fixtures before this one`, `the N fixtures that`, a count reached
  in a sentence on how it went and a section below the top one are not
  held. Its self-test adds 27 cases. No fixture or verifier changes.
- `scripts/check_readme_counts.py` fails a sentence of the top section of
  this file that states a total of tests as `all N tests`, `has N tests`,
  `contains N tests` or `includes N tests`, or one of fixtures as
  `all N fixtures`, `has N fixtures`, `contains N fixtures`,
  `includes N fixtures` or `(N fixtures)`, as a verifier's summary line
  ends, and its success line names the forms of total the check holds
  (#349). With N as 44, a sentence opening the top section that said all N
  fixtures pass in both verifiers, that `atx-verify --verifier` sends all N
  embedded fixtures to an outside verifier, that `fixtures/` has N fixtures
  or that the capture ends `summary: N pass, 0 fail (N fixtures)` passed
  the check, which exited 0, and so did one saying all N tests pass, with N
  as 8. Each now fails it, which exits 1 and names the total. `existing` or
  `new` after the count and `before` after `fixtures` exempt
  `all N fixtures`, as they exempt `the N fixtures`, and a `that` after it
  exempts nothing. The success line said that no sentence of the top
  section states a running total of tests, of a self-test or of fixtures;
  it now names the forms the check holds, and the self-test fails when the
  check passes one of them. A total in another form, such as a count
  opening a sentence, still passes. The entries above for #333 and #347 say
  that the check holds the top section to stating no total in the forms
  they list, where they said it held the top section to stating none. Its
  self-test adds 21 cases. No fixture or verifier changes.
- README.md's kit section, `Try your verifier in two minutes`, says the kit
  sends each fixture built into it and exits 0 only when every fixture
  agrees, with no count (#345). Its sentences on what the kit sends and on
  when it exits 0 said 41, the number of fixtures when they came in, and
  still said 41 after the two `did:web` fixtures and
  `fixtures/expired-beyond-skew.json` were added. Built from commit
  `4f70281`, which the section's install line pins, the kit sends 41;
  built from a tree holding 44 fixtures, it sends 44.
  `scripts/check_readme_counts.py` holds each count either sentence states
  in digits to the number of `fixtures/*.json`. It passed the two sentences
  stating 41, and now exits 1 naming each. The section's other counts,
  9 agree and 32 accepted what must fail, are what the kit at `4f70281`
  reports for `true`, and are not held. Its self-test adds 19 cases. No
  fixture or verifier changes.
- `scripts/check_readme_counts.py` reads a count written after `e.g.` or
  `i.e.` in the README kit section's sentences on what the kit sends and on
  when it exits 0 (#352). It split a sentence at the `.` that closes either
  abbreviation, so the count fell in a part of the sentence the check did
  not hold: with the sentence on what the kit sends written as `The kit
  sends each fixture built into it (e.g. all 41) to your verifier`, or as
  `The kit sends each fixture, i.e. 41 of them, to your verifier`, the
  script exited 0. It now exits 1 naming 41. The sentences it reads from
  README.md and the pages it links, from CHANGELOG.md's opening paragraph
  and from the files the Python dependency check reads do not end at the
  `.` closing `e.g.` or `i.e.`, in either letter case; on this tree that
  joins one sentence outside the kit section, in `jcs-vectors/README.md`,
  and the script exits 0. Its self-test adds 10 cases. No fixture or
  verifier changes.
- `scripts/check_readme_counts.py` reads a count written after `incl.`,
  `approx.`, `ca.`, `cf.` or `viz.` in the README kit section's sentences on
  what the kit sends and on when it exits 0 (#354). It split a sentence at
  the `.` that closes each of these abbreviations, so the count fell in a
  part of the sentence the check did not hold: with the sentence on what the
  kit sends written as `The kit sends each fixture built into it (incl. 41
  that must fail) to your verifier`, or the one on when it exits 0 written
  as `It exits 0 only when every fixture agrees (approx. 41).`, the script
  exited 0. It now exits 1 naming 41. The sentences it reads from README.md
  and the pages it links, from CHANGELOG.md's opening paragraph and from the
  files the Python dependency check reads do not end at the `.` closing one
  of the five, in lower case or capitalized; `replica.`, `example.ca.` and
  `etc.` still end one. On this tree those sentences are the same as before
  this change, and the script exits 0. Its self-test adds 22 cases. No
  fixture or verifier changes.
- `scripts/check_readme_counts.py` holds a `go run` command that a sentence
  of CHANGELOG.md's top section names as README.md's first command to the
  command README.md opens with when `e.g.`, `i.e.`, `incl.`, `approx.`,
  `ca.`, `cf.` or `viz.` stands between the command and those words (#355).
  It split the top section's sentences at the `.` that closes each of these
  abbreviations, so the command fell in a part of the sentence the check did
  not hold: with a list item opening with the Go verifier's command, the one
  ending `verifiers/go@latest`, and going on `runs the Go verifier, i.e. with
  nothing cloned, and is README.md's first command`, or with `runs a
  verifier, e.g. the Go one, with nothing cloned, and is` in place of the
  `i.e.` clause, the script exited 0. It now exits 1 naming the command. The
  top section's sentences do not end at the `.` closing `e.g.` or `i.e.`, in
  either letter case, or one of `incl.`, `approx.`, `ca.`, `cf.` and `viz.`,
  in lower case or capitalized, the rule the sentences it reads from
  README.md follow since #354; so a sentence saying a result can still
  differ by release is also read with a timestamp it quotes after one of
  them, and the check fails when `verifiers/go/verifier/verify_test.go`
  writes that timestamp. On this tree the top section's sentences are the
  ones the check read before this change, and the script exits 0. Its
  self-test adds 19 cases. No fixture or verifier changes.
- The `aip-conformance` row in `docs/sibling-repositories.md` names AIP
  v1.2.0-draft, the `spec.version` that `opena2a-standards/aip-conformance`
  declares in its `conformance.json` at commit `169d5d6`, where it named AIP
  v1.0.0-draft, and states 14 §5.1 challenge-response fixtures, where it
  stated 4 (#360). `scripts/check_sibling_rows.py` takes each fixture count
  over the `fixtures/*.json` files directly in a sibling repository's
  `fixtures/` directory. It counted the `.json` files in its subdirectories
  too, so at that commit it counted 16 challenge-response fixtures: the 14
  `fixtures/challenge-response-*.json` files and 2 files of that name in
  `fixtures/load-errors/`, which that repository's `docs/checks.md` says are
  not part of `fixtures/*.json`. Run against the sibling repositories, the
  script exits 0, where it reported the count of 4 and AIP v1.0.0-draft and
  exited 1. Its self-test keeps the row published before the Spec cell was
  checked, which named AIP v1.2.0-draft, among the retracted rows; that
  repository now declares that version, so the case expects the failure on
  the 4 the row states as its §5.1 count. The row this change replaces is
  added to them and fails with `aip-conformance row's Spec cell names AIP
  v1.0.0-draft, but`; on the page of the previous commit, which publishes
  that row, both cases are red and the self-test exits 1. The self-test adds
  1 case. `scripts/test_check_sibling_rows.py`, which the Python unit tests
  step of `conformance.yml` runs, holds the count to a tree with a file in
  `fixtures/load-errors/` and runs the self-test, with no network. No
  fixture changes.
- `scripts/kit/check_workflow.py release` refuses a run: line with a `%...%`
  expansion directly before `>` in a step that sets no `shell:` and takes
  `cmd` from `defaults: run: shell:`, its job's or, when the job sets no
  shell there, the workflow's (#365). It refused that line only in a step
  that sets `shell: cmd` itself, so a copy of
  `.github/workflows/kit-release.yml` whose Windows step in the test job
  takes `cmd` from the job's defaults and writes
  `echo %ERRORLEVEL%> ..\capture.rc` printed `7 jobs, 0 problems` and
  exited 0; that copy now exits 1 naming the step. A step's own `shell:`
  comes before its job's `defaults: run: shell:`, and the job's before the
  workflow's. A `defaults:`, or a `run:` under it, whose value is neither a
  mapping nor empty now exits 1 with `cannot read the workflow`.
  `scripts/kit/test/test_kit.py --ci` adds 4 cells: a step that sets no
  shell under the job's cmd default and one under the workflow's, which the
  check refuses, and a step that sets `shell: bash` under the job's cmd
  default and one that sets no shell in a job whose bash default sits under
  the workflow's cmd, which it accepts. No fixture, verifier or workflow
  file changes.
- `scripts/kit/check_workflow.py` refuses a workflow path that does not
  exist, a directory, a file it may not read and a file that is not UTF-8
  text on one line of standard error, `check_workflow: cannot read the
  workflow: '<path>': <reason>`, with exit 1 and nothing on standard output
  (#366). For each of the four, `release` and `pins` printed a Python
  traceback ending in `FileNotFoundError`, `IsADirectoryError`,
  `PermissionError` or `UnicodeDecodeError`, and exited 1. A file whose YAML
  the reader refuses was already refused with that prefix and exit 1.
  `scripts/kit/test/test_kit.py --ci` adds 7 cells, which run both commands
  on a path that does not exist, a directory and a file holding the Latin-1
  byte `0xe9`, and `pins` with `--job` on a path that does not exist; run
  against the script as it was before this change, each of the 7 fails. No
  fixture changes.
- `scripts/kit/check_workflow.py release` holds a step whose shell's first
  word is `cmd` to the rule against a `%...%` expansion directly before `>`,
  so a step whose `shell:` is a custom template such as
  `cmd /D /E:ON /V:OFF /S /C "CALL "{0}""` is held to it as one that sets
  `shell: cmd` is (#370). It held a step to that rule only when its
  shell was exactly `cmd`, so a copy of `.github/workflows/kit-release.yml`
  whose Windows step in the test job sets that template as its `shell:` and
  writes `echo %ERRORLEVEL%> ..\capture.rc` printed `7 jobs, 0 problems` and
  exited 0; that copy now exits 1 naming the step. The template is read the
  same way when it comes from the job's or the workflow's
  `defaults: run: shell:`. `scripts/kit/test/test_kit.py --ci` adds 4 cells:
  a step that sets the template, and a step that sets no shell under the
  job's template default and one under the workflow's, which the check
  refuses, and a step that sets `shell: pwsh -command ". '{0}'"`, which it
  accepts; run against the script as it was before this change, each of the
  3 refusal cells fails. No fixture, verifier or workflow file changes.
- README.md holds no paragraph over 69 words and at most one over 60. Five
  of its paragraphs were over 60 words: the third bounty rule (69), the kit
  section's paragraphs on `{file}` (70) and on a JSON answer (62), the
  guided tour's opening (63) and the Python verifier's virtual-environment
  note (83). The note keeps its sentence on what the install line downloads
  and links `docs/running-the-verifiers.md`, which says what
  `--disable-pip-version-check` does and what a system may provide outside
  a virtual environment. The `{file}` paragraph drops its clause on the
  `ATX-Fixture` header, which `examples/README.md` states, and links that
  page's section on a verifier behind a URL. The tour's opening is split
  above its Go minimum, and the JSON paragraph above its sentence on what
  the report keeps, with no word changed. The bounty rules are unchanged;
  the third, at 69 words, is the one left over 60.
  `scripts/check_readme_counts.py` reads the length of each paragraph of
  README.md and fails one over 69 words, or more than one over 60, naming
  each; on the previous README.md it exits 1 naming the five. Its
  self-test adds 12 cases. No fixture or verifier changes.
- The module docstring of `scripts/check_step7_coverage.py` names
  `docs/fixtures.md` as the file that says `conformance.json`'s
  `notCovered` and the Coverage paragraph of the vendored `core.md` drop
  §1.3 step 7 together (#373). It named the README, and README.md holds no
  such sentence; `docs/fixtures.md` holds it in the section "Required trust
  level: the distinct signer-authority count".
  `scripts/test_check_step7_coverage.py`, which the Python unit tests step
  of `conformance.yml` discovers, holds the file the docstring names as
  saying "the two drop it together" to holding that sentence; run against
  the docstring this change starts from, its test fails, as the repository
  root holds no file named README. The script changes in its docstring
  alone. No fixture changes.
- `scripts/kit/check_workflow.py release` holds a step to the rule against a
  `%...%` expansion directly before `>` when its shell's first word, less
  any directory part up to its last `\` or `/`, is `cmd` or `cmd.exe` in
  any letter case (#372). It held a step to that rule only when that word
  was exactly `cmd`, so a copy of `.github/workflows/kit-release.yml` whose
  Windows step in the test job writes `echo %ERRORLEVEL%> ..\capture.rc`
  and sets as its `shell:` any of
  `cmd.exe /D /E:ON /V:OFF /S /C "CALL "{0}""`,
  `CMD /D /E:ON /V:OFF /S /C "CALL "{0}""`, `Cmd.exe /C {0}` or
  `C:\Windows\System32\cmd.exe /D /S /C "CALL "{0}""` printed
  `7 jobs, 0 problems` and exited 0; each of those copies now exits 1
  naming the step. `scripts/kit/test/test_kit.py --ci` adds 5 cells: a step
  that sets each of those four templates, which the check refuses, and a
  step that sets `shell: C:\cmd\pwsh.exe -command ". '{0}'"`, whose first
  word names `pwsh.exe` in a directory named `cmd`, which it accepts; run
  against the script as it was before this change, each of the 4 refusal
  cells fails. No fixture, verifier or workflow file changes.
- `docs/running-the-verifiers.md` and this file's opening paragraph say
  this repository, or a commit, has no Go version tag where they said it
  has no tag (#375). The repository carries the tag `kit-2026-11-14`, which
  is not a Go version tag: `git ls-remote --tags` of the repository printed
  that one tag, on commit `a38e000`, and `go list -m` of the module at that
  commit, like `go run` of its `cmd/atx-verify` with `--version`, names the
  pseudo-version `v0.0.0-20261112212443-a38e00017076`. The page said the
  repository has no release tag and no tags, and that `go run` resolves a
  commit to its release tag, or to a pseudo-version when the commit has no
  tag, and this file said the repository carries no tag yet. The page also
  says what a Go version tag is and gives that commit as an example.
  `scripts/check_readme_counts.py` reads every tag the checkout carries,
  where it read the version tags alone. While the repository carries a
  tag, a sentence of the README, its pages or this file's opening that says
  the repository has or carries no tag, no tags or no release tag fails;
  one that says it has no version tag or no Go version tag fails only
  while one of its tags is a version tag, as it did; and while it carries
  a tag that is not a version tag, one that names a pseudo-version and says
  a commit has or carries no tag or no release tag fails. On the previous
  commit's page and opening, in a checkout carrying `kit-2026-11-14`, it
  names the four sentences and exits 1. Its self-test adds 22 cases. No
  fixture or verifier changes.
- `scripts/check_readme_counts.py` counts a release-tag self-test case as
  caught when the check fails the sentence the case adds and the README,
  one of its pages or this file's opening already holds that sentence,
  where it reported the case as not caught by the check (#385). Each such
  case counted the failures absent from those of the published text held
  to the case's tags, so a sentence the published text already held added
  none: with `This repository has no Go version tag, so` on line 144 of
  `docs/running-the-verifiers.md` changed to `This repository has no
  release tag, so`, the run printed `self-test FAILED: 1 of 562 case(s) not
  caught by the check` and a red line for the case "README restating the
  no-release-tag clause held to the tag `kit-2026-11-14`", and exited 1,
  and in a shallow clone, which is what the conformance workflow checks
  out, no line named the page or the sentence. A case now counts the
  failures that name a sentence it adds, that sentence counted once more
  when the published text already holds it. Where the checkout's tags
  cannot be read, a sentence the published text holds that a case adds and
  expects the check to fail, and that the check fails held to that case's
  tags, is reported with the check's failures, opening with the file that
  holds it and naming the case. On that edit, a shallow clone prints
  `self-test passed`, then a failure opening with
  `docs/running-the-verifiers.md` that names the sentence, and exits 1; a
  clone carrying `kit-2026-11-14` prints `self-test passed`, then the
  check's failure naming the sentence, and exits 1. Its self-test adds 7
  cases over the published text with three of the clauses #375 retracted
  placed in `docs/running-the-verifiers.md`, README.md and this file's
  opening, and beside the first a sentence the check passes held to
  `kit-2026-11-14`: the release-tag cases stay green; with the tags unread,
  one failure is reported for each clause and none for that sentence; with
  `kit-2026-11-14` read, none is reported and the check names each clause.
  No fixture or verifier changes.
- `scripts/check_readme_counts.py` holds the fixture counts README.md's kit
  section states under its install line (#377). That sentence says how many
  fixtures the commit the line pins carries, how many are on main and how
  many the Hackathon kit release carries, and the script held none of them:
  it exited 0 with the count for main taken to 51, and, in a clone with
  history, with the count for the commit taken to 40. A count the section
  states as fixtures on main must now be the number of `fixtures/*.json`,
  so it is named as soon as a fixture is added, and the count `This commit
  carries` states must be the number of `fixtures/*.json` in the tree of
  the commit the install line above it names, where the checkout holds that
  commit. With either count altered so on the previous commit's README, the
  script names it and exits 1. A copy of the tree outside the repository,
  and a shallow clone that does not hold the commit, are not held to the
  count for the commit, and the closing line says so. The kit release's
  count names no tag and is not held. Its self-test adds 24 cases. No
  fixture or verifier changes.

## v0.1.0

### Added

- A tag-triggered release workflow builds the interop day kit on hosted
  runners, attests every file, writes one SHA256SUMS, publishes an
  immutable release and verifies what it published.
- Four MUST-REJECT fixtures built by the generator hold both reference
  verifiers to the form of a present v1.1 `behavioralProfile` (#277):
  `fixtures/v1_1-behavioral-profile-extra-member.json`, the v1.1 baseline
  with a fourth member, `riskLevel`, written in its profile after signing;
  `fixtures/v1_1-behavioral-profile-case-variant-member.json`, the baseline
  with `observationDays` renamed `OBSERVATIONDAYS` after signing;
  `fixtures/v1_1-behavioral-profile-not-object.json`, a credential signed
  with no profile carrying the string `"sha256:ghi789"` as one; and
  `fixtures/v1_1-behavioral-profile-member-outside-type.json`, a credential
  signed with no profile carrying one whose `observationDays` is the string
  `"14"`. Each expects `REJECT [SIGNATURE_INVALID]` with a reason
  containing `signature`; both reference verifiers reported ACCEPT on each
  before the change to them under Changed. The 32 existing fixtures and
  their `MANIFEST.sha256` lines are byte-identical; the manifest gains four
  lines. `conformance.json` and the capture under `docs/captures/` are
  regenerated; the capture gains the fixtures' twelve lines, and its
  summary line counts 36. The fixture counts in README.md, COSIGNERS.md,
  CONTRIBUTING.md, `docs/continuous-verification.md` and
  `docs/sibling-repositories.md` go from 32 to 36 (the sibling row's v1.1
  count from 20 to 24), and `docs/scope.md` counts 27 of 36 fixtures that
  reach signature verification, where it counted 23 of 32.
  `docs/fixtures.md` and `docs/scope.md` list the fixtures, and
  `scripts/schema_validation.py` holds each to the schema errors
  `BEHAVIORAL_PROFILE_PINS` lists for it, all under `behavioralProfile`.
- A MUST-REJECT fixture built by the generator, `fixtures/hybrid-pq-only.json`,
  holds the Ed25519 companion rule under `atcVersion` 1.0 (#151). It is the
  credential of `fixtures/baseline-valid-hybrid.json` with its Ed25519
  signature removed: one ML-DSA-65 signature that verifies over the legacy
  canonical bytes, and no Ed25519 signature. core.md §13, Cryptographic
  agility, says "a credential that declares an ML-DSA-65 entry MUST also
  carry a verifying Ed25519 entry" and names no `atcVersion`, while
  `fixtures/v1_1-hybrid-pq-only.json` was the one fixture for the rule, so
  a verifier that applies it to v1.1 alone passed the suite. The fixture
  expects `REJECT [SIGNATURE_INVALID]` with a reason containing
  `signature`, and both reference verifiers report
  `REJECT[SIGNATURE_INVALID: ML-DSA-65 signature declared without a
  verifying Ed25519 signature (an ML-DSA-65 entry requires an Ed25519
  companion)]` on it; `verify.go` and `verify.py` do not change. In the Go
  verifier, `TestSuitePinsEd25519CompanionUnderEachVersion` requires, for
  `atcVersion` 1.0 and for 1.1, a shipped fixture that the verifier rejects
  for the missing companion as that fixture pins; on the fixtures of the
  commit before this change it names `atcVersion` 1.0 and fails. The other
  27 existing fixtures and their `MANIFEST.sha256` lines are
  byte-identical, `fixtures/revoked.json` changing in its description alone
  (under Fixed); the manifest gains one line. `conformance.json` and the
  capture under `docs/captures/` are regenerated; the capture gains the
  fixture's three lines, and its summary line counts 29. The fixture
  counts in README.md, COSIGNERS.md, CONTRIBUTING.md,
  `docs/continuous-verification.md` and `docs/sibling-repositories.md` go
  from 28 to 29 (the sibling row's v1.0 count from 11 to 12), and
  `docs/scope.md` counts 22 of 29 fixtures that reach signature
  verification, where it counted 21 of 28. `docs/fixtures.md` lists the
  fixture, and `docs/scope.md`, `docs/reproducing-the-fixtures.md` and
  COSIGNERS.md name it beside `fixtures/v1_1-hybrid-pq-only.json`.
- A verifier state can set a k-of-n signature threshold, and a MUST-REJECT
  fixture built by the generator, `fixtures/threshold-1of3-cosignature.json`,
  holds both reference verifiers to it (#132). The fixture is the
  credential of `fixtures/threshold-2of3-cosignature.json` cut to its first
  signature, the primary's, under the same verifier state with
  `"requiredSignatures": 2`, and expects `REJECT [SIGNATURE_INVALID]` with a
  reason containing `threshold`. `schemas/fixture-v1.schema.json` gives the
  verifier state an optional `requiredSignatures` member, an integer of at
  least 1: the least number of distinct Ed25519 keys under which the
  credential's declared signatures must verify (core.md §3.1 step 8,
  cosignatures from 2 of 3 key holders). A key counts once however many
  signatures verify under it, whatever `keyId` they carry, and an ML-DSA-65
  signature does not count, as core.md §1.3a.2 names the Ed25519 signatures
  the threshold signatures and the ML-DSA-65 one the hybrid signature. Both
  verifiers write `signature threshold not met: requiredSignatures is 2,
  distinct Ed25519 keys that verified a declared signature: 1` on the
  fixture, and report a `requiredSignatures` below 1 as
  `VERIFIER_CONFIG_ERROR` (`bad requiredSignatures: 0 is not a positive
  integer`) before step 1, as they report a bad clock. With the member
  absent or null no threshold applies, and none of the 27 fixtures before
  it sets one. The verifiers of `ba3fc6c` read no threshold: on the
  fixture each reports `observed: ACCEPT`, a FAIL line. The fixture cites
  AIP-SPEC.md at the commit `docs/version-pinning.md` pins as the other
  Ed25519-only fixtures do, §3.1 "Cryptographic Identity" (Ed25519
  signing) and then §6.1 "Multi-Factor Algorithm", so 24 fixtures carry
  the Ed25519 signing citation. In the Go
  verifier, `TestRequiredSignaturesThreshold`,
  `TestRequiredSignaturesCountsKeysNotKeyIDs`,
  `TestRequiredSignaturesCountsEd25519Only`,
  `TestRequiredSignaturesBelowOneIsAConfigError`,
  `TestRequiredSignaturesDecode` and `TestSuiteCatchesThresholdBlindVerifier`
  pin it; in the Python verifier, the `RequiredSignaturesThreshold` class,
  whose decode tables were recorded from the Go verifier. The parity gate
  reports `go=PASS:REJECT[SIGNATURE_INVALID]
  python=PASS:REJECT[SIGNATURE_INVALID]` on the fixture. The 27 existing
  fixtures and their `MANIFEST.sha256` lines are byte-identical; the
  manifest gains one line. `conformance.json` and the capture under
  `docs/captures/` are regenerated; the capture gains the fixture's three
  lines, and its summary line counts 28. The `notCovered` entry for k-of-n
  threshold issuance now names what no fixture covers: a threshold the
  credential meets, so a verifier that rejects every credential whose
  verifier state sets `requiredSignatures` passes the suite. The fixture
  counts in
  README.md, COSIGNERS.md, CONTRIBUTING.md,
  `docs/continuous-verification.md` and `docs/sibling-repositories.md` go
  from 27 to 28 (the sibling row's v1.0 count from 10 to 11), and
  `docs/scope.md` counts 21 of 28 fixtures that reach signature
  verification, where it counted 20 of 27, and lists the threshold as
  covered by the fixture, where it listed it as not covered.
  `docs/fixtures.md` lists the fixture, and says the 2-of-3 fixture's
  verifier state sets no `requiredSignatures`, where it said no verifier
  reads a threshold.
- `scripts/check_sibling_rows.py` holds the Spec cell of each sibling row
  in `docs/sibling-repositories.md` to the `spec.id` and `spec.version` that
  repository's `conformance.json` declares, where it left that cell
  unchecked (#153). Its self-test alters the version and the id in each
  row's Spec cell, and removes the version, and requires each to fail; it
  runs 17 cases, from 11. Run against the sibling repositories, it reports
  that the `aip-conformance` row names AIP v1.2.0-draft while
  `opena2a-standards/aip-conformance` declares AIP 1.0.0-draft, and exits 1.
- A MUST-REJECT fixture, `fixtures/v1_1-declared-purpose-number-injected.json`,
  built by the generator (#130): the v1.1 baseline signed with no
  `declaredPurpose`, carrying `"declaredPurpose": 1.5` added after signing.
  §1.3a.2 rule 5 puts a present non-object value into the TBS verbatim, so
  it expects `REJECT [SIGNATURE_INVALID]` with a reason containing
  `signature`. Both verifiers refuse a `declaredPurpose` number written
  with a fraction or an exponent part before any signature is checked, and
  write `no signature covers declaredPurpose: the number 1.5 is written
  with a fraction or an exponent part, not as an integer` (the change that
  closes #283). At #130 the Go verifier canonicalized the number and its
  Ed25519 signature did not verify, and the Python verifier, whose
  serializer refuses a number that is not an integer and so had no bytes
  to verify a signature over, ran its signature loop with no key to verify
  against and wrote the reason the Go verifier wrote, `Ed25519 signature
  did:opena2a:authority:opena2a.org#key-1 did not verify against any
  configured public key`, where it had written `no signature can be
  verified: the to-be-signed object cannot be canonicalized (...)`. The
  category is `SIGNATURE_INVALID` in each case, and
  `test_verify.GoReportText` holds the Python report over `fixtures/` to
  the Go capture byte for byte, so with the old reason it failed on this
  fixture. `InjectedNumberPurpose` pins the reason for `1.5`,
  `{"autonomy": 0.5}` and `["billing:inquiry", 0.25]`.
  The Python verifier of `b0e094b`, the commit before its fix for #130,
  ends with `TypeError: not enough arguments for format string` on this
  fixture. None of the 25 fixtures before it carried a number that is not
  an integer in `declaredPurpose`, so the parity gate ran no such input; it
  now reports `go=PASS:REJECT[SIGNATURE_INVALID]
  python=PASS:REJECT[SIGNATURE_INVALID]` on this fixture.
  `scripts/schema_validation.py` holds it, with the array and string
  injections, to schema errors under `declaredPurpose` only. The 25
  existing fixtures and their `MANIFEST.sha256` lines are byte-identical;
  the manifest gains one line. `conformance.json` and the capture under
  `docs/captures/` are regenerated, the fixture counts in README.md,
  COSIGNERS.md, CONTRIBUTING.md, `docs/continuous-verification.md` and
  `docs/sibling-repositories.md` go from 25 to 26 (the sibling row's v1.1
  count from 15 to 16, its declaredPurpose count from 6 to 7), and
  `docs/scope.md` counts 19 of 26 fixtures that reach signature
  verification, where it counted 18 of 25. `docs/fixtures.md` and
  `docs/scope.md` list the fixture.
- Both reference verifiers read the first `--` as the end of the options
  (#224): each argument after it is a path, one that starts with `-`
  included, and `--` itself names nothing. `atx-verify -- -h.json` and
  `python3 verify.py -- -h.json` verify a fixture file named `-h.json`,
  where both named `--` an unknown option and exited 2, and the file could
  be named only with a directory in front, as `./-h.json`. An option before
  `--` is still read, and `--` alone is no path argument. Both usages have
  a `--` line. `TestDoubleDashEndsOptions` and the Python verifier's
  `ArgumentContract` class pin it. No fixture changes.
- Both reference verifiers take `--version`, and name an unknown option on
  stderr above their usage lines, exit 2 (#208): `verify --json` wrote
  `error: stat --json: no such file or directory`, and writes
  `unknown option: --json`. The Go verifier's `--version` writes the module
  path and version the binary records and the Go release that built it;
  through a module proxy holding this tree at a pseudo-version,
  `go run <module>/verifiers/go@latest --version` wrote that pseudo-version.
  The Python verifier's writes the commit git names as HEAD for its
  directory. Every script under `scripts/` takes `-h` and `--help`, and names
  an unknown argument as `unknown argument(s): <argument>` on the line above
  its usage, exit 2; `scripts/test_script_options.py` holds the ten scripts
  to that. `check_sibling_rows.py --self-test` checks its altered rows
  against sibling data built from the rows, so it reads no repository, and
  when gh is not logged in the plain run says so on one line naming
  `gh auth login` and `GH_TOKEN`.
- `go run github.com/opena2a-standards/atx-conformance/cmd/atx-verify@latest`
  runs the Go verifier with nothing cloned, and is README.md's first
  command. With no argument the verifier walks the fixture set built into
  the module version `go run` fetched, `fixtures/*.json` of that commit,
  names each fixture `fixtures/<name>` and exits 0 on the shipped set,
  where it wrote `usage: verify <fixture.json|dir>...` and exited 2. For
  that, `go.mod` moved from `verifiers/go` to the repository root and
  declares the module `github.com/opena2a-standards/atx-conformance`, the
  repository's path, where it declared
  `github.com/opena2a-org/atx-conformance/verifiers/go`. `go run
  github.com/opena2a-standards/atx-conformance/verifiers/go@latest` exits 1
  through the default module proxy, which answers it with the former
  nested module it stored for `d8887e6`. `fixtures.go` at the root embeds
  `fixtures/*.json`, `cmd/atx-verify` and `verifiers/go` are the module's
  main packages, and `cd verifiers/go && go run . ../../fixtures` writes
  the 93 lines it wrote before. `-h` and `--help` write the usage lines to
  stdout and exit 0. `TestEmbeddedFixturesAreTheFixtureDirectory` holds the
  embedded set to `fixtures/*.json` on disk, name by name and byte for
  byte, and `TestNoArgumentVerifiesEmbeddedFixtures` holds the no-argument
  report to the report for the `fixtures/` directory with each path
  rewritten. No fixture changes.
- `scripts/check_fixture_immutability.py` fails when the `atx`,
  `verifierState` or `expected` member of an existing fixture name differs
  from the merge base of `HEAD` and `origin/main`. Run it with `--base A
  --head B` to audit a past commit range, and with `--self-test` to see it
  fail on each kind of change it covers.
- Every fixture carries a `requirement` member naming the step or rule it
  tests, opening with the number of the `core.md` section it comes from
  (`atx-v1/expired`: `§1.3 step 2`), and each `conformance.json` entry
  copies it. `scripts/conformance_profile.py --check` fails on a fixture
  with no `requirement`, one whose section is not among the fixture's ATX
  `spec` citations, or one that two fixtures share (#140).
- `schemas/fixture-v1.schema.json` and
  `schemas/conformance-profile-v1.schema.json` define the two file formats
  whose `$schema` URIs the fixtures and `conformance.json` carry; neither URI
  is served. `scripts/schema_validation.py` fails when a document's
  `$schema` is not the `$id` of a tracked schema or the document does not
  validate against it, and starts every run with a self-test that alters a
  fixture and the profile and requires each copy to fail (#154). No fixture
  changes.
- `scripts/capture_go_verifier.py` runs the command README.md opens with,
  `go run . ../../fixtures` in `verifiers/go`, writes its standard output to
  `docs/captures/go-verifier.txt` and writes `docs/captures/go-verifier.json`
  beside it: the command, the Go release and platform, the commit, the
  uncommitted files under `verifiers/go` and `fixtures`, the time, the exit
  code and the capture's SHA-256. A run that exits non-zero writes nothing.
  `--check` needs no Go toolchain and fails when the sidecar does not
  describe the committed capture or README.md's command, or when the
  README's trimmed excerpt is not the capture's lines in order. The
  capture's bytes are unchanged. No fixture changes.
- `TestCaptureIsVerifierOutput` in `verifiers/go` fails when
  `docs/captures/go-verifier.txt` is not, byte for byte, what the Go
  verifier writes for the command its sidecar names, and names the first
  line that differs. CI runs it with `go test ./...`. The verifier's
  `main` now calls `run`, which takes the arguments and the two output
  streams and returns the exit code; its output and exit codes on the
  fixtures, on no argument, on a missing path and on a file that is not a
  fixture are unchanged. No fixture changes.
- `docs/demo/atx-verify.tape` records README.md's first command,
  `go run github.com/opena2a-standards/atx-conformance/cmd/atx-verify@latest`,
  typed in an empty directory with nothing cloned, then `echo $?`.
  `docs/demo/record-atx-verify.sh` builds the render image from
  `docs/demo/docker/Dockerfile` (VHS 0.12.0 with its encoder patched, and a
  Go toolchain), renders the tape with an empty home directory and writes
  `docs/demo/atx-verify.gif`, one frame per step, the text version
  `docs/demo/atx-verify-capture.txt` and the sidecar
  `docs/demo/atx-verify.json` (schema `demo-sidecar/2`): the module version
  `@latest` resolved to and its commit, the hashes of the script and the
  outputs, the pace measured from the tape, and `prerelease: true` unless
  HEAD carries the tag of that version. A render whose command does not exit
  0 with a `summary:` line last, or whose typing speed, holds, length,
  framing or size fall outside the limits the script names, writes no
  sidecar and exits 3. `docs/demo/atx-verify.narration.json` holds the words
  each hold is sized for. The MP4 a render writes goes to `docs/demo/out/`,
  which is not committed. No fixture changes.
- `fixtures/v1_1-scan-summary-member-outside-type.json`, a MUST-REJECT
  fixture (#173): the v1.1 baseline, which signs
  `scanSummary.criticalFindings` 0, with that member written as the string
  `"3"` after signing. It expects `REJECT[SIGNATURE_INVALID]` with
  `reasonContains` "signature"; both reference verifiers reported ACCEPT
  on it before the change to them below. The 26 existing fixtures and their
  `MANIFEST.sha256` lines are byte-identical; the manifest gains one line.
  `conformance.json` and the capture under `docs/captures/` are
  regenerated, the fixture counts in README.md, COSIGNERS.md,
  CONTRIBUTING.md, `docs/continuous-verification.md` and
  `docs/sibling-repositories.md` go from 26 to 27 (the sibling row's v1.1
  count from 16 to 17), and `docs/scope.md` counts 20 of 27 fixtures that
  reach signature verification, where it counted 19 of 26.
  `docs/fixtures.md` and `docs/scope.md` list the fixture, and
  `scripts/schema_validation.py` holds it to one schema error, the `type`
  of `scanSummary.criticalFindings`.

### Changed

- `docs/demo/record-atx-verify.sh` builds its render image from pinned
  inputs and runs it with the container's privileges dropped.
  `docs/demo/docker/Dockerfile` names its two images by the digest of
  their image index,
  `golang:1.26-trixie@sha256:a050dcceee6eb9bf110151662dfac7662f3bec40927c7dee48731e3d92083d42`
  (Go 1.26.10) and
  `ghcr.io/charmbracelet/vhs@sha256:ea49a6a1c529be83153e88321892b5585964418f0b9055e8c1e0d732194234a3`
  (VHS v0.12.1, revision `24fa2254a9806091e6ee6a980e9f3bcfe0a9ba53`),
  where it named `golang:1.26-trixie` and
  `ghcr.io/charmbracelet/vhs:latest`; it fetches the VHS source at
  `db96d7374f7d7a3774f69a43f4fcc5c5a1fd74e3`, the commit tag `v0.12.0`
  points to, where it cloned the tag; it builds VHS with
  `GOTOOLCHAIN=local` where it set `auto`, so a `go` directive newer than
  Go 1.26.10 fails the build; and it runs `apt-get upgrade` before
  installing `ca-certificates` and `gifsicle`. The render stage sets
  `GOPROXY=https://proxy.golang.org`, with no `,direct`, and
  `GOSUMDB=sum.golang.org`. The container runs with `--cap-drop ALL`,
  `--security-opt no-new-privileges` and `--pids-limit 256`. `docs/demo`
  is mounted into it read-only and the render writes into a new empty
  directory; after a render that wrote the sidecar, the script copies the
  files the tape names, the capture, the narration and the sidecar from
  that directory into `docs/demo`, the sidecar last, and it copies nothing
  from a directory that holds a link. The sidecar's `recorder` gains
  `baseImage` and `builderImage`, each image's reference and digest as the
  Dockerfile writes them, with the base image's version and revision
  labels and the builder's Go release; `source`, the VHS repository, tag
  and commit; `runFlags`, the three flags as they ran; and
  `droppedFlags`. The render keeps the network: `droppedFlags` lists
  `--network none` with its reason, that README.md's first command, which
  the tape types, resolves the module through the module proxy that
  `environment.goproxy` names. The script, `--dry-run` included, exits 1
  on a Dockerfile that names a base image by tag alone or the VHS source
  by no commit. The committed GIF, frames, capture and sidecar are not
  re-rendered.
- The Go verifier's `--version` line names the commit a `(devel)` binary
  records, or says that it records none. It wrote
  `atx-verify: <module> (devel), built with <Go release>`, which named no
  commit, for `go run` from a checkout without `-buildvcs=true`, the form of
  the commands README.md and `docs/running-the-verifiers.md` give for
  running the Go verifier on fixtures from a checkout, and for a `go build`
  of a git clone under Go 1.22 and 1.23. After `(devel)` it now
  reads the binary's `vcs.revision` and `vcs.modified` build settings and
  writes `atx-verify: <module> (devel), commit <sha>, built with <Go release>`,
  `atx-verify: <module> (devel), commit <sha>, with uncommitted changes, built with <Go release>`
  when `vcs.modified` is `true`, and
  `atx-verify: <module> (devel), no commit recorded, built with <Go release>`
  when the binary records no `vcs.revision`; `<sha>` is the revision as
  recorded, in full, and nothing runs `git`. A tag or pseudo-version is
  written as before, with no commit added. `docs/running-the-verifiers.md`
  says under "Which commit a run verified" that `go run` from a checkout
  without `-buildvcs=true` names `(devel), no commit recorded` under every
  Go release, that `go build` and `go install` of a git clone name the
  commit, and which commands trace a result to its commit: the module proxy
  at that commit, `go build -o atx-verify ./cmd/atx-verify` in a git clone,
  the Python verifier run from a git clone, and `go run -buildvcs=true` from
  a git clone. `docs/captures/go-verifier.txt` is unchanged byte for byte;
  its sidecar, `docs/captures/go-verifier.json`, records the new tree id of
  `verifiers/go/verifier`, so `scripts/capture_go_verifier.py --check`
  passes. No fixture changes.
- Both reference verifiers refuse a v1.1 `declaredPurpose` number written
  with a fraction or an exponent part as `SIGNATURE_INVALID`, with a
  reason that names `declaredPurpose` and the number as written (#283):
  `no signature covers declaredPurpose: the number <literal> is written
  with a fraction or an exponent part, not as an integer`, where
  `<literal>` is the number as the credential writes it.
  Two entries under `v0.1.0` are amended: the #130 entry under Added and
  the earlier #283 entry under Fixed now name `no signature covers
  declaredPurpose: the number <literal> is written with a fraction or an
  exponent part, not as an integer` in place of the `Ed25519 signature`
  line both verifiers wrote for these credentials before this change.
  atx-spec core.md §1.3a.2 rule 3 (`da5d2c9`) has a verifier decide the
  form of a number in `declaredPurpose` from the credential's JSON text.
  Both verifiers make the refusal in the scan that refuses an integer
  outside the I-JSON exact range, before any signature is checked, and
  the first number in `declaredPurpose`'s text that is written with `.`,
  `e` or `E`, or is an integer outside the exact range, decides:
  `{"b": 1.5, "a": 9007199254740993}` gets this reason, and
  `{"a": 9007199254740993, "b": 1.5}` the exact-range reason, which is
  unchanged. The unpaired-surrogate and float64-range refusals still run
  before that scan. The Go verifier takes the number as written from its
  `json.Number`, and the Python verifier keeps it at decode with a
  `parse_float` hook. The paths that checked each declared signature of
  such a credential against no key, the Go verifier's
  `hasNumberWithFractionOrExponentV11` and the Python verifier's
  `NotImplementedError` fallback, are removed. Five fixtures written by
  the generator pin the rule: the v1.1 baseline signed over
  `declaredPurpose` `{"n": 1000}`, carrying it as signed
  (`fixtures/v1_1-declared-purpose-integer-signed.json`, `ACCEPT`) or as
  `{"n": 1000.0}`, `{"n": 1e3}` or `{"n": 1E3}`
  (`...-integer-respelled-fraction.json`,
  `...-integer-respelled-exponent.json` and
  `...-integer-respelled-upper-exponent.json`), and the baseline signed
  over the bytes the JCS library writes for `{"n": 9007199254740993}`,
  carrying it (`fixtures/v1_1-declared-purpose-integer-outside-range.json`).
  The four that reject expect `REJECT [SIGNATURE_INVALID]` with a reason
  containing `declaredPurpose`. On the commit before this change both
  verifiers rejected the three respelled fixtures with the
  `Ed25519 signature` line, which does not contain `declaredPurpose`, and
  gave the other two the outcomes they expect.
  `fixtures/v1_1-declared-purpose-number-injected.json` keeps its verdict,
  its category and a reason containing `signature`. The 36 existing
  fixtures and their `MANIFEST.sha256` lines are byte-identical; the
  manifest gains five lines. `conformance.json` and the capture under
  `docs/captures/` are regenerated, and `scripts/schema_validation.py`
  holds each new fixture to one `oneOf` error at `declaredPurpose`. The
  fixture counts in README.md, COSIGNERS.md, CONTRIBUTING.md,
  `docs/continuous-verification.md` and `docs/sibling-repositories.md` go
  from 36 to 41 (the sibling row's v1.1 count from 24 to 29, its
  declaredPurpose count from 7 to 12), and `docs/scope.md` counts 32 of
  41 fixtures that reach signature verification, where it counted 27 of
  36, and 7 of its 9 ACCEPT fixtures that carry Ed25519 signatures only.
  `docs/fixtures.md` and `docs/scope.md` list the fixtures.
- Both reference verifiers reject a v1.1 credential whose
  `behavioralProfile` is present and is not an object of exactly
  `checksum` (a string), `generatedAt` (a timestamp) and `observationDays`
  (an integer), under those names as written, as `SIGNATURE_INVALID` with
  the reason `no signature covers behavioralProfile, which is not an object
  of exactly checksum (a string), generatedAt (a timestamp) and
  observationDays (an integer)` (#277). The credential schema core.md §1.1
  points to gives the profile those three members and no other, and the
  signed payload holds null for a credential with no profile (§1.3a.2
  rule 1), so no signature covers such a profile. Both verifiers projected
  a profile that did not decode to null, the absent form, dropped a member
  outside the three and matched member names case-insensitively: on the
  v1.1 baseline, a fourth member in the profile, and `observationDays`
  renamed `OBSERVATIONDAYS`, verified, and a credential signed with no
  profile verified carrying `{"checksum": 1, "generatedAt": "x",
  "observationDays": "many"}` or a string as its profile. An absent or null
  `behavioralProfile` still verifies as the absent form, and the check does
  not run under `atcVersion` 1.0, which signs no `behavioralProfile`. A
  `behavioralProfile.generatedAt` whose offset is out of range is rejected
  by this check; before, the signed payload held such a profile as null, so
  a signature made over the profile failed, and a credential signed with no
  profile verified carrying it (`docs/running-the-verifiers.md`).
  `TestBehavioralProfileForm`, `TestBehavioralProfileProjection`,
  `TestSuitePinsBehavioralProfileForm` and the Python verifier's
  `GoBehavioralProfileForm` class pin it. A `scanSummary` member outside its
  six is unchanged; its treatment waits on the atx-spec decision on rule 2.
  A `behavioralProfile` member name outside printable ASCII is still
  rejected as `PARSE_ERROR` (#284) before the profile's form is checked.
- Six kinds of line in the two reference verifiers' output change wording
  (#276).
  The summary line counts `(1 fixture)` for one fixture, where it read
  `(1 fixtures)`; the shipped set's line, `(29 fixtures)`, is unchanged. An
  argument `help` or `version` that names no file adds the option meant to
  its line, `error: help: no such file or directory (--help prints the usage)`
  and `error: version: no such file or directory (--version prints the version line)`.
  Directories holding no `*.json` at their top level are reported as
  `no fixture *.json files found in <dirs> (subdirectories are not walked)`,
  naming each directory listed, where the line named none. A fixture with
  no `atx` member, such as one of another conformance suite, rejects with
  `PARSE_ERROR: the fixture has no atx member`, adding
  ` (its $schema is "<value>")` when its `$schema` is a string, where the Go
  verifier wrote `unexpected end of JSON input` and the Python verifier
  added that phrase in parentheses. A file that is not JSON, one whose
  value is not a JSON object and one nested deeper than 10000 levels are
  load errors with one reason each in both verifiers,
  `fixture is not valid JSON`, `fixture is not a JSON object` and
  `arrays and objects nested deeper than 10000 levels (the limit of Go's encoding/json)`,
  where each verifier wrote its JSON decoder's own error, the Go one naming
  the type `verifier.fixture`. A REJECT fixture that fails on its
  `expected.reasonContains` alone adds `reason does not contain "<substring>"`
  under its `observed:` line. Exit codes, verdicts and categories do not
  change, and both verifiers report `29 pass, 0 fail (29 fixtures)` on the
  shipped set. The argument table of `scripts/parity/parity.py` adds five
  cases, 46 from 41: the bare `help` and `version` words, and a file that is
  not a JSON object, one that is not JSON and one nested 10001 levels deep;
  run with the verifiers of the commit before, the gate fails on the last
  three. `docs/running-the-verifiers.md` says what each line reads.
- The `$schema` member of the 26 fixtures and of `conformance.json` names
  the address GitHub serves the schema of its format from on `main`,
  `https://raw.githubusercontent.com/opena2a-standards/atx-conformance/main/schemas/fixture-v1.schema.json`
  and
  `https://raw.githubusercontent.com/opena2a-standards/atx-conformance/main/schemas/conformance-profile-v1.schema.json`,
  and so do the `$id` and `$schema` const of each schema (#154). They
  named `https://atx.opena2a.org/schemas/fixture-v1.json`, whose host did
  not resolve, and
  `https://specs.opena2a.org/schemas/conformance-profile-v1.json`, which
  answered 404. When the change was made, each new address answered 200
  with the bytes of that schema file on `main`.
  `scripts/schema_validation.py` reports a format schema whose `$id` is not
  that prefix followed by the schema's path, and does not use it. Its
  self-test adds six cases (47 cases green, from 41): each tracked schema
  names its own address, and copies of the fixture schema identified on
  `atx.opena2a.org`, by the profile schema's address and by
  `schemas/fixture-v1.json`, a path no file has, and a copy of the profile
  schema identified on `specs.opena2a.org`, are each reported. Run over the
  schemas and documents of the commit before, the script exits 1, seven of
  its 49 self-test cases red. The generator writes the new URI, so each
  fixture changes in its `$schema` line alone and each of the 26
  `MANIFEST.sha256` lines changes; `scripts/check_fixture_immutability.py`
  passes, as the `atx`, `verifierState` and `expected` members are
  unchanged, and both verifiers report `26 pass, 0 fail`.
  `docs/captures/go-verifier.txt` is unchanged byte for byte; its sidecar
  records the new tree id of `fixtures`, so
  `scripts/capture_go_verifier.py --check` passes. A consumer that
  matches a `$schema` value must match the new one; the formats keep their
  members, and every rule but the `$schema` value, so both stay v1. The
  eight JCS vectors under
  `jcs-vectors/vectors/` still name
  `https://atx.opena2a.org/schemas/jcs-vector-v1.json`, a format no file
  under `schemas/` defines.
- Every fixture cites AIP-SPEC.md at the commit `docs/version-pinning.md`
  pins, `80db7b2304b2f37bddf1c82e788c27e1ab874b3d` of
  `opena2a-standards/agent-identity-protocol` (1.2.0-draft), where all 26
  cited `opena2a-org/agent-identity-protocol` on `main` with the section
  "§3 Hybrid Ed25519 + ML-DSA-65 signing, §6.1 9-factor trust scoring",
  Ed25519-only fixtures included (#153). Each fixture now carries two AIP
  citations: §3.1 "Cryptographic Identity" scoped to the signatures its
  credential carries (Ed25519 signing in 22 fixtures, hybrid Ed25519 +
  ML-DSA-65 signing in 3, an ML-DSA-65 signature with no Ed25519 signature
  in `v1_1-hybrid-pq-only.json`), then §6.1 "Multi-Factor Algorithm".
  `scripts/conformance_profile.py --check` fails, by fixture name, on a
  fixture whose AIP citations are not those two at that commit, and when
  `docs/version-pinning.md` does not link that commit; on the fixtures of
  the previous commit it names all 26.
- No fixture's `atx`, `verifierState` or `expected` member changes; every
  fixture's bytes, its `MANIFEST.sha256` line and `conformance.json` do, and
  `docs/captures/go-verifier.json` records the new tree of `fixtures/`. The
  Go verifier's output, `docs/captures/go-verifier.txt`, is unchanged.
- Both reference verifiers reject a v1.1 credential whose `scanSummary`
  holds a member outside its type, or is not an object, as
  `SIGNATURE_INVALID` with a reason naming `scanSummary` (#173). The signed
  payload holds each of its six members typed (core.md §1.3a.2 rule 2), so
  no signature covers such a value. Both verifiers left the member at its
  zero value: the v1.1 baseline, which signs `criticalFindings` 0, verified
  carrying `criticalFindings` `"3"` or `3.5`, and a credential signed with a
  zero `scanSummary` verified carrying a `scanSummary` of `7`. An absent or
  null `scanSummary`, or member, is still the zero value, and the check does
  not run under `atcVersion` 1.0, which signs no `scanSummary`.
  `TestScanSummaryOutsideItsType` and the Python verifier's
  `GoScanSummaryOutsideItsType` class pin it.
- The Go verifier rejects a v1.1 `declaredPurpose` holding an unpaired
  UTF-16 surrogate escape as `VERIFIER_CONFIG_ERROR`, naming the escape,
  where the Python verifier rejects it too (#173). Its JCS library read
  such an escape followed directly by a `\u` escape that does not complete
  the pair, `\ud800\ud800` for one, as a single U+FFFD: the Go verifier
  reported `SIGNATURE_INVALID` on the v1.1 baseline with one, and a
  credential signed with U+FFFD in `declaredPurpose` verified with such a
  pair written in its place. RFC 8785 §3.2.2.2 requires a canonicalizer to
  refuse a lone surrogate. A lone escape, `\ud800`, was refused already; its
  reason names the escape, where it read `Missing surrogate`.
  `TestDeclaredPurposeUnpairedSurrogateEscape` pins it. No fixture changes.
- The argument table of `scripts/parity/parity.py` runs twelve argument
  shapes that the "Arguments" section of `docs/running-the-verifiers.md`
  describes, whose closing sentence says the parity gate runs both
  verifiers on each shape it describes (#249). Its `--json` report listed
  29 argument lists, none of them one of these: `--` alone, which the
  section answers as it answers no argument; `-` alone, which is no
  unknown option; `-` followed by the byte 0xff, an unknown option that is
  not UTF-8; a directory holding a symbolic link named `*.json` to a
  fixture, and one holding such a link to a directory; a repository root
  whose `fixtures` directory has mode 000; a directory holding a file of
  mode 000, and that file named with `./` and `//`; a file spelled with
  `..`; a directory spelled with `./` and `//`; a `..` after a symbolic
  link with a trailing `/`; and an absolute path with a `..` after a
  symbolic link. The table runs 41 argument lists, from 29, and holds `--`
  alone to the answer it holds no argument to: the Go verifier verifies
  its embedded fixture set, each fixture passing, exit 0, and the Python
  verifier writes its usage, exit 2. Run on macOS, both verifiers agree on
  each new case and the gate passes, the three cases that need a file name
  that is not UTF-8 skipped, as APFS refuses one. Stand-in verifiers that
  diverge on eleven of the new argument lists pass the previous commit's
  argument table, 29 cases, with no divergence, and fail this one on those
  eleven. The section's closing sentence names `--` alone beside no
  argument, and `docs/continuous-verification.md` lists the new cases. The
  self-test adds twelve cases (63 cases green, from 51). No verifier or
  fixture changes.
- `docs/running-the-verifiers.md` says the file of a directory argument
  that names another directory once cleaned, as `d/link/..` can with
  `d/link` a symbolic link, is named and read as the argument spells the
  directory, then the file name, with a `/` between the two unless the
  directory as spelled ends in `/` (#233). It said "then a `/` and the file
  name", which gives `d/link/..//other.json` for `d/link/../`, while both
  verifiers print `PASS  d/link/../other.json` for it, exit 0, as they do
  for `d/link/..`. Its example quotes `d/link/../` beside `d/link/..`. The
  #231 entry under Fixed, which said the same, says "then the file name,
  with a `/` between the two unless the argument ends in `/`".
  `test_verify.py` adds
  `test_arguments_section_names_the_file_of_a_dotdot_after_a_link_as_printed`,
  which fails unless that section quotes `d/link/..` and `d/link/../` and
  the `PASS` line the Python verifier prints for each; on the previous
  commit's page it fails for `d/link/../`. No fixture changes.
- README.md says that `go run` resolves `@<commit>` to the commit's release
  tag, or to a pseudo-version when the commit has no tag. It said
  `@latest` resolves to the highest release tag of this repository that
  the Go module proxy reports, and this file's opening paragraph named
  `v0.1.0` as the first tag, until both were found to describe a tag the
  repository did not carry (#255, under Fixed). Two entries under
  `v0.1.0` are amended: the #165 entry says `verify.py` imports `os`
  again, and the #181 entry says the #151 change made a long integer in
  `declaredPurpose` `VERIFIER_CONFIG_ERROR` in both verifiers.
  `scripts/generate-fixtures/go.sum` carries the four `h1:` lines
  `go mod tidy` adds there, and `go run .` in that directory rewrites
  `fixtures/` and `MANIFEST.sha256` with no byte changed.
  `docs/captures/go-verifier.txt` is unchanged byte for byte; its sidecar
  records the new tree id of `verifiers/go/verifier`, whose `--version`
  comment changed (#223). No fixture changes.
- The Go verifier's usage and `--version` lines name the program
  `atx-verify`, the published entry point `cmd/atx-verify` (#224). They
  named `verify`, the name of neither main package's binary (`atx-verify`,
  `go`): `--help` wrote `usage: verify [fixture.json|dir]...` and writes
  `usage: atx-verify [fixture.json|dir]...`, and `--version` writes
  `atx-verify: <module> <version>, built with <Go release>`. The parity
  gate builds its Go binary as `atx-verify` and strips that name. No
  fixture changes.
- `scripts/parity/parity.py` runs twenty-one argument lists, from fifteen
  (#224): no argument; `-- -h.json` and `-- -h.json --help`; and an
  absolute path through a symbolic link to the working directory, through
  the link's target and outside the working directory. Every list runs from
  a symbolic link to the scratch directory, with `PWD` naming the link, as
  a shell names a directory it changed into through one; run on the
  verifiers before this change, the gate fails on the two paths under the
  link. No argument is held to the difference the verifiers document
  rather than to agreement: the Go verifier must report the fixture set its
  module embeds, each fixture `PASS  fixtures/<name>`, and exit 0, and the
  Python verifier, which has no embedded set, must write its usage and
  exit 2. A table row with more than five verdict lines names their count
  and last line. The self-test adds five cases (39 cases green, from 34).
  `docs/running-the-verifiers.md` names the no-argument difference and
  `docs/continuous-verification.md` the new lists. No fixture changes.
- `jcs-vectors/go.mod` declares `go 1.22.0`, as the root module and
  `scripts/generate-fixtures` do, where it declared `go 1.24` (#224): under
  `GOTOOLCHAIN=go1.22.12`, `go mod tidy` there stopped with
  `go: go.mod requires go >= 1.24`, and CI sets up Go 1.22. Under go1.22.12
  and go1.26.3 the module builds and vets, `go run ./check` passes its 8
  vectors and `go mod tidy` changes nothing; under go1.22.12 `go run ./pin`
  writes the vectors and `MANIFEST.sha256` byte for byte and
  `run-agreement.sh` ends `BYTE-AGREEMENT GATE: PASS`.
  `scripts/generate-fixtures/go.sum` holds the four `h1:` lines
  `go mod tidy` adds there (go-spew, go-difflib, testify, yaml.v3), which
  makes it the root module's `go.sum` byte for byte; the generator under
  go1.22.12 rewrites the 25 fixtures and `MANIFEST.sha256` byte for byte.
  `run-agreement.sh` installs the TS dependency with
  `npm ci --ignore-scripts`, which tells npm not to run package scripts
  inside the gate; `test_run_agreement.py` checks the flag. No fixture
  changes.
- README.md, `docs/running-the-verifiers.md` and `COSIGNERS.md` run the
  Python verifier in a virtual environment, `python3 -m venv .venv` and
  `. .venv/bin/activate`, then `python3 -m pip install -r requirements.txt`
  and `python3 verify.py ../../fixtures`, and say one is expected (#224).
  They ran `pip install` and `python verify.py`, and on a macOS host
  outside a virtual environment `command -v pip` and `command -v python`
  print nothing while `pip3` and `python3` exist. The Python verifier's
  missing-dependency line names
  `python3 -m pip install -r requirements.txt`, as `jcs-vectors/README.md`
  does.
  `docs/running-the-verifiers.md` says under "Which commit a run verified"
  what `--version` names for each way of running a verifier, as measured:
  the Go verifier run through the module proxy names the commit's
  pseudo-version; built from a git clone it names it under Go 1.24.0 and
  1.26.3 and `(devel)` under 1.22.12 and 1.23.0; built from a `git archive`
  copy it names `(devel)`, and the Python verifier run from that copy names
  no commit. `docs/scope.md` says both reference verifiers check the CRL,
  §1.3 step 6, at their step 3, before any signature, so the count of
  fixtures that reach signature verification follows their order. No
  fixture changes.
- The two reference verifiers read their arguments alike, and
  `scripts/parity/parity.py` holds them to it. An empty argument is a usage
  error on both, `error: an empty argument names no fixture file or
  directory` with exit 2, read after the options as any path is, where the
  Go verifier wrote `error: stat : no such file or directory` and the Python
  verifier walked the current directory. The Go verifier walks a directory
  whose `fixtures` entry is a file for its own `*.json`, as the Python
  verifier does, where it stopped with `open <dir>/fixtures: not a
  directory`; and it writes the Python verifier's line for a path that does
  not exist (`error: <path>: no such file or directory`, where it wrote
  `error: stat <path>: no such file or directory`) and for a directory with
  no `*.json` (`no fixture *.json files found`, where it added `in supplied
  args`). After the fixture table, `parity.py` runs both verifiers on eight
  argument lists from a scratch directory (an empty argument, `-h` and
  `--help` at several positions, a directory whose `fixtures` entry is a
  file, a path that does not exist, a directory with no `*.json`), the Go
  verifier as a binary it builds there since `go run` reports a program's
  exit 2 as its own exit 1, fails when their exit codes, first stderr lines
  or verdict lines differ, and writes the table under `arguments` in the
  `--json` report. Its self-test adds ten cases (27 cases green, from 17).
  `TestEmptyArgumentIsAUsageError`, `TestFixturesFileEntryWalksTheDirectory`
  and the Python verifier's `ArgumentContract` class pin the rules, and
  `docs/running-the-verifiers.md` states them under "Arguments". No fixture
  changes.
- Both reference verifiers refuse to load a file that is not a fixture: one
  whose `expected` member or `expected.verifyResult` is absent or null, or
  whose `verifyResult` is any string but `ACCEPT` or `REJECT`, the values
  `schemas/fixture-v1.schema.json` allows (`accept` included). Each such
  file gets one line, `FAIL  <file>  (load error: <reason>)`, with the
  reason `no expected member`, `no expected.verifyResult` or
  `expected.verifyResult "MAYBE" is not ACCEPT or REJECT`; it counts as a
  fail, the run goes on to the next file and exits 1. Before, such a value
  read as "expect REJECT": `{}`, an npm `package.json` or any other JSON
  object with no `atx` member rejected at parse and passed, so a run over
  `jcs-vectors/ts` wrote `summary: 2 pass, 0 fail (2 fixtures)` and exited
  0, a fixture with no `expected` member failed with a blank `expected:`
  line, and `accept` read as `ACCEPT`. Both verifiers read the last
  `expected` member and the last `verifyResult` in it, and the Python
  verifier quotes the value as Go's `%q` does. `verify_test.go` adds
  `TestNonFixtureIsALoadError` (seven files that are not fixtures, then the
  shipped set); in `test_verify.py`, `ExpectedMember` adds
  `test_unknown_verify_result_is_a_load_error`, and the three tests that
  held the old reading hold the new one, two of them renamed. The shipped
  set still verifies: `summary: 25 pass, 0 fail (25 fixtures)`, exit 0. No
  fixture changes.
- `scripts/check_readme_counts.py` reports a README that fails its
  `@latest` check as that check's failure. With a fenced block holding `go
  run github.com/opena2a-standards/atx-conformance/verifiers/go@latest`
  appended to README.md, its first line was `self-test FAILED: 2 of 225
  case(s) not caught by the check`, and 3 of 225 on the README of
  `265c96b`; on both it now prints `self-test passed`, then the check's
  failure naming that command and `verifiers/go`, and exits 1 as before.
  The `@latest` cases run on the README less each fenced line the check
  fails, and with `--self-test` the first case's label says how many lines
  were removed; the `@latest` wiring case holds a command the check
  already fails to a directory above its package. The self-test adds three
  cases over a README opening with that command in a fenced block: the
  check names the command and `verifiers/go`, and the `@latest` cases and
  the wiring case stay green (228 altered sites, from 225). No fixture
  changes.
- The Python verifier writes the signatures line's booleans as `true` and
  `false`, and quotes an unsupported `atcVersion` or a duplicate member name
  as Go's `%q` does, so its report over `fixtures/` from the repository root
  is `docs/captures/go-verifier.txt` byte for byte; 9 of the 93 lines of the
  two reports differed (#208). The Go verifier names a fixture given by an
  absolute path outside the working directory by that path, as the Python
  verifier does, where it wrote a climb of `..` elements. `docs/scope.md` and
  `docs/fixtures.md` carry no em dash.
- README.md names the first commit `@<commit>` works from: in place of
  `@latest`, it runs the verifier and fixtures of `ea4b485` or a later
  commit on `main`, the first commit with `go.mod` at the repository root.
  The sentence named no first commit, while `go run
  github.com/opena2a-standards/atx-conformance/verifiers/go@d8887e6`, the
  commit before it, exits 1. `scripts/check_readme_counts.py` fails when a
  sentence offering `@<commit>` names no first commit ("for `<commit>` or a
  later commit") and, in a checkout with full history, when the commit it
  names is not the oldest in `HEAD`'s history whose `go.mod` at the root
  declares the module `go.mod` declares. In a shallow clone its closing
  line says the commit was not held to the history. The self-test adds ten
  cases (216 altered sites, from 206), four of them reading the first
  commit off temporary git repositories. No fixture changes.
- `scripts/capture_go_verifier.py` reads README.md's first command with or
  without a `cd <dir> && ` prefix; without one, the command runs in the
  repository root. It runs `go run <import path>@<version>` of a package of
  this repository's module (`go.mod` at the root) as `go run ./<dir>` from
  the tree, so the capture is of the tree and not of a published version,
  and the sidecar records that command in a new `ranAs` member after
  `command`; `--check` fails when the sidecar's `ranAs` is another. For
  such a command, `inputs` and `inputTrees` list the package directory,
  `go.mod`, `go.sum`, the Go files at the module root and the directory
  they embed (`verifiers/go`, `go.mod`, `go.sum`, `fixtures.go`,
  `fixtures`). `TestCaptureIsVerifierOutput` runs the sidecar's `ranAs` in
  its working directory. `docs/captures/go-verifier.txt` is the output of
  the new first command: its 93 lines name each fixture `fixtures/<name>`
  where they named `../../fixtures/<name>`. The self-test adds eight cases:
  a first command with no `cd` runs in the root and names this module's
  package, the `cd` form reads as before, `run_argv()` maps the command to
  `go run ./verifiers/go`, and the check fails on a sidecar with no `ranAs`
  member or another `ranAs`, on a `go.mod` changed after the capture, on a
  first command naming a package outside this module and on a `go.mod`
  declaring no module (67 cases green, from 59). No fixture changes.
- The module paths of `jcs-vectors/go.mod` and
  `scripts/generate-fixtures/go.mod` are under the repository's path,
  `github.com/opena2a-standards/atx-conformance/jcs-vectors` and
  `github.com/opena2a-standards/atx-conformance/scripts/generate-fixtures`,
  where they named `github.com/opena2a-org/atx-conformance`. No fixture
  changes.
- `scripts/check_readme_counts.py` reads the Go verifier's direct
  requirements from `go.mod` at the repository root, where it read
  `verifiers/go/go.mod`. No fixture changes.
- README.md is shorter: the verifiers' exit-code sentence moved as written to
  `docs/running-the-verifiers.md` (Exit code), and the Documentation list has
  nine lines, the `CONTRIBUTING.md` line linking `conformance.json`,
  `COSIGNERS.md` and `CHANGELOG.md`. No fixture changes.
- `scripts/check_readme_counts.py` reads a block-style key of the workflow
  written with spaces before its `:` as the same key, as YAML does. With the
  step that runs it replaced by `run : python3 scripts/check_readme_counts.py`
  or `"run" : python3 scripts/check_readme_counts.py`, the check exited 1
  saying the workflow does not run that script; both now exit 0, as `run:`
  does. Its self-test adds two cases, a step whose plain `run` key and one
  whose double-quoted `"run"` key has a space before the colon, each of which
  must count as running the script (#198). No fixture changes.
- `scripts/check_readme_counts.py` reads a quoted key of the workflow, in a
  block-style line or a flow mapping, as the key it names: a single-quoted
  key without its quotes and with each `''` read as `'`, a double-quoted key
  without its quotes and with its backslash escapes undone. With the step
  that runs it replaced by `- "run": python3 scripts/check_readme_counts.py`
  or `- {"name": a, "run": "python3 scripts/check_readme_counts.py"}`, the
  check exited 1 saying the workflow does not run that script; both now exit
  0, as the unquoted forms do. Its self-test adds five cases: a step whose
  `run:` key is double-quoted, one whose key is single-quoted, one whose
  double-quoted key is written `"r\x75n"`, and a flow-mapping step whose keys
  are double-quoted, each of which must count as running the script, and the
  script named only under the key `'ru''n'`, which must not (#196). No
  fixture changes.
- `scripts/capture_go_verifier.py --check` and `--self-test` report a
  self-test case that cannot run git as a red case. With `PATH` holding
  `python3` and no `git`, or with every git command exiting 128 (as git
  does when it cannot read its configuration), both ended in a Python
  traceback (`FileNotFoundError` for `git`, or `CalledProcessError` from
  `git init`) before printing a case line or the summary. Each case now runs
  when it is reported: one that raises because git cannot be started or a
  git command exits non-zero prints `[RED  ]` and then the error under its
  label (the missing `git`, or the git command, its exit code and its
  standard error), the cases after it still run, and the run ends in its
  `N/N cases green` summary and exits 1. Two self-test cases build and run
  the other cases with no git on `PATH` and with a `git` on `PATH` that
  exits 128, whatever environment it is run with, and require exit code 1,
  the summary line last and an error line under each red case (#195). No
  fixture changes.
- `docs/captures/go-verifier.json` records `inputTrees`, the git tree id of
  each path the Go command reads (`verifiers/go`, `fixtures`), in place of
  `commit`. The commit it held, `48b49a8`, was the one the capture was taken
  on, on a branch the squash merge left off `main`: it is not an ancestor of
  `main`. A tree id hashes only the names, modes and bytes of the files
  under the path, so after a squash merge `git rev-parse HEAD:verifiers/go`
  on `main` gives the recorded id.
  `scripts/capture_go_verifier.py --check` runs git and fails when a
  recorded tree id is not the one that path has in the working tree, or
  when the sidecar lists other input paths than README.md's command reads.
  Its self-test squash-merges a branch holding a capture into `main` and
  requires a fresh clone of `main` to pass the check and to resolve each
  object id the sidecar records (#190). The capture's bytes are unchanged.
  No fixture changes.
- `scripts/capture_go_verifier.py` runs each git command with every `GIT_*`
  variable removed from its environment and with `GIT_CEILING_DIRECTORIES`
  set to the directory above the repository the command targets. With
  `GIT_DIR` naming another repository, as git exports it to a hook,
  `--self-test` (which `--check` runs first) wrote its temporary commits
  into that repository: one holding a single commit gained a `capture`
  branch and ten commits, and the run ended with a `CalledProcessError`
  from `git clone`. That repository now keeps its single commit and the
  self-test passes. The self-test adds two cases: the squash-merge case run
  with `GIT_DIR`, `GIT_WORK_TREE` and `GIT_INDEX_FILE` naming another
  repository, and the not-a-git-work-tree case with the copy made inside
  another repository's work tree. The first must pass and the second must
  fail as it names, and each must leave every file of the other repository
  unchanged (#194). No fixture changes.
- `scripts/check_readme_counts.py` reads the command of a `run:` step that
  starts on a line after the key, indented past it, and of a step written as
  a flow mapping on one line or more. With the
  `scripts/check_fixture_immutability.py` entry removed from the
  `CONTRIBUTING.md` layout, a step `- run:` with
  `python3 scripts/check_fixture_immutability.py` on the next line, or
  `- {name: a, run: python3 scripts/check_fixture_immutability.py}`, made the
  check exit 1 saying the workflow does not run that script; both now exit
  0, as the one-line form did. Its self-test adds five cases: a step whose
  command starts on the line after `run:`, a flow-mapping step on one line
  and one whose command is on its second line, each of which must count as
  running the script, and the script named only in the name of a
  flow-mapping step and only in a YAML comment after a `run:` key, each of
  which must not (#192). No fixture changes.
- `verifiers/go/verify.go` reports a duplicate member that comes after a
  number outside the float64 range (`1e400`, `-1e400`, an integer of 401
  digits, one nested in an object or array, one between the two members)
  as `PARSE_ERROR`, as the Python verifier does. Its duplicate-member scan
  read numbers as float64, stopped at such a number and reported no
  duplicate: `v1_1-baseline-valid.json` with `"zzz": 1e400, "trustLevel": 1`
  at the start of its credential, and `baseline-valid.json` with
  `"declaredPurpose": 1e400, "trustLevel": 1`, were accepted. The scan now
  reads numbers without converting them (#187). No fixture changes.
- `scripts/check_readme_counts.py` counts a `scripts/*.py` file as run by
  `.github/workflows/conformance.yml` only when the command of a `run:` step
  names it outside a shell comment, or a script so run imports it. It
  counted a name anywhere in the workflow file: with the
  `scripts/check_fixture_immutability.py` entry removed from the
  `CONTRIBUTING.md` layout, a YAML comment naming that script made the check
  exit 0, and it now exits 1 and names the script. Its self-test adds three
  cases, the name only in a YAML comment, only in shell comments of a `run:`
  step, and only in a step `name:` and an action's `with:` input (#188). No
  fixture changes.
- `verifiers/python/verify.py` rejects a v1.1 credential whose
  `declaredPurpose` holds a number outside the float64 range (`1e400`,
  `-1e400`, `1.7976931348623159e308`, an integer of 401 digits, one nested
  in an object or array) as `VERIFIER_CONFIG_ERROR`, the category the Go
  verifier reports, where it reported `SIGNATURE_INVALID`. A number inside
  the range (`1e308`, `1.7976931348623158e308`, `1e-400`) stays
  `SIGNATURE_INVALID` in both verifiers (#151). No fixture changes.
- `scripts/check_readme_counts.py` holds the `docs/scope.md` count of ACCEPT
  fixtures that carry Ed25519 signatures only ("6 of its 8") to the
  fixtures; changed to "5 of its 9", it passed. It fails when the
  repository layout in `CONTRIBUTING.md` calls a `scripts/*.py` file a CI
  gate that `.github/workflows/conformance.yml` does not run, and the
  layout gives `scripts/check_fixture_immutability.py`, which no workflow
  step runs, its own line saying it is run by hand. Its criterion (c) claim
  pattern also matches "fulfils criterion (c)" and "closes criterion c",
  and it prints its failures under "Counts and claims stated in the README
  and the files it describes do not match the tree", where the header read
  "README counts do not match the tree" for every failure (#151). No
  fixture changes.
- README.md is shortened to what the suite is, the command that runs the Go
  verifier and its output, how to run both verifiers and check the fixture
  bytes, the implementations table and one list of documentation links. Its
  reference sections moved as written to `docs/scope.md` (Scope and Honest
  scope notes), `docs/continuous-verification.md`, `docs/fixtures.md`,
  `docs/running-the-verifiers.md` (the Go and Python dependency lists),
  `docs/reproducing-the-fixtures.md`, `docs/version-pinning.md`,
  `docs/versioning.md`, `docs/sibling-repositories.md` and `CONTRIBUTING.md`
  (Contributing and Repository layout), and the full output of the README's
  Go run is `docs/captures/go-verifier.txt`. `scripts/check_readme_counts.py`
  reads README.md and those pages as one text and also holds the counts the
  README's capture prints, `scripts/check_spec_refs.py` holds every `core.md`
  link in those pages to the pin, `scripts/check_sibling_rows.py` reads
  `docs/sibling-repositories.md`, and the verifiers and the generator cite
  `docs/scope.md`, which `verify_test.go` and `test_verify.py` resolve in the
  file cited. No fixture changes.
- The README paragraph on the `a2a-idf-conformance` pattern the suite mirrors
  and the second-party cosignature criterion (c) waits on moved as written to
  `docs/scope.md`, taking with it the date a2aproject/A2A#1876 closed.
  `scripts/check_readme_counts.py` reads README.md alone and fails on each
  line that states a three-part version or an ISO date. No fixture changes.
- FIPS 204 is cited only by the four fixtures whose credential carries an
  ML-DSA-65 signature, where every fixture cited it before, and
  `atx-v1/wrong-issuer` also cites `core.md` section 13, which holds the
  issuer-trust rule it tests (#140). Every fixture's bytes and
  `MANIFEST.sha256` line change; no `atx`, `verifierState` or `expected`
  member does.
- README calls the fixture `trustScore` (87.5) an illustrative value and
  reproduces the AIP-SPEC §6.1 9-factor weights for reference, where it said
  the value was composite output from that algorithm: no fixture carries
  factor inputs, and AIP-SPEC §6.1 states the composite on 0.0 to 1.0.
  `scripts/check_readme_counts.py` fails when the README calls the value the
  algorithm's output or stops calling it illustrative (#146). No fixture
  changes.
- `scripts/check_readme_counts.py` runs its checks through one function that
  its self-test also runs, so the self-test fails when a check stops being
  run; it passed with the version-label check removed. Its self-test also
  covers a README naming a `canonicalPayload*` function the generator does
  not define, and `scripts/conformance_profile.py --check` covers a
  requirement whose § number does not open it (#153). No fixture changes.
- `jcs-vectors/README.md` and the docstring of both copies of the vendored
  RFC 8785 serializer say it adds no dependency to the Python verifier,
  where they called the verifier zero-dependency:
  `verifiers/python/requirements.txt` names `cryptography` and
  `dilithium-py`. `scripts/check_readme_counts.py` fails when any of the
  three calls the Python verifier zero-dependency while that file names a
  package (#159). No fixture changes.
- `jcs-vectors/README.md` says every JSON number left in the v1.1 TBS is an
  integer, where it said `trustLevel` was the only one; the comments in
  `verifiers/python/verify.py` and `jcs-vectors/pin/main.go` said the same.
  Every vector also carries `scanSummary.criticalFindings` and
  `scanSummary.highFindings`, and four of the eight carry
  `behavioralProfile.observationDays`, all integers.
  `scripts/check_readme_counts.py` fails when any of the three names one
  member as the only JSON number while the vectors carry another, when the
  README stops stating the integer rule, or when a vector's TBS carries a
  non-integer number (#155). No fixture or vector changes.
- `jcs-vectors/run-agreement.sh` also runs both conformance verifiers' own
  v1.1 projection and JCS call (`canonicalPayloadV11`,
  `canonical_payload_v11`) over every vector and fails unless each reproduces
  `expected.canonicalHex`; before, it ran only three standalone RFC 8785
  libraries. The gate now needs the Python verifier's dependencies.
  `jcs-vectors/README.md` says the gate runs no issuer, offline-verifier or
  broker code, where it said the directory proved agreement for all of them
  (#156). No fixture or vector changes.
- `jcs-vectors/README.md` says v1.1 signs `capabilities`, `scanSummary`,
  `issuerChain`, `publisher` and any field the spec adds to the TBS
  projection, where it said every future field: a member the projection does
  not name is unsigned, so one added after signing leaves the signature valid
  and both verifiers report ACCEPT. `scripts/check_readme_counts.py` fails
  when that README claims future fields are signed or stops stating the
  projection rule (#158). No fixture changes.
- `jcs-vectors/README.md`, `jcs-vectors/ts/package.json` and
  `jcs-vectors/ts/check.mjs` say `canonicalize` is listed in RFC 8785
  Appendix G, where they called it the RFC 8785 reference implementation:
  the RFC designates none. `scripts/check_readme_counts.py` fails when any
  of the three calls it the reference implementation or stops citing
  Appendix G (#160). No fixture or vector changes.
- `jcs-vectors/run-agreement.sh` fails its Go verifier leg unless
  `TestJCSVectorsThroughVerifierProjection` ran and passed. `go test -run`
  exits 0 when no test matches, so with that test renamed the gate still
  printed PASS. The leg also runs a name no test has and fails if that is
  reported as run (#165). No fixture or vector changes.
- README.md and the `jcs-byte-agreement` description in `conformance.json`
  name the two verifier legs of the byte-agreement gate (`verifiers/go`,
  `verifiers/python`) and say it needs the Python verifier's dependencies,
  where they described three canonicalizers only. `jcs-vectors/README.md`
  and the header of `jcs-vectors/run-agreement.sh` say the gate runs no
  issuer, offline-verifier or broker code, where they said it runs no code
  from another repository: its legs run `gowebpki/jcs`, `cloudflare/circl`
  and `canonicalize`. `jcs-vectors/README.md` and `jcs-vectors/pin/main.go`
  call `gowebpki/jcs` a Go implementation of RFC 8785, where they called it
  a reference port. `scripts/check_readme_counts.py` fails on each of the
  three earlier wordings (#165). `conformance.json` changes in that one
  description; no fixture or vector changes.
- `scripts/check_readme_counts.py` runs its checks from one list in which
  each check carries its own wiring case, and its self-test fails when a
  listed check has no case, when a case stays green with its check's call
  removed, or when a function that reports failures is run by no entry. The
  self-test also runs the whole script in a child process on a copy of the
  tree with one README count altered and requires exit 1; before, it passed
  with `main()` running no check. Four patterns that took about 2 to 4
  seconds on 20,000 blank lines or one 16,000-character word are bounded,
  with a timing case each; the zero-dependency check's restriction to
  statements that name the Python verifier has a case; and the script's own
  statement of how many vectors carry `behavioralProfile.observationDays`
  says four, where it said five (#165). No fixture changes.
- `scripts/schema_validation.py` reports a tracked document that lacks a
  member its self-test alters as a red case naming the member, and goes on
  to the format pass; it ended in a `KeyError` traceback before that pass
  ran. Its format summary counts a schema file that cannot be used apart
  from the documents, where one such file was subtracted from the documents
  that pass. Its self-test covers six more constraints of the two format
  schemas, one altered document each (#165). No fixture changes.
- `verifiers/python/verify.py` dropped its imports of `os` and
  `dataclasses.field`, which it did not use (#165); it imports `os` again
  for `--version`, which reads `os.environ` (#208). No fixture changes.
- README's dependency list for the Go verifier says the Go release can change
  a fixture's result when one of its timestamps has a time zone offset with
  an hour above 24 or a minute above 60 (`+25:00`, `+23:61`), where it said
  only "Go 1.22 or later". Go 1.22, which CI builds the verifier with and
  which the Python verifier follows, decodes such a timestamp. Go 1.23 and
  later reject it where the Go verifier decodes it: a CRL's `issuedAt` or
  `nextUpdate`, a CRL entry's `revokedAt`, the credential's `issuedAt` or
  `expiresAt`, the verifier clock `clockRfc3339`, and a v1.1 credential's
  `behavioralProfile.generatedAt`. No fixture carries such a timestamp
  (#167). No fixture changes.
- README.md's Scope table states how many fixtures reach Ed25519 signature
  verification (step 5), where it said every fixture: a fixture that rejects
  at steps 0 to 4 never has its signature checked when a verifier runs over
  `fixtures/`. `scripts/check_readme_counts.py` fails when that row states
  another count, or says "every fixture" while a fixture rejects before step
  5. `TestEarlyRejectFixturesCarryValidSignatures` in `verifiers/go` runs
  each such fixture through steps 5 to 8 with its gate lifted and requires
  its signatures to verify (#138). No fixture changes.
- The header of `verifiers/python/verify.py` no longer lists a trust level
  3+ chain check, which never ran; it lists v1.1 (`JCS(TBS)`) beside v1.0 and
  says the distinct signer-authority count (core.md §1.3 step 7) is not
  performed. The Go verifier's header says the same. `verifiers/go/verify.go`
  and `scripts/generate-fixtures/main.go` cited README §"Signed vs unsigned
  fields.", which README does not have; they now cite §"Canonicalization: v1.0
  signs 11 fields; v1.1 signs JCS(TBS)". `test_verify.py` fails when the
  Python header claims the step 7 check or omits a supported version, and it
  and `verify_test.go` fail when a verifier or the generator cites a README
  heading that does not exist (#161). No verdict or fixture changes.
- `jcs-vectors/run-agreement.sh` installs the TS/JS leg's dependency with
  `npm ci`, which installs exactly `ts/package-lock.json`, where it ran
  `npm install`. A failed install prints npm's error and a `[ts] FAIL` line,
  fails the gate, and the remaining legs and the `BYTE-AGREEMENT GATE` line
  still run; before, the script exited 1 straight after the install line with
  npm's output discarded and no summary. `jcs-vectors/test_run_agreement.py`
  runs the script with stub commands and checks both outcomes of the
  install (#170). No fixture or vector changes.
- `verifiers/python/verify.py` reaches the Go verifier's verdict, where it
  reached another or stopped with an error, on six inputs: a credential
  member whose name differs from its field's only in case (`Revoked` is read
  as `revoked`), an `issuedAt` or `expiresAt` written with a JSON escape (a
  `PARSE_ERROR`), an unpaired UTF-16 surrogate escape in a string member
  (decoded to U+FFFD), a `trustScore` of `-0` (signed as `-0.000000`), a
  signature value with a character outside the base64 alphabet
  (`SIGNATURE_INVALID`; `base64.b64decode` discarded the character), and a
  `behavioralProfile` or `scanSummary` member outside its Go type (projected
  into the v1.1 signed payload as the Go verifier projects it) (#167). No
  fixture changes.
- The Go verifier decodes every timestamp with `time.Time`'s own
  `UnmarshalJSON`, so one written with a JSON escape fails to decode under
  every Go release. Built with Go 1.27, it reported ACCEPT on a credential
  whose `issuedAt` or v1.1 `behavioralProfile.generatedAt` was written with
  one and loaded such a CRL entry `revokedAt`, where Go 1.22 through 1.26 and
  the Python verifier report `PARSE_ERROR`, `SIGNATURE_INVALID` and a load
  error; it now reports those too. Its result under Go 1.22, which CI uses,
  does not change (#173). No fixture changes.
- README's dependency lists say the Go or Python release sets the Unicode
  version of the case folding the duplicate-member check applies to a
  non-ASCII member name: U+1C89 and U+1C8A are a duplicate, and the
  credential a `PARSE_ERROR`, under Go 1.27 and Python 3.14 and not under
  Go 1.22 through 1.26 or Python 3.12. The Go list also says a timestamp
  written with a JSON escape fails to decode under every release (#173). No
  fixture changes.
- `verifiers/python/verify.py` decodes the fixture wrapper as the Go
  verifier's fixture struct does. A fixture member outside its Go type fails
  to load (a `name` of `{"a": 1}` reported PASS), and so does a CRL time
  outside the timestamp grammar. A `verifierState` member name in another
  case names the member (`TrustedIssuers` reported `UNTRUSTED_ISSUER`, now
  ACCEPT). Of two names in the wrapper that differ only in case, the last in
  the document wins (an `expected` of `{"verifyResult": "ACCEPT",
  "VerifyResult": "REJECT", "verifyResult": "ACCEPT"}` was read as REJECT). A
  public key whose `publicKeyHex` is not an even run of hex digits is
  skipped, where `"zz"` ended the fixture in a verify error and hex with a
  space inside it was used. A fixture with no `atx` is a `PARSE_ERROR`,
  where it was a verify error (#173). No fixture changes.
- `verifiers/python/verify.py` reads a fixture file as Go's
  `encoding/json` does: a byte that is not UTF-8 inside a string decodes to
  U+FFFD, one for each byte of the invalid sequence, where the file failed to
  load; arrays and objects nested up to 10000 levels deep, the fixture
  object included, load, where 5000 under one member failed to load, and
  deeper ones fail to load as they do in Go. Its string-literal scan now
  runs before the file is parsed, where it can meet an unterminated string
  literal, so it is a single pass, linear in that literal's length. The
  regular expression it replaces ran only after `json.loads` had accepted
  the file, so never on an unterminated literal (#173). No fixture changes.
- `python3 verify.py --help` (or `-h`) prints the usage line and exits 0,
  where it reported `--help` as a missing path and exited 2 (#173). No
  fixture changes.
- The vendored RFC 8785 serializer (`verifiers/python/rfc8785.py` and its
  copy in `jcs-vectors/python/`) serializes arrays and objects without
  recursion. A v1.1 credential whose `declaredPurpose` nested 497 or more
  levels of arrays or objects (331 or more on Python 3.11) ended in a
  `RecursionError` verify error, where the Go verifier reports
  `SIGNATURE_INVALID`; the Python verifier now reports that too, up to the
  10000 levels Go's decoder accepts. Its canonical bytes for every other
  value do not change (#175). No fixture changes.
- `test_verify.py` bounds how the string-literal scan's time grows from
  2,500 to 40,000 escaped quotes, each length timed at its fastest of five
  runs, where it bounded one scan of 200,000 at 2 seconds of wall-clock
  time, which a loaded host could exceed with no code change. It also
  checks that the regular expression the scan replaced exceeds the bound,
  and that the scan stays within it on a clock that runs 3,600 times fast,
  as it would read on a host that much slower (#177). No fixture changes.
- `verifiers/python/verify.py` writes a member's value into its decode error
  to 8 levels of arrays and objects, then `[...]` or `{...}`, where it wrote
  out the whole value. A credential, or a member Go decodes into a typed
  field (`capabilities`, `publisher`, `trustScore`, `signatures`, among
  others), holding deeply nested arrays now reports `PARSE_ERROR`, and one
  of `scanSummary` or `behavioralProfile` `SIGNATURE_INVALID`, as the Go
  verifier does, up to Go's 10000-level limit. Before, where `repr()` of
  the value raised `RecursionError`, these ended in a `RecursionError`
  verify error: from about 1000 levels on Python 3.11 and about 1500 on
  3.12.0 to 3.12.2, and on 3.12.3 to 3.12.12 only the credential did, at
  9999 levels. Where it did not, the `PARSE_ERROR` reason carried the whole
  value, about 20,000 characters at Go's limit; `scanSummary` and
  `behavioralProfile` members reported `SIGNATURE_INVALID` there, as they do
  now. A fixture wrapper member nested that deep, such as
  `expected.verifyResult`, still fails to load, and the load error now names
  the member where on Python 3.11 and 3.12.0 to 3.12.2 it gave only the
  `RecursionError` message. The depths are as measured on macOS; CPython's C
  recursion limit, which sets the 3.12 ones, is lower on some platforms
  (#179). No fixture changes.
- `verifiers/python/verify.py` loads a fixture that holds a JSON integer of
  more than 4300 digits, where the file failed with the load error `Exceeds
  the limit (4300 digits) for integer string conversion`: from Python 3.11
  `int()` refuses a literal that long unless the interpreter's limit is
  raised, and the Go verifier loads it. The number is no longer converted.
  In a member no Go struct declares (`atx.unknownMember`) the fixture
  verifies as it does without the member; in a member Go decodes into a
  typed field (`trustLevel`, `trustScore`, `publisher`, `capabilities`,
  among others) the credential is a `PARSE_ERROR` whose reason writes the
  number out; in `scanSummary.hma` or `behavioralProfile.observationDays` it
  is `SIGNATURE_INVALID`; and in a fixture wrapper member such as
  `expected.verifyResult` the file fails to load, with an error that names
  the member. The Go verifier reports the same for each. In
  `declaredPurpose` the credential was `SIGNATURE_INVALID`, as it was for a
  shorter integer outside float64 range, where the Go verifier reports
  `VERIFIER_CONFIG_ERROR` for both (#181); the `declaredPurpose` entry for
  #151 above makes it `VERIFIER_CONFIG_ERROR` in both verifiers, as each
  reports for an integer of 401 or 5000 digits there. No fixture changes.
- `test_verify.py` nests objects as well as arrays to Go's depth limit, so
  it covers the decode error of a slice member (`capabilities`,
  `issuerChain`, `signatures`, `verifierState.trustedIssuers`) that holds an
  object, and it compares the whole reason of a decode error on a value ten
  levels deep, so the 8 levels stated above are tested. Before, it passed
  with that error writing out the whole value, and with the 8 changed to 7
  or 60 (#181). No fixture changes.
- `verifiers/python/verify.py` fails to load a fixture that writes a wrapper
  member twice, under one name or in two cases, with a first value outside
  the member's Go type, as the Go verifier does: `"clockRfc3339": 5` before
  the `verifierState` clock, `"NAME": 5` before `name`, an integer of 401 or
  5001 digits in place of the 5, or a CRL `issuedAt` or entry `revokedAt`
  written with a JSON escape before an unescaped one. Only the last value
  was decoded before, so the v1.1 baseline with the first or second insert
  printed `observed: ACCEPT`, and the CRL baseline with an escaped
  `issuedAt` first reported `REVOKED`, as each does without the insert. A
  first value inside its type, null included, still loads, and the last
  value is the one verified. Go decodes each value into the same field, so
  a repeat whose last value is null or an object can still reach a
  different verdict here; the module docstring names the two cases measured
  (#183). No fixture changes.

### Fixed

- The Go reference verifier decides the float64 range of a number in a
  v1.1 `declaredPurpose` on its digits as written, at 2^1024 - 2^970, the
  edge Python's `float()` rounds to infinity at, so both reference
  verifiers reject a credential carrying `1` followed by 1000 zeros and
  `e-650`, whose value is 10^350, as `VERIFIER_CONFIG_ERROR` with the
  reason `v1.1 canonicalization failed: declaredPurpose holds a number
  outside the float64 range` (#293). `hasNumberOutsideFloat64RangeV11`
  decided the range with `strconv.ParseFloat`, which keeps at most 800
  digits of a literal, places the decimal point by the digits it kept and
  caps the exponent it reads: it reads that number as `1e+149` with no
  error, so the Go verifier canonicalized the credential and rejected it
  as `SIGNATURE_INVALID` through the fraction-or-exponent rule. On
  `fixtures/v1_1-declared-purpose-number-injected.json` with that number
  in place of `1.5`, `go run .` in `verifiers/go` printed
  `REJECT[SIGNATURE_INVALID: Ed25519 signature
  did:opena2a:authority:opena2a.org#key-1 did not verify against any
  configured public key]` and exited 0, where `python3 verify.py` in
  `verifiers/python` printed `REJECT[VERIFIER_CONFIG_ERROR: v1.1
  canonicalization failed: declaredPurpose holds a number outside the
  float64 range]` and exited 1; the Go verifier now prints that line and
  exits 1 there too, and both exit 1 on `fixtures/v1_1-baseline-valid.json`
  with a `declaredPurpose` of that number added. The new
  `numberOutsideFloat64Range` in `verifiers/go/verifier/verify.go` reads
  the sign, the digits, the decimal point and the exponent of the literal,
  drops leading zeros, stops reading an exponent 400 past the literal's
  length, and compares the position of the decimal point, then the digits,
  with the 309 digits of 2^1024 - 2^970 (`float64OverflowDigits`, computed
  with `math/big`); a literal with no nonzero digit is zero.
  `TestNumberOutsideFloat64Range` pins it on 54 literals, among them `0`,
  `-0`, `0e400`, `1e-400`, `1e308`, `1e309`, `0.1e309`, `0.1e310`,
  2^1024 - 2^970 and 2^1024 - 2^970 - 1 as digits, with a fraction, with a
  leading `0.` and `e309`, and with 1000 trailing zeros and `e-1000`, `1`
  followed by 1000 zeros and `e-691` (10^309) and `e-692` (10^308), `0.`
  followed by 200000 zeros, `1` and `e200400` (10^399) and `e200308`
  (10^307), and exponents of 20 digits; on each literal of at most 800
  bytes it holds the decision to `strconv.ParseFloat` returning `ErrRange`.
  A run of 6000 random literals at and around the edge, written short and
  written long, agreed with exact rational arithmetic and with Python
  3.14.3's `float()` on each. `TestDeclaredPurposeNumberOutsideFloat64Range`
  expects `VERIFIER_CONFIG_ERROR` with that reason on 34 `declaredPurpose`
  values, 12 of them written with more than 800 digits and an exponent
  part: the 10 forms #293 lists, then 10^309 and 2^1024 - 2^970 written
  with 1000 trailing zeros and `e-1000`; its controls add 10^308, 10^300,
  10^307 and 2^1024 - 2^970 - 1 written so, which reject as
  `SIGNATURE_INVALID` as before. The Go verifier of the commit before this
  change fails the 12 with `SIGNATURE_INVALID`.
  `TestDecoderWithoutUseNumberOnOutOfRangeNumbers` expects
  `VERIFIER_CONFIG_ERROR` on the 10^350 credential, where it expected
  `SIGNATURE_INVALID`. In the Python verifier, `GO_PURPOSE_NUMBER_VERDICTS`
  gains those 16 rows, 12 expecting `VERIFIER_CONFIG_ERROR` and 4
  `SIGNATURE_INVALID`, and
  `test_number_outside_float64_range_that_go_reads_as_finite` is
  `test_number_outside_float64_range_written_with_more_than_800_digits`;
  `verify.py` changes in two docstrings and a comment alone. Built with
  Go 1.26.3 and run under Python 3.14.3. `go run .` in `verifiers/go` with
  no argument reports `36 pass, 0 fail`, as `docs/captures/go-verifier.txt`
  records; that capture is unchanged byte for byte, and its sidecar,
  `docs/captures/go-verifier.json`, records the new tree id of
  `verifiers/go/verifier`, so `scripts/capture_go_verifier.py --check`
  passes. No fixture changes.
- Four comments limit what they say Go does with a number outside the
  float64 range to a number `strconv.ParseFloat` refuses as out of range,
  such as `1e400` or an integer of 401 digits (#294). The docstring of
  `_holds_number_outside_float64` in `verifiers/python/verify.py` said
  `strconv.ParseFloat` refuses a number that is not finite as a float64;
  the comment in `test_number_outside_float64_range_reaches_the_go_category`
  in `verifiers/python/test_verify.py` said Python's `float()` rounds at
  the same edge; the comment on `UseNumber` in `rawDuplicateMember` in
  `verifiers/go/verifier/verify.go`, and the one on the #187 cases of
  `TestRawDuplicateMember`, said that without `UseNumber` a number outside
  the float64 range aborts the duplicate-member scan, the first saying
  that `Token()` returns an error on it. Built with Go 1.26.3 and with
  Go 1.22.12, `strconv.ParseFloat` reads `1` followed by 1000 zeros and
  `e-650`, whose value is 10^350, as `1e+149` with no error, and a
  `json.Decoder` without `UseNumber` reads that number in an array with no
  `Token()` error; under Python 3.13.12 and 3.14.3, `float()` returns `inf`
  for it. The docstring and the comments in `test_verify.py` and in
  `rawDuplicateMember` now name that number.
  `TestDecoderWithoutUseNumberOnOutOfRangeNumbers` in the Go verifier pins
  those Go results, the `Token()` error on `1e400`, `-1e400` and an integer
  of 401 digits, the duplicate member `rawDuplicateMember` reports after
  each of the four numbers, and `SIGNATURE_INVALID` on a v1.1 credential
  whose `declaredPurpose` is that number.
  `test_number_outside_float64_range_that_go_reads_as_finite` in the Python
  verifier pins `float()` returning `inf` for it, and the Python verifier's
  `VERIFIER_CONFIG_ERROR` on that credential with the reason `v1.1
  canonicalization failed: declaredPurpose holds a number outside the
  float64 range`. `verify.go` changes in a comment alone, and `verify.py`
  in a docstring alone. No fixture changes.
- Both reference verifiers reject as `PARSE_ERROR` a credential holding a
  member name with a character outside printable ASCII (U+0020 to U+007E)
  in an object they decode: the credential, an entry of its `signatures`,
  its `scanSummary` or its `behavioralProfile` (#284). The duplicate-member
  check joins a name to a specified member by a fixed fold (#173), and a
  relying party that binds the credential's JSON again may join by another:
  Java 25's `String.equalsIgnoreCase` compares a member named U+0130
  followed by `d` equal to `id`, and one named U+0131 followed by `ssuedAt`
  equal to `issuedAt`, two pairs the fold keeps apart.
  `fixtures/v1_1-baseline-valid.json` with either member added, which no
  signature covers, was ACCEPT on both verifiers. Both now report
  `REJECT[PARSE_ERROR: credential member name <name> holds U+0130,
  outside printable ASCII (strict parse: a member name in the credential, a
  signature entry, scanSummary or behavioralProfile must be printable
  ASCII, U+0020 to U+007E)]` for the first, `<name>` being the name as Go's
  `%+q` writes it, U+0130 written as a `\u` escape, and the same rule holds
  on `fixtures/baseline-valid.json`. The check runs once the duplicate-member
  check passes and before any member is decoded. It names the first such
  name in document order and the first such character in it, written in
  ASCII (`%+q` and `%U` in the Go verifier, the same text in the Python
  one), so no Unicode table decides the reason. It reads no other object:
  such a name in `declaredPurpose`, which v1.1 signs as written, or in a
  member the verifiers do not declare keeps the verdict it had. A member
  named with the Kelvin sign for the `k` of `revoked`, or with the long s
  for the `s` of `signatures`, which Go's `encoding/json` reads as that
  member, is now a `PARSE_ERROR` naming it. Before this change,
  `fixtures/v1_1-baseline-valid.json` with that member renamed was, on
  both verifiers built with Go 1.26.3 and run under Python 3.14.3, ACCEPT
  with the baseline's own values (`false` for `revoked`, its one signature
  entry for `signatures`), `REVOKED` with `revoked` holding `true`, and
  `SIGNATURE_INVALID` with `signatures` holding `[]`, the two values the
  rows of `GO_NON_ASCII_RENAMES` use; each of those four is now that
  `PARSE_ERROR`. Written beside the member it spells, it is still a
  duplicate member. Members named `É` and `é` in the credential,
  two members and ACCEPT on both since #173, are a `PARSE_ERROR` too; in a
  member the verifiers do not declare they are still two members.
  Two MUST-REJECT fixtures built by the generator, one per spelling, hold
  a verifier to the rule: `fixtures/v1_1-dotted-capital-i-member.json` and
  `fixtures/v1_1-dotless-i-member.json`, each the credential of
  `fixtures/v1_1-baseline-valid.json` with the member added after signing,
  directly after the member it spells, expecting `REJECT [PARSE_ERROR]`
  with a reason containing `printable ASCII`. Both reference verifiers at
  the previous commit report ACCEPT on each. The 30 existing fixtures and
  their `MANIFEST.sha256` lines are byte-identical, and the manifest gains
  two lines. `scripts/schema_validation.py` holds each new fixture to
  exactly one root `additionalProperties` error naming its added member.
  The stated counts go from 30 to 32 (the sibling row's v1.1 count from 18
  to 20, and 23 of 32 fixtures reach signature verification),
  `conformance.json` and the Go verifier capture are regenerated, and both
  verifiers report `summary: 32 pass, 0 fail (32 fixtures)`.
  `TestMemberNameOutsidePrintableASCII` and
  `TestSuitePinsMemberNamesOutsidePrintableASCII` hold the rule in the Go
  verifier, and `GoMemberNameOutsidePrintableASCII` in the Python one; the
  two rows of `GO_FOLDED_NAME_VERDICTS` for the Kelvin sign and the long s
  move to `GO_NON_ASCII_RENAMES`, with the new verdict.
- The Go reference verifier gives the reason the Python reference verifier
  gives when a v1.1 credential's `declaredPurpose` holds a number that
  `strconv.ParseFloat` refuses as outside the float64 range, such as
  `1e400`, `-1e400` or an integer of 401 digits (#289). Both rejected such a
  credential as `VERIFIER_CONFIG_ERROR`: the Go verifier wrote the error its
  JCS library returned, whose text the Go release sets, as `v1.1
  canonicalization failed: strconv.ParseFloat: parsing "1e400": value out of
  range`, and the Python verifier wrote `v1.1 canonicalization failed:
  declaredPurpose holds a number outside the float64 range`, which names the
  member. The Go verifier now refuses such a number before its JCS library
  reads it, with the Python verifier's reason, and still refuses an unpaired
  surrogate escape in `declaredPurpose` first, as the Python verifier does.
  On `fixtures/v1_1-declared-purpose-number-injected.json` with its
  `declaredPurpose` written as `{"n": 1e400}`, `1e400` or `{"n": -1e400}`,
  the two verifiers now print the same lines, built with Go 1.26.3 and run
  under Python 3.14.3. `TestDeclaredPurposeNumberOutsideFloat64Range` in the
  Go verifier expects that reason on 22 `declaredPurpose` values, among them
  `1E400`, `1e+400`, `1.7976931348623159e308`, 2^1024 - 2^970 written as its
  digits, integers of 401 and 5001 digits and `1e400` nested in 9997
  arrays; the Go verifier of the commit before this change fails each of the
  22 with the `strconv.ParseFloat` error, in the same category. Its controls
  keep the verdicts and reasons they had: `1.7976931348623158e308`,
  `1e-400`, 2^1024 - 2^970 - 1, and `1e400` written in a string or as a
  member name reject as `SIGNATURE_INVALID`, and under `atcVersion` 1.0 the
  baseline carrying `{"n": 1e400}` is accepted. In the Python verifier,
  `GO_PURPOSE_NUMBER_VERDICTS` adds `{"n": 1e400}`, `{"n": -1e400}`, `1E400`
  and `1e+400`; `InjectedNumberPurpose` expects that reason on the 13 values
  the table expects `VERIFIER_CONFIG_ERROR` for, and `LongInteger` on its 8
  values holding an integer of 401 or 5001 digits. `strconv.ParseFloat` can
  read a number written with more than 800 digits and an exponent part as
  finite when its value is outside the float64 range: it reads `1` followed
  by 1000 zeros and `e-650`, whose value is 10^350, as `1e+149`. The Go
  verifier does not refuse such a number as outside the range, and rejects
  the credential as `SIGNATURE_INVALID`, as it did before this change, where
  the Python verifier rejects it as `VERIFIER_CONFIG_ERROR`. `verify.py`
  changes in its comments alone. `docs/captures/go-verifier.txt` is
  unchanged. No fixture changes.
- The Python reference verifier fails to load a file that is not JSON and
  nests arrays and objects deeper than 10000 levels with the reason for
  whichever comes first in its text, as the Go reference verifier does
  (#287). It counted the nesting over the whole file before it parsed it,
  so the depth won wherever the token that is not JSON stood; it now parses
  the text through the bracket that passes the limit, and gives the depth
  reason only where that text is the start of a JSON text. On `[x,` or
  `[NaN,` before 10001 nested arrays, both verifiers print
  `FAIL  <file>  (load error: fixture is not valid JSON)` and exit 1, where
  the Python verifier wrote `arrays and objects nested deeper than 10000
  levels (the limit of Go's encoding/json)`; it exited 1 before this change
  too, so only its reason changes. On those arrays with `x` or `NaN` inside
  the deepest, both give the depth reason, before this change and after it.
  `docs/running-the-verifiers.md` and the Python verifier's module docstring
  say so. `TestLoadErrorIsTheFirstInTheText` in the Go verifier and
  `test_load_error_is_the_first_in_the_text` in the Python one pin the same
  11 rows, among them the bracket that passes the limit standing where a
  member name belongs, and a 5001-digit integer before the nesting. The
  Python verifier of the commit before this change fails 6 of them, the 6
  in which the token that is not JSON comes first; `verify.go` does not
  change, and passes all 11. The argument table of
  `scripts/parity/parity.py` adds two cases (57, from 55) on files under
  `shapes/` in its scratch directory: a file that stops being JSON before
  it nests too deep, `[x,` and `[NaN,` before 10001 nested arrays, and one
  that nests too deep before it stops being JSON, those arrays with `x` and
  `NaN` inside the deepest. The verifiers of the commit before this change
  differ on the first case and agree on the second; they agree on both
  after it. No fixture changes.
- The Go reference verifier verifies no signature over a v1.1 credential
  whose `declaredPurpose` writes a number with a fraction or an exponent
  part, as the Python reference verifier verifies none (#283). Its JCS
  library writes such a number as the IEEE 754 double nearest it, so built
  with Go 1.26.3 it accepted the v1.1 baseline signed over `declaredPurpose`
  `{"n": 1000}` and carrying `{"n": 1000.0}`, `{"n": 1e3}` or `{"n": 1E3}`,
  and signed over the bytes the library writes for `{"n":
  9007199254740993}` and carrying `{"n": 9007199254740993.0}` or `{"n":
  9.007199254740993e15}`, which the exact-range check (#278) skipped
  because their text holds `.`, `e` or `E`. The Python verifier, whose
  serializer writes no such number, rejected each: core.md §1.3a.2 rule 3
  keeps RFC 8785 number serialization out of cross-language scope. Both
  verifiers now refuse such a number in the scan that refuses an integer
  outside the exact range, before any signature is checked, and reject the
  credential as `SIGNATURE_INVALID` with `no signature covers
  declaredPurpose: the number <literal> is written with a fraction or an
  exponent part, not as an integer`, where `<literal>` is the number as
  the credential writes it, `1000.0`, `1e3` or `1E3` above (the change
  that closes #283). The first number in `declaredPurpose`'s text that is
  written with `.`, `e` or `E`, or is an integer outside the exact range,
  decides and gets its own reason, so `{"n": 9007199254740993}` keeps its
  reason; an integer written as its digits in the exact range, or a `.` or
  `e` inside a string or a member name, is verified over the bytes JCS
  writes, as before. `TestDeclaredPurposeNumberWithFractionOrExponent` in
  the Go verifier and `GoPurposeNumberSpellings` in the Python verifier
  each sign 12 such spellings over the bytes the library writes for them
  and expect that rejection, and 5 controls written as signed, which they
  expect accepted. The Go verifier of the commit before this change
  accepts each of the 12. On the 21 files the Python tests' helpers write
  for the 12 spellings, the 5 controls, the exact-range control and the 3
  numbers of `InjectedNumberPurpose`, the two verifiers print the same
  verdict, reason and summary lines. Until the change that closes #283,
  the Go verifier checked each declared signature of such a credential
  against no key, as the Python verifier did, and both wrote `Ed25519
  signature did:opena2a:authority:opena2a.org#key-1 did not verify against
  any configured public key`; at this change the shipped fixtures'
  verdicts and reasons did not change:
  `fixtures/v1_1-declared-purpose-number-injected.json` rejected with that
  line, as before, `docs/captures/go-verifier.txt` was unchanged and the
  capture sidecar recorded the verifier's new tree id. The change that
  closes #283 gives that fixture the `declaredPurpose` reason above, keeps
  its verdict, its category and a reason containing `signature`, and
  regenerates the capture. No fixture changes.
- The Python reference verifier fails to load a file that writes a value as
  `NaN`, `Infinity` or `-Infinity`, its arrays and objects nested no deeper
  than 10000 levels, with the reason the Go reference verifier gives,
  `fixture is not valid JSON`, where it wrote `<literal> is not a JSON value
  (RFC 8259 §6)`, as `NaN is not a JSON value (RFC 8259 §6)` (#282). On
  `{"name": NaN}`, `{"name": Infinity}` and
  `{"name": -Infinity}`, and on an `atx` member whose `trustLevel` is
  written as each of the three, both verifiers print
  `FAIL  <file>  (load error: fixture is not valid JSON)` and exit 1; the
  Python verifier exited 1 on each of the six before this change too, so
  only its reason changes. `docs/running-the-verifiers.md` says such a file
  is a file that is not JSON. `TestLoadErrorNamesTheFileShape` in the Go
  verifier and `test_load_error_names_the_file_shape` in the Python one add
  four rows each, `{"name": NaN}`, `{"name": Infinity}`,
  `{"name": -Infinity}` and `[NaN]`, which expect that reason, and the
  Python verifier's `NonStandardConstant` tests expect it where they
  expected the literal named. The Python verifier of the commit before this
  change fails its four rows and both of those tests; `verify.go` does not
  change, and passes its four rows. The argument table of
  `scripts/parity/parity.py` adds two cases (55, from 53) on files under
  `shapes/` in its scratch directory: a file holding NaN, Infinity or
  -Infinity, the three objects above, and a credential holding NaN,
  `fixtures/baseline-valid.json` with its credential's `trustLevel` written
  as `NaN`. The verifiers of the commit before this change differ on both
  cases, and agree on both after it. No fixture changes.
- Both reference verifiers fail to load a fixture file that writes a member
  more than once outside its `atx` member, under one name or under two that
  Go's `encoding/json` reads as one, such as `expected` and `EXPECTED`. Each
  prints `FAIL  <file>  (load error: the fixture repeats the member
  "<member>")`, naming the member as written the second time, with no
  `expected:` or `observed:` line, counts it as a fail and exits 1. The Go
  verifier decoded each repeat into the one field of its fixture struct, so
  a member a later object omits kept the earlier object's value, while the
  Python verifier read the later object alone, and the two gave one file
  opposite verdicts: `fixtures/wrong-issuer.json` with its `expected` set
  to `REJECT [SIGNATURE_INVALID]` and a second `"expected": {"verifyResult":
  "REJECT"}` appended failed in the Go verifier, exit 1, and passed in the
  Python verifier, exit 0, as it did with the second member spelled
  `EXPECTED` and with a first `expected` whose `reasonContains` the reason
  does not hold, and `fixtures/v1_1-baseline-valid.json` with a second
  `verifierState` holding only its `clockRfc3339` passed in the Go verifier
  and failed in the Python verifier as `UNTRUSTED_ISSUER`. So before this
  change a fixture that wrote a member twice outside `atx` could reach a
  different verdict in each verifier, and for a repeated `verifierState`
  that difference decided whether its CRL and its signature threshold
  (`requiredSignatures`) were applied. The repeat is
  checked once the file parses as JSON and before any member is decoded,
  so it is named in place of a type error in the member repeated, and every
  member outside `atx` is checked, those the fixture format does not
  declare included. A member written twice inside `atx` is still the strict
  parse's verdict, `REJECT[PARSE_ERROR]`, which
  `fixtures/v1_1-duplicate-purpose-member.json` and
  `fixtures/v1_1-case-variant-member.json` pin, and a member written once
  in another case, `EXPECTED` with no `expected`, is read as before. No
  shipped fixture writes a member twice outside `atx`, and both verifiers
  pass the 30 fixtures as before. `TestRepeatedFixtureMemberIsALoadError`
  and the Python verifier's `RepeatedFixtureMember` tests hold both
  verifiers to the rule; the Python tables of repeated fixture members
  (`GO_REPEATED_EXPECTED_NAMES`, `GO_UNLOADABLE_REPEATS`,
  `GO_REPEATS_INSIDE_THEIR_TYPE`, `GO_THRESHOLD_REPEATS`) and the two
  repeated members of `TestRequiredSignaturesDecode` now expect the load
  error, which the Go verifier built with Go 1.26.3 writes on each. The
  argument table of `scripts/parity/parity.py` adds seven cases (53, from
  46) on files under `repeat/` in its scratch directory, written at run
  time from `fixtures/baseline-valid.json`, `fixtures/wrong-issuer.json`
  and `fixtures/v1_1-baseline-valid.json`: `expected` twice, `expected` and
  `EXPECTED`, a second `EXPECTED` that omits a member, `verifierState`
  twice, `verifyResult` twice and `clockRfc3339` twice inside the one
  `verifierState`, each a load error both verifiers must word alike, and a
  credential that writes a member twice, a verdict on both. Its self-test
  adds one case (80, from 79): a verifier that verifies the first of those
  files where the other fails to load it. No fixture changes.
- Both verifiers fold a credential member name by a fixed table, ASCII
  `A-Z` to `a-z`, U+212A (Kelvin sign) to `k` and U+017F (long s) to `s`,
  and leave every other character unchanged, where they lowercased every
  other character by the Unicode tables of the release they ran under
  (`unicode.ToLower` in `verify.go`, `str.lower()` in `verify.py`), so
  which names were a duplicate member depended on the Go and Python release
  (#173). The credential of `fixtures/v1_1-baseline-valid.json` with two
  unsigned members added, named U+1C89 followed by `x` and U+1C8A followed
  by `x` (a case pair from Unicode 16.0), was ACCEPT built with Go 1.26.3
  and under Python 3.13.12 and a `PARSE_ERROR` built with Go 1.27.2 and
  under Python 3.14.3; it is ACCEPT under all four. Members named `É`
  and `é` are two members, ACCEPT on both, where both reported
  `PARSE_ERROR`; `É` written twice stays a `PARSE_ERROR`, as do
  `TRUSTLEVEL` beside `trustLevel`, the Kelvin sign beside `k` and the long
  s beside `s`. With Go 1.26.3 and Python 3.14.3 the two verifiers also
  split on U+0130, which `unicode.ToLower` maps to `i` and `str.lower()` to
  `i` followed by U+0307: a member named U+0130 followed by `d` beside the
  credential's `id` was a `PARSE_ERROR` in the Go verifier and ACCEPT in
  the Python one, and members named U+0130 followed by `x` and `i`, U+0307,
  `x` the reverse; each is ACCEPT on both. Go's `encoding/json` matches a
  name to an ASCII struct field through no non-ASCII letter but the Kelvin
  sign and the long s, and RFC 8259 §8.3 compares names code unit by code
  unit, so neither reference verifier's decoder joins the names the fold no
  longer joins.
  `docs/running-the-verifiers.md` says the fold is fixed where it said each
  release set its Unicode version. `TestFoldKey` and
  `TestRawDuplicateMember` hold the table in the Go verifier, and
  `GoMemberNameFolding.test_non_ascii_names_fold_only_through_the_fixed_table`,
  which replaces `test_non_ascii_names_fold_through_lowercase`, holds it in
  the Python one. No fixture changes.
- Both reference verifiers reject a v1.1 credential whose signed payload
  holds an integer of magnitude above 2^53-1, outside the I-JSON exact
  range (RFC 7493 §2.2), as `SIGNATURE_INVALID`, with one reason naming the
  member and the integer: `trustLevel`, `scanSummary.criticalFindings`,
  `scanSummary.highFindings`, `behavioralProfile.observationDays` or an
  integer in `declaredPurpose` (#278). The Go verifier's JCS library reads
  each number as an IEEE 754 double and writes 9007199254740993 as
  9007199254740992, so it accepted a credential carrying 9007199254740993
  under a signature over those bytes, which the Python verifier, writing
  the digits, rejected because the signature did not verify. The check
  runs once the payload canonicalizes, so a `declaredPurpose` number
  outside the float64 range or an unpaired surrogate escape still rejects
  as `VERIFIER_CONFIG_ERROR`. The vendored RFC 8785 serializer
  (`verifiers/python/rfc8785.py` and `jcs-vectors/python/rfc8785.py`)
  refuses such an integer where it wrote its digits, as it refuses a
  float. A MUST-REJECT fixture built by the generator,
  `fixtures/v1_1-integer-outside-exact-range.json`, carries
  `scanSummary.criticalFindings` 9007199254740993 signed over the bytes the
  JCS library writes for it; the Go verifier reported ACCEPT on it before
  this change. The 29 existing fixtures and their `MANIFEST.sha256` lines
  are byte-identical, the manifest gains one line, the stated counts go
  from 29 to 30, and `conformance.json` and the Go verifier capture are
  regenerated.
- `scripts/parity/parity.py` checks a `--json` symbolic link whose target
  ends in `/` or `/.` at the directory that target names, where it checked
  the directory of a file of that name, as pathlib drops that `/` or `/.`
  in joining the target (#274). Run with Python 3.12 and with Python 3.14
  on macOS from a directory holding `file`, a regular file, and symbolic
  links `tsl` to `newdir/`, `dot` to `newdir/.`, `fsl` to `file/` and
  `via` to `b/`, with `b` a symbolic link to `newdir` and no `newdir`:
  `--json tsl`, `--json dot` and `--json via` are refused as `no such
  directory: newdir` and `--json fsl` as `not a directory: file`, exit 2
  and one line naming the path and why, before any verifier runs, where
  the check accepted each and writing the report to it, as the gate does,
  raised `FileNotFoundError`, and `NotADirectoryError` for `fsl`. A link
  to `missing/x/` with no `missing` and one to `file/x/`, refused before
  as `no such directory: missing` and `not a directory: file`, are refused
  as `no such directory: missing/x` and `no such directory: file/x`, as
  `--json missing/x/y.json` and `--json file/x/y.json` are. The self-test
  adds one case (79, from 78): links to `newdir/` and `newdir/.` with no
  `newdir`, to a file's name followed by `/`, and to the name of a link it
  accepts followed by `/`. No fixture changes.
- `scripts/parity/parity.py` refuses a `--json` path the report cannot be
  written to as a usage error, exit 2 and one line naming the path and why,
  before any verifier runs, and its self-test holds the docstring's Report
  keys block exactly (#271). Run with Python 3.12 and with Python 3.14 from
  a directory holding `ro/` of mode 555, `ro/existing.json` of mode 444,
  `locked/sub/` under `locked/` of mode 000, and `dangling`, a symbolic
  link to `missing/parity-report.json`, with no `missing/`: `--json
  ro/parity-report.json` is
  refused as `directory not writable: ro`, `--json ro/existing.json` as
  `not writable` and `--json dangling` as `no such directory: missing`,
  where on both releases the check accepted each and writing the report
  raised `PermissionError` or `FileNotFoundError`. `--json
  locked/parity-report.json`, `--json locked/sub` and `--json
  locked/sub/parity-report.json` are refused as `Permission denied`, and a
  path through a missing directory with a 300-character name as `File name
  too long`, where with Python 3.12 the check raised `PermissionError` or
  `OSError`, and with Python 3.14 it accepted the first two, said `no such
  directory: locked/sub` for the third, a directory that exists, and `no
  such directory` for the fourth. The check reads each path with
  `os.stat`, whose error, other than a missing path, is the reason, where
  `Path.is_dir` and `Path.exists` return False for a permission error on
  Python 3.14 and raise it on Python 3.12. The self-test's case holding the Report keys
  block equal to `REPORT_KEYS` now needs the block on lines of its own and
  followed by a blank line, so a key line appended after its last entry
  turns the case red, where it stayed green. The Report keys entry for
  `unreported`, and the docstrings of `build_report` and `render_table`,
  say a verifier is listed when it exited non-zero before reporting any
  fixture, as `compare` lists it; one that exits 0 without reporting any
  fixture is a fixture set mismatch. The self-test adds four cases (78,
  from 74): the refusals above, under stand-ins for the permission errors
  that deny access whatever user the self-test runs as, paths it accepts,
  the appended key line, and a verifier exiting 0 without reporting any
  fixture absent from `unreported`. No fixture changes.
- The description of `fixtures/revoked.json` says that the credential's
  revoked flag is what rejects it in both reference verifiers, which read
  the flag before the CRL and return on it, and that
  `fixtures/revoked-crl-only.json` is the fixture whose verdict depends on
  the CRL, where it ended "Both rejection paths are exercised." (#151).
  Both verifiers report `REJECT[REVOKED: credential revoked field is true]`
  on it and never read its CRL entry, as `docs/fixtures.md` says. Only the
  description changes, at its source in the generator:
  `scripts/check_fixture_immutability.py` finds the fixture's `atx`,
  `verifierState` and `expected` members unchanged, and its
  `MANIFEST.sha256` line and its `conformance.json` entry change with the
  description, as `docs/versioning.md` allows for documentation.
- `scripts/parity/parity.py` ends with an exit code, not a traceback, on two
  paths, and documents its `--json` report's keys (#126). A `--json` path
  that is a directory or whose directory does not exist is a usage error:
  exit 2 and one line naming the path, before any verifier runs, where the
  gate ran both verifiers and the argument table and then raised an
  `OSError` writing the report. A verifier that cannot start is reported as
  `[parity] <name> verifier could not start: <reason>`, exiting 127 before
  reporting any fixture and named in `unreported`, and the argument table's
  `go build` that cannot start is a build error; run with no `go` on PATH,
  the gate ends `PARITY: FAIL` naming both and exits 1, where it raised
  `FileNotFoundError`. The module docstring lists the six keys of the
  report under `Report keys:`, held equal to `REPORT_KEYS`, whose names the
  self-test holds equal to the keys `build_report` returns. The self-test's
  no-fixtures case now runs stand-ins that exit 1, so a gate that ran a
  verifier before finding no fixture would leave that exit on stderr and
  turn the case red; a control shows the same stand-ins leave it when run
  over a fixture. The self-test adds six cases (74, from 68). No fixture
  changes.
- The #259 entry below says that outside the RFC 3339 layout the Go
  verifier's error still differed by release, and that the #266 entry above
  it makes the Go 1.22.12 build name the offset too, where it said the error
  can still differ (#268). Built with Go 1.22.0, 1.22.12, 1.23.0 or 1.26.3,
  the Go verifier rejects `fixtures/baseline-valid.json` with an `issuedAt`
  of `2099-12-31T23:59:59+25:00x` as `PARSE_ERROR: parsing time
  "2099-12-31T23:59:59+25:00x": time zone offset hour out of range`; on the
  commit before #266, built with Go 1.22.12, it named the extra text
  (`extra text: "x"`). `scripts/check_readme_counts.py` fails when a
  sentence of this file's top section says a result can still differ by
  release, or still differs between Go releases, and quotes as a code span
  a timestamp that `verifiers/go/verifier/verify_test.go` writes as a
  string literal: what those tests expect of a timestamp does not depend on
  the Go release that runs them. On this file as the previous commit left
  it, the check names the #259 sentence and exits 1. The self-test adds
  eleven cases (272 altered sites, from 261). No fixture changes.
- The Go verifier names the time zone offset, as Go 1.23 and later do, when
  a timestamp outside the RFC 3339 layout has an offset hour above 24 or
  minute above 60 and text follows the offset or the offset's sign or
  minute is malformed (#266). Built with Go 1.22.12, it rejected a
  credential whose `issuedAt` was `2099-12-31T23:59:59+25:00x` with
  `PARSE_ERROR: parsing time "2099-12-31T23:59:59+25:00x": extra text:
  "x"`, and one whose `issuedAt` was `2026-02-30T00:00:00+25:0a` for an
  offset it could not parse (`cannot parse "+25:0a" as "Z07:00"`); built
  with Go 1.26.3 it named `time zone offset hour out of range` in each. The
  Python verifier rejects both as a `PARSE_ERROR`, as not in the RFC 3339
  layout, so the verdict category did not differ. Go 1.23 and later check
  the offset's range before the text after it, its sign and its minute's
  digits; the verifier now gives their error under Go 1.22 too
  (`offsetFirst`, which replaces `offsetBeforeDay` and still names the
  offset before a day out of range). `TestTimestampDecode` adds nine such
  timestamps and eight controls whose error does not change, and
  `TestOffsetOutsideLayoutVerdict` pins the two values above as an
  `issuedAt` on the v1.0 and v1.1 baselines, as a clock and as a CRL
  `issuedAt`. Built with Go 1.22.0 and Go 1.22.12, both tests fail without
  the change; with it they pass built with each of Go 1.22.0, 1.22.12,
  1.23.0, 1.24.0, 1.25.0, 1.25.3, 1.25.7, 1.26.0, 1.26.3, 1.26.5, 1.26.7,
  1.26.8, 1.27.2 and 1.27.3. `docs/running-the-verifiers.md` states the
  case, and the sidecar `docs/captures/go-verifier.json`, re-taken with
  `scripts/capture_go_verifier.py`, records the new tree of
  `verifiers/go/verifier`; `docs/captures/go-verifier.txt` is unchanged
  byte for byte. No fixture changes.
- The Go verifier names the time zone offset, as Go 1.23 and later and the
  Python verifier do, when a timestamp's day is out of range and its offset
  has an hour above 24 or a minute above 60 (#259). Built with Go 1.22.12,
  it rejected a credential whose `issuedAt` was `2026-02-30T00:00:00+25:00`
  with `PARSE_ERROR: parsing time "2026-02-30T00:00:00+25:00": day out of
  range`, and named the day for that value in `clockRfc3339` and in a CRL's
  `issuedAt` too; built with Go 1.23.0 or Go 1.26.3 it named `time zone
  offset hour out of range` in each, as the Python verifier does. The
  verdict category did not differ between them. Go 1.22's time package
  refuses such a timestamp for the day, and `checkOffset` ran only on a
  timestamp Go had decoded; the verifier now checks the offset before it
  reports a day out of range (`offsetBeforeDay`), and built with Go 1.22.12
  and with Go 1.26.3 it names the offset in each of the three. The offsets
  table in `TestTimestampDecode` adds `2099-02-30T23:59:59+25:00` and
  `1900-02-29T00:00:00+23:61`, with three controls whose offset is in range
  and whose error names the day, and `TestOffsetOutOfRangeVerdict` adds
  `2026-02-30T00:00:00+25:00` as an `issuedAt`, a clock and a CRL
  `issuedAt`. Built with Go 1.22.12, both tests fail without the change;
  with it they pass built with each of Go 1.22.0, 1.22.12, 1.23.0, 1.24.0,
  1.25.0, 1.25.3, 1.25.7, 1.26.0, 1.26.3, 1.26.5, 1.26.7, 1.26.8, 1.27.2
  and 1.27.3. `GO_OFFSET_OUT_OF_RANGE`, `GO_OFFSET_VERDICTS`,
  `GO_UNLOADABLE_OFFSETS` and the clock test in
  `verifiers/python/test_verify.py` carry the new rows, and
  `docs/running-the-verifiers.md` says Go 1.22 refuses such a timestamp for
  the day when its day is out of range. Outside the RFC 3339 layout the
  error still differed by release: built with Go 1.22.12 the verifier
  named the extra text in an `issuedAt` of `2099-12-31T23:59:59+25:00x`,
  and built with Go 1.23.0 or Go 1.26.3 the offset; the #266 entry above
  makes it name the offset built with Go 1.22.12 too. The sidecar
  `docs/captures/go-verifier.json`, re-taken with
  `scripts/capture_go_verifier.py`, records the new tree of
  `verifiers/go/verifier`; `docs/captures/go-verifier.txt` is unchanged
  byte for byte. No fixture changes.
- The Python verifier rejects a v1.1 credential whose `declaredPurpose`
  holds an unpaired UTF-16 surrogate escape as `VERIFIER_CONFIG_ERROR` when
  it also holds a number its JCS serializer cannot write, `1.5` for one, as
  the Go verifier does (#173). It refused an escape in a string only as it
  encoded the payload, after the number had stopped it and left no
  payload, so it reported `SIGNATURE_INVALID`: on
  `{"a": 1.5, "b": "\ud800"}`, and on
  `{"a": 1.5, "b": "\ud800\ud800"}` once the Go verifier refused that
  escape too (above). It now refuses the escape before it canonicalizes the
  payload, so an escape beside a number outside the float64 range is named
  in place of the number, as in the Go verifier. Its reason, which quoted
  the encoder's error, is the one the Go verifier writes, naming the first
  unpaired escape, with its hex digits in lower case.
  `GO_SURROGATE_VERDICTS_V11` and
  `test_declared_purpose_escape_is_refused_before_a_number` in
  `verifiers/python/test_verify.py` pin it. No fixture changes.
- The `aip-conformance` row in `docs/sibling-repositories.md` names AIP
  v1.0.0-draft, the `spec.id` and `spec.version` that
  `opena2a-standards/aip-conformance` declares in its `conformance.json`,
  where it named AIP v1.2.0-draft (#261). Run against the sibling
  repositories, `scripts/check_sibling_rows.py` exits 0, where it reported
  that the row's Spec cell names AIP v1.2.0-draft and exited 1. Its
  self-test keeps the row that named AIP v1.2.0-draft among the retracted
  rows the check must still fail on, checked against sibling data built
  from the published rows: put in place of this commit's row, it fails
  with `aip-conformance row's Spec cell names AIP v1.2.0-draft, but`, and
  on the page of the previous commit, which publishes that row, the case
  is red and the self-test exits 1. The self-test runs 18 cases, from 17.
  No fixture changes.
- Both reference verifiers refuse a timestamp whose time zone offset has an
  hour above 24 or a minute above 60 (`+25:00`, `+23:61`), and the Go
  verifier's verdict on one no longer depends on the Go release that built it
  (#167). Built with Go 1.22.12, the Go verifier reached `SIGNATURE_INVALID`
  on a baseline whose `expiresAt` was `2099-12-31T23:59:59+25:00` and
  `ACCEPT` on one whose `clockRfc3339` was `2026-06-01T00:00:00+23:61`, as
  the Python verifier did; built with Go 1.23.0 or Go 1.26.0, it reached
  `PARSE_ERROR` and `VERIFIER_CONFIG_ERROR`. The Go verifier checks the
  offset after Go's time package decodes a timestamp (`checkOffset`) and
  refuses it with the error Go 1.23 and later give, and the Python verifier
  refuses it with a reason that names the same error text. Measured with Go 1.22.12 and Go 1.26.3: a
  credential `issuedAt` or `expiresAt` with such an offset is a
  `PARSE_ERROR`, a `clockRfc3339` a `VERIFIER_CONFIG_ERROR`, a CRL
  `issuedAt`, `nextUpdate` or entry `revokedAt` fails to load the fixture,
  and a `behavioralProfile.generatedAt` projects the profile as null, so
  the signature rejects. An offset of `+24:00` or `+23:60` still decodes.
  `TestOffsetOutOfRangeVerdict` and the offsets table in
  `TestTimestampDecode` in `verifiers/go`, and `GO_OFFSET_OUT_OF_RANGE`,
  `GO_OFFSET_VERDICTS` and `GO_UNLOADABLE_OFFSETS` in
  `verifiers/python/test_verify.py`, pin it. No fixture changes.
- README.md and this file's opening paragraph describe the repository as
  carrying no tag, where both described a `v0.1.0` tag it does not carry
  (#255). README.md said `@latest` resolves to the highest release tag of
  this repository that the Go module proxy reports, and this file said
  `v0.1.0` is this repository's first tag, while the tags API of
  `opena2a-standards/atx-conformance` returned an empty list and
  `go list -m -json github.com/opena2a-standards/atx-conformance@latest`
  resolved to `v0.0.0-20261020031110-014aa2e7700c`, a pseudo-version of
  commit `014aa2e` on `main`. README.md says the repository has no release
  tag, so `@latest` resolves to a pseudo-version of a commit on `main`, the
  one the Go module proxy reports as latest; this file says the repository
  carries no tag yet and that the `v0.1.0` section lists the changes its
  first tag is to carry. `scripts/check_readme_counts.py` holds the README
  and this file's opening paragraph to the version tags the checkout
  carries, where they can be read: a sentence naming a tag as this
  repository's must name one it carries; while it carries none, a sentence
  saying what `@latest` resolves to must name the pseudo-version; once it
  carries one, no sentence may say it has no tag. On the README.md and
  CHANGELOG.md of the previous commit it names both sentences and exits 1.
  Held to a `v0.1.0` tag, it names the three sentences that say the
  repository has no tag: README.md's, the `--version` item of
  `docs/running-the-verifiers.md` and this file's opening. A shallow
  clone, or a tree with no repository, is not held to it, and the closing
  line says so; the workflow's checkout of this repository sets no
  `fetch-depth`, whose default fetches one commit, so in CI the self-test's
  cases are what hold the check. The self-test adds sixteen cases (261
  altered sites, from 245). No fixture changes.
- `docs/captures/go-verifier.json` lists no file in `inputsUncommitted`, and
  `scripts/capture_go_verifier.py --check` fails on a sidecar that lists one
  (#208). The sidecar is the provenance README.md's excerpt is published
  with, and it listed `fixtures/v1_1-declared-purpose-number-injected.json`,
  a file the #130 change, which last rewrote it, also added: it named as
  uncommitted a file committed beside it, and `--check` passed on it.
  Before the #130 change it listed `verifiers/go/verifier/verify.go` and
  `verifiers/go/verifier/verify_test.go`, two files the #231 change, which
  rewrote it then, also changed. A capture is taken once the inputs it
  reads are committed. `--check` names the files a sidecar lists in
  `inputsUncommitted` and says to commit the changes and run the script,
  and the script, after writing a sidecar that lists one, names the files
  on a line saying `--check` fails on it. The `$schema` change (#154,
  under Changed) re-took the sidecar, and the time zone offset change
  (#167) re-took it again, each recording `inputsUncommitted` as `[]`;
  this change does not rewrite the sidecar, and
  `docs/captures/go-verifier.txt` is unchanged byte for byte. The
  self-test adds three cases: a sidecar listing an input file fails, a run
  with a change to an input uncommitted names the file on its last line,
  and a capture taken that way and committed with the change fails on
  `inputsUncommitted` alone (71 cases green, from 68). No fixture changes.
- `scripts/parity/parity.py` skips the six argument cases that need a path
  of mode 000 (`locked`, `lockedroot`, `noread/x.json`, `./noread//x.json`,
  `noread` and `noread/{xff}.json`) where that mode does not deny the gate
  access, rather than running them on paths the verifiers can open (#252).
  Mode 000 does not deny root access: run as root in a `python:3.12-slim`
  container, stand-in verifiers that list or open their argument opened all
  six paths, and the rows read `agree: exit 0` with no word that the cases
  tested nothing they are named for. The gate now lists `locked` and
  `lockedroot/fixtures` and opens `noread/x.json` before the cases run;
  where one opens, each of the six rows reads `skipped: mode 000 does not
  deny this process access: it opened locked (effective uid 0)`, naming the
  path and the effective uid, the PASS line counts them, and the `--json`
  report marks them, as it does the cases the file system refuses a name
  that is not UTF-8 for. Run as root in a `python:3.12` container with Go
  1.26 and both verifiers, the gate exits 0 with `PARITY: PASS (... and on
  every argument case but the 6 skipped)`. In the `python:3.12-slim`
  container run as uid 1000, or as root with `DAC_OVERRIDE` and
  `DAC_READ_SEARCH` dropped, the stand-ins were denied those paths and the
  cases ran. The self-test adds four cases (68 cases green, from 64). No
  fixture changes.
- `scripts/parity/parity.py` reads the fixture it copies to the two scratch
  files whose name is not UTF-8, `xff/{xff}.json` and `noread/{xff}.json`,
  once, before the `try` that classifies their writes, so an `EILSEQ` or
  `EINVAL` raised by that read is raised rather than taken for the file
  system refusing the name (#246). With the read for `xff/{xff}.json`
  raising `EINVAL`, `_argument_scratch` returned `the file system refuses a
  name that is not UTF-8 (Invalid argument)` and wrote neither file; with
  the name standing in as `ff`, which any file system takes, and the read
  for `noread/{xff}.json` raising `EINVAL`, it returned the same, that file
  unwritten. It now raises `EINVAL` from the one read. The self-test adds
  one case (64 cases green, from 63). No fixture changes.
- The Python reference verifier words the load error of a fixture file it
  cannot read as the Go reference verifier does, naming the path as spelled
  and, where it is not UTF-8, by its bytes (#244). The error was Python's
  `OSError`, the path quoted through `repr` as a `Path` holds it: run on
  Linux as a user other than root, for `d`, a directory holding a copy of
  `fixtures/baseline-valid.json` of mode 000 named by the byte 0xff then
  `.json`, `python3 verify.py d` wrote `FAIL  d/`, that byte, then
  `.json  (load error: [Errno 13] Permission denied: 'd/\udcff.json')`,
  naming the file once by its byte and once by the six characters
  `\udcff`, where `atx-verify d` wrote `(load error: open d/`, that byte,
  then `.json: permission denied)`, both exit 1; both now write the Go
  verifier's line. A file of mode 000 named as `./d//x.json` was named
  `d/x.json` in the error, and is named `./d//x.json`, and for `l`, a
  directory holding `link.json`, a symbolic link to a directory, the error
  `[Errno 21] Is a directory: 'l/link.json'` is
  `read l/link.json: is a directory`. `verify.py` reads the file with
  `_read_file`, which words the error of `open` or of the read after it as
  Go's `os.ReadFile` does. The Python verifier's `UnreadableFixture` class
  and two tests of
  `NonUTF8FixtureName` pin it; the test that runs the verifier on such a
  file needs a user other than root and a file system that takes the name,
  which APFS refuses. The "Arguments" section of
  `docs/running-the-verifiers.md` says so. The argument table of
  `scripts/parity/parity.py` runs 29 argument lists, from 27, adding a
  file of mode 000 named `x.json` and one named by the byte 0xff then
  `.json`, which `docs/continuous-verification.md` lists; where the file
  system refuses that name, the second is skipped with the two cases that
  already need one. The verdict lines the table compares carry the load
  error a FAIL line names, which they dropped. With the Python verifier of
  the previous commit, the gate fails on the two new cases alone, run on
  Linux as a user other than root. The self-test adds three cases (51
  cases green, from 48). No fixture changes.
- `scripts/parity/parity.py` takes only `EILSEQ` or `EINVAL`, raised writing
  the scratch file whose name is not UTF-8, for the file system refusing
  that name (#243). Its `except OSError` took `ENOSPC` there for a refusal:
  run on stand-in verifiers with that write raising `ENOSPC`, the gate
  skipped the two cases that need the name, each row reading `skipped: the
  file system refuses a name that is not UTF-8 (No space left on device)`,
  and wrote `PARITY: PASS (all implementations agree on gate, verdict, and
  category, and on every argument case but the 2 skipped)`, exit 0;
  `EACCES`, `EROFS` and `EIO` were taken for refusals too. Those four are
  now raised, as an error writing another scratch file is, and on the same
  stand-ins the gate stops with `ENOSPC`, exit 1. APFS refuses the name with
  `EILSEQ`, and exFAT on macOS with `EINVAL`.
  `docs/continuous-verification.md` says which errors are a refusal. The
  self-test adds two cases (48 cases green, from 46). No fixture changes.
- The Python reference verifier names a fixture whose path is not UTF-8 by
  the path's bytes in its report, as the Go reference verifier names it
  (#241). `sys.argv` and `os.scandir` hold a byte of a path that does not
  decode as a surrogate escape, which the report line wrote as a backslash
  escape: for `d`, a directory holding a copy of
  `fixtures/baseline-valid.json` named by the byte 0xff then `.json`,
  `python3 verify.py d` wrote `PASS  d/\udcff.json`, the six characters
  `\udcff` where `atx-verify d` wrote the byte, both exit 0, and naming the
  file as the argument gave the same two lines; both now write the byte.
  The verifier sets standard output to write each surrogate escape as the
  byte it stands for before the first report line. An unpaired surrogate
  outside the escapes, U+D800 in a verify error for one, is still written
  as a backslash escape. The Python verifier's `NonUTF8FixtureName` class
  pins it; its test that runs the verifier on such a file is skipped where
  the file system refuses the name, as APFS does. The "Arguments" section
  of `docs/running-the-verifiers.md` says so. The argument table of
  `scripts/parity/parity.py` runs 27 argument lists, from 25, adding that
  file named as a file and found in a directory, which
  `docs/continuous-verification.md` lists; where the file system refuses
  the name, the two cases are skipped, each row saying why, and the PASS
  line counts them. Each row of the `--json` report's `arguments` holds
  `skipped`, null for a case that ran. With the Python verifier of the
  previous commit, the gate fails on those two cases alone, run on Linux.
  The self-test adds three cases (46 cases green, from 43). No fixture
  changes.
- `verifiers/python/test_verify.py` imports where Python's `os` has no
  `geteuid`, as on Windows (#240). `NonUTF8Argument`'s test of a directory
  that cannot be listed was decorated with `skipIf(os.geteuid() == 0, ...)`,
  which is evaluated when the class body runs, at import, before the
  class's `skipIf(os.name != "posix", ...)` applies: run with an `os`
  stand-in whose `name` is `"nt"` and which has no `geteuid`, the module
  raised `AttributeError: module 'os' has no attribute 'geteuid'` there, so
  it did not import. That guard reads `os.name` first, as
  `ArgumentContract`'s does, and the module imports with that stand-in,
  `NonUTF8Argument` skipped. The new `OsWithoutGeteuid` class imports the
  file with the stand-in in place of `os`, and checks that
  `NonUTF8Argument` and `ArgumentContract`'s test of a directory that
  cannot be listed are skipped; run on the file as it was before this
  change, it raises that `AttributeError`. No fixture changes.
- The Python reference verifier writes an argument that is not UTF-8 on
  stderr as the bytes it was given, as the Go reference verifier writes it
  (#238). `sys.argv` holds a byte that does not decode as a surrogate
  escape, which `sys.stderr` wrote as a backslash escape: for the one byte
  0xff, `python3 verify.py $'\xff'` wrote
  `error: \udcff: no such file or directory`, the six characters `\udcff`
  where `atx-verify $'\xff'` wrote the byte, both exit 2; both now write
  the byte. The line naming an unknown option goes through the same write:
  for `-` followed by that byte, both write `unknown option: -` and the
  byte. The Python verifier's `NonUTF8Argument` class pins it; its test of
  a directory that cannot be listed, named by that byte, is skipped where
  the file system refuses such a name, as APFS does. The "Arguments"
  section of `docs/running-the-verifiers.md` says so. The argument table
  of `scripts/parity/parity.py` runs 25 argument lists, from 24, adding
  `{xff}`, the byte 0xff, and reads a byte of a verifier's output that is
  not UTF-8 as a surrogate escape, where the byte the Go verifier writes
  raised `UnicodeDecodeError`; with the Python verifier of the previous
  commit, the gate fails on that case alone. The self-test adds one case
  (43 cases green, from 42): a verifier that writes the six characters
  `\udcff` for that byte is reported as a divergence. No fixture changes.
- The Python reference verifier refuses a directory it cannot list as the
  Go reference verifier refuses it (#236). It gave no name for a directory
  `os.scandir` could not open: with `locked/` holding a copy of
  `fixtures/baseline-valid.json` as `x.json` and mode 000, run as a user
  other than root, `python3 verify.py locked` wrote
  `no fixture *.json files found` where `atx-verify locked` wrote
  `error: open locked: permission denied`, both exit 2; both now write
  the latter, and name `locked/` and `./locked` as spelled. A repository
  root whose `fixtures/` cannot be listed is refused naming it,
  `error: open r/fixtures: permission denied` for `r`.
  `test_a_directory_that_cannot_be_listed_is_refused` pins it. The
  "Arguments" section of `docs/running-the-verifiers.md` says so. The
  argument table of `scripts/parity/parity.py` runs 24 argument lists,
  from 23, adding `locked`, a directory of mode 000 while the cases run;
  with the Python verifier of the previous commit, the gate fails on that
  case alone. The self-test adds one case (42 cases green, from 41): a
  verifier that writes `no fixture *.json files found` for that directory
  is reported as a divergence. No fixture changes.
- The Python reference verifier skips a subdirectory named `*.json` when
  it walks a directory, as the Go reference verifier skips it (#234). It
  listed a directory with `Path.glob("*.json")`, which gives
  subdirectories too: with `g/` holding a copy of
  `fixtures/baseline-valid.json` as `x.json` and a subdirectory
  `sub.json`, `python3 verify.py g` wrote
  `FAIL  g/sub.json  (load error: [Errno 21] Is a directory: 'g/sub.json')`
  above `PASS  g/x.json` and `summary: 1 pass, 1 fail (2 fixtures)`,
  exit 1, where `atx-verify g` wrote `PASS  g/x.json` and
  `summary: 1 pass, 0 fail (1 fixtures)`, exit 0; both now write the
  latter. A subdirectory named `*.json` in a repository root's `fixtures/`
  is skipped too. It now keeps the `*.json` entries the Go verifier keeps,
  those `os.ReadDir` does not type as a directory, so a symbolic link
  named `*.json` is kept whatever it links to, as before, and a link to a
  directory is still a load error in both.
  `test_a_subdirectory_named_json_is_skipped` pins it. The "Arguments"
  section of `docs/running-the-verifiers.md` says which entries a walk
  skips. The argument table of `scripts/parity/parity.py` runs 23
  argument lists, from 22, adding `subdir`, a directory holding a
  subdirectory named `sub.json`; with the Python verifier of the previous
  commit, the gate fails on that case alone. The self-test adds one case
  (41 cases green, from 40): a verifier that reports `subdir/sub.json` as a
  fixture that fails to load is reported as a divergence. No fixture
  changes.
- Both reference verifiers read and name the file the operating system
  resolves a path to when a `..` follows a symbolic link (#231). A
  directory argument was listed by the operating system, which resolves the
  link before it applies the `..`, and each file listed was joined onto the
  argument as Go's `filepath.Join` joins it, which removes the `..` with the
  link. With `d/link` a link to `elsewhere/deep` and `elsewhere/other.json`
  a copy of `fixtures/expired.json`, `atx-verify d/link/..` and
  `python3 verify.py d/link/..` wrote `FAIL  d/other.json` with a load
  error, exit 1; both write `PASS  d/link/../other.json`, exit 0, having
  verified that copy. Where a directory argument, cleaned as
  `filepath.Clean` cleans it, names another directory than it does, its
  files are named and read as the argument spells it, then the file name,
  with a `/` between the two unless the argument ends in `/`, and its
  `fixtures` entry is looked up there: `r/link/..`,
  which resolves to a directory holding `fixtures/`, was walked for its own
  `*.json` and is walked for `fixtures/*.json`. A directory argument that
  names the same directory cleaned keeps the names `filepath.Join` gives:
  `fixfile/../fixfile` names `fixfile/x.json`. The directory of an absolute
  path is resolved as the path spells it, each `..` applied after the
  element before it is resolved: with `elsewhere/x.json` a copy of
  `fixtures/expired.json`, `$PWD/d/link/../x.json` was named `d/x.json`
  while `elsewhere/x.json` was read, and is named by its whole path, since
  `elsewhere` is outside the working directory. Both verifiers removed a
  `..` from that directory with the element before it before resolving its
  links, as `filepath.Dir` removes it, which the #224 entry below says of
  the Python verifier; each now resolves the directory as spelled.
  `TestDotDotAfterALinkIsAppliedWhereTheLinkLeads` and the Python
  verifier's `test_dotdot_after_a_link_is_applied_where_the_link_leads`
  pin it; the latter replaces
  `test_directory_is_cleaned_before_its_links_are_resolved`, which held the
  name `sub/x.json` for `$PWD/sub/link/../x.json`. The "Arguments" section
  of `docs/running-the-verifiers.md` says how such a directory's files are
  named. The argument table of `scripts/parity/parity.py` runs 22 argument
  lists, from 21, adding `hop/link/..`; with this commit's Go verifier and
  the Python verifier of the previous commit, the gate fails on that case
  alone. The self-test adds one case (40 cases green, from 39): a verifier
  that names the files of `hop/link/..` with the `..` removed is reported
  as a divergence. No fixture changes.
- `scripts/check_readme_counts.py` reads CHANGELOG.md's top section, its
  first `## ` section whatever the heading says, for the `go run` commands
  it names as README.md's first command, where it read the section headed
  `## Unreleased` alone (#229). Once that section was retitled `## v0.1.0`
  it read no sentence of CHANGELOG.md, so a sentence under `## v0.1.0`
  naming an invented `go run` command as README.md's first command left it
  exiting 0, while its closing line still named the Unreleased section. On
  the CHANGELOG.md of `602ba90` it reads 279 sentences under `## v0.1.0`,
  where it read none, and with that sentence added it names the sentence
  and exits 1. A CHANGELOG.md with no `## ` heading fails it, exit 1, where
  it passed, and the closing line names the heading of the section read.
  The self-test's cases add their sentences to the published top section,
  where they added a `## Unreleased` section at the top of a CHANGELOG.md
  that had none, and it adds three cases (245 altered sites, from 242): an
  invented command named in a top section retitled `## v9.9.9`, the same
  under `### Added` in a CHANGELOG.md whose one section is `## v0.1.0`, and
  a CHANGELOG.md with each `## ` heading made `### `. No fixture changes.
- Both reference verifiers name a fixture given by an absolute path under
  the working directory alike when the working directory was entered
  through a symbolic link (#224): each compares the working directory and
  the directory holding the fixture with their links resolved. Run from a
  link to a directory holding `fixtures/`, with `PWD` naming the link as a
  shell sets it, the Go verifier wrote `PASS  fixtures/baseline-valid.json`
  for the path through the link and the whole path for the same file
  through the link's target, and the Python verifier the reverse; both
  write `PASS  fixtures/baseline-valid.json` for each. The Python verifier
  removes a `..` from that directory with the element before it before it
  resolves the directory's links, as Go's `filepath.Dir` does.
  `TestPathUnderLinkedWorkingDirectory` and the Python verifier's
  `ArgumentContract` class pin it. No fixture changes.
- The Python verifier names a fixture in its report as the Go verifier
  does, however its argument is spelled (#220). It made each argument a
  `pathlib.Path`, which drops `./` and a trailing `/`, collapses `//` and
  keeps a `..` that Go's `filepath.Join` removes: from `verifiers/python`,
  `python verify.py ../../fixtures/./baseline-valid.json` wrote
  `PASS  ../../fixtures/baseline-valid.json`, and writes
  `PASS  ../../fixtures/./baseline-valid.json`, the Go verifier's line;
  `../../fixtures//baseline-valid.json` likewise. It now reads each argument
  as the string it is: a file keeps its spelling in its PASS or FAIL line, a
  file of a walked directory is named as `filepath.Join` writes it
  (`fixfile/../fixfile` names `fixfile/x.json`, not
  `fixfile/../fixfile/x.json`), an absolute path under the working directory
  is named relative to it with its `..` removed, the names sort byte by
  byte, as the Go verifier sorts them, and a file named with a trailing `/`
  is refused, `error: stat fixfile/x.json/: not a directory` with exit 2,
  where it was verified. The "Arguments" section of
  `docs/running-the-verifiers.md` says how a file and the files of a walked
  directory are named, and that a trailing `/` is refused. The Go verifier's
  behavior does not change. The argument table of `scripts/parity/parity.py`
  runs fifteen argument lists, from twelve: `fixfile//x.json
  ./fixfile/./x.json`, `fixfile/../fixfile` and `fixfile/x.json/`; with the
  Python verifier of the previous commit the gate fails on those three and
  agrees on the other twelve. The self-test adds three cases (34 cases
  green, from 31): a verifier that reads each of those argument lists as a
  `pathlib.Path` reads it is reported as a divergence. `test_verify.py` adds
  `PathSpelling`. No fixture changes.
- The Added entry on running the Go verifier with nothing cloned names
  `go run github.com/opena2a-standards/atx-conformance/cmd/atx-verify@latest`
  as README.md's first command; through the default module proxy it
  printed `summary: 25 pass, 0 fail (25 fixtures)` and exited 0 (#222). The
  entry named `go run
  github.com/opena2a-standards/atx-conformance/verifiers/go@latest`, which
  exits 1 there, and called `verifiers/go` the module's main package, while
  `cmd/atx-verify` is one too. `scripts/check_readme_counts.py` fails when
  a sentence of CHANGELOG.md's Unreleased section names as README.md's
  first command a `go run` command other than the first line of README.md's
  first fenced block, with or without its `cd <dir> && ` prefix and with
  `<module>` read as the module `go.mod` declares. A command holding another
  placeholder, such as `go run <import path>@<version>`, and the sections
  below Unreleased are not held to it. On the CHANGELOG.md of `20799e3` it
  names that entry's sentence and exits 1. The self-test adds fourteen
  cases (242 altered sites, from 228), among them the sentence this entry
  corrects, the same sentence in a section below Unreleased, and a
  README.md opening with `cd verifiers/go && go run . ../../fixtures`, a
  code span holding `. ` that the check reads whole. No fixture changes.
- The Python verifier verifies a fixture path named twice twice, as the Go
  verifier does (#218): `python verify.py ../../fixtures/baseline-valid.json
  ../../fixtures/baseline-valid.json` wrote one PASS block and
  `summary: 1 pass, 0 fail (1 fixtures)`, and writes two PASS blocks and
  `summary: 2 pass, 0 fail (2 fixtures)`, the Go verifier's report.
  `docs/running-the-verifiers.md` says so. The argument table of
  `scripts/parity/parity.py` runs twelve argument lists, from eleven:
  `fixfile/x.json fixfile/x.json`, on which both verifiers exit 0 and write
  two PASS lines and that summary. The self-test adds one case (31 cases
  green, from 30): a verifier that verifies a path named twice once is
  reported as a divergence. `test_verify.py` adds `RepeatedPath`. No fixture
  changes.
- `docs/running-the-verifiers.md` says the parity gate runs both verifiers
  on each argument shape its "Arguments" section names, and the argument
  table of `scripts/parity/parity.py` ran none of `--version`, an unknown
  option or a repository root (#216). The table runs eleven argument lists,
  from eight: `fixfile --version`, `fixfile --bogus` and `root`, a scratch
  directory holding `baseline-valid.json` as `fixtures/x.json` beside a
  `conformance.json` that is not a fixture, as a repository root does. On
  this tree both verifiers exit 0 on `fixfile --version` and write no
  verdict line, exit 2 on `fixfile --bogus` with `unknown option: --bogus`
  as the first stderr line, and on `root` verify `root/fixtures/x.json`
  alone. The self-test adds three cases (30 cases green, from 27): a
  verifier that takes `--version` after a path for a path, one that reports
  an unknown option as a missing path, and one that walks a repository root
  for its own `*.json` are each reported as a divergence.
  `docs/continuous-verification.md` names the new argument lists; the
  sentence in `docs/running-the-verifiers.md` is unchanged. No fixture
  changes.
- README.md's first command is `go run
  github.com/opena2a-standards/atx-conformance/cmd/atx-verify@latest`.
  `go run github.com/opena2a-standards/atx-conformance/verifiers/go@latest`,
  the command it opened with, exits 1 through the default module proxy
  with `module declares its path as:
  github.com/opena2a-org/atx-conformance/verifiers/go but was required as:
  github.com/opena2a-standards/atx-conformance/verifiers/go`: the proxy
  answers `verifiers/go@latest` with the version of the former nested
  module it stored for `d8887e6`, and a stored version cannot be removed.
  No directory on the path `cmd/atx-verify` has held a `go.mod`. Through a
  local file proxy holding that stored module and this tree as the root
  module, `cmd/atx-verify@latest` printed `summary: 25 pass, 0 fail (25
  fixtures)` and exited 0, and `verifiers/go@latest` exited 1 with the
  error above. The verifier moved to the package `verifiers/go/verifier`,
  whose `Run` takes the arguments and the two output streams;
  `cmd/atx-verify` and `verifiers/go` are main packages that call it, so
  `cd verifiers/go && go run . ../../fixtures` and `go test ./...` there run
  as before, and `TestEntryPointsPassArgsToRun` holds both to the call.
  `docs/captures/go-verifier.txt` is unchanged byte for byte; its sidecar
  records `ranAs` `go run ./cmd/atx-verify` and lists
  `verifiers/go/verifier` among its inputs, which
  `scripts/capture_go_verifier.py` reads off the package's imports of the
  module (self-test 68 cases, from 67). README.md says `@latest` resolves
  to the commit the module proxy reports as latest, where it said the
  newest commit on `main`, and that `verifiers/go@<commit>` runs for
  `ea4b485` or a later commit. `scripts/check_readme_counts.py` fails when
  a fenced `go run <module>/<dir>@latest` command names a package under a
  directory whose `go.mod` is in `HEAD`'s history (self-test 225 altered
  sites, from 216); on the README of `265c96b` it names `verifiers/go`. No
  fixture changes.

## e2f9dc4 (#26, 2026-09-09): capabilities rewritten in 22 existing fixtures

Commit e2f9dc4 changed `atx.capabilities` to the AIP `namespace:action`
grammar in 22 fixtures and kept their names, contrary to the immutability
rule. A consumer pinned to a commit before e2f9dc4 holds different credential
bytes under these names. `verifierState` and `expected` did not change in any
of them, so each fixture's expected outcome is the same before and after.

Measured with
`python3 scripts/check_fixture_immutability.py --base e2f9dc4^ --head e2f9dc4`:

- In every one of the 22, the first two entries of `atx.capabilities`
  changed from `read:public`, `write:owned` to `db:read`, `db:write`.
  `atx-v1_1/tampered-capabilities` carries a third entry, which changed from
  `admin:all` to `system:exec`.
- The 13 v1.1 fixtures were re-signed, so their `atx.signatures` values
  changed too. The 9 v1.0 fixtures kept their signature values, because the
  v1.0 signed form does not include `capabilities`.
- In `atx-v1_1/declared-purpose-valid`, `atx-v1_1/duplicate-purpose-member`
  and `atx-v1_1/tampered-declared-purpose`, the
  `atx.declaredPurpose.capabilityJustification` members were renamed to
  match (`read:public` to `db:read`, `write:owned` to `db:write`).

Fixtures changed in place:

- v1.0: `atx-v1/baseline-valid`, `atx-v1/baseline-valid-hybrid`,
  `atx-v1/cross-issuer-key`, `atx-v1/expired`, `atx-v1/malformed-schema`,
  `atx-v1/revoked`, `atx-v1/tampered-signature`,
  `atx-v1/threshold-2of3-cosignature`, `atx-v1/wrong-issuer`
- v1.1: `atx-v1_1/baseline-valid`, `atx-v1_1/baseline-valid-hybrid`,
  `atx-v1_1/case-variant-member`, `atx-v1_1/cross-issuer-key`,
  `atx-v1_1/declared-purpose-array-injected`,
  `atx-v1_1/declared-purpose-empty-whitespace`,
  `atx-v1_1/declared-purpose-string-injected`,
  `atx-v1_1/declared-purpose-valid`, `atx-v1_1/duplicate-purpose-member`,
  `atx-v1_1/hybrid-mldsa-tampered`, `atx-v1_1/tampered-capabilities`,
  `atx-v1_1/tampered-declared-purpose`, `atx-v1_1/untrusted-chain-authority`
