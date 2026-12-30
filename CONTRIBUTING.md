# Contributing to atx-conformance

Where to raise a change, and where each part of the repository lives. The
gates a pull request must pass are in
[docs/continuous-verification.md](docs/continuous-verification.md).

## Contributing

Issues and PRs welcome on this repository. Second-party implementations and
cosigners are coordinated on its
[issue tracker](https://github.com/opena2a-standards/atx-conformance/issues).
Substantive coordination on the ATX wire format itself happens in
[`opena2a-standards/atx-spec`](https://github.com/opena2a-standards/atx-spec).

## Repository layout

```
LICENSE                          Apache 2.0
README.md                        what the suite is and how to run it
CONTRIBUTING.md                  this file
COSIGNERS.md                     how a second party cosigns a verifier run, and the
                                 cosignature log
CHANGELOG.md                     changes to existing fixtures, by commit
MANIFEST.sha256                  per-fixture SHA-256 (path-sorted)
conformance.json                 requirement-to-fixture profile (generated from the
                                 fixtures, drift-checked in CI)
go.mod, go.sum                   the Go module the repository publishes,
                                 github.com/opena2a-standards/atx-conformance;
                                 cmd/atx-verify and verifiers/go are its main
                                 packages
fixtures.go                      the module's root package: fixtures/*.json as an
                                 embedded file system, the set the Go verifier
                                 walks when run with no argument
answerkey.go                     conformance.json and MANIFEST.sha256 embedded in
                                 the root package, for the interop kit
fixtures_test.go, answerkey_test.go
                                 the root package's tests: the embedded fixtures
                                 against fixtures/*.json on disk, and the embedded
                                 answer key against the embedded fixtures
cmd/atx-verify/                  the Go verifier's published entry point,
                                 go run <module>/cmd/atx-verify@latest; with
                                 --verifier or --verifier-url, the interop kit
cmd/atx-tour/                    the guided tour's command, run from a clone
interop/                         the interop kit: sends each fixture to an outside
                                 verifier and compares its verdicts with the answer
                                 key
examples/                        wrappers that put a verifier behind the interop
                                 kit's contract
tour/                            the guided tour's steps, pre-flight and runner
docs/                            scope, fixtures, gates, dependencies, network
                                 use, version pinning and stability (the pages
                                 the README links), and the full output of its
                                 Go run with a JSON sidecar saying how it was
                                 taken
fixtures/                        the 59 conformance fixtures (byte-stable JSON)
jcs-vectors/                     JCS(TBS) byte-agreement vectors and the Go, Python
                                 and TypeScript canonicalizers that must agree on them
schemas/*.schema.json            fixture-v1, conformance-profile-v1 and wall-v1 file
                                 formats
schemas/vendor/atx-spec/         vendored atx-spec credential schema and core.md
                                 (pinned ref)
vectors/                         test keypair vectors (TEST-ONLY)
verifiers/go/                    Go reference verifier (full hybrid): the package
                                 verifiers/go/verifier, with its benchmark
                                 (verify_bench_test.go), and a main package that
                                 runs it from a checkout
verifiers/python/                Python reference verifier (full hybrid) and its
                                 benchmark (bench_verify.py)
wall/                            the verifier wall: verifiers.json (wall-v1 format),
                                 which lists the verifiers whose maintainers ran
                                 the interop kit at a released version and passed
                                 by the wall's own rule, not the kit's exit status;
                                 and README.md, what passed means on the wall,
                                 what a row holds and how to add and check one
scripts/generate-fixtures/       deterministic fixture generator (Go)
scripts/parity/                  Go/Python per-fixture parity gate
scripts/*.py                     CI gates: README counts, spec references, schema
                                 validation, conformance profile, implementation
                                 status
scripts/check_fixture_immutability.py
                                 each fixture's atx, verifierState and expected
                                 members against the merge base with origin/main
                                 (CI gate, run with full history)
scripts/check_sibling_rows.py    sibling-repositories table against the sibling
                                 repositories (network, run by hand)
scripts/capture_go_verifier.py   runs the README's Go command from the tree and
                                 rewrites its capture and sidecar under docs/captures/;
                                 --check holds them to the README excerpt and
                                 the sidecar's input tree ids to the working
                                 tree (run by hand)
scripts/bench_report.py          runs the benchmark of each reference verifier and
                                 prints each figure with the commit and the CPU
                                 it ran on (run by hand)
scripts/check_wall.py            each row of wall/verifiers.json against the wall-v1
                                 format, the pass rule and the repository's tags
                                 (run by hand from the repository root as
                                 python3 -I scripts/check_wall.py; --file names
                                 another wall file, --repo another repository)
scripts/check_circl_pin.sh       CI gate: one cloudflare/circl version per Go module
scripts/test_script_options.py   CI gate: every script's -h, --help and unknown-argument
                                 handling
scripts/test_bench_report.py     CI gate: bench_report.py's figure lines and exit
                                 status, and both benchmarks timing the same
                                 fixtures
scripts/test_demo_recording.py   CI gate: adds docs/demo/test_record_atx_verify.py to the
                                 workflow's unittest discovery run over scripts/
scripts/test_check_sibling_rows.py
                                 CI gate: check_sibling_rows.py's self-test, and its
                                 fixture count over a tree with a file in a
                                 subdirectory of fixtures/ (no network)
scripts/test_check_step7_coverage.py
                                 CI gate: the file check_step7_coverage.py's
                                 docstring names as saying "the two drop it
                                 together" holds that sentence
scripts/test_check_fixture_immutability.py
                                 CI gate: check_fixture_immutability.py's exit
                                 status and what it prints on a tree that
                                 keeps its fixtures (0), on one that changed
                                 a defining member (1) and where the commit
                                 to compare with cannot be resolved (2), each
                                 case on a git repository built in a
                                 temporary directory
scripts/test_schema_validation.py
                                 CI gate: schema_validation.py's exit status
                                 and what it prints on the repository as it
                                 is (0) and on a copy in a temporary
                                 directory where a fixture, the profile, a
                                 format schema or a credential is outside
                                 its schema, or a file cannot be read
                                 (nonzero)
scripts/test_check_no_implementation_status.py
                                 CI gate: check_no_implementation_status.py's
                                 exit status and what it prints on a tree
                                 whose generated artifacts name no other
                                 codebase (0) and on one where an artifact
                                 names one (1), and the files and names it
                                 leaves alone, each case on a tree built in
                                 a temporary directory
scripts/test_check_circl_pin.py  CI gate: check_circl_pin.sh's exit status and
                                 what it prints on this repository (0), on
                                 go.mod files requiring one version (0),
                                 different versions (1) and none (1), each
                                 of those built in a temporary directory
scripts/test_check_spec_refs.py  CI gate: check_spec_refs.py's exit status and
                                 what it prints on a tree whose ATX citations
                                 each name a heading of core.md (0) and on one
                                 that cites a section core.md does not hold,
                                 carries a citation it cannot read or lacks a
                                 file the check needs (1), each case on a
                                 tree built in a temporary directory
scripts/test_conformance_profile.py
                                 CI gate: conformance_profile.py's exit status,
                                 what it prints and the conformance.json it
                                 leaves: --check on this repository's files,
                                 and each reason it fails for on a tree built
                                 in a temporary directory
scripts/test_capture_go_verifier.py
                                 CI gate: capture_go_verifier.py's exit status,
                                 what it prints and the capture and sidecar it
                                 leaves, with a stub in place of the Go
                                 command, and each reason --check fails for,
                                 each case on a git repository built in a
                                 temporary directory
scripts/test_check_readme_counts.py
                                 CI gate: check_readme_counts.py's exit status
                                 and what it prints where the README and the
                                 files it describes match the tree (0) and
                                 where a check reports that they do not (1),
                                 each case of main() on a tree and git
                                 repository built in a temporary directory
scripts/test_check_wall.py       CI gate: check_wall.py's cases, each on a git
                                 repository built in a temporary directory; the
                                 wall-v1 schema against the members and forms
                                 the check holds; wall/verifiers.json against
                                 that schema
scripts/test_revocation_entry_agent_did.py
                                 CI gate: both reference verifiers' output on
                                 fixtures built in the test from
                                 revoked-crl-only.json, whose list names the
                                 agent by agentDid (REVOKED), names another
                                 agentDid (ACCEPT) or holds an entry naming
                                 no agent (refused); the fixture schema
                                 against an entry in each form
scripts/test_threshold_pair.py   CI gate: a requiredSignatures threshold its
                                 credential meets (ACCEPT) beside one it does
                                 not (REJECT), the notCovered entry for
                                 section 3.1 step 8, and both reference
                                 verifiers' output on the pair
scripts/test_trust_score_long_literal.py
                                 CI gate: the fixture whose trustScore is
                                 written with 903 digits is the v1.1 hybrid
                                 baseline but for that literal, which formats
                                 to the signed 87.500000; its MANIFEST.sha256
                                 and conformance.json lines; both reference
                                 verifiers' output on it
scripts/test_atx_export_trust_score.py
                                 CI gate: cmd/atx-export's Go tests of the
                                 trustScore it reads, run with the go command
                                 on the PATH: the long-literal fixture's two
                                 native signatures verify, and a table of
                                 literals reads to the value the Go reference
                                 verifier reads, or is refused where it refuses
scripts/test_timestamp_utc_year_range.py
                                 CI gate: both reference verifiers reject a
                                 credential whose issuedAt, expiresAt or
                                 behavioralProfile.generatedAt falls in UTC
                                 outside the years 0000 to 9999, built and
                                 signed by the test, accept one at either
                                 edge of that range, and print the same bytes
scripts/test_not_covered_sections.py
                                 CI gate: each core.md section number a
                                 notCovered item names is a heading of the
                                 vendored core.md, unless the item says
                                 core.md has no such section
```
