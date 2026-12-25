#!/usr/bin/env python3
"""Both reference verifiers reject a credential whose issuedAt, expiresAt or
behavioralProfile.generatedAt is an instant outside the years 0000 to 9999 in
UTC, with the same category and the same reason
(opena2a-standards/atx-spec#109).

The signed bytes carry each of the three members in UTC to whole seconds, as
YYYY-MM-DDTHH:MM:SSZ. A numeric offset carries a value that parses outside
the years that form can write: 9999-12-31T23:59:59-01:00 is
10000-01-01T00:59:59 in UTC, and 0000-01-01T00:00:00+01:00 is an instant in
the year before 0000. core.md section 1.3a.2 rule 7, as of atx-spec commit
dff12365be7d3b1de340fe5038b0367cc3a4a3cf, has a verifier reject a credential
that carries such a value: an issuedAt or expiresAt does not parse
(PARSE_ERROR), and a behavioralProfile whose generatedAt is one is not well
formed (SIGNATURE_INVALID).

This test builds each credential itself, from the v1.1 baseline. One whose
issuedAt or expiresAt is rewritten is signed again over JCS(TBS) as the
Python reference verifier projects it, with the keys under vectors/, so its
signatures cover the bytes that carry the rewritten member: a verifier that
writes the year of five digits, or the negative year, into those bytes finds
both signatures valid, and accepts the credential or reports it expired. The
two instants at the edges of the range, written with the same offsets, are
the control: signed the same way they are accepted, or expired by the
instant the form writes. Both reference verifiers are run on the credentials
as fixture files, and must pass each and print the same bytes, reason
included.

Needs Go and the Python verifier's dependencies. Run from the repository
root:

    python3 scripts/test_timestamp_utc_year_range.py
"""

import base64
import copy
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
BASELINE = ROOT / "fixtures" / "v1_1-baseline-valid-hybrid.json"

AFTER_YEAR_9999 = "9999-12-31T23:59:59-01:00"  # 10000-01-01T00:59:59 in UTC
BEFORE_YEAR_0000 = "0000-01-01T00:00:00+01:00"  # 23:00:00 on the last day of the year before 0000
LAST_OF_YEAR_9999 = "9999-12-31T22:59:59-01:00"  # 9999-12-31T23:59:59Z
FIRST_OF_YEAR_0000 = "0000-01-01T01:00:00+01:00"  # 0000-01-01T00:00:00Z

DOES_NOT_PARSE = (
    '{} "{}" is an instant outside the years 0000 to 9999 in UTC, which has no '
    "YYYY-MM-DDTHH:MM:SSZ form in the signed bytes (core.md section 1.3a.2 rule 7)"
)
PROFILE_NOT_WELL_FORMED = (
    "no signature covers behavioralProfile, which is not an object of exactly checksum "
    "(a string), generatedAt (a timestamp) and observationDays (an integer)"
)

sys.path.insert(0, str(ROOT / "verifiers" / "python"))
import verify  # noqa: E402


def reject(category, reason):
    return {"verifyResult": "REJECT", "rejectCategory": category, "reasonContains": reason}


ACCEPT = {"verifyResult": "ACCEPT"}

# (file name, the member rewritten, its value, whether the credential is
# signed again over its own JCS(TBS), the outcome both verifiers must reach).
CASES = (
    ("01-issued-at-after-9999.json", "issuedAt", AFTER_YEAR_9999, True,
     reject("PARSE_ERROR", DOES_NOT_PARSE.format("issuedAt", AFTER_YEAR_9999))),
    ("02-issued-at-before-0000.json", "issuedAt", BEFORE_YEAR_0000, True,
     reject("PARSE_ERROR", DOES_NOT_PARSE.format("issuedAt", BEFORE_YEAR_0000))),
    ("03-expires-at-after-9999.json", "expiresAt", AFTER_YEAR_9999, True,
     reject("PARSE_ERROR", DOES_NOT_PARSE.format("expiresAt", AFTER_YEAR_9999))),
    ("04-expires-at-before-0000.json", "expiresAt", BEFORE_YEAR_0000, True,
     reject("PARSE_ERROR", DOES_NOT_PARSE.format("expiresAt", BEFORE_YEAR_0000))),
    # No signed payload holds such a profile, so the baseline's signatures stay.
    ("05-generated-at-after-9999.json", "generatedAt", AFTER_YEAR_9999, False,
     reject("SIGNATURE_INVALID", PROFILE_NOT_WELL_FORMED)),
    ("06-generated-at-before-0000.json", "generatedAt", BEFORE_YEAR_0000, False,
     reject("SIGNATURE_INVALID", PROFILE_NOT_WELL_FORMED)),
    ("07-issued-at-last-of-9999.json", "issuedAt", LAST_OF_YEAR_9999, True, ACCEPT),
    ("08-issued-at-first-of-0000.json", "issuedAt", FIRST_OF_YEAR_0000, True, ACCEPT),
    ("09-expires-at-last-of-9999.json", "expiresAt", LAST_OF_YEAR_9999, True, ACCEPT),
    # The baseline's clock is past the year 0000.
    ("10-expires-at-first-of-0000.json", "expiresAt", FIRST_OF_YEAR_0000, True,
     reject("EXPIRED", "expired at 0000-01-01T00:00:00Z")),
    ("11-generated-at-last-of-9999.json", "generatedAt", LAST_OF_YEAR_9999, True, ACCEPT),
    ("12-generated-at-first-of-0000.json", "generatedAt", FIRST_OF_YEAR_0000, True, ACCEPT),
)


def key(name):
    return json.loads((ROOT / "vectors" / name).read_text(encoding="utf-8"))


def signatures_over(payload):
    """The two signatures a 1.1 credential must declare, each over payload:
    Ed25519 with the primary issuer's key and ML-DSA-65 with the key of
    vectors/mldsa65-seed.json, the keys the baseline's verifier state holds."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from dilithium_py.ml_dsa import ML_DSA_65

    primary, mldsa = key("issuer-primary.json"), key("mldsa65-seed.json")
    signer = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(primary["seedHex"]))
    _, secret = ML_DSA_65.key_derive(bytes.fromhex(mldsa["seedHex"]))
    return [
        {"keyId": primary["keyId"], "algorithm": "Ed25519",
         "value": base64.b64encode(signer.sign(payload)).decode("ascii")},
        {"keyId": mldsa["keyId"], "algorithm": "ML-DSA-65",
         "value": base64.b64encode(ML_DSA_65.sign(secret, payload, deterministic=True)).decode("ascii")},
    ]


def build(directory, name, member, value, signed, expected):
    """Write the v1.1 baseline with member set to value as a fixture
    expecting expected, and return its path."""
    fixture = json.loads(BASELINE.read_text(encoding="utf-8"))
    fixture["name"] = "test/" + name
    fixture["expected"] = copy.deepcopy(expected)
    if member == "generatedAt":
        fixture["atx"]["behavioralProfile"]["generatedAt"] = value
    else:
        fixture["atx"][member] = value
    path = directory / name
    path.write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")
    if signed:
        credential = verify._decode_credential(verify.load_fixture(path)["atx"])
        fixture["atx"]["signatures"] = signatures_over(verify.canonical_payload_v11(credential))
        path.write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")
    return path


def run(command, directory):
    return subprocess.run(command + [str(directory)], cwd=ROOT, capture_output=True, text=True, timeout=600)


class TimestampUTCYearRange(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.directory = pathlib.Path(cls.tmp.name).resolve()
        for case in CASES:
            build(cls.directory, *case)
        cls.go = run(["go", "run", "./cmd/atx-verify"], cls.directory)
        cls.py = run([sys.executable, "verifiers/python/verify.py"], cls.directory)

    def verdicts(self, report):
        """The observed line under each fixture's verdict line, by file name."""
        lines = report.splitlines()
        found = {}
        for i, line in enumerate(lines):
            if line.startswith(("PASS  ", "FAIL  ")):
                found[pathlib.PurePath(line[6:].split(":")[0]).name] = (line[:4], lines[i + 2].strip())
        return found

    def test_the_signed_payload_of_each_signed_credential_holds_the_member_as_written_in_utc(self):
        # What the signatures cover. For a value outside the range this is the
        # form the specification says does not exist, which is why the
        # verdict on such a credential is a rejection before the payload is
        # built and never a signature check over these bytes.
        written = {
            AFTER_YEAR_9999: "10000-01-01T00:59:59Z",
            BEFORE_YEAR_0000: "-0001-12-31T23:00:00Z",
            LAST_OF_YEAR_9999: "9999-12-31T23:59:59Z",
            FIRST_OF_YEAR_0000: "0000-01-01T00:00:00Z",
        }
        for name, member, value, signed, _ in CASES:
            if not signed:
                continue
            with self.subTest(fixture=name):
                credential = verify._decode_credential(verify.load_fixture(self.directory / name)["atx"])
                tbs = json.loads(verify.canonical_payload_v11(credential))
                holder = tbs["behavioralProfile"] if member == "generatedAt" else tbs
                self.assertEqual(holder[member], written[value])

    def test_each_reference_verifier_reaches_the_outcome(self):
        for label, done in (("go", self.go), ("python", self.py)):
            verdicts = self.verdicts(done.stdout)
            self.assertEqual(sorted(verdicts), sorted(case[0] for case in CASES), done.stdout + done.stderr)
            for name, member, value, _, expected in CASES:
                with self.subTest(verifier=label, fixture=name):
                    status, observed = verdicts[name]
                    self.assertEqual(status, "PASS", f"{member} {value}: {observed}")
                    if expected is ACCEPT:
                        self.assertEqual(observed, "observed: ACCEPT")
                    else:
                        self.assertTrue(
                            observed.startswith(f"observed: REJECT[{expected['rejectCategory']}: "), observed)
                        self.assertIn(expected["reasonContains"], observed)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertIn(f"summary: {len(CASES)} pass, 0 fail ({len(CASES)} fixtures)\n", done.stdout)

    def test_a_value_that_does_not_parse_is_reported_with_the_whole_reason(self):
        for done in (self.go, self.py):
            verdicts = self.verdicts(done.stdout)
            for name, member, value, _, expected in CASES:
                if expected.get("rejectCategory") != "PARSE_ERROR":
                    continue
                with self.subTest(fixture=name):
                    reason = DOES_NOT_PARSE.format(member, value)
                    self.assertEqual(verdicts[name][1], f"observed: REJECT[PARSE_ERROR: {reason}]")

    def test_both_reference_verifiers_print_the_same_bytes(self):
        self.assertEqual(self.go.stdout, self.py.stdout)


if __name__ == "__main__":
    unittest.main()
