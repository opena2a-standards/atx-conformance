#!/usr/bin/env python3
"""The suite ships a credential whose trustScore is written with more digits
than a float64 holds, and both reference verifiers accept it
(atx-spec core.md section 1.3a.2 rule 3, atx-conformance#308).

fixtures/v1_1-trust-score-long-literal-hybrid.json is the
v1_1-baseline-valid-hybrid.json credential, both signatures byte for byte,
with its trustScore, 87.5, written as 875, 899 zeros, 1 and e-901: 903 digits
whose value is 87.5 plus 10^-901. The signed payload carries trustScore with
six fractional digits, and that is 87.500000 whether the value is rounded to
a float64 first or formatted from every digit written, so the baseline's
signatures cover it. A reader that keeps the first 800 digits of the literal
and places the decimal point by the digits it kept, as strconv.ParseFloat
does in go1.26, formats 0.000000 and rejects.

This test holds the fixture to that literal and to the baseline, its lines in
MANIFEST.sha256 and conformance.json to the fixture, and the generator to
writing it; it runs both reference verifiers on the fixture, which must pass
it and print the same bytes. On the commit before the fixture it fails.

Needs Go and the Python verifier's dependencies. Run from the repository
root:

    python3 scripts/test_trust_score_long_literal.py
"""

import decimal
import fractions
import hashlib
import json
import pathlib
import subprocess
import sys
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
FIXTURE = "fixtures/v1_1-trust-score-long-literal-hybrid.json"
BASELINE = "fixtures/v1_1-baseline-valid-hybrid.json"
NAME = "atx-v1_1/trust-score-long-literal-hybrid"
SIGNED = "87.500000"
DIGITS = "875" + "0" * 899 + "1"
LITERAL = DIGITS + "e-901"
MEMBER = '    "trustScore": %s,\n'


def text(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def six_fractional_digits(value):
    """value, a Fraction, with six fractional digits, ties to even, decided
    on the exact value."""
    with decimal.localcontext() as ctx:
        ctx.prec = 2000
        exact = decimal.Decimal(value.numerator) / decimal.Decimal(value.denominator)
        return str(exact.quantize(decimal.Decimal("0.000001"), rounding=decimal.ROUND_HALF_EVEN))


class TrustScoreLongLiteral(unittest.TestCase):
    def test_the_literal_is_longer_than_a_float64_holds_and_formats_to_the_signed_text(self):
        value = fractions.Fraction(LITERAL)
        self.assertEqual(len(DIGITS), 903)
        self.assertEqual(value, fractions.Fraction(175, 2) + fractions.Fraction(1, 10 ** 901))
        # The float64 nearest the value is 87.5, which is not the value.
        self.assertEqual(float(LITERAL), 87.5)
        self.assertNotEqual(fractions.Fraction(float(LITERAL)), value)
        # Rounded to a float64 first, or formatted from every digit written.
        self.assertEqual("%.6f" % float(LITERAL), SIGNED)
        self.assertEqual(six_fractional_digits(value), SIGNED)

    def test_a_reader_that_keeps_800_digits_formats_another_payload(self):
        # strconv.ParseFloat in go1.26: the first 800 digits, the decimal
        # point after the last digit kept, then the exponent.
        kept = fractions.Fraction(int(DIGITS[:800])) / 10 ** 901
        self.assertEqual("%.6f" % float(kept), "0.000000")
        self.assertNotEqual(six_fractional_digits(kept), SIGNED)

    def test_the_fixture_is_the_baseline_but_for_how_trust_score_is_written(self):
        fixture, baseline = text(FIXTURE), text(BASELINE)
        self.assertEqual(fixture.count(MEMBER % LITERAL), 1)
        self.assertEqual(baseline.count(MEMBER % "87.5"), 1)
        respelled = json.loads(fixture.replace(MEMBER % LITERAL, MEMBER % "87.5"))
        base = json.loads(baseline)
        # The credential, signatures included, and the verifier state.
        self.assertEqual(respelled["atx"], base["atx"])
        self.assertEqual(respelled["verifierState"], base["verifierState"])
        self.assertEqual(respelled["keypairRefs"], base["keypairRefs"])
        self.assertEqual(respelled["expected"], {"verifyResult": "ACCEPT"})
        self.assertEqual(respelled["name"], NAME)

    def test_no_other_fixture_writes_trust_score_this_way(self):
        long = [p.name for p in sorted((ROOT / "fixtures").glob("*.json"))
                if LITERAL in p.read_text(encoding="utf-8")]
        self.assertEqual(long, [pathlib.PurePosixPath(FIXTURE).name])

    def test_the_manifest_holds_the_fixture_bytes(self):
        digest = hashlib.sha256((ROOT / FIXTURE).read_bytes()).hexdigest()
        self.assertIn(f"{digest}  {FIXTURE}\n", text("MANIFEST.sha256"))

    def test_conformance_json_lists_the_fixture_as_must_accept(self):
        rows = [r for r in json.loads(text("conformance.json"))["requirements"] if r["fixture"] == FIXTURE]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["name"], NAME)
        self.assertEqual(row["level"], "MUST")
        self.assertEqual(row["expected"], "ACCEPT")
        self.assertIn("rule 3", row["requirement"])
        self.assertIn("1.3a.2 JCS form", " ".join(ref["section"] for ref in row["specRefs"]))

    def test_the_generator_writes_the_fixture(self):
        source = text("scripts/generate-fixtures/main.go")
        builds = f'{{"{FIXTURE}", func() Fixture {{'
        writes = (f'"{FIXTURE}": {{\n'
                  '\t\t"    \\"trustScore\\": 87.5,\\n",\n'
                  '\t\t"    \\"trustScore\\": 875" + strings.Repeat("0", 899) + "1e-901,\\n",\n'
                  "\t},")
        self.assertTrue(builds in source, f"main.go builds no fixture at {FIXTURE}")
        self.assertTrue(writes in source, f"main.go does not write the literal into {FIXTURE}")

    def test_both_reference_verifiers_pass_the_fixture_and_print_the_same_bytes(self):
        go = subprocess.run(["go", "run", "./cmd/atx-verify", FIXTURE], cwd=ROOT,
                            capture_output=True, text=True, timeout=600)
        py = subprocess.run([sys.executable, "verifiers/python/verify.py", FIXTURE], cwd=ROOT,
                            capture_output=True, text=True, timeout=600)
        self.assertEqual(go.returncode, 0, go.stdout + go.stderr)
        self.assertEqual(py.returncode, 0, py.stdout + py.stderr)
        self.assertEqual(go.stdout, py.stdout)
        self.assertIn(f"PASS  {FIXTURE}\n", go.stdout)
        self.assertIn("observed: ACCEPT", go.stdout)
        self.assertIn("summary: 1 pass, 0 fail (1 fixture)\n", go.stdout)


if __name__ == "__main__":
    unittest.main()
