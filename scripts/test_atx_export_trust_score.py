#!/usr/bin/env python3
"""atx-export computes the bytes a native signature covers from the trustScore
the credential writes, digit for digit, as the Go reference verifier does
(atx-conformance#402).

cmd/atx-export read trustScore with encoding/json's float64 decode, which
reads a number with strconv.ParseFloat. ParseFloat does not read every
literal of more than 800 digits to the value written, and which ones it
misreads depends on the Go release. Built with go1.22.12, the release go.mod
names, it reads the trustScore of
fixtures/v1_1-trust-score-long-literal-hybrid.json (875, 899 zeros, 1 and
e-901, whose value is 87.5 and 10^-901 more) as 8.75e-102, so the bytes held
0.000000 and neither native signature of that fixture verified over them.
Built with go1.27.4 it reads that one as 87.5, and reads the largest float64
written as 2^1024 - 2^970 - 1 followed by 1000 zeros and e-1000 as about
1.8e-201. The Go reference verifier reads both to the value written.

The tests of that reading are Go tests in cmd/atx-export, since what they
hold is a value inside the command: the long-literal fixture's two native
signatures verify, and for a table of literals the command reads the float64
the reference verifier reads for the same bytes, or refuses where it refuses.
This module runs them with the go command on the PATH and requires that each
ran and passed, so that the repository's unit tests fail when the command
reads trustScore another way. On the commit before the change this test came
with, the table fails built with go1.27.4, and the fixture's signatures too
built with go1.22.12.

Needs Go. Run from the repository root:

    python3 scripts/test_atx_export_trust_score.py
"""

import pathlib
import re
import subprocess
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
PACKAGE = "./cmd/atx-export"
SOURCE = "cmd/atx-export/trustscore_test.go"
TESTS = (
    "TestNativeSignaturesVerifyOverNativeBytes",
    "TestLongTrustScoreNativeSignaturesVerify",
    "TestTrustScoreReadAsTheReferenceVerifierReadsIt",
    "TestTrustScoreThatIsNoNumber",
)
FIXTURE = "v1_1-trust-score-long-literal-hybrid.json"


class ExporterReadsTrustScoreAsWritten(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pattern = "^(" + "|".join(TESTS) + ")$"
        cls.done = subprocess.run(["go", "test", "-count=1", "-v", "-run", pattern, PACKAGE], cwd=ROOT,
                                  capture_output=True, text=True, timeout=600)
        cls.output = cls.done.stdout + cls.done.stderr

    def test_the_go_tests_pass(self):
        self.assertEqual(self.done.returncode, 0, self.output[-4000:])

    def test_each_test_ran_and_passed(self):
        for name in TESTS:
            with self.subTest(test=name):
                self.assertRegex(self.output, r"(?m)^--- PASS: %s \(" % re.escape(name), self.output[-4000:])
        self.assertNotIn("--- SKIP", self.output)
        self.assertNotIn("--- FAIL", self.output)

    def test_the_table_holds_the_literals_that_decide_the_reading(self):
        # The rows a float64 decode misreads in one Go release or another,
        # and the two at the edge of the float64 range.
        source = (ROOT / SOURCE).read_text(encoding="utf-8")
        for row in ('"875" + zeros(899) + "1e-901"',
                    'belowEdge + zeros(1000) + "e-1000"',
                    '{"just inside the float64 range", belowEdge,',
                    '{"just outside the float64 range", edge.String(), nil,'):
            with self.subTest(row=row):
                self.assertEqual(source.count(row), 1)
        self.assertIn(f'const longTrustScore = "{FIXTURE}"',
                      (ROOT / "cmd/atx-export/main_test.go").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
