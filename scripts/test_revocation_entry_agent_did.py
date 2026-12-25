#!/usr/bin/env python3
"""A revocation list entry names the agent by agentDid, and both reference
verifiers look it up by the credential's agentDid (atx-spec core.md section
1.3 step 6, atx-spec#49).

The revocation entry of ATP-SPEC section 8.1 has the members agentDid,
revokedAt, reason, revokedByKeyId and, optionally, transparencyLogIndex. It
has no agentId, the member the lists of the shipped fixtures name the agent
by. Both reference verifiers read either form: an agentDid entry is compared
with the credential's agentDid, an agentId entry with its agentId, and a list
with an entry that names neither, or both, is refused as
VERIFIER_CONFIG_ERROR. schemas/fixture-v1.schema.json allows an entry in
either form and no other.

The fixtures here are built in the test from fixtures/revoked-crl-only.json,
the accepted v1.0 baseline credential with its own revoked flag false, by
replacing the entries of its list, so the list alone decides each verdict.
No file under fixtures/ is written. Both reference verifiers are run on them
and must pass each one and print the same bytes. Before the change this test
came with, both verifiers accepted the credential listed by agentDid and the
list with an entry naming no agent, and the schema refused the agentDid
entry.

Needs Go and the Python verifier's dependencies. Run from the repository
root:

    python3 scripts/test_revocation_entry_agent_did.py
"""

import copy
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

from jsonschema import Draft202012Validator

SCRIPTS = pathlib.Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
BASELINE = ROOT / "fixtures" / "revoked-crl-only.json"
SCHEMA = ROOT / "schemas" / "fixture-v1.schema.json"
OTHER_DID = "did:opena2a:agent:another_agent"
# The seven shipped fixtures whose verifier state holds a list or requires
# one, with the verdict each pins.
SHIPPED = {
    "revoked.json": "REJECT[REVOKED: credential revoked field is true]",
    "revoked-crl-only.json": "REJECT[REVOKED: agent appears on CRL: key compromise (test)]",
    "v1_1-crl-fresh-agent-absent-hybrid.json": "ACCEPT",
    "v1_1-crl-past-nextupdate-beyond-skew-hybrid.json": "REJECT[REVOCATION_UNKNOWN: ",
    "v1_1-crl-issued-after-clock-beyond-skew-hybrid.json": "REJECT[REVOCATION_UNKNOWN: ",
    "v1_1-crl-past-nextupdate-lists-agent-hybrid.json": "REJECT[REVOKED: agent appears on CRL: ",
    "v1_1-crl-required-none-held-hybrid.json": "REJECT[REVOCATION_UNKNOWN: ",
}

REVOKED = {"verifyResult": "REJECT", "rejectCategory": "REVOKED", "reasonContains": "agent appears on CRL"}
ACCEPT = {"verifyResult": "ACCEPT"}


def refused(reason):
    return {"verifyResult": "REJECT", "rejectCategory": "VERIFIER_CONFIG_ERROR", "reasonContains": reason}


def atp_entry(did, **members):
    """A revocation entry with the members of ATP-SPEC section 8.1."""
    entry = {
        "agentDid": did,
        "revokedAt": "2026-05-23T12:00:00Z",
        "reason": "security_incident",
        "transparencyLogIndex": 1847300,
        "revokedByKeyId": "did:opena2a:authority:opena2a.org#key-v3",
    }
    entry.update(members)
    return entry


def agent_id_entry(agent_id):
    """A revocation entry in the form of the shipped fixture lists."""
    return {"agentId": agent_id, "revokedAt": "2026-05-23T12:00:00Z", "reason": "key compromise (test)"}


def baseline():
    return json.loads(BASELINE.read_text(encoding="utf-8"))


def cases():
    """(file name, entries, expected outcome, schema-valid) for each fixture
    the test builds."""
    atx = baseline()["atx"]
    did, agent_id = atx["agentDid"], atx["agentId"]
    without_index = atp_entry(did)
    del without_index["transparencyLogIndex"]
    return [
        ("a-listed-by-agent-did.json", [atp_entry(did)], REVOKED, True),
        ("b-listed-by-agent-did-no-log-index.json", [without_index], REVOKED, True),
        ("c-listed-second-by-agent-did.json", [atp_entry(OTHER_DID), atp_entry(did)], REVOKED, True),
        ("d-another-agent-did.json", [atp_entry(OTHER_DID)], ACCEPT, True),
        # Each name is compared with the credential member of that name.
        ("e-agent-id-entry-holding-the-agent-did.json", [agent_id_entry(did)], ACCEPT, True),
        ("f-listed-by-agent-id.json", [agent_id_entry(agent_id)], REVOKED, True),
        ("g-another-agent-id.json", [agent_id_entry("another_agent")], ACCEPT, True),
        ("h-entry-names-neither.json",
         [{"revokedAt": "2026-05-23T12:00:00Z", "reason": "security_incident"}],
         refused("bad crl entry 0: it names neither agentDid nor agentId"), False),
        ("i-entry-names-neither-after-the-agent.json",
         [atp_entry(did), {"revokedAt": "2026-05-23T12:00:00Z", "reason": "security_incident"}],
         refused("bad crl entry 1: it names neither agentDid nor agentId"), False),
        ("j-entry-names-both.json", [atp_entry(OTHER_DID, agentId=agent_id)],
         refused("bad crl entry 0: it names both agentDid and agentId"), False),
    ]


def built(entries, expected):
    fixture = baseline()
    fixture["verifierState"]["crl"]["entries"] = copy.deepcopy(entries)
    fixture["expected"] = dict(expected)
    return fixture


def run_both(args):
    go = subprocess.run(["go", "run", "./cmd/atx-verify", *args], cwd=ROOT,
                        capture_output=True, text=True, timeout=600)
    py = subprocess.run([sys.executable, "verifiers/python/verify.py", *args], cwd=ROOT,
                        capture_output=True, text=True, timeout=600)
    return go, py


class RevocationEntryAgentDid(unittest.TestCase):
    def test_the_baseline_is_revoked_by_its_list_alone(self):
        fixture = baseline()
        atx = fixture["atx"]
        self.assertIs(atx["revoked"], False)
        self.assertTrue(atx["agentDid"].startswith("did:"))
        self.assertNotEqual(atx["agentDid"], atx["agentId"])
        self.assertEqual([e["agentId"] for e in fixture["verifierState"]["crl"]["entries"]], [atx["agentId"]])

    def test_both_reference_verifiers_pass_each_built_fixture_and_print_the_same_bytes(self):
        built_cases = cases()
        with tempfile.TemporaryDirectory() as tmp:
            directory = pathlib.Path(tmp)
            for name, entries, expected, _ in built_cases:
                (directory / name).write_text(json.dumps(built(entries, expected), indent=2) + "\n",
                                              encoding="utf-8")
            go, py = run_both([str(directory)])
        self.assertEqual(go.returncode, 0, go.stdout + go.stderr)
        self.assertEqual(py.returncode, 0, py.stdout + py.stderr)
        self.assertEqual(go.stdout, py.stdout)
        for name, _, expected, _ in built_cases:
            self.assertIn(f"PASS  {directory / name}\n", go.stdout)
        n = len(built_cases)
        self.assertIn(f"summary: {n} pass, 0 fail ({n} fixtures)\n", go.stdout)
        observed = [line.strip() for line in go.stdout.splitlines() if line.strip().startswith("observed:")]
        self.assertEqual(observed, [
            "observed: REJECT[REVOKED: agent appears on CRL: security_incident]",
            "observed: REJECT[REVOKED: agent appears on CRL: security_incident]",
            "observed: REJECT[REVOKED: agent appears on CRL: security_incident]",
            "observed: ACCEPT",
            "observed: ACCEPT",
            "observed: REJECT[REVOKED: agent appears on CRL: key compromise (test)]",
            "observed: ACCEPT",
            "observed: REJECT[VERIFIER_CONFIG_ERROR: bad crl entry 0: it names neither agentDid nor agentId]",
            "observed: REJECT[VERIFIER_CONFIG_ERROR: bad crl entry 1: it names neither agentDid nor agentId]",
            "observed: REJECT[VERIFIER_CONFIG_ERROR: bad crl entry 0: it names both agentDid and agentId]",
        ])

    def test_the_fixture_schema_allows_an_entry_in_either_form_and_no_other(self):
        validator = Draft202012Validator(json.loads(SCHEMA.read_text(encoding="utf-8")))
        for name, entries, expected, valid in cases():
            with self.subTest(fixture=name):
                fixture = built(entries, expected)
                # The category of a refused list is the verifier's own, not
                # one a fixture pins; the entries are what is tested here.
                fixture["expected"] = baseline()["expected"]
                errors = sorted(e.message for e in validator.iter_errors(fixture))
                self.assertEqual(not errors, valid, errors)
        for label, entry in (
            ("no revokedByKeyId", {k: v for k, v in atp_entry("did:x:a").items() if k != "revokedByKeyId"}),
            ("no revokedAt", {k: v for k, v in atp_entry("did:x:a").items() if k != "revokedAt"}),
            ("no reason", {k: v for k, v in atp_entry("did:x:a").items() if k != "reason"}),
            ("an agentDid that is not a DID", atp_entry("agent_conformance_test_001")),
            ("a transparencyLogIndex that is not an integer", atp_entry("did:x:a", transparencyLogIndex="7")),
            ("a member outside the five", atp_entry("did:x:a", note="x")),
            ("an agentId entry with a revokedByKeyId", dict(agent_id_entry("a"), revokedByKeyId="did:x:a#k")),
        ):
            with self.subTest(entry=label):
                errors = list(validator.iter_errors(built([entry], REVOKED)))
                self.assertTrue(errors, f"the schema allows an entry with {label}")

    def test_the_shipped_lists_name_the_agent_by_agent_id_and_keep_their_verdicts(self):
        for name in SHIPPED:
            fixture = json.loads((ROOT / "fixtures" / name).read_text(encoding="utf-8"))
            for entry in (fixture["verifierState"].get("crl") or {}).get("entries", []):
                self.assertEqual(sorted(entry), ["agentId", "reason", "revokedAt"], name)
        args = [f"fixtures/{name}" for name in SHIPPED]
        go, py = run_both(args)
        self.assertEqual(go.returncode, 0, go.stdout + go.stderr)
        self.assertEqual(py.returncode, 0, py.stdout + py.stderr)
        self.assertEqual(go.stdout, py.stdout)
        lines = go.stdout.splitlines()
        for rel, verdict in zip(args, SHIPPED.values()):
            at = lines.index(f"PASS  {rel}")
            observed = next(line.strip() for line in lines[at + 1:] if line.strip().startswith("observed:"))
            self.assertTrue(observed.startswith(f"observed: {verdict}"), observed)


if __name__ == "__main__":
    unittest.main()
