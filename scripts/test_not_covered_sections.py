#!/usr/bin/env python3
"""Every core.md section number a notCovered item of conformance.json names
is the number of a heading of core.md at the pinned atx-spec commit, or the
item says core.md has no such section (atx-conformance#392).

conformance.json pins its specification at `spec.ref`, core.md at one
atx-spec commit, and scripts/check_spec_refs.py holds every ATX citation of
a fixture, a JCS vector and a `requirements[].specRefs` entry to a heading
of the copy vendored from that commit. The prose of `notCovered[].item` is
outside that check. Before the change this test came with, the last item
read "(ATX core.md section 1.6)", and core.md has no section 1.6: its
section 1 headings run 1.1 to 1.5.5.

An item may still name a number core.md lacks, when it says so in the words
"has no section <number>". The entry for resource attestation statements
does: the Coverage paragraph of core.md on the atx-spec main branch names
section 1.6 as the section this list cites, and the family's spec-drift
check holds the numbers the items name equal to the numbers that paragraph
names, so the number leaves this list and that paragraph together.

The test reads conformance.json and the vendored core.md; it runs nothing
and needs no network. Run from the repository root:

    python3 scripts/test_not_covered_sections.py
"""

import json
import pathlib
import re
import sys
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))
import check_spec_refs  # noqa: E402

PROFILE = ROOT / "conformance.json"
CORE_MD = ROOT / check_spec_refs.CORE_MD
# A section number as an item writes it: "section 1.3 step 7", "section 7:".
NAMED = re.compile(r"[Ss]ection (\d+(?:\.\d+[a-z]?)*)")
# The number a core.md heading opens with: "1.3a.2 JCS form", "7. Cross org
# cosigning".
NUMBERED = re.compile(r"(\d+(?:\.\d+[a-z]?)*)\.?[ \t]")
# The item this list carried before the change this test came with.
BEFORE = ("Resource attestation statements: the statement form, its signing projection, validity, "
          "revocation and acceptance rules, and the subject result (ATX core.md section 1.6)")


def heading_numbers(core_md):
    """The section numbers of the headings of a core.md text."""
    numbers = set()
    for heading in check_spec_refs.core_headings(core_md):
        m = NUMBERED.match(heading)
        if m:
            numbers.add(m.group(1))
    return numbers


def says_absent(item, number):
    """Whether the item says core.md has no section of this number."""
    return re.search(rf"has no section {re.escape(number)}(?![\d.a-z]|\.\d)", item) is not None


def failures(items, numbers):
    """One line for each item that names no section, names a section core.md
    lacks without saying so, or says core.md lacks a section it has."""
    out = []
    for item in items:
        named = NAMED.findall(item)
        if not named:
            out.append(f"names no core.md section: {item!r}")
        for number in dict.fromkeys(named):
            if number in numbers and says_absent(item, number):
                out.append(f"says core.md has no section {number}, and the pinned core.md has one: {item!r}")
            if number not in numbers and not says_absent(item, number):
                out.append(f"names section {number}, which is not a heading of the pinned core.md, "
                           f"and does not say \"has no section {number}\": {item!r}")
    return out


class NotCoveredSections(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.items = [e["item"] for e in json.loads(PROFILE.read_text(encoding="utf-8"))["notCovered"]]
        cls.numbers = heading_numbers(CORE_MD.read_text(encoding="utf-8"))

    def test_the_vendored_core_md_has_numbered_headings_and_no_section_1_6(self):
        # Not vacuous: the headings are read, and the case of #392 is still
        # the case. A core.md that gains a section 1.6 fails here, so the
        # entry that says it has none is rewritten with the pin.
        for number in ("1.3", "1.5.5", "3.1", "3.3", "6.4", "7", "12"):
            self.assertIn(number, self.numbers)
        self.assertNotIn("1.6", self.numbers)

    def test_each_item_names_a_section_the_pinned_core_md_has_or_says_it_has_none(self):
        self.assertTrue(self.items, "conformance.json lists nothing under notCovered")
        self.assertEqual(failures(self.items, self.numbers), [])

    def test_the_item_of_before_fails(self):
        found = failures([BEFORE], self.numbers)
        self.assertEqual(len(found), 1, found)
        self.assertIn("names section 1.6", found[0])
        self.assertNotIn(BEFORE, self.items)

    def test_the_cases_the_rule_refuses(self):
        numbers = {"1.3", "7"}
        self.assertEqual(failures(["Count (ATX core.md section 1.3 step 7)", "Cosigning (section 7: root)",
                                   "Statements (ATX core.md has no section 1.6)"], numbers), [])
        for item, part in (
            ("Monitor behavior", "names no core.md section"),
            ("Statements (ATX core.md section 1.6)", "names section 1.6"),
            # "has no section 1.6" says nothing of 1.61, 1.6.1 or 1.6a.
            ("Statements (ATX core.md section 1.61; it has no section 1.6)", "names section 1.61"),
            ("Statements (ATX core.md section 1.6.1; it has no section 1.6)", "names section 1.6.1"),
            ("Statements (ATX core.md section 1.6a; it has no section 1.6)", "names section 1.6a"),
            ("Count (ATX core.md has no section 1.3)", "the pinned core.md has one"),
        ):
            found = failures([item], numbers)
            self.assertTrue(found and all(part in line for line in found), (item, found))

    def test_resource_attestation_statements_are_listed_once_and_not_as_a_section_of_core_md(self):
        entries = [i for i in self.items if "esource attestation statement" in i]
        self.assertEqual(len(entries), 1, self.items)
        self.assertTrue(says_absent(entries[0], "1.6"), entries[0])
        self.assertNotRegex(entries[0], r"core\.md section 1\.6")


if __name__ == "__main__":
    unittest.main()
