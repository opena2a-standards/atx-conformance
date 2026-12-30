// SPDX-License-Identifier: Apache-2.0

package atxconformance_test

import (
	"encoding/json"
	"regexp"
	"testing"

	atxconformance "github.com/opena2a-standards/atx-conformance"
)

// answerKeyEntry is the part of an answer-key entry these tests read: the
// path of the fixture it is for, and the outcome it expects.
type answerKeyEntry struct {
	Fixture  string `json:"fixture"`
	Expected string `json:"expected"`
}

// answerKeyEntries parses AnswerKey and returns its entries.
func answerKeyEntries(t *testing.T) []answerKeyEntry {
	t.Helper()
	var key struct {
		Requirements []answerKeyEntry `json:"requirements"`
	}
	if err := json.Unmarshal(atxconformance.AnswerKey, &key); err != nil {
		t.Fatalf("AnswerKey does not parse: %v", err)
	}
	if len(key.Requirements) == 0 {
		t.Fatal("AnswerKey holds no entry; refusing to pass vacuously")
	}
	return key.Requirements
}

// TestAnswerKeyHasOneEntryForEachFixture holds AnswerKey to exactly one entry
// for each file in Fixtures, and to no entry for a file Fixtures lacks.
func TestAnswerKeyHasOneEntryForEachFixture(t *testing.T) {
	embedded := embeddedFixtures(t)
	count := map[string]int{}
	for i, e := range answerKeyEntries(t) {
		count[e.Fixture]++
		if _, ok := embedded[e.Fixture]; !ok {
			t.Errorf("entry %d of AnswerKey is for %q, which is not in Fixtures", i, e.Fixture)
		}
	}
	for name := range embedded {
		if n := count[name]; n != 1 {
			t.Errorf("AnswerKey has %d entries for %s, want 1", n, name)
		}
	}
}

// expectedOutcome is the form of an entry's expected outcome, the pattern
// schemas/conformance-profile-v1.schema.json gives it: ACCEPT, or REJECT
// followed by the reject category in brackets.
var expectedOutcome = regexp.MustCompile(`^(ACCEPT|REJECT\[[A-Z_]+\])$`)

// TestAnswerKeyExpectsAcceptOrReject holds the expected outcome of each entry
// of AnswerKey to ACCEPT or REJECT, a REJECT with its category.
func TestAnswerKeyExpectsAcceptOrReject(t *testing.T) {
	for i, e := range answerKeyEntries(t) {
		if !expectedOutcome.MatchString(e.Expected) {
			t.Errorf("entry %d of AnswerKey, for %q, expects %q, want ACCEPT or REJECT[<category>]", i, e.Fixture, e.Expected)
		}
	}
}
