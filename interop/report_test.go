// SPDX-License-Identifier: Apache-2.0

package interop

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// answered is one row as a run fills it in: the outcome follows from the
// answer key and the verdict.
func answered(fixture, expected string, v Verdict, reason, raw string) Row {
	return Row{
		Fixture:     fixture,
		Requirement: "a requirement",
		Level:       "MUST",
		Expected:    expected,
		Verdict:     string(v),
		Outcome:     outcomeOf(expected == "ACCEPT", v),
		Reason:      reason,
		Raw:         raw,
	}
}

// reportOf is the report of a run that ended with rows, its totals computed
// as a run computes them.
func reportOf(label string, rows ...Row) *Report {
	rep := &Report{
		Kit:            kitName,
		KitVersion:     "v1.2.3",
		SuiteCommit:    "7fec04045590",
		ManifestSHA256: "abc123",
		ManifestCheck:  "all fixtures match MANIFEST.sha256",
		Label:          label,
		Adapter:        "command",
		Form:           "native",
		TimeoutSeconds: 1.5,
		StartedAt:      "2026-11-05T08:00:00Z",
		FinishedAt:     "2026-11-05T08:01:00Z",
		FixtureCount:   len(rows),
		Fixtures:       rows,
		Limits:         compareLimit,
	}
	for _, r := range rows {
		rep.Summary.add(r.Outcome)
	}
	rep.TopReasons = topReasons(rows)
	rep.InteropNote = interopNote(label, len(rows), rep.Summary, rep.TopReasons)
	return rep
}

// checkLines compares a whole text with the lines it should hold, each ended
// by a line feed, and names the first line that differs.
func checkLines(t *testing.T, what, got string, want ...string) {
	t.Helper()
	if got == strings.Join(want, "\n")+"\n" {
		return
	}
	gotLines := strings.Split(got, "\n")
	for i, w := range append(want, "") {
		if i >= len(gotLines) {
			t.Fatalf("%s ends before line %d, %q; got:\n%s", what, i+1, w, got)
		}
		if gotLines[i] != w {
			t.Fatalf("%s line %d = %q, want %q; got:\n%s", what, i+1, gotLines[i], w, got)
		}
	}
	t.Fatalf("%s goes on after its last line; got:\n%s", what, got)
}

// summaryText is what writeText prints for rep.
func summaryText(rep *Report) string {
	var b bytes.Buffer
	writeText(&b, rep)
	return b.String()
}

// The lines of reportOf's run details, the same in every report below.
var (
	textRunLines = []string{
		"",
		"Kit version v1.2.3, suite commit 7fec04045590",
		"Manifest sha256 abc123 (all fixtures match MANIFEST.sha256)",
		"Run at 2026-11-05T08:00:00Z, command adapter, native form",
		"",
	}
	markdownRunLines = []string{
		"| Kit version | `v1.2.3` |",
		"| Suite commit | `7fec04045590` |",
		"| Manifest SHA-256 | `abc123` |",
		"| Manifest check | all fixtures match MANIFEST.sha256 |",
		"| Adapter | command |",
		"| Form | native |",
		"| Timeout per fixture | 1.5s |",
		"| Started | 2026-11-05T08:00:00Z |",
		"| Finished | 2026-11-05T08:01:00Z |",
		"",
		"## For the interop note",
		"",
	}
)

// lines joins single lines and groups of lines into one list.
func lines(parts ...any) []string {
	var out []string
	for _, p := range parts {
		switch p := p.(type) {
		case string:
			out = append(out, p)
		case []string:
			out = append(out, p...)
		}
	}
	return out
}

func TestReportAllMatch(t *testing.T) {
	rep := reportOf("v 1.0",
		answered("a.json", "ACCEPT", Accept, "", ""),
		answered("b.json", "REJECT[EXPIRED]", Reject, "expired", "REJECT expired\n"),
	)
	note := "Verifier v 1.0 answered 2 of 2 ATX credentials and agreed with the answer key on every one."
	checkLines(t, "the summary", summaryText(rep), lines(
		"",
		"Summary for v 1.0 (2 fixtures)",
		"   2  agree",
		"   0  accepted what must fail",
		"   0  rejected what must pass",
		"   0  couldn't read",
		"",
		"Most common reasons",
		"  none: every fixture agreed",
		textRunLines,
		"For the interop note: "+note,
	)...)
	checkLines(t, "the Markdown report", markdown(rep), lines(
		"# ATX interop report: `v 1.0`",
		"",
		compareLimit,
		"",
		"| Outcome | Fixtures |",
		"|---|---|",
		"| Agree | 2 |",
		"| Accepted what must fail | 0 |",
		"| Rejected what must pass | 0 |",
		"| Couldn't read | 0 |",
		"",
		"## Most common reasons",
		"",
		"None: every fixture agreed.",
		"",
		"## All 2 fixtures",
		"",
		"| # | Fixture | Level | Expected | Answered | Outcome | Reason | Raw answer (first 200 characters) |",
		"|---|---|---|---|---|---|---|---|",
		"| 1 | `a.json` | MUST | ACCEPT | ACCEPT | agree |  |  |",
		"| 2 | `b.json` | MUST | REJECT[EXPIRED] | REJECT | agree | `expired` | `REJECT expired\\x0a` |",
		"",
		"## Run",
		"",
		"| | |",
		"|---|---|",
		"| Label | `v 1.0` |",
		markdownRunLines,
		"`"+note+"`",
		"",
		shareLine,
	)...)
}

func TestReportMismatch(t *testing.T) {
	rep := reportOf("v 1.0",
		answered("a.json", "ACCEPT", Accept, "", ""),
		answered("b.json", "ACCEPT", Reject, "unknown issuer", ""),
		answered("c.json", "ACCEPT", Reject, "unknown issuer", ""),
		answered("d.json", "ACCEPT", Reject, "unknown issuer", ""),
		answered("e.json", "REJECT[EXPIRED]", Accept, "", "looks good\n"),
		answered("f.json", "REJECT[REVOKED]", Accept, "", "looks good\n"),
	)
	note := "Verifier v 1.0 answered 6 of 6 ATX credentials and agreed with the answer key on 1; it accepted 2 that must fail and rejected 3 that must pass."
	checkLines(t, "the summary", summaryText(rep), lines(
		"",
		"Summary for v 1.0 (6 fixtures)",
		"   1  agree",
		"   2  accepted what must fail",
		"   3  rejected what must pass",
		"   0  couldn't read",
		"",
		"Most common reasons",
		"   3  unknown issuer",
		"   2  looks good",
		textRunLines,
		"For the interop note: "+note,
	)...)
	checkLines(t, "the Markdown report", markdown(rep), lines(
		"# ATX interop report: `v 1.0`",
		"",
		compareLimit,
		"",
		"| Outcome | Fixtures |",
		"|---|---|",
		"| Agree | 1 |",
		"| Accepted what must fail | 2 |",
		"| Rejected what must pass | 3 |",
		"| Couldn't read | 0 |",
		"",
		"## Most common reasons",
		"",
		"1. 3 fixtures: `unknown issuer`",
		"2. 2 fixtures: `looks good`",
		"",
		"## All 6 fixtures",
		"",
		"| # | Fixture | Level | Expected | Answered | Outcome | Reason | Raw answer (first 200 characters) |",
		"|---|---|---|---|---|---|---|---|",
		"| 1 | `a.json` | MUST | ACCEPT | ACCEPT | agree |  |  |",
		"| 2 | `b.json` | MUST | ACCEPT | REJECT | rejected what must pass | `unknown issuer` |  |",
		"| 3 | `c.json` | MUST | ACCEPT | REJECT | rejected what must pass | `unknown issuer` |  |",
		"| 4 | `d.json` | MUST | ACCEPT | REJECT | rejected what must pass | `unknown issuer` |  |",
		"| 5 | `e.json` | MUST | REJECT[EXPIRED] | ACCEPT | accepted what must fail |  | `looks good\\x0a` |",
		"| 6 | `f.json` | MUST | REJECT[REVOKED] | ACCEPT | accepted what must fail |  | `looks good\\x0a` |",
		"",
		"## Run",
		"",
		"| | |",
		"|---|---|",
		"| Label | `v 1.0` |",
		markdownRunLines,
		"`"+note+"`",
		"",
		shareLine,
	)...)
}

func TestReportCouldNotRead(t *testing.T) {
	unread := []Row{
		answered("b.json", "ACCEPT", Unreadable, "", "exit status 2: not a JWT."),
		answered("c.json", "REJECT[EXPIRED]", Unreadable, "", "exit status 2: not a JWT."),
	}
	cases := []struct {
		name, note string
		rows       []Row
		agree      string
	}{
		{"some", "Verifier v 1.0 answered 1 of 3 ATX credentials and agreed with the answer key on 1; it accepted 0 that must fail and rejected 0 that must pass, and 2 came back as couldn't read.",
			append([]Row{answered("a.json", "ACCEPT", Accept, "", "")}, unread...), "1"},
		{"all", "Verifier v 1.0 read 0 of 2 ATX credentials; every one came back as couldn't read, with: exit status 2: not a JWT.",
			unread, "0"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rep := reportOf("v 1.0", c.rows...)
			checkLines(t, "the summary", summaryText(rep), lines(
				"",
				"Summary for v 1.0 ("+itoa(len(c.rows))+" fixtures)",
				"   "+c.agree+"  agree",
				"   0  accepted what must fail",
				"   0  rejected what must pass",
				"   2  couldn't read",
				"",
				"Most common reasons",
				"   2  exit status 2: not a JWT.",
				textRunLines,
				"For the interop note: "+c.note,
			)...)
			md := markdown(rep)
			for _, want := range []string{
				"\n| Agree | " + c.agree + " |\n",
				"\n| Couldn't read | 2 |\n",
				"\n1. 2 fixtures: `exit status 2: not a JWT.`\n",
				" | `b.json` | MUST | ACCEPT | couldn't read | couldn't read |  | `exit status 2: not a JWT.` |\n",
				" | `c.json` | MUST | REJECT[EXPIRED] | couldn't read | couldn't read |  | `exit status 2: not a JWT.` |\n",
				"\n`" + c.note + "`\n",
			} {
				if !strings.Contains(md, want) {
					t.Errorf("the Markdown report lacks %q; got:\n%s", want, md)
				}
			}
			if strings.Contains(md, string(Unreadable)) {
				t.Errorf("the Markdown report carries the JSON report's word %s", Unreadable)
			}
		})
	}
}

func TestReportOutcomeOfAVerdict(t *testing.T) {
	cases := []struct {
		mustAccept bool
		v          Verdict
		want       string
		sum        Summary
	}{
		{true, Accept, "agree", Summary{Agree: 1}},
		{false, Reject, "agree", Summary{Agree: 1}},
		{false, Accept, "acceptedMustFail", Summary{AcceptedMustFail: 1}},
		{true, Reject, "rejectedMustPass", Summary{RejectedMustPass: 1}},
		{true, Unreadable, "couldNotRead", Summary{CouldNotRead: 1}},
		{false, Unreadable, "couldNotRead", Summary{CouldNotRead: 1}},
		{false, "", "couldNotRead", Summary{CouldNotRead: 1}},
		{true, "accept", "couldNotRead", Summary{CouldNotRead: 1}},
	}
	for _, c := range cases {
		got := outcomeOf(c.mustAccept, c.v)
		if got != c.want {
			t.Errorf("outcomeOf(%v, %q) = %q, want %q", c.mustAccept, c.v, got, c.want)
		}
		var s Summary
		s.add(got)
		checkSummary(t, s, c.sum)
	}
}

func TestReportReasonKey(t *testing.T) {
	cases := []struct{ reason, raw, want string }{
		{"expired", "raw answer", "expired"},
		{"  expired\n", "", "expired"},
		{"two\nlines", "", "two\nlines"},
		{"", "first line \r\nsecond line", "first line"},
		{" \t", "\n\n  after blank lines\nmore", "after blank lines"},
		{"", "", noReason},
		{" ", " \n\t", noReason},
	}
	for _, c := range cases {
		if got := reasonKey(Row{Reason: c.reason, Raw: c.raw}); got != c.want {
			t.Errorf("reasonKey(reason %q, raw %q) = %q, want %q", c.reason, c.raw, got, c.want)
		}
	}
}

func TestReportTopReasons(t *testing.T) {
	row := func(outcome, reason string) Row { return Row{Outcome: outcome, Reason: reason} }
	rows := []Row{
		row(outcomeAgree, "agreed"), row(outcomeAgree, "agreed"), row(outcomeAgree, "agreed"), row(outcomeAgree, "agreed"),
		row(outcomeCouldNotRead, "d"),
		row(outcomeCouldNotRead, "c"), row(outcomeCouldNotRead, "c"),
		row(outcomeRejectedMustPass, "b"), row(outcomeCouldNotRead, "b"),
		row(outcomeAcceptedMustFail, "z"), row(outcomeRejectedMustPass, "z"), row(outcomeCouldNotRead, "z"),
		row(outcomeCouldNotRead, "a"),
	}
	want := []ReasonCount{{"z", 3}, {"b", 2}, {"c", 2}}
	if got := topReasons(rows); !reflect.DeepEqual(got, want) {
		t.Errorf("topReasons = %+v, want %+v: the three most common, ties in text order, no agreeing row", got, want)
	}
	// A nil slice would be null in the JSON report.
	if got := topReasons(rows[:4]); got == nil || len(got) != 0 {
		t.Errorf("topReasons of agreeing rows = %#v, want an empty list that is not nil", got)
	}
}

func TestReportFiles(t *testing.T) {
	dir := t.TempDir()
	// A longer report of an earlier run is replaced whole.
	for _, name := range []string{reportJSONName, reportMDName} {
		if err := os.WriteFile(filepath.Join(dir, name), bytes.Repeat([]byte("old\n"), 5000), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rep := reportOf("<v> & co",
		answered("a.json", "ACCEPT", Accept, "", "\x1b[0m`ok` | <b>\n"),
		answered("b.json", "REJECT[EXPIRED]", Unreadable, "no \"key\"", ""),
	)
	paths, err := writeReports(dir, rep)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(dir, "atx-interop-report.json"), filepath.Join(dir, "atx-interop-report.md")}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("paths = %q, want %q", paths, want)
	}
	js, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	checkLines(t, "the JSON report", string(js),
		`{`,
		`  "kit": "atx-verify interop kit",`,
		`  "kitVersion": "v1.2.3",`,
		`  "suiteCommit": "7fec04045590",`,
		`  "manifestSha256": "abc123",`,
		`  "manifestCheck": "all fixtures match MANIFEST.sha256",`,
		`  "label": "<v> & co",`,
		`  "adapter": "command",`,
		`  "form": "native",`,
		`  "timeoutSeconds": 1.5,`,
		`  "startedAt": "2026-11-05T08:00:00Z",`,
		`  "finishedAt": "2026-11-05T08:01:00Z",`,
		`  "fixtureCount": 2,`,
		`  "summary": {`,
		`    "agree": 1,`,
		`    "acceptedMustFail": 0,`,
		`    "rejectedMustPass": 0,`,
		`    "couldNotRead": 1`,
		`  },`,
		`  "topReasons": [`,
		`    {`,
		`      "reason": "no \"key\"",`,
		`      "count": 1`,
		`    }`,
		`  ],`,
		`  "fixtures": [`,
		`    {`,
		`      "fixture": "a.json",`,
		`      "requirement": "a requirement",`,
		`      "level": "MUST",`,
		`      "expected": "ACCEPT",`,
		`      "verdict": "ACCEPT",`,
		`      "outcome": "agree",`,
		`      "reason": "",`,
		`      "raw": "\u001b[0m`+"`ok`"+` | <b>\n"`,
		`    },`,
		`    {`,
		`      "fixture": "b.json",`,
		`      "requirement": "a requirement",`,
		`      "level": "MUST",`,
		`      "expected": "REJECT[EXPIRED]",`,
		`      "verdict": "COULD_NOT_READ",`,
		`      "outcome": "couldNotRead",`,
		`      "reason": "no \"key\"",`,
		`      "raw": ""`,
		`    }`,
		`  ],`,
		`  "limits": "`+compareLimit+`",`,
		`  "interopNote": "Verifier <v> & co answered 1 of 2 ATX credentials and agreed with the answer key on 1; it accepted 0 that must fail and rejected 0 that must pass, and 1 came back as couldn't read."`,
		`}`,
	)
	var back Report
	if err := json.Unmarshal(js, &back); err != nil || !reflect.DeepEqual(&back, rep) {
		t.Errorf("the JSON report reads back as %+v, %v; want %+v", back, err, *rep)
	}
	md, err := os.ReadFile(paths[1])
	if err != nil {
		t.Fatal(err)
	}
	if string(md) != markdown(rep) {
		t.Errorf("the Markdown file is not the Markdown report:\n%s", md)
	}
	if row := "| 1 | `a.json` | MUST | ACCEPT | ACCEPT | agree |  | ``\\x1b[0m`ok` \\| <b>\\x0a`` |\n"; !strings.Contains(string(md), row) {
		t.Errorf("the Markdown report lacks %q; got:\n%s", row, md)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Errorf("the directory holds %v, want the two reports only", entries)
	}
}

func TestReportFilesOfAnAgreeingRunHoldAnEmptyReasonList(t *testing.T) {
	paths, err := writeReports(t.TempDir(), reportOf("v", answered("a.json", "ACCEPT", Accept, "", "")))
	if err != nil {
		t.Fatal(err)
	}
	js, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), "\n  \"topReasons\": [],\n") {
		t.Errorf("topReasons is not an empty list:\n%s", js)
	}
}

func TestReportFilesThatCannotBeWritten(t *testing.T) {
	exists := func(path string) bool {
		_, err := os.Stat(path)
		return err == nil
	}
	rep := reportOf("v", answered("a.json", "ACCEPT", Accept, "", ""))

	missing := filepath.Join(t.TempDir(), "missing")
	if paths, err := writeReports(missing, rep); err == nil || paths != nil || exists(missing) {
		t.Errorf("a missing directory: paths %q, err %v; want no paths, an error and no directory made", paths, err)
	}
	// A directory where a report goes stops that report on every system.
	for _, name := range []string{reportJSONName, reportMDName} {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if paths, err := writeReports(dir, rep); err == nil || paths != nil {
			t.Errorf("a directory named %s: paths %q, err %v; want no paths and an error", name, paths, err)
		}
	}
	dir := t.TempDir()
	unencodable := *rep
	unencodable.TimeoutSeconds = math.NaN()
	if paths, err := writeReports(dir, &unencodable); err == nil || paths != nil {
		t.Errorf("a report JSON cannot hold: paths %q, err %v; want no paths and an error", paths, err)
	}
	if exists(filepath.Join(dir, reportJSONName)) || exists(filepath.Join(dir, reportMDName)) {
		t.Error("a report JSON cannot hold leaves a file behind")
	}
}

// TestReportSummaryEscapesControls holds each text the summary takes from
// outside the kit: none reaches the terminal with a control in it.
func TestReportSummaryEscapesControls(t *testing.T) {
	rep := reportOf("label\x1b[1m", answered("a.json", "ACCEPT", Unreadable, "reason\x1b[2m\u009b", ""))
	rep.KitVersion = "version\x1b[3m"
	rep.SuiteCommit = "commit\x1b[4m"
	text := summaryText(rep)
	if strings.ContainsAny(text, "\x1b\u009b") {
		t.Errorf("the summary carries a raw control: %q", text)
	}
	for _, want := range []string{
		"Summary for label\\x1b[1m (",
		"   1  reason\\x1b[2m\\u009b\n",
		"Kit version version\\x1b[3m, suite commit commit\\x1b[4m\n",
		"For the interop note: Verifier label\\x1b[1m read 0 of 1 ATX credentials; every one came back as couldn't read, with: reason\\x1b[2m\\u009b.\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the summary lacks %q; got:\n%s", want, text)
		}
	}
}

func TestReportEscapeControls(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"plain é 日本 🙂 | `x` \\", "plain é 日本 🙂 | `x` \\"},
		{"\x00\t\n\r\x1f \x7e\x7f", `\x00\x09\x0a\x0d\x1f ~\x7f`},
		{"\u0080\u009f\u00a0", `\u0080\u009f` + "\u00a0"},
		// Bytes that are not UTF-8: a C1 control is escaped, others stay.
		{"a\x80\x9fb", `a\x80\x9fb`},
		{"\xa0\xff", "\xa0\xff"},
		// U+FFFD written as such is a character, not a broken byte.
		{"\ufffd", "\ufffd"},
	}
	for _, c := range cases {
		if got := escapeControls(c.in); got != c.want {
			t.Errorf("escapeControls(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestReportTableCells(t *testing.T) {
	cases := []struct{ in, cell, code string }{
		{"", "", ""},
		{"plain", "plain", "`plain`"},
		{"a|b\n", `a\|b\x0a`, "`a\\|b\\x0a`"},
		{"a `b` c", "a `b` c", "``a `b` c``"},
		{"a ``b` c", "a ``b` c", "```a ``b` c```"},
		{"`b", "`b", "`` `b ``"},
		{"b```", "b```", "```` b``` ````"},
	}
	for _, c := range cases {
		if got := cell(c.in); got != c.cell {
			t.Errorf("cell(%q) = %q, want %q", c.in, got, c.cell)
		}
		if got := code(c.in); got != c.code {
			t.Errorf("code(%q) = %q, want %q", c.in, got, c.code)
		}
	}
	// The interop note is outside a table, so its span keeps a pipe as it is.
	if got, want := span("a|b"), "`a|b`"; got != want {
		t.Errorf("span = %q, want %q", got, want)
	}
}
