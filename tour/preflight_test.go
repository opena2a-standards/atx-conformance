// SPDX-License-Identifier: Apache-2.0

package tour

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// preflightEnv is testEnv with the answer to "does this system have the macOS
// sandbox" fixed, so the pre-flight starts no process to find out.
func preflightEnv(t *testing.T, sandbox bool) (*Env, *bytes.Buffer) {
	t.Helper()
	e, logBuf := testEnv(t)
	e.sbOnce.Do(func() { e.sb = sandbox })
	return e, logBuf
}

// preflight runs the pre-flight over steps and returns the state and the
// screen.
func preflight(e *Env, steps ...Step) (*State, string) {
	var screen bytes.Buffer
	st := Preflight(context.Background(), e, steps, NewScreen(&screen, false))
	return st, screen.String()
}

// oneLine is text with every run of spaces and line breaks as one space, to
// find a sentence the screen wrapped.
func oneLine(text string) string { return strings.Join(strings.Fields(text), " ") }

func TestPreflightReportsEachOutcomeOfAStep(t *testing.T) {
	const unreadLimit = "the limit to say first could not be read from the repository"
	badLimit := func(*Env) (string, error) { return "", errors.New("limit-detail-for-the-log") }
	fails := func(context.Context, *Env) (*Output, error) { return nil, errors.New("run-detail-for-the-log") }
	for _, c := range []struct {
		name   string
		edit   func(s *Step)
		reason string // "" for a step that is ready
		logged string
	}{
		{"it runs and has no limit", func(*Step) {}, "", "result of Subject"},
		{"it runs and its limit is read", func(s *Step) { s.Limit = LimitText("A limit.") }, "", "result of Subject"},
		{"it runs, but its limit cannot be read", func(s *Step) { s.Limit = badLimit },
			unreadLimit, "step 4: its limit could not be read: limit-detail-for-the-log"},
		{"it fails and its limit cannot be read", func(s *Step) { s.Limit, s.Run = badLimit, fails },
			"a command failed (the log has its output)", "run-detail-for-the-log"},
		{"its output does not show what it is for", func(s *Step) {
			s.Trim = func(*Env, *Output) ([]string, string, error) {
				return nil, "", plainf("the output lacks the %s line", "summary")
			}
		}, "the output lacks the summary line", "the output lacks the summary line"},
		{"its code panics", func(s *Step) {
			s.Run = func(context.Context, *Env) (*Output, error) { panic("panic-detail-for-the-log") }
		}, "a command failed (the log has its output)", "panic-detail-for-the-log"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, logBuf := preflightEnv(t, false)
			subject := okStep(4, "Subject")
			c.edit(&subject)
			// The step after it runs whatever the subject's outcome is.
			st, screen := preflight(e, subject, okStep(5, "After"))

			if len(st.Steps) != 2 {
				t.Fatalf("the state has %d steps, want 2: %+v", len(st.Steps), st.Steps)
			}
			status, line, last := Ready, `(?m)^step 4  ready   Subject \([0-9]+\.[0-9] s\)$`, "2 ready, 0 hidden, in "
			if c.reason != "" {
				status, line, last = Hidden, `^step 4 hidden `+regexp.QuoteMeta("Subject: "+c.reason)+`$`, "1 ready, 1 hidden, in "
			}
			if got := st.Steps[0]; got.Status != status || got.Reason != c.reason {
				t.Errorf("step 4 is %q with reason %q, want %q with %q", got.Status, got.Reason, status, c.reason)
			}
			if got := st.Steps[1]; got.Status != Ready || got.Reason != "" {
				t.Errorf("the step after it is %q with reason %q, want ready", got.Status, got.Reason)
			}
			shown := screen
			if c.reason != "" {
				// A long reason wraps, so compare its lines as one.
				from, to := strings.Index(screen, "step 4 "), strings.Index(screen, "step 5 ")
				if from < 0 || to < from {
					t.Fatalf("the screen lacks a line for a step:\n%s", screen)
				}
				shown = oneLine(screen[from:to])
			}
			if !regexp.MustCompile(line).MatchString(shown) {
				t.Errorf("the screen lacks a line matching %s:\n%s", line, screen)
			}
			if !strings.Contains(screen, last) || !strings.Contains(screen, "Only ready steps appear in the tour.") {
				t.Errorf("the last line does not say %q:\n%s", last, screen)
			}
			if strings.Contains(screen, "for-the-log") {
				t.Errorf("error text reached the screen:\n%s", screen)
			}
			if !strings.Contains(logBuf.String(), c.logged) {
				t.Errorf("the log lacks %q:\n%s", c.logged, logBuf.String())
			}
		})
	}
}

func TestPreflightSaysWhatItChecksAndHowTheNetworkIsBlocked(t *testing.T) {
	const demoNote = "Demo: its launcher runs outside that sandbox"
	usesDemo := okStep(1, "Uses the demo")
	usesDemo.UsesDemo = true
	plainStep := okStep(1, "Uses no demo")
	for _, c := range []struct {
		name    string
		sandbox bool
		demo    string
		step    Step
		network string
		note    bool
	}{
		{"a sandbox and no demo", true, "", plainStep, "the Go, npm and pip settings, and a macOS sandbox", false},
		{"no sandbox", false, "", plainStep, "the Go, npm and pip settings (no sandbox on this system)", false},
		{"a demo and a step that uses it", true, "/a/demo", usesDemo, "the Go, npm and pip settings, and a macOS sandbox", true},
		{"a demo and no step that uses it", true, "/a/demo", plainStep, "the Go, npm and pip settings, and a macOS sandbox", false},
		{"a step that uses a demo and none given", true, "", usesDemo, "the Go, npm and pip settings, and a macOS sandbox", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, logBuf := preflightEnv(t, c.sandbox)
			e.Demo = c.demo
			_, screen := preflight(e, c.step)
			head, _, ok := strings.Cut(screen, "\n\n")
			if !ok {
				t.Fatalf("no blank line after the head:\n%s", screen)
			}
			want := "Pre-flight: every step, run unattended with the network blocked " +
				"Clone: atx-conformance at c0ffee000000 Network: blocked by " + c.network
			got := oneLine(head)
			if !strings.HasPrefix(got, want) {
				t.Errorf("the head is\n%s\nwant it to start with\n%s", got, want)
			}
			if !c.note && got != want {
				t.Errorf("the head says more than it should: %q", strings.TrimPrefix(got, want))
			}
			if c.note && !strings.HasPrefix(strings.TrimPrefix(got, want), " "+demoNote) {
				t.Errorf("the head lacks the note on the demo's sandbox:\n%s", head)
			}
			if entry := "pre-flight of " + e.Repo + " at " + e.Commit + "; network blocked by " + c.network; !strings.Contains(logBuf.String(), entry) {
				t.Errorf("the log lacks %q:\n%s", entry, logBuf.String())
			}
		})
	}
}

func TestPreflightLinesFitTheScreen(t *testing.T) {
	e, _ := preflightEnv(t, true)
	e.Demo = "/a/demo"
	ready := okStep(1, "A title that goes "+strings.Repeat("on and ", 20)+"on")
	ready.UsesDemo = true
	hidden := okStep(2, "Hidden")
	hidden.Needs = func(context.Context, *Env) error {
		return plainf("the reason goes %sto its end", strings.Repeat("on and on ", 20))
	}
	_, screen := preflight(e, ready, hidden)
	for i, line := range strings.Split(screen, "\n") {
		if n := utf8.RuneCountInString(line); n > Width {
			t.Errorf("line %d is %d columns: %q", i+1, n, line)
		}
	}
	// The hint a person needs is wrapped, not cut.
	if !strings.Contains(oneLine(screen), "to its end") {
		t.Errorf("the end of a long reason is missing:\n%s", screen)
	}
}

func TestPreflightStateRecordsTheRun(t *testing.T) {
	e, _ := preflightEnv(t, false)
	e.Demo, e.Matrix = "/a/demo", "/a/matrix"
	slow := okStep(3, "Slow")
	slow.Run = func(context.Context, *Env) (*Output, error) {
		time.Sleep(120 * time.Millisecond)
		return &Output{}, nil
	}
	before := time.Now().Truncate(time.Second)
	st, _ := preflight(e, slow, okStep(7, "Quick"))
	after := time.Now()

	if st.Tool != "atx-tour" || st.Repo != e.Repo || st.Commit != e.Commit || st.Demo != e.Demo || st.Matrix != e.Matrix {
		t.Errorf("the state does not name this run: %+v", st)
	}
	at, err := time.Parse(time.RFC3339, st.CheckedAt)
	if err != nil || at.Before(before) || at.After(after) || !strings.HasSuffix(st.CheckedAt, "Z") {
		t.Errorf("checkedAt %q (%v), want a UTC time from %s to %s", st.CheckedAt, err, before, after)
	}
	if len(st.Steps) != 2 || st.Steps[0].Number != 3 || st.Steps[0].Title != "Slow" ||
		st.Steps[1].Number != 7 || st.Steps[1].Title != "Quick" {
		t.Fatalf("the steps are not in the order they ran: %+v", st.Steps)
	}
	if st.Steps[0].Seconds < 0.1 || st.Seconds < st.Steps[0].Seconds {
		t.Errorf("a step of 0.12 s is recorded as %v s, the whole run as %v s", st.Steps[0].Seconds, st.Seconds)
	}
	if ok, why := StateMatches(st, e); !ok {
		t.Errorf("the state does not match the clone it was made for: %s", why)
	}
}

func TestPreflightOfNoSteps(t *testing.T) {
	e, _ := preflightEnv(t, false)
	st, screen := preflight(e)
	if len(st.Steps) != 0 || len(st.ReadyNumbers()) != 0 {
		t.Errorf("a pre-flight of no steps recorded some: %+v", st.Steps)
	}
	if !strings.Contains(screen, "0 ready, 0 hidden, in ") {
		t.Errorf("the last line is wrong:\n%s", screen)
	}
}

// TestPreflightStopsTheDemoAfterItsLastStepAndAfterAFailure counts the stops
// with a demo that is recorded as starting: StopDemo cancels such a start, so
// no process is needed to see when the pre-flight calls it.
func TestPreflightStopsTheDemoAfterItsLastStepAndAfterAFailure(t *testing.T) {
	for _, c := range []struct {
		name  string
		kinds string // one step each: d uses the demo, D uses it and fails, o does not, O does not and fails
		want  []int  // the stops so far as each step starts, then at the end
	}{
		{"after the last step that uses it", "oddo", []int{0, 0, 0, 1, 1}},
		{"not between two that use it", "dod", []int{0, 0, 0, 1}},
		{"after one that fails, and after the last", "Dd", []int{0, 1, 2}},
		{"once when the last one fails", "dD", []int{0, 0, 1}},
		{"not after another step that fails", "dOd", []int{0, 0, 0, 1}},
		{"never when no step uses it", "oO", []int{0, 0, 0}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, _ := preflightEnv(t, false)
			e.Demo = "/a/demo"
			stops := 0
			done := make(chan struct{})
			close(done)
			e.demo.starting = &demoStart{cancel: func() { stops++ }, done: done}
			var got []int
			var steps []Step
			for i, kind := range c.kinds {
				s := okStep(i+1, "Step")
				s.UsesDemo = kind == 'd' || kind == 'D'
				fails := kind == 'D' || kind == 'O'
				s.Run = func(context.Context, *Env) (*Output, error) {
					got = append(got, stops)
					if fails {
						return nil, errors.New("exit status 1")
					}
					return &Output{}, nil
				}
				steps = append(steps, s)
			}
			preflight(e, steps...)
			if got = append(got, stops); !reflect.DeepEqual(got, c.want) {
				t.Errorf("stops as each step starts and at the end: %v, want %v", got, c.want)
			}
		})
	}
}

func TestPreflightReadyNumbers(t *testing.T) {
	st := &State{Steps: []StepState{
		{Number: 1, Status: Ready}, {Number: 2, Status: Hidden}, {Number: 3}, {Number: 4, Status: "READY"}, {Number: 8, Status: Ready},
	}}
	if got, want := st.ReadyNumbers(), map[int]bool{1: true, 8: true}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestPreflightSaveStateWritesOneFileThatLoadsBack(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "not", "there yet")
	first := &State{Tool: "atx-tour", CheckedAt: "2026-11-05T08:00:00Z", Repo: "/a/clone", Commit: "c0ffee",
		Demo: "/a/demo", Matrix: "/a/matrix", Seconds: 1.5, Steps: []StepState{
			{Number: 1, Title: "Works", Status: Ready, Seconds: 1.2},
			{Number: 2, Title: "Hidden", Status: Hidden, Reason: "Node is not installed", Seconds: 0.3}}}
	second := &State{Tool: "atx-tour", Repo: "/a/clone", Commit: "decaf",
		Steps: []StepState{{Number: 1, Title: "Works", Status: Ready}}}
	// The second save replaces the first, whose text is longer.
	for _, st := range []*State{first, second} {
		if err := SaveState(dir, st); err != nil {
			t.Fatal(err)
		}
		got, err := LoadState(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, st) {
			t.Errorf("loaded %+v, want %+v", got, st)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != StateFile {
			t.Errorf("the state directory holds %v, want %s alone", entries, StateFile)
		}
	}

	b, err := fs.ReadFile(os.DirFS(dir), StateFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(b, []byte("}\n")) {
		t.Errorf("the file does not end with a line feed: %q", b)
	}
	for _, key := range []string{`"demo"`, `"matrix"`, `"reason"`} {
		if bytes.Contains(b, []byte(key)) {
			t.Errorf("the file has an empty %s:\n%s", key, b)
		}
	}
	if runtime.GOOS == "windows" {
		return // no permission bits to compare
	}
	for _, path := range []string{dir, filepath.Join(dir, StateFile)} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			t.Errorf("%s has mode %o, want nothing for other users", filepath.Base(path), perm)
		}
	}
}

func TestPreflightSaveStateReportsAStateItCannotWrite(t *testing.T) {
	st := &State{Repo: "/a/clone", Commit: "c0ffee"}

	t.Run("the state directory is a file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(path, []byte("kept"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := SaveState(path, st); err == nil {
			t.Error("no error")
		}
	})
	t.Run("a directory is in the state file's place", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, StateFile, "inside"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := SaveState(dir, st); err == nil {
			t.Error("no error")
		}
	})
	t.Run("a number JSON cannot hold", func(t *testing.T) {
		dir := t.TempDir()
		if err := SaveState(dir, st); err != nil {
			t.Fatal(err)
		}
		err := SaveState(dir, &State{Repo: "/another/clone", Seconds: math.NaN()})
		var unsupported *json.UnsupportedValueError
		if !errors.As(err, &unsupported) {
			t.Errorf("got error %v, want an unsupported value", err)
		}
		if got, err := LoadState(dir); err != nil || got.Repo != st.Repo {
			t.Errorf("the last result is not kept: %+v, %v", got, err)
		}
	})
}

// TestPreflightLoadStateTellsNoResultFromAnUnreadableOne holds the difference
// the tour relies on: no result yet is ordinary, an unreadable one is logged.
func TestPreflightLoadStateTellsNoResultFromAnUnreadableOne(t *testing.T) {
	withFile := func(text string) func(*testing.T) string {
		return func(t *testing.T) string {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, StateFile), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			return dir
		}
	}
	for _, c := range []struct {
		name string
		dir  func(t *testing.T) string
		none bool
	}{
		{"an empty directory", func(t *testing.T) string { return t.TempDir() }, true},
		{"no directory", func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing") }, true},
		{"an empty file", withFile(""), false},
		{"a file cut short", withFile(`{"tool": "atx-tour", "steps": [`), false},
		{"a field of another type", withFile(`{"steps": [{"number": "one"}]}`), false},
		{"a directory in the file's place", func(t *testing.T) string {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, StateFile), 0o700); err != nil {
				t.Fatal(err)
			}
			return dir
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			st, err := LoadState(c.dir(t))
			if err == nil || st != nil {
				t.Fatalf("got %+v and error %v, want an error alone", st, err)
			}
			if got := errors.Is(err, errNoState); got != c.none {
				t.Errorf("error %q: is it errNoState? %v, want %v", err, got, c.none)
			}
		})
	}
}

func TestPreflightStateMatchesNamesWhatDiffers(t *testing.T) {
	e := &Env{Repo: "/a/clone", Commit: "c0ffee0000000000000000000000000000000000", Demo: "/a/demo", Matrix: "/a/matrix"}
	for _, c := range []struct {
		name string
		edit func(st *State)
		why  string // "" for a state that matches
	}{
		{"the same run", func(*State) {}, ""},
		{"another clone", func(st *State) { st.Repo = "/another/clone" }, "The last pre-flight checked a different clone"},
		{"another commit", func(st *State) { st.Commit = "decaf00000001111111111111111111111111111" },
			"The last pre-flight checked commit decaf0000000, and this clone is at c0ffee000000"},
		{"a commit git could not read", func(st *State) { st.Commit = "unknown" },
			"The last pre-flight checked commit unknown, and this clone is at c0ffee000000"},
		{"another demo", func(st *State) { st.Demo = "/another/demo" }, "The last pre-flight ran with a different --demo"},
		{"no demo", func(st *State) { st.Demo = "" }, "The last pre-flight ran with a different --demo"},
		{"another matrix", func(st *State) { st.Matrix = "/another/matrix" }, "The last pre-flight ran with a different --matrix"},
		{"no matrix", func(st *State) { st.Matrix = "" }, "The last pre-flight ran with a different --matrix"},
		{"another clone and commit", func(st *State) { st.Repo, st.Commit = "/another/clone", "decaf" },
			"The last pre-flight checked a different clone"},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := &State{Repo: e.Repo, Commit: e.Commit, Demo: e.Demo, Matrix: e.Matrix}
			c.edit(st)
			if ok, why := StateMatches(st, e); ok != (c.why == "") || why != c.why {
				t.Errorf("got %v with %q, want %q", ok, why, c.why)
			}
		})
	}
}

func TestPreflightRoundsSecondsAndShortensCommits(t *testing.T) {
	for in, want := range map[float64]float64{0: 0, 0.04: 0, 0.06: 0.1, 1.24: 1.2, 1.26: 1.3, 29.97: 30} {
		if got := round1(in); got != want {
			t.Errorf("round1(%v) = %v, want %v", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"": "", "unknown": "unknown", "0123456789ab": "0123456789ab", "0123456789abc": "0123456789ab",
	} {
		if got := shortCommit(in); got != want {
			t.Errorf("shortCommit(%q) = %q, want %q", in, got, want)
		}
	}
}
