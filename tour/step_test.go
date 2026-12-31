// SPDX-License-Identifier: Apache-2.0

package tour

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The tests of step.go. No test here sleeps or waits for a moment of its
// own choosing: a step that has to outlast its timeout waits for the end of
// the context RunStep gave it, so the outcome is the same on a slow machine.

func TestStepFileDemoAfter(t *testing.T) {
	demo := Step{Number: 9, UsesDemo: true}
	cases := []struct {
		name  string
		steps []Step
		want  bool
	}{
		{"no steps at all", nil, false},
		{"an empty slice", []Step{}, false},
		{"one step without the demo", []Step{{Number: 1}}, false},
		{"several steps, none with the demo", []Step{{Number: 1}, {Number: 2}, {Number: 3}}, false},
		{"the only step uses the demo", []Step{demo}, true},
		{"the first step uses the demo", []Step{demo, {Number: 2}, {Number: 3}}, true},
		{"the last step uses the demo", []Step{{Number: 1}, {Number: 2}, demo}, true},
		{"every step uses the demo", []Step{demo, demo}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := demoAfter(c.steps); got != c.want {
				t.Fatalf("demoAfter = %v, want %v", got, c.want)
			}
		})
	}

	// The runner and the pre-flight ask about the steps after the current
	// one: the demo is stopped after the last step that uses it.
	steps := []Step{{Number: 1}, demo, {Number: 3}}
	for i, want := range []bool{true, false, false} {
		if got := demoAfter(steps[i+1:]); got != want {
			t.Errorf("after step %d: demoAfter = %v, want %v", i+1, got, want)
		}
	}
}

func TestStepFileText(t *testing.T) {
	e, _ := stepEnv(t)
	for _, want := range []string{
		"go run ./verifiers/go fixtures",
		"",
		"  spaces kept, %d not formatted, and a line\nbreak  ",
	} {
		f := Text(want)
		if f == nil {
			t.Fatalf("Text(%q) is nil", want)
		}
		for _, env := range []*Env{e, nil} {
			if got := f(env); got != want {
				t.Errorf("Text(%q)(%v) = %q", want, env != nil, got)
			}
		}
		if first, second := f(e), f(e); first != second {
			t.Errorf("Text(%q) changed between calls: %q then %q", want, first, second)
		}
	}
}

func TestStepFileLimitText(t *testing.T) {
	e, _ := stepEnv(t)
	for _, want := range []string{
		"These are throwaway keys.",
		"",
		"100% of it, with a %s left alone",
	} {
		f := LimitText(want)
		if f == nil {
			t.Fatalf("LimitText(%q) is nil", want)
		}
		for _, env := range []*Env{e, nil} {
			got, err := f(env)
			if err != nil {
				t.Errorf("LimitText(%q) failed: %v", want, err)
			}
			if got != want {
				t.Errorf("LimitText(%q)(%v) = %q", want, env != nil, got)
			}
		}
	}
}

// TestStepFileErrorsAreDistinct holds the two errors RunStep makes itself
// apart from each other and from the errors of the context package, since
// the runner and Reason tell a timeout from every other failure with
// errors.Is.
func TestStepFileErrorsAreDistinct(t *testing.T) {
	if ErrTimeout == nil || errPanic == nil {
		t.Fatal("a sentinel error is nil")
	}
	if errors.Is(ErrTimeout, errPanic) || errors.Is(errPanic, ErrTimeout) {
		t.Fatal("a panic and a timeout are the same error")
	}
	for _, other := range []error{context.DeadlineExceeded, context.Canceled} {
		if errors.Is(ErrTimeout, other) || errors.Is(other, ErrTimeout) {
			t.Fatalf("ErrTimeout and %v are the same error", other)
		}
	}
	if got := ErrTimeout.Error(); got != "the step did not finish in time" {
		t.Errorf("ErrTimeout says %q", got)
	}
	// What the outcome of a panicking step says must name nothing of the
	// panic: the trace is for the log.
	for _, leak := range []string{"panic", "goroutine", ".go"} {
		if strings.Contains(errPanic.Error(), leak) {
			t.Errorf("errPanic says %q, which contains %q", errPanic.Error(), leak)
		}
	}
}

// stepEnv is testEnv with an hour for each step: a step that is not meant to
// time out cannot, however slowly the test runs.
func stepEnv(t *testing.T) (*Env, *bytes.Buffer) {
	t.Helper()
	e, logBuf := testEnv(t)
	e.Timeout = time.Hour
	return e, logBuf
}

// calls counts what RunStep called of a step made by countedStep.
type calls struct{ needs, run, trim int }

// countedStep is step 7 with every function counted. Each of needs, run and
// trim, when not nil, replaces what that part returns.
func countedStep(c *calls, needs func() error, run func() (*Output, error),
	trim func() ([]string, string, error)) Step {
	s := okStep(7, "Counted")
	okRun, okTrim := s.Run, s.Trim
	s.Needs = func(context.Context, *Env) error {
		c.needs++
		if needs != nil {
			return needs()
		}
		return nil
	}
	s.Run = func(ctx context.Context, e *Env) (*Output, error) {
		c.run++
		if run != nil {
			return run()
		}
		return okRun(ctx, e)
	}
	s.Trim = func(e *Env, o *Output) ([]string, string, error) {
		c.trim++
		if trim != nil {
			return trim()
		}
		return okTrim(e, o)
	}
	return s
}

func TestStepFileRunStepOutcomes(t *testing.T) {
	missing := plainf("jq is not installed")
	failed := errors.New("exit status 3")
	unread := plainf("the output did not show what the step is for")
	cases := []struct {
		name  string
		needs func() error
		run   func() (*Output, error)
		trim  func() ([]string, string, error)

		want       calls
		wantErr    error
		wantLines  []string
		wantResult string
	}{
		{
			name:      "every part works",
			want:      calls{1, 1, 1},
			wantLines: []string{"output of Counted"}, wantResult: "result of Counted",
		},
		{
			name:      "trim shows several lines",
			trim:      func() ([]string, string, error) { return []string{"a", "", "c"}, "three lines", nil },
			want:      calls{1, 1, 1},
			wantLines: []string{"a", "", "c"}, wantResult: "three lines",
		},
		{
			name: "trim shows nothing and says nothing",
			trim: func() ([]string, string, error) { return nil, "", nil },
			want: calls{1, 1, 1},
		},
		{
			name:      "run collects nothing, which is not an error",
			run:       func() (*Output, error) { return nil, nil },
			want:      calls{1, 1, 1},
			wantLines: []string{"output of Counted"}, wantResult: "result of Counted",
		},
		{
			name:    "something is missing, so nothing runs",
			needs:   func() error { return missing },
			want:    calls{1, 0, 0},
			wantErr: missing,
		},
		{
			name:    "run fails, so nothing is trimmed",
			run:     func() (*Output, error) { return nil, failed },
			want:    calls{1, 1, 0},
			wantErr: failed,
		},
		{
			name:    "run fails with output in hand, which is still not trimmed",
			run:     func() (*Output, error) { return &Output{Data: "half"}, failed },
			want:    calls{1, 1, 0},
			wantErr: failed,
		},
		{
			name:    "the output did not show what the step is for",
			trim:    func() ([]string, string, error) { return nil, "", unread },
			want:    calls{1, 1, 1},
			wantErr: unread,
		},
	}
	ranLine := regexp.MustCompile(`^\d\d:\d\d:\d\dZ step 7 \(Counted\) ran in \d+\.\d s: (.*)\n$`)
	notRunLine := regexp.MustCompile(`^\d\d:\d\d:\d\dZ step 7 \(Counted\) did not run: (.*) \(after \d+\.\d s\)\n$`)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, logBuf := stepEnv(t)
			var got calls
			out := RunStep(context.Background(), e, countedStep(&got, c.needs, c.run, c.trim))

			if got != c.want {
				t.Errorf("called needs, run, trim %+v times, want %+v", got, c.want)
			}
			// The error is the step's own, not a copy or a wrapper of it.
			if out.Err != c.wantErr {
				t.Errorf("Err = %v, want %v", out.Err, c.wantErr)
			}
			if strings.Join(out.Lines, "\n") != strings.Join(c.wantLines, "\n") || len(out.Lines) != len(c.wantLines) {
				t.Errorf("Lines = %q, want %q", out.Lines, c.wantLines)
			}
			if out.Result != c.wantResult {
				t.Errorf("Result = %q, want %q", out.Result, c.wantResult)
			}
			if out.Elapsed < 0 {
				t.Errorf("Elapsed = %s", out.Elapsed)
			}

			// One log entry for one run, saying how it ended.
			text := logText(e.Log, logBuf)
			re, want := ranLine, c.wantResult
			if c.wantErr != nil {
				re, want = notRunLine, c.wantErr.Error()
			}
			m := re.FindStringSubmatch(text)
			if m == nil {
				t.Fatalf("the log does not match %s:\n%s", re, text)
			}
			if m[1] != want {
				t.Errorf("the log says %q, want %q", m[1], want)
			}
		})
	}
}

// TestStepFileRunStepWithoutNeeds runs a step whose Needs is nil, as most
// rows of the table are: nothing is needed, so it runs.
func TestStepFileRunStepWithoutNeeds(t *testing.T) {
	e, _ := stepEnv(t)
	s := okStep(1, "Needs nothing")
	if s.Needs != nil {
		t.Fatal("okStep has a Needs, so this test proves nothing")
	}
	out := RunStep(context.Background(), e, s)
	if out.Err != nil || out.Result != "result of Needs nothing" || len(out.Lines) != 1 {
		t.Fatalf("outcome %+v", out)
	}
}

// TestStepFileRunStepHandsEachPartWhatItNeeds holds what RunStep passes on:
// the same Env to every part, to Needs and Run one context that descends
// from the caller's and has a deadline, and to Trim the Output Run made.
func TestStepFileRunStepHandsEachPartWhatItNeeds(t *testing.T) {
	type key struct{}
	e, _ := stepEnv(t)
	parent := context.WithValue(context.Background(), key{}, "from the caller")
	collected := &Output{Data: []string{"kept"}}

	var needsCtx, runCtx context.Context
	var needsEnv, runEnv, trimEnv *Env
	var trimmed *Output
	s := okStep(2, "Hands on")
	s.Needs = func(ctx context.Context, env *Env) error {
		needsCtx, needsEnv = ctx, env
		return nil
	}
	s.Run = func(ctx context.Context, env *Env) (*Output, error) {
		runCtx, runEnv = ctx, env
		return collected, nil
	}
	s.Trim = func(env *Env, o *Output) ([]string, string, error) {
		trimEnv, trimmed = env, o
		return nil, "done", nil
	}
	if out := RunStep(parent, e, s); out.Err != nil {
		t.Fatal(out.Err)
	}

	if needsEnv != e || runEnv != e || trimEnv != e {
		t.Error("a part of the step got another Env")
	}
	if trimmed != collected {
		t.Errorf("Trim got %+v, not the Output Run returned", trimmed)
	}
	if needsCtx != runCtx {
		t.Error("Needs and Run got different contexts")
	}
	if got := runCtx.Value(key{}); got != "from the caller" {
		t.Errorf("the step's context does not descend from the caller's: value %v", got)
	}
	if _, ok := runCtx.Deadline(); !ok {
		t.Error("the step's context has no deadline")
	}
	// The step's context ends with the run: a command still tied to it is
	// stopped once RunStep has returned.
	if runCtx.Err() == nil {
		t.Error("the step's context is still open after RunStep returned")
	}
	if parent.Err() != nil {
		t.Errorf("RunStep ended the caller's context: %v", parent.Err())
	}
}

// TestStepFileRunStepDeadline holds the timeout a step runs under: the Env's
// when it is positive, StepTimeout when it is not, and never later than the
// caller's own deadline. The deadline is compared with the clock read before
// and after it was set, so the bounds hold however slowly the test runs.
func TestStepFileRunStepDeadline(t *testing.T) {
	cases := []struct {
		name    string
		timeout time.Duration
		parent  time.Duration // the caller's own timeout, or 0 for none
		want    time.Duration
	}{
		{"the Env's timeout", time.Hour, 0, time.Hour},
		{"a short timeout of the Env", 90 * time.Second, 0, 90 * time.Second},
		{"no timeout set", 0, 0, StepTimeout},
		{"a negative timeout", -time.Second, 0, StepTimeout},
		{"a caller with more time than the step", time.Hour, 3 * time.Hour, time.Hour},
		{"a caller with less time than the step", 3 * time.Hour, time.Hour, time.Hour},
		{"a caller with less time than StepTimeout allows", 0, StepTimeout / 2, StepTimeout / 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, _ := testEnv(t)
			e.Timeout = c.timeout
			parent := context.Background()
			before := time.Now()
			if c.parent > 0 {
				var cancel context.CancelFunc
				parent, cancel = context.WithTimeout(parent, c.parent)
				defer cancel()
			}
			var deadline, after time.Time
			var has bool
			s := okStep(3, "Timed")
			s.Run = func(ctx context.Context, _ *Env) (*Output, error) {
				deadline, has = ctx.Deadline()
				after = time.Now()
				return &Output{}, nil
			}
			if out := RunStep(parent, e, s); out.Err != nil {
				t.Fatal(out.Err)
			}
			if !has {
				t.Fatal("the step ran without a deadline")
			}
			if deadline.Before(before.Add(c.want)) || deadline.After(after.Add(c.want)) {
				t.Fatalf("the deadline is %s after the start, want %s", deadline.Sub(before), c.want)
			}
		})
	}
}

// TestStepFileRunStepTimeout runs steps that outlast their timeout. Each
// waits for the end of its own context, so it is over its time by
// construction and stops by itself: no process and no goroutine is left.
func TestStepFileRunStepTimeout(t *testing.T) {
	cases := []struct {
		name string
		edit func(s *Step)
	}{
		{"run gives up at the deadline with the context's error", func(s *Step) {
			s.Run = func(ctx context.Context, _ *Env) (*Output, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			}
		}},
		{"run finishes its work, but after the deadline", func(s *Step) {
			s.Run = func(ctx context.Context, _ *Env) (*Output, error) {
				<-ctx.Done()
				return &Output{Data: "late"}, nil
			}
		}},
		{"run fails with an error of its own after the deadline", func(s *Step) {
			s.Run = func(ctx context.Context, _ *Env) (*Output, error) {
				<-ctx.Done()
				return nil, plainf("jq did not read matrix.json")
			}
		}},
		{"the check of what is needed outlasts the deadline", func(s *Step) {
			s.Needs = func(ctx context.Context, _ *Env) error {
				<-ctx.Done()
				return ctx.Err()
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, logBuf := testEnv(t)
			e.Timeout = 5 * time.Millisecond
			s := okStep(5, "Slow")
			c.edit(&s)
			out := RunStep(context.Background(), e, s)

			if out.Err != ErrTimeout {
				t.Fatalf("Err = %v, want ErrTimeout", out.Err)
			}
			if len(out.Lines) != 0 || out.Result != "" {
				t.Errorf("a timed-out step shows lines %q and result %q", out.Lines, out.Result)
			}
			if out.Elapsed < e.Timeout {
				t.Errorf("Elapsed = %s, less than the timeout of %s the step outlasted", out.Elapsed, e.Timeout)
			}
			want := "step 5 (Slow) did not run: " + ErrTimeout.Error() + " (after "
			if text := logText(e.Log, logBuf); !strings.Contains(text, want) {
				t.Errorf("the log lacks %q:\n%s", want, text)
			}
		})
	}
}

// TestStepFileRunStepCancelledByTheCaller holds a Ctrl-C apart from a
// timeout: when the caller's context is cancelled during a step, the outcome
// carries the cancellation, which the pre-flight reads to save nothing.
func TestStepFileRunStepCancelledByTheCaller(t *testing.T) {
	cases := []struct {
		name string
		edit func(s *Step, cancel context.CancelFunc)
	}{
		{"during run", func(s *Step, cancel context.CancelFunc) {
			s.Run = func(ctx context.Context, _ *Env) (*Output, error) {
				cancel()
				<-ctx.Done()
				return nil, ctx.Err()
			}
		}},
		{"during the check of what is needed", func(s *Step, cancel context.CancelFunc) {
			s.Needs = func(ctx context.Context, _ *Env) error {
				cancel()
				<-ctx.Done()
				return ctx.Err()
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, logBuf := stepEnv(t)
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			s := okStep(6, "Interrupted")
			c.edit(&s, cancel)
			out := RunStep(parent, e, s)

			if !errors.Is(out.Err, context.Canceled) {
				t.Fatalf("Err = %v, want the caller's cancellation", out.Err)
			}
			if errors.Is(out.Err, ErrTimeout) {
				t.Fatal("a cancelled step is reported as timed out")
			}
			if len(out.Lines) != 0 || out.Result != "" {
				t.Errorf("a cancelled step shows lines %q and result %q", out.Lines, out.Result)
			}
			if text := logText(e.Log, logBuf); !strings.Contains(text, "step 6 (Interrupted) did not run: ") {
				t.Errorf("the log does not say the step did not run:\n%s", text)
			}
		})
	}
}

// TestStepFileRunStepPanic panics in each part of a step in turn. The
// existing tests show a panic in Trim stays off the screen; these hold what
// RunStep itself returns and logs, wherever the panic is.
func TestStepFileRunStepPanic(t *testing.T) {
	var nilMap map[string]int
	cases := []struct {
		name    string
		edit    func(s *Step)
		wantLog string // the panic's own text, which only the log may carry
	}{
		{"needs panics with a string", func(s *Step) {
			s.Needs = func(context.Context, *Env) error { panic("needs-went-wrong") }
		}, "needs-went-wrong"},
		{"run panics with an error", func(s *Step) {
			s.Run = func(context.Context, *Env) (*Output, error) { panic(errors.New("run-went-wrong")) }
		}, "run-went-wrong"},
		{"run panics with a value that is neither", func(s *Step) {
			s.Run = func(context.Context, *Env) (*Output, error) { panic(4711) }
		}, "4711"},
		{"trim writes to a nil map", func(s *Step) {
			s.Trim = func(*Env, *Output) ([]string, string, error) {
				nilMap["x"]++
				return nil, "", nil
			}
		}, "nil map"},
		{"trim reads past the end of what run collected", func(s *Step) {
			s.Run = func(context.Context, *Env) (*Output, error) { return &Output{Data: []string{}}, nil }
			s.Trim = func(_ *Env, o *Output) ([]string, string, error) {
				return nil, o.Data.([]string)[2], nil
			}
		}, "index out of range"},
		{"the row has no Run", func(s *Step) { s.Run = nil }, "nil pointer dereference"},
		{"the row has no Trim", func(s *Step) { s.Trim = nil }, "nil pointer dereference"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, logBuf := stepEnv(t)
			s := okStep(4, "Panics")
			c.edit(&s)
			out := RunStep(context.Background(), e, s)

			if out.Err != errPanic {
				t.Fatalf("Err = %v, want errPanic", out.Err)
			}
			if len(out.Lines) != 0 || out.Result != "" {
				t.Errorf("a panicking step shows lines %q and result %q", out.Lines, out.Result)
			}
			if strings.Contains(out.Err.Error(), c.wantLog) {
				t.Errorf("the outcome's error carries the panic: %q", out.Err)
			}
			text := logText(e.Log, logBuf)
			for _, want := range []string{
				"step 4 stopped on a panic: ",
				c.wantLog,
				"goroutine ", // the stack trace
				"step 4 (Panics) did not run: " + errPanic.Error() + " (after ",
			} {
				if !strings.Contains(text, want) {
					t.Errorf("the log lacks %q:\n%s", want, text)
				}
			}
			// The pre-flight's line for the step names no panic either.
			if got := Reason(out.Err, e.Timeout); got != "a command failed (the log has its output)" {
				t.Errorf("Reason = %q", got)
			}
		})
	}
}

// TestStepFileRunStepWithoutALog runs steps with no log to write to, as an
// Env built by hand has: every ending of a step still comes back as an
// Outcome.
func TestStepFileRunStepWithoutALog(t *testing.T) {
	failed := errors.New("exit status 1")
	cases := []struct {
		name    string
		edit    func(s *Step)
		wantErr error
	}{
		{"a step that works", func(*Step) {}, nil},
		{"a step that fails", func(s *Step) {
			s.Run = func(context.Context, *Env) (*Output, error) { return nil, failed }
		}, failed},
		{"a step that panics", func(s *Step) {
			s.Run = func(context.Context, *Env) (*Output, error) { panic("no log to hold this") }
		}, errPanic},
	}
	for _, c := range cases {
		for _, log := range []*Log{nil, NewLog(nil, "")} {
			t.Run(fmt.Sprintf("%s, log is nil: %v", c.name, log == nil), func(t *testing.T) {
				e, _ := stepEnv(t)
				e.Log = log
				s := okStep(8, "Quiet")
				c.edit(&s)
				if out := RunStep(context.Background(), e, s); out.Err != c.wantErr {
					t.Fatalf("Err = %v, want %v", out.Err, c.wantErr)
				}
			})
		}
	}
}

func TestStepFilePlainf(t *testing.T) {
	cases := []struct {
		name   string
		format string
		args   []any
		want   string
	}{
		{"a fixed text", "jq is not installed", nil, "jq is not installed"},
		{"a text with values", "the --matrix directory has no %s (%d tried)", []any{"matrix.json", 2},
			"the --matrix directory has no matrix.json (2 tried)"},
		{"an empty text", "", nil, ""},
		{"a wrapped error is flattened into the text", "could not start: %v", []any{errors.New("exit status 1")},
			"could not start: exit status 1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := plainf(c.format, c.args...)
			if err == nil {
				t.Fatal("plainf returned nil")
			}
			if err.Error() != c.want {
				t.Errorf("Error() = %q, want %q", err.Error(), c.want)
			}
			var p plain
			if !errors.As(err, &p) || p.msg != c.want {
				t.Errorf("errors.As found %+v in %v", p, err)
			}
			if got := (plain{msg: c.want}).Error(); got != c.want {
				t.Errorf("plain{%q}.Error() = %q", c.want, got)
			}
			// Two plain errors with one text are one error to errors.Is.
			if !errors.Is(err, plainf(c.format, c.args...)) {
				t.Error("the same text made twice does not compare equal")
			}
		})
	}
	if errors.Is(plainf("one"), plainf("another")) {
		t.Error("plain errors with different texts compare equal")
	}
	var p plain
	if errors.As(errors.New("jq is not installed"), &p) {
		t.Error("an ordinary error is read as a plain one")
	}
}

func TestStepFileReason(t *testing.T) {
	const generic = "a command failed (the log has its output)"
	cases := []struct {
		name    string
		err     error
		timeout time.Duration
		want    string
	}{
		{"a timeout", ErrTimeout, 30 * time.Second, "did not finish in 30 seconds"},
		{"a timeout of StepTimeout", ErrTimeout, StepTimeout, "did not finish in 30 seconds"},
		{"a wrapped timeout", fmt.Errorf("step 3: %w", ErrTimeout), 12 * time.Second, "did not finish in 12 seconds"},
		{"a timeout with a part of a second, which is dropped", ErrTimeout, 1999 * time.Millisecond, "did not finish in 1 seconds"},
		{"a timeout of under a second", ErrTimeout, 300 * time.Millisecond, "did not finish in 0 seconds"},
		{"a timeout of minutes, still said in seconds", ErrTimeout, 2 * time.Minute, "did not finish in 120 seconds"},
		{"a timeout with no timeout given", ErrTimeout, 0, "did not finish in 0 seconds"},

		{"a plain error", plainf("Node is not installed"), 30 * time.Second, "Node is not installed"},
		{"a plain error made with values", plainf("the --matrix directory has no %s", "matrix.json"), 0,
			"the --matrix directory has no matrix.json"},
		{"a wrapped plain error gives the plain text alone", fmt.Errorf("step 2: %w", plainf("jq is not installed")),
			30 * time.Second, "jq is not installed"},
		{"an empty plain error", plainf(""), 30 * time.Second, ""},

		{"a timeout joined with a plain error is a timeout",
			errors.Join(plainf("jq is not installed"), ErrTimeout), 30 * time.Second, "did not finish in 30 seconds"},

		{"an ordinary error keeps its text for the log", errors.New("exit status 3"), 30 * time.Second, generic},
		{"a panic", errPanic, 30 * time.Second, generic},
		{"a cancellation", context.Canceled, 30 * time.Second, generic},
		{"the context's deadline error is not ErrTimeout", context.DeadlineExceeded, 30 * time.Second, generic},
		{"an error that only quotes a plain one", fmt.Errorf("step 2: %v", plainf("jq is not installed")), 30 * time.Second, generic},
		{"no error at all", nil, 30 * time.Second, generic},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Reason(c.err, c.timeout); got != c.want {
				t.Fatalf("Reason = %q, want %q", got, c.want)
			}
		})
	}
}

// TestStepFileReasonOfARunStepOutcome joins the two ends: what RunStep
// returns for each way a step can end, read by Reason as the pre-flight
// reads it.
func TestStepFileReasonOfARunStepOutcome(t *testing.T) {
	cases := []struct {
		name    string
		timeout time.Duration
		edit    func(s *Step)
		want    string
	}{
		{"a tool is missing", time.Hour, func(s *Step) {
			s.Needs = func(context.Context, *Env) error { return plainf("jq is not installed") }
		}, "jq is not installed"},
		{"a command fails", time.Hour, func(s *Step) {
			s.Run = func(context.Context, *Env) (*Output, error) { return nil, errors.New("exit status 1") }
		}, "a command failed (the log has its output)"},
		{"the output is not what the step is for", time.Hour, func(s *Step) {
			s.Trim = func(*Env, *Output) ([]string, string, error) {
				return nil, "", plainf("matrix.json did not give the lines this step was measured with")
			}
		}, "matrix.json did not give the lines this step was measured with"},
		{"the step outlasts its timeout", 5 * time.Millisecond, func(s *Step) {
			s.Run = func(ctx context.Context, _ *Env) (*Output, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			}
		}, "did not finish in 0 seconds"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, _ := testEnv(t)
			e.Timeout = c.timeout
			s := okStep(1, "Hidden")
			c.edit(&s)
			out := RunStep(context.Background(), e, s)
			if out.Err == nil {
				t.Fatal("the step ran")
			}
			if got := Reason(out.Err, e.Timeout); got != c.want {
				t.Fatalf("Reason = %q, want %q", got, c.want)
			}
		})
	}
}
