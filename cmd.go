package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
)

// RootCmd builds the command tree. Tests drive it with SetArgs/SetOut/SetErr.
func RootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "fuzzrun",
		Short:         "Run every Go fuzz target of a module and report crashers",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(runCmd(), waitCmd(), auditCmd(), censusCmd(), workflowCmd(), adoptCmd(), seedCorpusCmd(), scanCmd())
	return root
}

type verdict string

const (
	vPass  verdict = "PASS"
	vFail  verdict = "FAIL"
	vCrash verdict = "CRASH"
	// vDeadline is the fuzz coordinator's own deadline: `go test` exited
	// non-zero with "context deadline exceeded" because a worker did not wind
	// down within -fuzztime, and NO failing input was written. It is printed
	// and counted, never silent, and it does not make the run exit 1 -- see
	// classify for why that is the line to draw.
	vDeadline verdict = "DEADLINE"
	// vTimeout: `go test` outlived the budget plus killGrace and fuzzrun killed
	// its process group. It is a FAILURE (exit 1), never a deadline: a hang is
	// not the engine's benign wind-down, and a lane must not read it as one.
	vTimeout verdict = "TIMEOUT"
	// vNotRun: `go test` exited 0 but the log holds no fuzz execution (the
	// package builds to nothing under this CGO_ENABLED/GOOS, "no tests to run",
	// "no fuzz tests to fuzz"). A target that never ran is a FAILURE: reading it
	// as PASS let a crasher in a `//go:build cgo` file go green.
	vNotRun verdict = "NOTRUN"
)

// fuzzExecs matches the engine's progress line with a non-zero execution count.
var fuzzExecs = regexp.MustCompile(`(?m)^fuzz: elapsed: [^\n]*\bexecs: [1-9][0-9]*`)

// fuzzed reports whether the log shows the fuzzing engine executing inputs.
func fuzzed(log string) bool { return fuzzExecs.MatchString(log) }

// defaultKillGrace is how long past -fuzztime a `go test` may run (compiling,
// baseline coverage, winding the workers down) before it is killed.
const defaultKillGrace = 3 * time.Minute

// killGrace is a variable so a test can shorten it.
var killGrace = defaultKillGrace

// fuzzBudget is the wall time -fuzztime allows, when it is a duration; "100x"
// (an execution count) has none and is not bounded here.
func fuzzBudget(fuzzTime string) (time.Duration, bool) {
	d, err := time.ParseDuration(fuzzTime)
	return d, err == nil
}

// classify decides a FAILING target's verdict from what `go test` printed.
//
// ⛔ BEFORE THIS, EVERY NON-CRASH FAILURE WAS `FAIL`, the coordinator's deadline
// included, and `fail + crash > 0` exits 1 -- so exit 1 could not tell a crash
// from weather. This repository's own generated workflow therefore tolerated
// exit 1, which keeps a lane green on the benign deadline AND on a real
// crasher, visible then only in the log. go-crdt/crdt's hostile lane draws the
// line by hand instead -- `Failing input written to` is red, `context deadline
// exceeded` is a warning -- and could not move to `run` without losing that
// (go-fleettools/fuzzrun#16, go-crdt/crdt#184). This is the same signature, in
// the same order.
//
// ⛔ THE ORDER IS THE POINT: a target can reach the deadline AFTER writing a
// failing input, and its output then holds both strings. The crasher decides.
// A hang that the go tool does not turn into a failing input reads as a
// deadline here, which is the trade the hand-written lane makes too.
func classify(output, pkg string) (verdict, string) {
	if p, ok := parseCrasher(output, pkg); ok {
		return vCrash, p
	}
	if deadlineLine.MatchString(output) {
		return vDeadline, ""
	}
	return vFail, ""
}

// deadlineLine is the fuzzing engine's OWN line when the coordinator's deadline
// arrives (internal/fuzz/worker.go: "fuzzing process hung or terminated
// unexpectedly: %v" with the context's error), alone on its line. ⛔ The text
// "context deadline exceeded" anywhere else -- a test's own error, an RPC the
// target made -- is a failure, and used to read as the benign deadline and exit 0
// (go-fleettools/fuzzrun#33).
var deadlineLine = regexp.MustCompile(`(?m)^[ \t]*fuzzing process hung or terminated unexpectedly: context deadline exceeded[ \t]*\r?$`)

type result struct {
	t      target
	v      verdict
	dur    time.Duration
	corpus string // module-relative path of the crasher, when known
	log    string
	note   string
}

var failingInput = regexp.MustCompile(`Failing input written to (\S+)`)

// parseCrasher finds the "Failing input written to testdata/fuzz/<Name>/<hash>"
// line the go tool prints, and returns the path joined onto pkg (the package
// directory relative to the module, "./sub" or "./.").
func parseCrasher(output, pkg string) (string, bool) {
	m := failingInput.FindStringSubmatch(output)
	if m == nil {
		return "", false
	}
	return path.Join(strings.TrimPrefix(pkg, "./"), filepath.ToSlash(m[1])), true
}

func runCmd() *cobra.Command {
	var (
		dir      string
		fuzzTime string
		jobs     int
		parallel int
		maxLoad  float64
		logs     string
		pkgs     []string
	)
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Fuzz every target of the module at --dir",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			defer watchSignals()()
			if jobs < 1 || parallel < 1 {
				return &exitError{2, errors.New("--jobs and --parallel must be at least 1")}
			}
			if _, err := time.ParseDuration(fuzzTime); err != nil {
				// -fuzztime also accepts "100x" (an execution count).
				if !regexp.MustCompile(`^[0-9]+x$`).MatchString(fuzzTime) {
					return &exitError{2, fmt.Errorf("--time %q: %w", fuzzTime, err)}
				}
			}
			if !isModule(dir) {
				return &exitError{2, fmt.Errorf("no go.mod in %s", dir)}
			}
			if _, err := exec.LookPath("go"); err != nil {
				return &exitError{2, fmt.Errorf("go not found: %w", err)}
			}
			if maxLoad > 0 {
				if _, err := loadAvg(); err != nil {
					return &exitError{2, fmt.Errorf("--max-load given but the load average cannot be read: %w", err)}
				}
			}
			ts, err := discover(dir, pkgs)
			if err != nil {
				return &exitError{2, err}
			}
			if len(ts) == 0 {
				return &exitError{2, errors.New("no fuzz targets found")}
			}
			if logs == "" {
				if logs, err = os.MkdirTemp("", "fuzzrun-"); err != nil {
					return &exitError{2, err}
				}
			} else if err := os.MkdirAll(logs, 0o755); err != nil {
				return &exitError{2, err}
			}
			fmt.Fprintf(out, "%d targets, %d at a time, logs in %s\n", len(ts), jobs, logs)

			results := runAll(out, cmd.ErrOrStderr(), dir, logs, ts, fuzzTime, jobs, parallel, maxLoad)
			return summarize(out, results)
		},
	}
	f := cmd.Flags()
	f.StringVar(&dir, "dir", ".", "module root")
	f.StringVar(&fuzzTime, "time", "10m", "fuzztime per target")
	f.IntVar(&jobs, "jobs", 3, "targets run at once")
	f.IntVar(&parallel, "parallel", 2, "fuzzing workers per target (go test -parallel)")
	f.Float64Var(&maxLoad, "max-load", 0, "before starting a target, wait while the 1-minute load average is above this (0 disables)")
	f.StringVar(&logs, "logs", "", "directory for the per-target logs (default: a new temporary directory)")
	f.StringSliceVar(&pkgs, "package", nil, "only fuzz targets in matching packages (path.Match, or dir/...); repeatable")
	return cmd
}

// loadPoll is how often a target waiting for the load to drop looks again.
var loadPoll = 5 * time.Second

func runAll(out, errw io.Writer, dir, logs string, ts []target, fuzzTime string, jobs, parallel int, maxLoad float64) []result {
	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		results []result
		queue   = make(chan target)
	)
	for i := 0; i < jobs; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range queue {
				if maxLoad > 0 {
					waitForLoad(errw, &mu, t, maxLoad)
				}
				r := runOne(dir, logs, t, fuzzTime, parallel)
				mu.Lock()
				results = append(results, r)
				fmt.Fprintln(out, line(r))
				mu.Unlock()
			}
		}()
	}
	for _, t := range ts {
		queue <- t
	}
	close(queue)
	wg.Wait()
	return results
}

// waitForLoad blocks while the load average is above max. A load that cannot be
// read is reported and the target starts anyway: the check was verified at the
// start of the run, so a later failure is transient and saying so is enough.
func waitForLoad(errw io.Writer, mu *sync.Mutex, t target, max float64) {
	said := false
	for {
		l, err := loadAvg()
		if err != nil {
			mu.Lock()
			fmt.Fprintf(errw, "load average unreadable (%v): starting %s %s without the load check\n", err, t.pkg, t.name)
			mu.Unlock()
			return
		}
		if l <= max {
			return
		}
		if !said {
			mu.Lock()
			fmt.Fprintf(errw, "load %.2f above %.2f: %s %s waits\n", l, max, t.pkg, t.name)
			mu.Unlock()
			said = true
		}
		time.Sleep(loadPoll)
	}
}

// readLog reads a finished target's log; a test seam, for a log that vanished.
var readLog = os.ReadFile

func runOne(dir, logs string, t target, fuzzTime string, parallel int) result {
	r := result{t: t, v: vFail}
	r.log = filepath.Join(logs, strings.ReplaceAll(strings.TrimPrefix(t.pkg, "./"), "/", "_")+"-"+t.name+".log")
	if strings.HasPrefix(filepath.Base(r.log), ".") || strings.HasPrefix(filepath.Base(r.log), "-") {
		// "./." for the root package gives "." and a log named ".-Name.log".
		r.log = filepath.Join(logs, "root-"+t.name+".log")
	}
	lf, err := os.Create(r.log)
	if err != nil {
		r.note = err.Error()
		return r
	}
	defer lf.Close()
	// ⛔ `go test` is bounded: -fuzztime is the engine's wish, not a guarantee (a
	// worker stuck in an input, a build that never ends). Past budget + killGrace
	// the whole process group is killed -- the test binary and its workers, not
	// just `go` -- and the target is a TIMEOUT, a failure.
	ctx := context.Background()
	budget, bounded := fuzzBudget(fuzzTime)
	if bounded {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, budget+killGrace)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, "go", "test", "-run=^$", "-fuzz=^"+t.name+"$", "-fuzztime="+fuzzTime,
		fmt.Sprintf("-parallel=%d", parallel), t.pkg)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off")
	cmd.Stdin = nil
	cmd.Stdout, cmd.Stderr = lf, lf
	cmd.SysProcAttr = ownProcessGroup()
	cmd.Cancel = func() error { return killProcessGroup(cmd) }
	cmd.WaitDelay = 10 * time.Second
	start := time.Now()
	runErr := cmd.Start()
	if runErr == nil {
		registerLive(cmd)
		runErr = cmd.Wait()
		unregisterLive(cmd)
	}
	r.dur = time.Since(start)
	timedOut := ctx.Err() != nil
	b, err := readLog(r.log)
	if err != nil {
		r.note = "log unreadable: " + err.Error()
		return r
	}
	if runErr == nil {
		// a target that never ran (built to nothing under this CGO setting or
		// GOOS, no such fuzz test, no execution) exits 0 too: that is not a pass.
		if !fuzzed(string(b)) {
			r.v = vNotRun
			r.note = "the target was asked for but never ran: no fuzz execution in the log"
			return r
		}
		r.v = vPass
		return r
	}
	// a crasher found before the kill decides, as it does before the deadline.
	r.v, r.corpus = classify(string(b), t.pkg)
	if timedOut && r.v != vCrash {
		r.v = vTimeout
		r.note = fmt.Sprintf("killed after %s: -fuzztime %s plus a grace of %s", r.dur.Round(time.Second), fuzzTime, killGrace)
		return r
	}
	if r.v != vCrash {
		r.note = fmt.Sprint(runErr)
	}
	return r
}

func line(r result) string {
	s := fmt.Sprintf("%s %s %s %s", r.v, r.t.pkg, r.t.name, r.dur.Round(100*time.Millisecond))
	if r.corpus != "" {
		s += " " + r.corpus
	} else if r.v == vFail || r.v == vDeadline || r.v == vTimeout || r.v == vNotRun {
		s += " (" + r.note + "; log " + r.log + ")"
	}
	return s
}

func summarize(out io.Writer, results []result) error {
	sort.Slice(results, func(i, j int) bool {
		a, b := results[i].t, results[j].t
		if a.pkg != b.pkg {
			return a.pkg < b.pkg
		}
		return a.name < b.name
	})
	fmt.Fprintln(out, "== summary ==")
	var pass, fail, crash, deadline int
	for _, r := range results {
		fmt.Fprintln(out, line(r))
		switch r.v {
		case vPass:
			pass++
		case vFail, vTimeout, vNotRun:
			// a TIMEOUT or a NOTRUN is a failure for adopt's FAIL count and for the exit code.
			fail++
		case vCrash:
			crash++
		case vDeadline:
			deadline++
		}
	}
	// ⚠ APPENDED, NOT REORDERED: adopt parses this line with
	// `(\d+) targets: (\d+) PASS, (\d+) FAIL, (\d+) CRASH`, and a suffix keeps
	// that matching -- while a deadline stops masquerading as a FAIL in its
	// "0 FAIL, 0 CRASH" gate.
	fmt.Fprintf(out, "%d targets: %d PASS, %d FAIL, %d CRASH, %d DEADLINE\n", len(results), pass, fail, crash, deadline)
	if fail+crash > 0 {
		return &exitError{code: 1}
	}
	return nil
}

func waitCmd() *cobra.Command {
	var timeout, interval time.Duration
	cmd := &cobra.Command{
		Use:   "wait FILE SUBSTRING",
		Short: "Block until FILE contains SUBSTRING (exit 0), or --timeout passes (exit 1)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if interval <= 0 {
				return &exitError{2, errors.New("--interval must be positive")}
			}
			file, sub := args[0], args[1]
			deadline := time.Now().Add(timeout)
			for {
				b, err := os.ReadFile(file)
				if err == nil && strings.Contains(string(b), sub) {
					fmt.Fprintln(cmd.OutOrStdout(), "found")
					return nil
				}
				// A file that does not exist yet is the normal case of waiting for
				// a log to appear; any other read error is real.
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					return &exitError{2, err}
				}
				if !time.Now().Before(deadline) {
					fmt.Fprintln(cmd.OutOrStdout(), "timeout")
					return &exitError{code: 1}
				}
				time.Sleep(min(interval, time.Until(deadline)))
			}
		},
	}
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Minute, "give up after this long")
	cmd.Flags().DurationVar(&interval, "interval", 2*time.Second, "poll period")
	return cmd
}
