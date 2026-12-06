package main

import (
	"bytes"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// Mutation-sweep tests for cmd.go (fuzzrun#36 round 2): each guard is asserted
// on both sides, by its own message, not by "some error".

// noPanic runs f and turns a panic into a failed assertion, so a guard whose
// removal crashes is still caught by an assertion that names it.
func noPanic(t *testing.T, what string, f func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s: the code behind the guard crashed (%T): the refusal is missing", what, r)
		}
	}()
	f()
}

// runOneSafe is runOne with a crash turned into an assertion.
func runOneSafe(t *testing.T, dir, logs string, tg target, fuzzTime string, par int) result {
	t.Helper()
	var r result
	noPanic(t, "runOne "+tg.name, func() { r = runOne(dir, logs, tg, fuzzTime, par) })
	return r
}

// runCmdErr runs the root command and returns the error it ended with.
func runCmdErr(t *testing.T, args ...string) error {
	t.Helper()
	var out, errb bytes.Buffer
	cmd := RootCmd()
	cmd.SetArgs(args)
	cmd.SetOut(&out)
	cmd.SetErr(&errb)
	var err error
	returns(t, func() { err = cmd.Execute() })
	return err
}

func wantRefusal(t *testing.T, err error, code int, msg string) {
	t.Helper()
	var ee *exitError
	if !errors.As(err, &ee) {
		t.Fatalf("want exit %d (%q), got %v", code, msg, err)
	}
	if ee.code != code || !strings.Contains(ee.Error(), msg) {
		t.Fatalf("want exit %d containing %q, got exit %d: %v", code, msg, ee.code, ee)
	}
}

func goModule(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	write(t, filepath.Join(d, "go.mod"), "module m\n\ngo 1.21\n")
	write(t, filepath.Join(d, "a_test.go"), "package m\nimport \"testing\"\nfunc FuzzA(f *testing.F) {}\n")
	return d
}

func TestRunRefusesEachBadFlagByName(t *testing.T) {
	d := goModule(t)
	wantRefusal(t, runCmdErr(t, "run", "--dir", d, "--jobs", "0"), 2, "--jobs and --parallel")
	wantRefusal(t, runCmdErr(t, "run", "--dir", d, "--parallel", "0"), 2, "--jobs and --parallel")
	wantRefusal(t, runCmdErr(t, "run", "--dir", d, "--jobs", "-1"), 2, "--jobs and --parallel")
	wantRefusal(t, runCmdErr(t, "run", "--dir", d, "--time", "soon"), 2, `--time "soon"`)
	wantRefusal(t, runCmdErr(t, "run", "--dir", d, "--time", "x"), 2, `--time "x"`)
	wantRefusal(t, runCmdErr(t, "run", "--dir", d, "--time", "5"), 2, `--time "5"`)
}

// "100x" is an execution count, accepted by -fuzztime: it passes the --time
// check and meets the next refusal (no go.mod) instead.
func TestRunAcceptsAnExecutionCount(t *testing.T) {
	empty := t.TempDir()
	for _, tm := range []string{"100x", "1x", "10s"} {
		wantRefusal(t, runCmdErr(t, "run", "--dir", empty, "--time", tm), 2, "no go.mod in")
	}
}

func TestRunRefusesADirWithoutGoMod(t *testing.T) {
	wantRefusal(t, runCmdErr(t, "run", "--dir", t.TempDir()), 2, "no go.mod in")
}

func TestRunRefusesWithoutTheGoTool(t *testing.T) {
	d := goModule(t)
	t.Setenv("PATH", t.TempDir())
	wantRefusal(t, runCmdErr(t, "run", "--dir", d), 2, "go not found")
}

func TestRunMaxLoadUnreadableIsNamed(t *testing.T) {
	d := goModule(t)
	old := loadAvg
	defer func() { loadAvg = old }()
	loadAvg = func() (float64, error) { return 0, errors.New("no sysctl") }
	wantRefusal(t, runCmdErr(t, "run", "--dir", d, "--max-load", "4"), 2, "load average cannot be read")
	// a readable load, or no --max-load, does not refuse for that reason.
	loadAvg = func() (float64, error) { return 0, nil }
	empty := t.TempDir()
	write(t, filepath.Join(empty, "go.mod"), "module m\n")
	wantRefusal(t, runCmdErr(t, "run", "--dir", empty, "--max-load", "4"), 2, "no fuzz targets found")
	loadAvg = func() (float64, error) { return 0, errors.New("no sysctl") }
	wantRefusal(t, runCmdErr(t, "run", "--dir", empty), 2, "no fuzz targets found")
}

func TestRunRefusesAnUnparsableTestFile(t *testing.T) {
	d := t.TempDir()
	write(t, filepath.Join(d, "go.mod"), "module m\n")
	write(t, filepath.Join(d, "a_test.go"), "package m\nfunc (\n")
	err := runCmdErr(t, "run", "--dir", d)
	wantRefusal(t, err, 2, "a_test.go")
	if strings.Contains(err.Error(), "no fuzz targets") {
		t.Fatalf("a parse error reads as an empty module: %v", err)
	}
}

func TestRunRefusesALogsDirItCannotCreate(t *testing.T) {
	d := goModule(t)
	file := filepath.Join(t.TempDir(), "file")
	write(t, file, "x")
	err := runCmdErr(t, "run", "--dir", d, "--logs", filepath.Join(file, "logs"))
	wantRefusal(t, err, 2, "not a directory")
}

func TestRunRefusesWhenNoTempDirExists(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("TMPDIR is not read on windows")
	}
	d := goModule(t)
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "absent"))
	wantRefusal(t, runCmdErr(t, "run", "--dir", d), 2, "absent")
}

func TestRunOneLogCannotBeCreated(t *testing.T) {
	r := runOne(t.TempDir(), filepath.Join(t.TempDir(), "absent"), target{"./.", "FuzzA"}, "1x", 1)
	if r.v != vFail || !strings.Contains(r.note, "absent") || strings.Contains(r.note, "log unreadable") {
		t.Fatalf("verdict %s note %q: a log that cannot be created must be a FAIL carrying the os.Create error", r.v, r.note)
	}
}

func TestRunOneVerdictsFromTheExitAndTheLog(t *testing.T) {
	const ran = "echo 'fuzz: elapsed: 1s, execs: 10 (10/sec), new interesting: 0 (total: 1)'"
	tg := target{"./.", "FuzzA"}
	dir := t.TempDir()

	fakeGo(t, ran+"\nexit 0")
	noPanic(t, "pass", func() {
		r := runOne(dir, t.TempDir(), tg, "1x", 1)
		if r.v != vPass || r.note != "" {
			t.Errorf("pass: %s %q", r.v, r.note)
		}
	})
	fakeGo(t, "echo boom\nexit 1")
	noPanic(t, "fail", func() {
		r := runOne(dir, t.TempDir(), tg, "1x", 1)
		if r.v != vFail || !strings.Contains(r.note, "exit status 1") {
			t.Errorf("fail: %s %q", r.v, r.note)
		}
	})
	fakeGo(t, "echo 'Failing input written to testdata/fuzz/FuzzA/abc'\nexit 1")
	noPanic(t, "crash", func() {
		r := runOne(dir, t.TempDir(), tg, "1x", 1)
		if r.v != vCrash || r.corpus != "testdata/fuzz/FuzzA/abc" {
			t.Errorf("crash: %s %q", r.v, r.corpus)
		}
	})
}

func TestRunOneLogVanished(t *testing.T) {
	fakeGo(t, "echo hi\nexit 0")
	old := readLog
	defer func() { readLog = old }()
	readLog = func(string) ([]byte, error) { return nil, errors.New("gone") }
	r := runOne(t.TempDir(), t.TempDir(), target{"./.", "FuzzA"}, "1x", 1)
	if r.v != vFail || !strings.Contains(r.note, "log unreadable: gone") {
		t.Fatalf("%s %q", r.v, r.note)
	}
}

func TestParseCrasherBothSides(t *testing.T) {
	noPanic(t, "no line", func() {
		if p, ok := parseCrasher("PASS\n", "./."); ok || p != "" {
			t.Errorf("no crasher line: %q %v", p, ok)
		}
	})
	p, ok := parseCrasher("Failing input written to testdata/fuzz/FuzzA/h1\n", "./sub")
	if !ok || p != "sub/testdata/fuzz/FuzzA/h1" {
		t.Errorf("got %q %v", p, ok)
	}
}

func TestSummarizeSortsByPackageThenName(t *testing.T) {
	rs := []result{
		{t: target{"./b", "FuzzA"}, v: vPass},
		{t: target{"./a", "FuzzZ"}, v: vPass},
		{t: target{"./a", "FuzzB"}, v: vPass},
	}
	var out strings.Builder
	if err := summarize(&out, rs); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	ia, ib, ic := strings.Index(got, "./a FuzzB"), strings.Index(got, "./a FuzzZ"), strings.Index(got, "./b FuzzA")
	if !(ia >= 0 && ia < ib && ib < ic) {
		t.Fatalf("order wrong:\n%s", got)
	}
}

func TestWaitForLoadReturnsWhenTheLoadEqualsTheBound(t *testing.T) {
	old := loadAvg
	defer func() { loadAvg = old }()
	loadAvg = func() (float64, error) { return 2, nil }
	var errb bytes.Buffer
	var mu sync.Mutex
	returns(t, func() { waitForLoad(&errb, &mu, target{"./.", "FuzzA"}, 2) })
	if errb.Len() != 0 {
		t.Fatalf("a load equal to the bound waited: %q", errb.String())
	}
}

func TestWaitCommandBounds(t *testing.T) {
	f := filepath.Join(t.TempDir(), "log")
	for _, iv := range []string{"0", "0s", "-1s"} {
		wantRefusal(t, runCmdErr(t, "wait", f, "x", "--timeout", "200ms", "--interval", iv), 2, "--interval must be positive")
	}
	start := time.Now()
	out, _, c := execute(t, "wait", f, "x", "--timeout", "50ms", "--interval", "1h")
	if c != 1 || !strings.Contains(out, "timeout") {
		t.Fatalf("status %d out %q", c, out)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the poll slept past the deadline: %s", d)
	}
	// a read error other than "absent" is a refusal, not a wait.
	_, _, c = execute(t, "wait", t.TempDir(), "x", "--timeout", "50ms", "--interval", "10ms")
	if c != 2 {
		t.Fatalf("a directory read as the file: status %d, want 2", c)
	}
}
