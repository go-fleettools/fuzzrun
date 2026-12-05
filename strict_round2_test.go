package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// Round 2 of fuzzrun#36: each test below fails on the head of round 1
// (716ac74).

// ⛔ A target that never ran is not a pass. Under CGO_ENABLED=0 a fuzz target
// behind `//go:build cgo` is excluded from the build: go exits 0 having run
// nothing, and that used to be PASS.
func TestRunOneNotRunIsNotAPass(t *testing.T) {
	if testing.Short() || runtime.GOOS == "windows" {
		t.Skip("runs the go tool")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go tool")
	}
	t.Setenv("CGO_ENABLED", "0")
	mod := t.TempDir()
	write(t, filepath.Join(mod, "go.mod"), "module m\n\ngo 1.21\n")
	write(t, filepath.Join(mod, "a.go"), "package m\n")
	write(t, filepath.Join(mod, "a_test.go"), "package m\nimport \"testing\"\nfunc TestA(t *testing.T) {}\n")
	write(t, filepath.Join(mod, "c_test.go"), "//go:build cgo\n\npackage m\nimport \"testing\"\nfunc FuzzC(f *testing.F) { f.Add(1); f.Fuzz(func(t *testing.T, n int) {}) }\n")
	r := runOneSafe(t, mod, t.TempDir(), target{pkg: "./.", name: "FuzzC"}, "1s", 1)
	if r.v == vPass {
		t.Fatalf("a target that never ran is PASS")
	}
	if r.v != vNotRun {
		t.Errorf("verdict %s (%s), want NOTRUN", r.v, r.note)
	}
	var sum strings.Builder
	if err := summarize(&sum, []result{r}); err == nil {
		t.Errorf("NOTRUN exits 0:\n%s", sum.String())
	}
	if !strings.Contains(sum.String(), "NOTRUN") {
		t.Errorf("the summary does not say NOTRUN:\n%s", sum.String())
	}
}

func TestFuzzedSeesExecutions(t *testing.T) {
	for _, c := range []struct {
		log  string
		want bool
	}{
		{"fuzz: elapsed: 1s, execs: 10 (10/sec), new interesting: 0 (total: 1)\nPASS\n", true},
		{"fuzz: elapsed: 0s, execs: 0 (0/sec), new interesting: 0 (total: 0)\nPASS\n", false},
		{"testing: warning: no tests to run\nPASS\n", false},
		{"PASS\n", false},
	} {
		if got := fuzzed(c.log); got != c.want {
			t.Errorf("%q: got %v", c.log, got)
		}
	}
}

// ⛔ ^C / SIGTERM must take the test binary and its workers down with fuzzrun:
// the group was detached from the terminal, so nothing else would.
func TestSignalKillsTheGroupAndExitsNonZero(t *testing.T) {
	work := t.TempDir()
	pidf := filepath.Join(work, "child.pid")
	fakeGo(t, "sleep 300 &\necho $! > '"+pidf+"'\nsleep 300\n")
	old := killGrace
	killGrace = time.Minute
	defer func() { killGrace = old }()

	ch := make(chan os.Signal, 1)
	exited := make(chan int, 1)
	go exitOnSignal(ch, make(chan struct{}), func(c int) { exited <- c })

	done := make(chan result, 1)
	go func() {
		var r result
		defer func() { done <- r }()
		noPanic(t, "a killed run", func() {
			r = runOne(t.TempDir(), t.TempDir(), target{pkg: "./.", name: "FuzzHang"}, "1h", 1)
		})
	}()
	var pid int
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if b, err := os.ReadFile(pidf); err == nil {
			if p, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
				pid = p
				break
			}
		}
	}
	if pid == 0 {
		t.Fatal("the fake go never started")
	}
	ch <- syscall.SIGTERM
	select {
	case c := <-exited:
		if c != 143 {
			t.Errorf("exit code %d, want 143", c)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the handler never exited")
	}
	deadline := time.Now().Add(5 * time.Second)
	for alive(pid) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if alive(pid) {
		t.Errorf("grandchild %d survived the signal", pid)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Error("runOne still waits on a killed group")
	}
}

func TestExitOnSignalCodes(t *testing.T) {
	for sig, want := range map[os.Signal]int{os.Interrupt: 130, syscall.SIGTERM: 143} {
		ch := make(chan os.Signal, 1)
		ch <- sig
		got := -1
		exitOnSignal(ch, make(chan struct{}), func(c int) { got = c })
		if got != want {
			t.Errorf("%v: exit %d, want %d", sig, got, want)
		}
	}
	stop := make(chan struct{})
	close(stop)
	exitOnSignal(make(chan os.Signal), stop, func(int) { t.Error("exit without a signal") })
}

// base builds a tolerant workflow; extra is spliced in at the places named.
func base(top, jobKeys, afterSteps, afterJobs, uploads string) string {
	return "name: fuzz\non:\n  workflow_dispatch:\n" + top + "jobs:\n  fuzz:\n    runs-on: ubuntu-latest\n" + jobKeys +
		"    steps:\n      - uses: actions/checkout@v7\n      - uses: actions/setup-go@v7\n        with: { go-version: '1.27.4' }\n" +
		"      - name: fuzz\n        run: go run github.com/go-fleettools/fuzzrun@v0.5.0 run --time 3m --logs fuzz-logs || true\n" +
		uploads + afterSteps + afterJobs
}

const crasherUpload = "      - name: crashers\n        uses: actions/upload-artifact@v7\n        with:\n          name: findings\n          path: testdata/fuzz/\n"

func rewriteOK(t *testing.T, src string) string {
	t.Helper()
	var got string
	noPanic(t, "rewrite", func() {
		var n int
		var err error
		got, n, err = rewriteWorkflowFor(src, 2)
		if err != nil || n != 1 {
			t.Fatalf("n=%d err=%v\n%s", n, err, got)
		}
		if f := mustFindings(got); len(f) != 0 {
			t.Fatalf("the audit refuses the rewrite: %v\n%s", f, got)
		}
		if again, n, err := rewriteWorkflowFor(got, 2); err != nil || n != 0 || again != got {
			t.Fatalf("not idempotent: n=%d err=%v", n, err)
		}
	})
	return got
}

// ⛔ keys after `steps:` and after `jobs:` were dropped by the rewrite.
func TestRewriteKeepsKeysAfterStepsAndAfterJobs(t *testing.T) {
	afterSteps := "    outputs:\n      keep: ${{ steps.x.outputs.y }}\n    defaults:\n      run:\n        shell: bash\n"
	afterJobs := "  other:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\nconcurrency:\n  group: keep # byte for byte\nrun-name: keep-me\n"
	got := rewriteOK(t, base("", "", afterSteps, afterJobs, crasherUpload))
	for _, keep := range []string{afterSteps, afterJobs} {
		if !strings.Contains(got, keep) {
			t.Errorf("text after the steps did not survive byte for byte:\n%s\nwant it to contain:\n%s", got, keep)
		}
	}
}

// the refusal itself: a rewrite whose output lost a key returns no text.
func TestRewriteReturnsNothingWhenAKeyWouldBeLost(t *testing.T) {
	old := checkKeys
	defer func() { checkKeys = old }()
	checkKeys = func(string, string) (string, error) { return "jobs.fuzz.outputs", nil }
	if got, n, err := rewriteWorkflowFor(base("", "", "", "", crasherUpload), 2); err == nil || got != "" || n != 0 || !strings.Contains(err.Error(), "jobs.fuzz.outputs") {
		t.Errorf("got %q n=%d err=%v", got, n, err)
	}
	checkKeys = func(string, string) (string, error) { return "", os.ErrInvalid }
	if got, _, err := rewriteWorkflowFor(base("", "", "", "", crasherUpload), 2); err == nil || got != "" {
		t.Errorf("an unreadable result was returned: %q %v", got, err)
	}
	if _, err := lostKey("a: [\n", "a: 1\n"); err == nil {
		t.Error("an unparsable before is not an error")
	}
	if _, err := lostKey("a: 1\n", "a: [\n"); err == nil {
		t.Error("an unparsable after is not an error")
	}
	if got, err := keyPaths("- a\n- b\n"); err != nil || got != nil {
		t.Errorf("a non-mapping document: %v %v", got, err)
	}
}

// ⛔ if the structure cannot be rewritten safely: refuse, never drop text.
func TestRewriteRefusesRatherThanDropAKey(t *testing.T) {
	before := base("", "", "    outputs:\n      a: b\n", "env:\n  K: v\n", crasherUpload)
	lost, err := lostKey(before, strings.Replace(before, "env:\n  K: v\n", "", 1))
	if err != nil || lost == "" {
		t.Errorf("a dropped top-level key is not noticed: %q %v", lost, err)
	}
	lost, err = lostKey(before, strings.Replace(before, "    outputs:\n      a: b\n", "", 1))
	if err != nil || lost == "" {
		t.Errorf("a dropped job key is not noticed: %q %v", lost, err)
	}
	if lost, err := lostKey(before, before); err != nil || lost != "" {
		t.Errorf("nothing lost, got %q %v", lost, err)
	}
	// a layout the rewrite cannot place steps in is an error, not a rewrite.
	if got, _, err := rewriteWorkflowFor("jobs:\n  fuzz:\n    steps: [{run: 'go test -fuzz F .'}]\n", 1); err == nil || got != "" {
		t.Errorf("flow-style steps: got %q err=%v", got, err)
	}
}

func jobPermissions(t *testing.T, src, job string) (top any, own any) {
	t.Helper()
	var doc struct {
		Permissions any `yaml:"permissions"`
		Jobs        map[string]struct {
			Permissions any `yaml:"permissions"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Permissions, doc.Jobs[job].Permissions
}

// ⛔ permissions go on the fuzz job only: a top-level block narrows every job
// of the file, and an existing one is not ours to touch.
func TestRewritePermissionsAreOnTheFuzzJob(t *testing.T) {
	t.Run("none anywhere", func(t *testing.T) {
		got := rewriteOK(t, base("", "", "", "  other:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n", crasherUpload))
		top, own := jobPermissions(t, got, "fuzz")
		if top != nil || own == nil {
			t.Errorf("top=%v job=%v\n%s", top, own, got)
		}
		if _, other := jobPermissions(t, got, "other"); other != nil {
			t.Errorf("another job narrowed: %v", other)
		}
	})
	t.Run("top-level write-all", func(t *testing.T) {
		got := rewriteOK(t, base("permissions: write-all\n", "", "", "", crasherUpload))
		top, own := jobPermissions(t, got, "fuzz")
		if top != "write-all" || own == nil {
			t.Errorf("top=%v job=%v\n%s", top, own, got)
		}
	})
	t.Run("existing top-level read untouched", func(t *testing.T) {
		got := rewriteOK(t, base("permissions:\n  contents: read\n  pull-requests: write\n", "", "", "", crasherUpload))
		if !strings.Contains(got, "permissions:\n  contents: read\n  pull-requests: write\njobs:") {
			t.Errorf("the top-level permissions changed:\n%s", got)
		}
	})
	t.Run("the job has its own", func(t *testing.T) {
		got := rewriteOK(t, base("permissions: write-all\n", "    permissions:\n      contents: read\n      issues: write\n", "", "", crasherUpload))
		if strings.Count(got, "permissions:") != 2 || !strings.Contains(got, "      issues: write\n") {
			t.Errorf("the job's own permissions changed:\n%s", got)
		}
	})
}

func ifOf(t *testing.T, src, uploadName string) string {
	t.Helper()
	var doc struct {
		Jobs map[string]struct {
			Steps []struct {
				Name string `yaml:"name"`
				If   string `yaml:"if"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		t.Fatal(err)
	}
	for _, s := range doc.Jobs["fuzz"].Steps {
		if s.Name == uploadName {
			return s.If
		}
	}
	t.Fatalf("no step %q in\n%s", uploadName, src)
	return ""
}

// ⛔ the crasher upload runs on failure() || cancelled() whatever the step is
// called and whether or not it carries an if:, and a logs upload exists.
func TestRewriteUploadsExistWithTheRightConditions(t *testing.T) {
	const want = "failure() || cancelled()"
	t.Run("no if", func(t *testing.T) {
		got := rewriteOK(t, base("", "", "", "", crasherUpload))
		if g := ifOf(t, got, "crashers"); g != want {
			t.Errorf("if = %q", g)
		}
		if !strings.Contains(got, "path: fuzz-logs/") {
			t.Errorf("no logs upload added:\n%s", got)
		}
	})
	t.Run("failure() only", func(t *testing.T) {
		src := strings.Replace(crasherUpload, "        uses:", "        if: failure()\n        uses:", 1)
		if g := ifOf(t, rewriteOK(t, base("", "", "", "", src)), "crashers"); g != want {
			t.Errorf("if = %q", g)
		}
	})
	t.Run("another step name", func(t *testing.T) {
		src := strings.Replace(crasherUpload, "name: crashers", "name: stash the evidence", 1)
		if g := ifOf(t, rewriteOK(t, base("", "", "", "", src)), "stash the evidence"); g != want {
			t.Errorf("if = %q", g)
		}
	})
	t.Run("the --logs argument is not a logs upload", func(t *testing.T) {
		got := rewriteOK(t, base("", "", "", "", crasherUpload))
		if n := strings.Count(got, "uses: actions/upload-artifact"); n != 2 {
			t.Errorf("%d upload steps, want 2 (crashers + logs):\n%s", n, got)
		}
	})
	t.Run("CRLF is preserved", func(t *testing.T) {
		src := strings.ReplaceAll(base("", "", "", "", crasherUpload), "\n", "\r\n")
		got, n, err := rewriteWorkflowFor(src, 2)
		if err != nil || n != 1 {
			t.Fatalf("n=%d err=%v", n, err)
		}
		if strings.Count(got, "\n") != strings.Count(got, "\r\n") {
			t.Errorf("a bare LF in a CRLF file:\n%q", got)
		}
		if g := ifOf(t, got, "crashers"); g != want {
			t.Errorf("if = %q", g)
		}
	})
	t.Run("mixed line endings are refused", func(t *testing.T) {
		src := strings.Replace(base("", "", "", "", crasherUpload), "\n", "\r\n", 1)
		if got, _, err := rewriteWorkflowFor(src, 2); err == nil || got != "" {
			t.Errorf("mixed endings rewritten: %v", err)
		}
	})
}

// the audit sees a missing or wrong if: on an upload of a workflow that is
// otherwise strict.
func TestAuditFlagsAWrongUploadCondition(t *testing.T) {
	good := rewriteOK(t, base("", "", "", "", crasherUpload))
	for name, bad := range map[string]string{
		"crasher upload: failure() alone": strings.Replace(good, "if: failure() || cancelled()", "if: failure()", 1),
		"crasher upload: no if":           strings.Replace(good, "        if: failure() || cancelled()\n", "", 1),
		"crasher upload: success() chain": strings.Replace(good, "if: failure() || cancelled()", "if: failure() && success()", 1),
		"logs upload: not always()":       strings.Replace(good, "        if: always()\n", "", 1),
		"logs upload: failure() only":     strings.Replace(good, "if: always()", "if: failure()", 1),
	} {
		if bad == good {
			t.Fatalf("%s: the mutation changed nothing", name)
		}
		if f := mustFindings(bad); len(f) == 0 {
			t.Errorf("%s: the audit accepts it:\n%s", name, bad)
		}
	}
}

// The four workflows that merged on fuzzrun@v0.5.0 (webp#8 stands in as the
// shared template shape: tolerant-v0.5.0.yml), all go through the rewrite.
func TestRewriteTheV050Workflows(t *testing.T) {
	for _, name := range []string{"tolerant-v0.5.0.yml", "special-v0.5.0.yml", "kramdown-v0.5.0.yml", "odf-v0.5.0.yml"} {
		t.Run(name, func(t *testing.T) {
			src := readFile(t, filepath.Join("testdata", "workflow", name))
			if f := mustFindings(src); len(f) == 0 {
				t.Fatal("the audit must refuse the v0.5.0 shape before the rewrite")
			}
			got, n, err := rewriteWorkflowFor(src, 4)
			if err != nil || n == 0 {
				t.Fatalf("n=%d err=%v\n%s", n, err, got)
			}
			if f := mustFindings(got); len(f) != 0 {
				t.Errorf("the audit refuses the rewrite: %v\n%s", f, got)
			}
			if lost, err := lostKey(src, got); err != nil || lost != "" {
				t.Errorf("key lost: %q %v", lost, err)
			}
			if again, n, err := rewriteWorkflowFor(got, 4); err != nil || n != 0 || again != got {
				t.Errorf("not idempotent: n=%d err=%v", n, err)
			}
			if strings.Contains(got, "fuzzrun@v0.5.0") || strings.Contains(got, "CGO_ENABLED") && !strings.Contains(src, "CGO_ENABLED") {
				t.Errorf("stale pin or an invented CGO_ENABLED:\n%s", got)
			}
		})
	}
}
