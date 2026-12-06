package main

import (
	"bytes"
	"fmt"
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

// The nightly workflow written by `fuzzrun workflow` goes RED on a crasher
// (go-fleettools/fuzzrun#23): these tests cover what the generated and the
// rewritten workflows carry beyond the strict step.

// TestRewriteTolerantV050 is the exact shape go-webp/webp#8, kramdown#19,
// go-numerics/special#116 and odf#24 merged: fuzzrun@v0.5.0 behind `set +e` and
// a `-ge 2` status test, an upload of testdata/fuzz/ only, no permissions and no
// timeout. The rewrite must make all of it strict and bounded.
func TestRewriteTolerantV050(t *testing.T) {
	src := readFile(t, "testdata/workflow/tolerant-v0.5.0.yml")
	if f := mustFindings(src); len(f) == 0 {
		t.Fatal("the fixture must be refused by the audit before the rewrite")
	}
	got, n, err := rewriteWorkflowFor(src, 9)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v\n%s", n, err, got)
	}
	for _, bad := range []string{"set +e", "status=$?", "-ge 2", "fuzzrun@v0.5.0", "path: testdata/fuzz/\n", "run: |"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q survived the rewrite:\n%s", bad, got)
		}
	}
	for _, want := range []string{
		"run: " + strictLine,
		"    permissions:\n      contents: read\n",
		"timeout-minutes: " + strconv.Itoa(timeoutMinutes(9)),
		`path: "` + uploadGlob + `"`,
		"fuzz-logs-${{ matrix.arch }}",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q:\n%s", want, got)
		}
	}
	if f := mustFindings(got); len(f) != 0 {
		t.Errorf("the audit refuses the rewrite: %v\n%s", f, got)
	}
	// the corpus upload runs on failure only; the log upload stays always().
	var doc struct {
		Jobs map[string]struct {
			Steps []struct {
				Name string `yaml:"name"`
				If   string `yaml:"if"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil {
		t.Fatal(err)
	}
	ifs := map[string]string{}
	for _, s := range doc.Jobs["fuzz"].Steps {
		ifs[s.Name] = s.If
	}
	if ifs["upload any fuzz-discovered corpus"] != "failure() || cancelled()" || ifs["upload the per-target logs"] != "always()" {
		t.Errorf("upload conditions: %v", ifs)
	}
	if again, n, err := rewriteWorkflowFor(got, 9); err != nil || n != 0 || again != got {
		t.Fatalf("not idempotent: n=%d err=%v", n, err)
	}
}

// The rewrite acts on a workflow whose fuzz step it replaces. A step that is
// already strict means nothing to do (exit 1 of `workflow`): the bounds are not
// retrofitted, and the file is returned byte for byte.
func TestRewriteLeavesAnAlreadyStrictWorkflow(t *testing.T) {
	src := strings.Replace(readFile(t, "testdata/workflow/floats-strict.yml"), "    permissions:\n      contents: read\n", "", 1)
	got, n, err := rewriteWorkflowFor(src, 0)
	if err != nil || n != 0 || got != src {
		t.Fatalf("n=%d err=%v changed=%v", n, err, got != src)
	}
}

func TestTimeoutMinutes(t *testing.T) {
	grace := int(defaultKillGrace / time.Minute)
	for _, c := range []struct{ n, want int }{
		{0, timeoutUnknown},
		{-3, timeoutUnknown},
		{1, 1*(3+grace) + timeoutMargin},
		{2, 1*(3+grace) + timeoutMargin},
		{3, 2*(3+grace) + timeoutMargin},
		{9, 5*(3+grace) + timeoutMargin},
		{100000, timeoutCeiling},
	} {
		if got := timeoutMinutes(c.n); got != c.want {
			t.Errorf("timeoutMinutes(%d) = %d, want %d", c.n, got, c.want)
		}
	}
	// the job bound must exceed what the targets take at worst, or the job
	// would be killed before fuzzrun's own kill reports the target.
	if timeoutMinutes(2) <= 3+grace {
		t.Error("the job timeout does not cover one round")
	}
}

func TestFreshWorkflowFor(t *testing.T) {
	got := freshWorkflowFor(4)
	for _, want := range []string{"    permissions:\n      contents: read", "timeout-minutes: " + strconv.Itoa(timeoutMinutes(4)), "if: failure() || cancelled()", "fuzzrun@" + fuzzrunVersion + " run", uploadGlob} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "@@") {
		t.Errorf("a marker survived:\n%s", got)
	}
	if strings.Contains(got, "CGO_ENABLED") {
		t.Error("CGO_ENABLED written: it is never copied from ci.yml")
	}
	if strings.Contains(got, "\npermissions:") {
		t.Error("a top-level permissions: written: it narrows every job of the file")
	}
	if f := mustFindings(got); len(f) != 0 {
		t.Errorf("the audit refuses the generated workflow: %v", f)
	}
	var v any
	if err := yaml.Unmarshal([]byte(got), &v); err != nil {
		t.Fatal(err)
	}
}

// ⛔ a pin that is not the version of the release that carries it makes every
// generated workflow run an older fuzzrun than the one that wrote it.
func TestPinIsTheBuildVersion(t *testing.T) {
	if !strings.HasPrefix(fuzzrunVersion, "v") || strings.Count(fuzzrunVersion, ".") != 2 {
		t.Fatalf("fuzzrunVersion %q is not vMAJOR.MINOR.PATCH", fuzzrunVersion)
	}
	if !strings.Contains(strictLine, "@"+fuzzrunVersion+" ") {
		t.Fatalf("strictLine does not carry the pin: %s", strictLine)
	}
	tags, err := releaseTags()
	if err != nil || len(tags) == 0 {
		if os.Getenv("CI") == "true" {
			t.Fatalf("CI must see the tags (checkout fetch-depth: 0): %d tags, err %v", len(tags), err)
		}
		t.Skipf("no tag readable here: %v", err)
	}
	if err := checkPin(fuzzrunVersion, tags, headTags()); err != nil {
		t.Fatal(err)
	}
}

// releaseTags lists the vMAJOR.MINOR.PATCH tags of the clone.
func releaseTags() ([]string, error) {
	out, err := exec.Command("git", "tag", "--list", "v*").Output()
	if err != nil {
		return nil, err
	}
	var tags []string
	for _, f := range strings.Fields(string(out)) {
		if _, ok := semverParts(f); ok {
			tags = append(tags, f)
		}
	}
	return tags, nil
}

// headTags lists the release tags that point at HEAD.
func headTags() []string {
	var tags []string
	if os.Getenv("GITHUB_REF_TYPE") == "tag" {
		tags = append(tags, os.Getenv("GITHUB_REF_NAME"))
	}
	if out, err := exec.Command("git", "tag", "--points-at", "HEAD", "--list", "v*").Output(); err == nil {
		tags = append(tags, strings.Fields(string(out))...)
	}
	return tags
}

func semverParts(v string) ([3]int, bool) {
	var p [3]int
	f := strings.Split(strings.TrimPrefix(v, "v"), ".")
	if !strings.HasPrefix(v, "v") || len(f) != 3 {
		return p, false
	}
	for i := range f {
		n, err := strconv.Atoi(f[i])
		if err != nil || n < 0 {
			return p, false
		}
		p[i] = n
	}
	return p, true
}

func semverLess(a, b string) bool {
	pa, _ := semverParts(a)
	pb, _ := semverParts(b)
	for i := range pa {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return false
}

// checkPin: at a tagged commit the pin is that tag; anywhere else it is the
// release this change will become, so it is above every existing tag.
func checkPin(pin string, tags, atHead []string) error {
	for _, h := range atHead {
		if _, ok := semverParts(h); ok {
			if h != pin {
				return fmt.Errorf("built from tag %s but the template pins %s", h, pin)
			}
			return nil
		}
	}
	for _, tg := range tags {
		if !semverLess(tg, pin) {
			return fmt.Errorf("the template pins %s, not above the existing tag %s", pin, tg)
		}
	}
	return nil
}

func TestCheckPin(t *testing.T) {
	tags := []string{"v0.2.0", "v0.11.0", "v0.9.0"}
	for _, c := range []struct {
		name, pin string
		head      []string
		ok        bool
	}{
		{"above the highest, untagged", "v0.12.0", nil, true},
		{"equal to the highest, untagged", "v0.11.0", nil, false},
		{"below the highest (lexical trap)", "v0.9.1", nil, false},
		{"at a tag, equal", "v0.11.0", []string{"v0.11.0"}, true},
		{"at a tag, different", "v0.12.0", []string{"v0.11.0"}, false},
	} {
		if err := checkPin(c.pin, tags, c.head); (err == nil) != c.ok {
			t.Errorf("%s: err=%v", c.name, err)
		}
	}
}

func TestClassifyDeadlineLineOnly(t *testing.T) {
	for _, c := range []struct {
		name, out string
		want      verdict
	}{
		{"engine line", "fuzz: elapsed: 3s\n--- FAIL: FuzzX\n    fuzzing process hung or terminated unexpectedly: context deadline exceeded\nFAIL\n", vDeadline},
		{"engine line, CRLF", "    fuzzing process hung or terminated unexpectedly: context deadline exceeded\r\n", vDeadline},
		{"target's own error", "--- FAIL: FuzzX\n    x_test.go:9: rpc: context deadline exceeded\nFAIL\n", vFail},
		{"mentioned mid-line", "note: fuzzing process hung or terminated unexpectedly: context deadline exceeded, retrying\n", vFail},
		{"a different error", "fuzzing process hung or terminated unexpectedly: exit status 2\n", vFail},
		{"crasher wins", "    fuzzing process hung or terminated unexpectedly: context deadline exceeded\nFailing input written to testdata/fuzz/FuzzX/abc\n", vCrash},
	} {
		noPanic(t, c.name, func() {
			if got, _ := classify(c.out, "./."); got != c.want {
				t.Errorf("%s: got %s, want %s", c.name, got, c.want)
			}
		})
	}
}

func TestSummarizeTimeoutIsAFailure(t *testing.T) {
	var out bytes.Buffer
	err := summarize(&out, []result{
		{t: target{pkg: "./.", name: "FuzzA"}, v: vPass},
		{t: target{pkg: "./.", name: "FuzzB"}, v: vTimeout, note: "killed after 4m0s", log: "l.log"},
	})
	if err == nil {
		t.Fatalf("a TIMEOUT exits 0:\n%s", out.String())
	}
	s := out.String()
	if !strings.Contains(s, "TIMEOUT ./. FuzzB") || !strings.Contains(s, "killed after 4m0s") || !strings.Contains(s, "2 targets: 1 PASS, 1 FAIL, 0 CRASH") {
		t.Errorf("summary:\n%s", s)
	}
}

// fakeGo installs a `go` that records its environment, starts a grandchild that
// would outlive it, and then hangs: what a wedged fuzz worker does.
func fakeGo(t *testing.T, body string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell fake of the go tool")
	}
	d := t.TempDir()
	write(t, filepath.Join(d, "go"), "#!/bin/sh\n"+body)
	if err := os.Chmod(filepath.Join(d, "go"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", d+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func alive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}

func TestRunOneKillsAHungGoTest(t *testing.T) {
	work := t.TempDir()
	pidf, envf := filepath.Join(work, "child.pid"), filepath.Join(work, "gowork")
	fakeGo(t, "echo \"$GOWORK\" > '"+envf+"'\nsleep 300 &\necho $! > '"+pidf+"'\nsleep 300\n")
	old := killGrace
	killGrace = 500 * time.Millisecond
	defer func() { killGrace = old }()

	start := time.Now()
	r := runOneSafe(t, t.TempDir(), t.TempDir(), target{pkg: "./.", name: "FuzzHang"}, "1s", 2)
	if r.v != vTimeout {
		t.Fatalf("verdict %s (%s), want TIMEOUT", r.v, r.note)
	}
	if el := time.Since(start); el > 30*time.Second {
		t.Fatalf("took %s: the kill did not happen at budget + grace", el)
	}
	if !strings.Contains(r.note, "killed after") {
		t.Errorf("note %q", r.note)
	}
	if b := readFile(t, envf); strings.TrimSpace(b) != "off" {
		t.Errorf("GOWORK = %q, want off", b)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(readFile(t, pidf)))
	if err != nil {
		t.Fatal(err)
	}
	// the grandchild belongs to the killed group: it must be gone (allow the
	// kernel a moment to reap it).
	deadline := time.Now().Add(5 * time.Second)
	for alive(pid) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if alive(pid) {
		t.Fatalf("grandchild %d survived the kill", pid)
	}
}

// A crasher printed before the kill decides: the verdict is CRASH, not TIMEOUT.
func TestRunOneCrasherBeatsTimeout(t *testing.T) {
	fakeGo(t, "echo 'Failing input written to testdata/fuzz/FuzzHang/abc123'\nsleep 300\n")
	old := killGrace
	killGrace = 300 * time.Millisecond
	defer func() { killGrace = old }()
	r := runOneSafe(t, t.TempDir(), t.TempDir(), target{pkg: "./.", name: "FuzzHang"}, "1s", 2)
	if r.v != vCrash {
		t.Fatalf("verdict %s (%s), want CRASH", r.v, r.note)
	}
}

// An execution-count budget has no wall time: it is not bounded here.
func TestFuzzBudget(t *testing.T) {
	if d, ok := fuzzBudget("3m"); !ok || d != 3*time.Minute {
		t.Errorf("3m: %v %v", d, ok)
	}
	if _, ok := fuzzBudget("100x"); ok {
		t.Error("100x has no duration")
	}
}

// globMatch is the part of GitHub's glob the upload path needs: segments
// separated by /, `**` for any number (zero included) of segments.
func globMatch(pat, p string) bool {
	var m func(ps, xs []string) bool
	m = func(ps, xs []string) bool {
		if len(ps) == 0 {
			return len(xs) == 0
		}
		if ps[0] == "**" {
			for i := 0; i <= len(xs); i++ {
				if m(ps[1:], xs[i:]) {
					return true
				}
			}
			return false
		}
		if len(xs) == 0 || ps[0] != xs[0] {
			return false
		}
		return m(ps[1:], xs[1:])
	}
	return m(strings.Split(pat, "/"), strings.Split(p, "/"))
}

// ⛔ `go test -fuzz` writes the failing input under the TARGET'S PACKAGE
// (<pkg>/testdata/fuzz/<Target>/<hash>): the upload must reach it there.
func TestUploadGlobReachesSubpackages(t *testing.T) {
	for _, p := range []string{
		"testdata/fuzz/FuzzA/abc",
		"sub/testdata/fuzz/FuzzA/abc",
		"a/b/c/testdata/fuzz/FuzzA/abc",
	} {
		if !globMatch(uploadGlob, p) {
			t.Errorf("%s not reached by %s", p, uploadGlob)
		}
	}
	if globMatch(uploadGlob, "sub/other/FuzzA/abc") {
		t.Error("a path outside testdata/fuzz matched")
	}
}

// A real crasher in a subpackage: the summary names the path the glob reaches.
func TestRunSubpackageCrasher(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go tool for several seconds")
	}
	mod := t.TempDir()
	write(t, filepath.Join(mod, "go.mod"), "module example.com/sub\n\ngo 1.27.3\n")
	write(t, filepath.Join(mod, "inner", "inner.go"), "package inner\n")
	write(t, filepath.Join(mod, "inner", "inner_test.go"), `package inner

import "testing"

func FuzzBad(f *testing.F) {
	f.Add([]byte("a"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) >= 2 {
			t.Fatalf("planted failure on %q", b)
		}
	})
}
`)
	out, errb, code := execute(t, "run", "--dir", mod, "--time", "5s", "--jobs", "1", "--logs", filepath.Join(t.TempDir(), "logs"))
	if code != 1 {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errb)
	}
	if !strings.Contains(out, "CRASH ./inner FuzzBad") {
		t.Fatalf("no CRASH for the subpackage:\n%s", out)
	}
	var rel string
	for _, f := range strings.Fields(out) {
		if strings.Contains(f, "testdata/fuzz/FuzzBad/") {
			rel = strings.TrimPrefix(f, "./")
		}
	}
	if rel == "" {
		t.Fatalf("no corpus path in the summary:\n%s", out)
	}
	if !strings.HasPrefix(rel, "inner/") {
		t.Logf("corpus path %s", rel)
	}
	if _, err := os.Stat(filepath.Join(mod, "inner", "testdata", "fuzz", "FuzzBad")); err != nil {
		t.Fatalf("the crasher was not written under the subpackage: %v", err)
	}
	if !globMatch(uploadGlob, "inner/testdata/fuzz/FuzzBad/x") {
		t.Error("the upload glob does not reach the subpackage corpus")
	}
}
