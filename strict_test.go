package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const strictHead = "on: push\njobs:\n  fuzz:\n    runs-on: x\n"

// strictAudit audits a one-target module whose fuzz.yml is wf.
func strictAudit(t *testing.T, wf string) (string, int) {
	t.Helper()
	d := t.TempDir()
	write(t, filepath.Join(d, "go.mod"), "module m\n")
	write(t, filepath.Join(d, "a_test.go"), "package m\nimport \"testing\"\nfunc FuzzA(f *testing.F) {}\n")
	write(t, filepath.Join(d, ".github/workflows/fuzz.yml"), wf)
	out, _, code := execute(t, "audit", "--dir", d)
	return out, code
}

const fz = "go run github.com/go-fleettools/fuzzrun@v0.10.0 run --time 3m"

// Each shape is a way a fuzz step finishes green over a crasher. The audit must
// refuse it, naming file:line of the construct.
func TestAuditRefusesTolerantFuzzSteps(t *testing.T) {
	step := func(extra, run string) string {
		return strictHead + "    steps:\n      - name: fuzz\n" + extra + "        run: |\n" + run
	}
	for _, c := range []struct {
		name, wf, line string // line: the file:line the finding must carry
	}{
		{"status -ge 2 (the go-simd/floats#66 form)", step("", "          set +e\n          "+fz+"\n          status=$?\n          if [ \"$status\" -ge 2 ]; then\n            exit \"$status\"\n          fi\n"), "fuzz.yml:11"},
		{"status -gt 1", step("", "          "+fz+"\n          rc=$?\n          [ $rc -gt 1 ] && exit $rc\n          exit 0\n"), "fuzz.yml:"},
		{"|| true", step("", "          "+fz+" || true\n"), "fuzz.yml:8"},
		{"|| :", step("", "          "+fz+" || :\n"), "fuzz.yml:8"},
		{"|| exit 0", step("", "          "+fz+" || exit 0\n"), "fuzz.yml:8"},
		{"|| echo", step("", "          "+fz+" || echo crasher found\n"), "fuzz.yml:8"},
		{"; true", step("", "          "+fz+"; true\n"), "fuzz.yml:8"},
		{"trailing exit 0", step("", "          "+fz+"\n          exit 0\n"), "fuzz.yml:9"},
		{"set +e, no status test", step("", "          set +e\n          "+fz+"\n          echo done\n"), "fuzz.yml:8"},
		{"pipe without pipefail", step("", "          "+fz+" | tee fuzz.log\n"), "fuzz.yml:8"},
		{"continue-on-error: true", step("        continue-on-error: true\n", "          "+fz+"\n"), "fuzz.yml:7"},
		{"continue-on-error: expression", step("        continue-on-error: ${{ matrix.experimental }}\n", "          "+fz+"\n"), "fuzz.yml:7"},
		{"job continue-on-error", strictHead + "    continue-on-error: true\n    steps:\n      - run: " + fz + "\n", "fuzz.yml:5"},
		{"step that never runs", step("        if: false\n", "          "+fz+"\n"), "fuzz.yml:7"},
		{"go test -fuzz with || true", strictHead + "    steps:\n      - run: go test -run '^$' -fuzz FuzzA -fuzztime 1m . || true\n", "fuzz.yml:6"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, code := strictAudit(t, c.wf)
			if code != 1 || !strings.Contains(out, "TOLERANT") || !strings.Contains(out, c.line) {
				t.Fatalf("exit %d, want 1 with TOLERANT at %s:\n%s", code, c.line, out)
			}
			if !strings.Contains(out, " tolerant") {
				t.Errorf("summary does not count it:\n%s", out)
			}
		})
	}
}

// Controls: strict shapes, and `if: always()`, which cannot mask a failure.
func TestAuditAcceptsStrictFuzzSteps(t *testing.T) {
	step := func(extra, run string) string {
		return strictHead + "    steps:\n      - name: fuzz\n" + extra + "        run: |\n" + run
	}
	for name, wf := range map[string]string{
		"plain":                     step("", "          "+fz+"\n"),
		"if: always() on a step":    step("        if: always()\n", "          "+fz+"\n"),
		"continue-on-error: false":  step("        continue-on-error: false\n", "          "+fz+"\n"),
		"set +e, status propagated": step("", "          set +e\n          "+fz+"\n          status=$?\n          echo done\n          exit \"$status\"\n"),
		"|| on another command":     step("", "          go vet ./... || true\n          "+fz+"\n"),
		"pipe with shell: bash":     step("        shell: bash\n", "          "+fz+" | tee fuzz.log\n"),
		"pipe with pipefail":        step("", "          set -o pipefail\n          "+fz+" | tee fuzz.log\n"),
		"-ne 0":                     step("", "          set +e\n          "+fz+"\n          s=$?\n          if [ \"$s\" -ne 0 ]; then exit \"$s\"; fi\n"),
		"upload step always":        step("", "          "+fz+"\n") + "      - uses: actions/upload-artifact@v7\n        if: always()\n        continue-on-error: true\n",
	} {
		t.Run(name, func(t *testing.T) {
			out, code := strictAudit(t, wf)
			if code != 0 || strings.Contains(out, "TOLERANT") {
				t.Fatalf("exit %d, want 0 and no TOLERANT:\n%s", code, out)
			}
		})
	}
}

// The real artefact: go-simd/floats#66's workflow, the one fuzzrun itself wrote
// for months, carries `set +e` / `-ge 2` and is refused, at the line of the test.
func TestAuditRefusesFloatsNew(t *testing.T) {
	out, _, code := execute(t, "audit", "--dir", subjNew)
	if code != 1 || !strings.Contains(out, "TOLERANT .github/workflows/fuzz.yml:46") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

// FuzzToleranceFindings: a workflow is untrusted text; the detector must not
// panic, and every finding must point inside the file.
func FuzzToleranceFindings(f *testing.F) {
	if b, err := os.ReadFile("testdata/audit/floats-new/.github/workflows/fuzz.yml"); err == nil {
		f.Add(b)
	}
	f.Add([]byte("jobs:\n  a:\n    steps:\n      - run: fuzzrun run || true\n"))
	f.Add([]byte("jobs: &x\n  a: *x\n"))
	f.Add([]byte("jobs:\n  a:\n    continue-on-error: [1]\n    steps: [{run: 'go test -fuzz F . | tee'}]\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		fs, err := toleranceFindings(b)
		if err != nil {
			return
		}
		n := strings.Count(string(b), "\n") + 2
		for _, x := range fs {
			if x.line < 1 || x.line > n+len(b) {
				t.Fatalf("line %d outside a %d-line file", x.line, n)
			}
		}
	})
}

// The edges of the detector, asserted on both sides of each guard.
func TestToleranceFindingsEdges(t *testing.T) {
	for _, src := range []string{"", "   \n", "name: x\n", "jobs: [a]\n", "jobs:\n  a: 1\n", "jobs:\n  a:\n    steps: x\n", "jobs:\n  a:\n    steps:\n      - uses: x\n      - run: [a]\n"} {
		if fs, err := toleranceFindings([]byte(src)); err != nil || len(fs) != 0 {
			t.Errorf("%q: %v %v, want nothing", src, fs, err)
		}
	}
	if _, err := toleranceFindings([]byte("a: [")); err == nil {
		t.Error("a malformed file must be an error, not an empty answer")
	}
	// a sequence is not a mapping: its elements are not key/value pairs.
	var n yaml.Node
	if err := yaml.Unmarshal([]byte("[run, 'x || true']"), &n); err != nil {
		t.Fatal(err)
	}
	if k, v := mapGet(n.Content[0], "run"); k != nil || v != nil {
		t.Errorf("mapGet read a sequence as a mapping: %v %v", k, v)
	}
	if k, v := mapGet(nil, "run"); k != nil || v != nil {
		t.Error("mapGet(nil)")
	}
	if coeTolerant(nil) || ifNeverRuns(nil) {
		t.Error("an absent key is neither tolerant nor never-running")
	}
	for v, want := range map[string]bool{"true": true, "false": false, "${{ false }}": false, "${{ matrix.x }}": true, "": false} {
		var n yaml.Node
		_ = yaml.Unmarshal([]byte("k: "+v+"\n"), &n)
		if _, got := mapGet(n.Content[0], "k"); got != nil && coeTolerant(got) != want {
			t.Errorf("coeTolerant(%q) = %v, want %v", v, coeTolerant(got), want)
		}
	}
	// set +e with nothing after the last fuzz command is strict; with a step
	// after it, it is not.
	if fs := runFindings("set +e\n"+fz+"\n", false); len(fs) != 0 {
		t.Errorf("set +e then the fuzz command last: %v", fs)
	}
	if fs := runFindings("set +e\n"+fz+"\n# done\n", false); len(fs) != 0 {
		t.Errorf("a trailing comment is not a statement: %v", fs)
	}
	if fs := runFindings("set +e\n"+fz+"\necho done\n", false); len(fs) != 1 {
		t.Errorf("set +e then echo: %v", fs)
	}
}

// A step that does not run fuzzrun is never rewritten, whatever else it holds:
// `-ge 2` in a counting test is not a status test of the fuzz run.
func TestRewriteLeavesNonFuzzStepsAlone(t *testing.T) {
	src := "jobs:\n  fuzz:\n    steps:\n      - run: if [ \"$n\" -ge 2 ]; then echo many; fi\n      - run: go test -fuzz FuzzA -fuzztime 1m .\n"
	got, n, err := rewriteWorkflow(src)
	if err != nil || n != 1 || !strings.Contains(got, `-ge 2 ]; then echo many`) {
		t.Fatalf("n=%d err=%v\n%s", n, err, got)
	}
}

// The generator never writes what the gate refuses.
func TestGeneratedWorkflowIsStrict(t *testing.T) {
	fs, err := toleranceFindings([]byte(freshWorkflow))
	if err != nil || len(fs) != 0 {
		t.Fatalf("freshWorkflow is tolerant: %v %v", fs, err)
	}
	if strings.Contains(freshWorkflow, "set +e") || regexp.MustCompile(`-ge 2`).MatchString(freshWorkflow) {
		t.Fatal("freshWorkflow still carries the tolerant step")
	}
	if !strings.Contains(freshWorkflow, "fuzzrun@"+fuzzrunVersion) || fuzzrunVersion < "v0.10.0" {
		t.Fatalf("pin %s", fuzzrunVersion)
	}
}

// rewriteWorkflow turns the tolerant fuzzrun step older versions wrote into the
// strict one, and what it writes passes the gate.
func TestRewriteTolerantStepToStrict(t *testing.T) {
	src := readFile(t, "testdata/audit/floats-new/.github/workflows/fuzz.yml")
	got, n, err := rewriteWorkflow(src)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if fs, _ := toleranceFindings([]byte(got)); len(fs) != 0 {
		t.Fatalf("rewrite is still tolerant: %v\n%s", fs, got)
	}
	if strings.Contains(got, "set +e") || strings.Contains(got, "tolerates fuzzrun's exit 1") {
		t.Fatalf("tolerant text left:\n%s", got)
	}
	if again, n, _ := rewriteWorkflow(got); n != 0 || again != got {
		t.Fatalf("not idempotent: n=%d", n)
	}
}
