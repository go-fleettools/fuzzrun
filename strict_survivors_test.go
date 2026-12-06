package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Assertions for the guards mutsweep found unasserted: each one pins the MESSAGE
// or the value the guard produces, which a mutant that falls through to a later
// guard would change.

func TestCommandProblemMessages(t *testing.T) {
	for cmd, want := range map[string]string{
		"go test -fuzz ${{ secrets.f }} .": "may expand to shell syntax",
		"FOO=1":                            "FOO= prefix",
		"GOMEMLIMIT=1":                     "empty after",
		"make fuzz":                        `starts with "make"`,
		"go test -n -fuzz F .":             "only -run",
		"go test .":                        "without -fuzz",
		"go test -fuzz":                    "has no value",
		"go test -fuzz= .":                 "empty value",
		"go vet .":                         "not `go test`",
		"fuzzrun audit":                    `starts with "fuzzrun"`,
		"./fuzzrun run":                    `starts with "./fuzzrun"`,
		"go run github.com/go-fleettools/fuzzrun@v0.8.0 audit": "followed by run",
	} {
		if got := commandProblem(cmd); !strings.Contains(got, want) {
			t.Errorf("commandProblem(%q) = %q, want it to contain %q", cmd, got, want)
		}
	}
	if firstWord(nil) != "" || firstWord([]string{"a", "b"}) != "a" {
		t.Error("firstWord")
	}
}

func parseStep(t *testing.T, src string) *yaml.Node {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		t.Fatal(err)
	}
	n := doc.Content[0]
	for n.Kind == yaml.SequenceNode || n.Kind == yaml.MappingNode && len(n.Content) == 2 && n.Content[0].Value == "steps" {
		if n.Kind == yaml.SequenceNode {
			return n.Content[0]
		}
		n = n.Content[1]
	}
	return n
}

func TestNotStrictStepIgnoresOtherSteps(t *testing.T) {
	// a non-fuzz step with a command the allowlist would refuse is not a fuzz step.
	for _, run := range []string{"make build", "echo hi | tee x", "go vet ./..."} {
		st := parseStep(t, "- run: "+run+"\n  shell: python {0}\n")
		if notStrictStep(st) {
			t.Errorf("%q is not a fuzz step", run)
		}
	}
	if notStrictStep(parseStep(t, "- uses: actions/checkout@v7\n")) {
		t.Error("a uses: step has no run")
	}
	if !notStrictStep(parseStep(t, "- run: go test -fuzz F . || true\n")) {
		t.Error("a tolerant fuzz step is not strict")
	}
}

func TestRebuildStepRefusesWhatItCannotPlace(t *testing.T) {
	flow := parseStep(t, "- {run: 'go test -fuzz F .', name: n}\n")
	if _, err := rebuildStep([]string{"- {run: 'go test -fuzz F .', name: n}\n"}, flow, 1, "x", false); err == nil || !strings.Contains(err.Error(), "flow style") {
		t.Errorf("flow step: %v", err)
	}
	empty := &yaml.Node{Kind: yaml.MappingNode, Line: 1}
	if _, err := rebuildStep([]string{"- \n"}, empty, 1, "x", false); err == nil || !strings.Contains(err.Error(), "flow style") {
		t.Errorf("empty step: %v", err)
	}
	// the first key is on the line after the dash
	st := parseStep(t, "-\n  run: go test -fuzz F .\n")
	if _, err := rebuildStep([]string{"-\n", "  run: go test -fuzz F .\n"}, st, 2, "x", false); err == nil || !strings.Contains(err.Error(), "does not start with `- key:`") {
		t.Errorf("dash alone: %v", err)
	}
	// an end that cuts a key off
	st = parseStep(t, "- name: n\n  run: go test -fuzz F .\n  id: z\n")
	lines := []string{"- name: n\n", "  run: go test -fuzz F .\n", "  id: z\n"}
	if _, err := rebuildStep(lines, st, 2, "x", false); err == nil || !strings.Contains(err.Error(), "layout cannot be rewritten") {
		t.Errorf("end inside the step: %v", err)
	}
	if got, err := rebuildStep(lines, st, 3, "x", false); err != nil || got != "- name: n\n  id: z\n  run: x\n" {
		t.Errorf("good step: %q %v", got, err)
	}
}

func TestStrictCommandRefusesWhatTheAllowlistRefuses(t *testing.T) {
	st := parseStep(t, "- run: go tool fuzzrun run -toolexec=x\n")
	if _, err := strictCommand(st); err == nil || !strings.Contains(err.Error(), "closed set") {
		t.Errorf("toolexec carried into the strict command: %v", err)
	}
}

func TestRewriteWorkflowErrorsAndNoOps(t *testing.T) {
	if _, _, err := rewriteWorkflow("a: [\n"); err == nil || strings.Contains(err.Error(), "not a workflow") {
		t.Errorf("unparsable YAML must be the parser's error: %v", err)
	}
	for _, src := range []string{"", "- a\n- b\n", "just text\n"} {
		if _, _, err := rewriteWorkflow(src); err == nil || !strings.Contains(err.Error(), "not a workflow") {
			t.Errorf("%q: %v", src, err)
		}
	}
	if _, _, err := rewriteWorkflow("on: push\n"); err == nil || !strings.Contains(err.Error(), "no top-level jobs") {
		t.Errorf("no jobs: %v", err)
	}
	// nothing to replace: the text comes back as it is, old comment included.
	src := oldComment + "\njobs:\n  a:\n    steps:\n      - run: echo hi\n"
	if got, n, err := rewriteWorkflow(src); err != nil || n != 0 || got != src {
		t.Errorf("no-op rewrite changed the file: n=%d err=%v\n%s", n, err, got)
	}
}

func TestRewriteNeverReturnsUnparsableText(t *testing.T) {
	old := reparse
	defer func() { reparse = old }()
	reparse = func(string) error { return os.ErrInvalid }
	got, n, err := rewriteWorkflow("jobs:\n  a:\n    steps:\n      - run: go test -fuzz F .\n")
	if err == nil || n != 0 || got != "" || !strings.Contains(err.Error(), "does not parse") {
		t.Errorf("got %q n=%d err=%v", got, n, err)
	}
}

func TestRewriteWorkflowLayoutGuardsSayWhich(t *testing.T) {
	one := "jobs:\n  a:\n    steps: [{run: 'go test -fuzz FuzzA .'}, {run: 'go test -fuzz FuzzB .'}]\n"
	if _, _, err := rewriteWorkflow(one); err == nil || !strings.Contains(err.Error(), "a flow-style or one-line steps list") {
		t.Errorf("one-line steps: %v", err)
	}
	upload := "jobs:\n  a:\n    steps: [{run: x}, {name: 'upload any fuzz-discovered corpus'}, {run: 'go test -fuzz F .'}]\n"
	if _, _, err := rewriteWorkflow(upload); err == nil || strings.Contains(err.Error(), "flow-style or one-line") || !strings.Contains(err.Error(), "flow style cannot be rewritten") {
		t.Errorf("one-line upload step: %v", err)
	}
	// a flow step on its own line: rebuildStep refuses it, not the range guards.
	own := "jobs:\n  a:\n    steps:\n      - {run: 'go test -fuzz F .', name: n}\n      - run: echo\n"
	if _, _, err := rewriteWorkflow(own); err == nil || !strings.Contains(err.Error(), "flow style") {
		t.Errorf("flow step on its own line: %v", err)
	}
}

// runWorkflow returns the error RunE hands back (main prints it; execute drops it).
func runWorkflow(t *testing.T, args ...string) string {
	t.Helper()
	cmd := RootCmd()
	cmd.SetArgs(append([]string{"workflow"}, args...))
	cmd.SetOut(&strings.Builder{})
	cmd.SetErr(&strings.Builder{})
	if err := cmd.Execute(); err != nil {
		return err.Error()
	}
	return ""
}

func TestWorkflowCLIFailures(t *testing.T) {
	mod := func(t *testing.T) string {
		d := t.TempDir()
		write(t, filepath.Join(d, "go.mod"), "module m\n")
		write(t, filepath.Join(d, "a_test.go"), "package m\nimport \"testing\"\nfunc FuzzA(f *testing.F) {}\n")
		return d
	}
	t.Run("no module", func(t *testing.T) {
		if e := runWorkflow(t, "--dir", t.TempDir()); !strings.Contains(e, "no go.mod") {
			t.Errorf("error %q", e)
		}
	})
	t.Run("no targets", func(t *testing.T) {
		d := t.TempDir()
		write(t, filepath.Join(d, "go.mod"), "module m\n")
		if e := runWorkflow(t, "--dir", d); !strings.Contains(e, "no fuzz targets") {
			t.Errorf("error %q", e)
		}
	})
	t.Run("unparsable workflow", func(t *testing.T) {
		d := mod(t)
		write(t, filepath.Join(d, ".github/workflows/fuzz.yml"), "a: [\n")
		if e := runWorkflow(t, "--dir", d, "--write"); !strings.Contains(e, "fuzz.yml") {
			t.Errorf("error %q", e)
		}
	})
	t.Run("workflow is a directory", func(t *testing.T) {
		d := mod(t)
		if err := os.MkdirAll(filepath.Join(d, ".github/workflows/fuzz.yml"), 0o755); err != nil {
			t.Fatal(err)
		}
		_, _, code := execute(t, "workflow", "--dir", d)
		if code != 2 {
			t.Errorf("code %d, want 2", code)
		}
	})
	t.Run(".github is a file", func(t *testing.T) {
		d := mod(t)
		write(t, filepath.Join(d, ".github"), "x")
		if err := refuseSymlinks(d); err == nil {
			t.Error("an unreadable path must be refused, not taken for absent")
		}
		_, _, code := execute(t, "workflow", "--dir", d, "--write")
		if code != 2 {
			t.Errorf("code %d, want 2", code)
		}
	})
	t.Run("read-only module root", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root writes anywhere")
		}
		d := mod(t)
		if err := os.Chmod(d, 0o555); err != nil {
			t.Skip(err)
		}
		defer os.Chmod(d, 0o755)
		if e := runWorkflow(t, "--dir", d, "--write"); !strings.Contains(e, "mkdir") {
			t.Errorf("mkdir failure: %q", e)
		}
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(d, ".github/workflows"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(d, ".github/workflows"), 0o555); err != nil {
			t.Skip(err)
		}
		defer os.Chmod(filepath.Join(d, ".github/workflows"), 0o755)
		if e := runWorkflow(t, "--dir", d, "--write"); !strings.Contains(e, "permission denied") {
			t.Errorf("write failure: %q", e)
		}
	})
	t.Run("unreadable tree", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads anywhere")
		}
		d := mod(t)
		sub := filepath.Join(d, "sub")
		if err := os.Mkdir(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(sub, 0); err != nil {
			t.Skip(err)
		}
		defer os.Chmod(sub, 0o755)
		if _, err := discover(d, nil); err == nil {
			t.Skip("discover tolerates an unreadable directory")
		}
		if e := runWorkflow(t, "--dir", d); e == "" || strings.Contains(e, "no fuzz targets") {
			t.Errorf("discover's own error expected: %q", e)
		}
	})
}
