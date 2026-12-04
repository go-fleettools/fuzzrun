package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// T4: --write exits 2 when the file it wrote is still NOT STRICT.
func TestWorkflowWriteStillNotStrictIsExit2(t *testing.T) {
	d := t.TempDir()
	write(t, filepath.Join(d, "go.mod"), "module m\n")
	write(t, filepath.Join(d, "a_test.go"), "package m\nimport \"testing\"\nfunc FuzzA(f *testing.F) {}\n")
	wf := filepath.Join(d, ".github/workflows/fuzz.yml")
	write(t, wf, "on: push\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n      - run: go test -fuzz FuzzA -fuzztime 1m .\n      - run: gotip test -fuzz FuzzA .\n        continue-on-error: true\n")
	out, _, code := execute(t, "workflow", "--dir", d, "--write")
	if code != 2 || !strings.Contains(out, "still NOT STRICT") {
		t.Fatalf("exit %d, want 2:\n%s", code, out)
	}
	if _, err := os.Stat(wf); err != nil {
		t.Fatal(err)
	}
}

// N2: the messages and the fail-closed paths of the per-combination check.
func TestCommandProblemInPerCombination(t *testing.T) {
	cmd := "go test -run=NoSuchTest -fuzz=${{ matrix.t }} -fuzztime=1m ."
	ok := []combination{{"t": "FuzzA"}, {"t": "FuzzB"}}
	if got := commandProblemIn(cmd, ok, true); got != "" {
		t.Errorf("static clean matrix refused: %q", got)
	}
	if got := commandProblemIn(cmd, ok, false); got != exprProblem {
		t.Errorf("inexact matrix: %q", got)
	}
	if got := commandProblemIn(cmd, nil, true); got != exprProblem {
		t.Errorf("no combination: %q", got)
	}
	if got := commandProblemIn(cmd, []combination{{"u": "x"}}, true); got != exprProblem {
		t.Errorf("unknown key: %q", got)
	}
	if got := commandProblemIn(cmd, append(ok, combination{"t": "FuzzC . || true"}), true); got == "" {
		t.Errorf("one bad combination must refuse: %q", got)
	}
	if got := commandProblemIn(cmd, []combination{{"t": "${{ secrets.x }}"}}, true); got == "" {
		t.Error("a value that is itself an expression must be refused")
	}
	if got := commandProblemIn("go test -fuzz F .", nil, false); got != "" {
		t.Errorf("no expression: %q", got)
	}
}

// A matrix the YAML decoder rejects (duplicate key) must not leave a partial
// combination list that makes the command look clean.
func TestFindingsRefuseUndecodableMatrix(t *testing.T) {
	src := strictHead + "    strategy:\n      matrix:\n        t: [FuzzA]\n        t: [FuzzB]\n    steps:\n      - run: go test -fuzz ${{ matrix.t }} .\n"
	fs, err := toleranceFindings([]byte(src))
	if err != nil || len(fs) != 1 || !strings.Contains(fs[0].msg, "may expand to shell syntax") {
		t.Fatalf("%v %v", fs, err)
	}
}

// A merge key under a LATER sibling must be found, past clean siblings.
func TestMergeKeyFoundPastCleanSiblings(t *testing.T) {
	src := strictHead + "    steps:\n      - run: " + fz + "\n      - name: b\n        with:\n          a: 1\n      - name: c\n        with:\n          <<: {x: 1}\n"
	fs, err := toleranceFindings([]byte(src))
	if err != nil || len(fs) != 1 || !strings.Contains(fs[0].msg, "merge key") {
		t.Fatalf("%v %v", fs, err)
	}
}

// A decode that fails after filling the map must still refuse the matrix.
func TestFindingsRefusePartialMatrixDecode(t *testing.T) {
	old := decodeMatrix
	defer func() { decodeMatrix = old }()
	decodeMatrix = func(m *yaml.Node, raw *map[string]any) error {
		*raw = map[string]any{"t": []any{"FuzzA"}}
		return errors.New("boom")
	}
	src := strictHead + "    strategy:\n      matrix:\n        t: [FuzzA]\n    steps:\n      - run: go test -fuzz ${{ matrix.t }} .\n"
	fs, err := toleranceFindings([]byte(src))
	if err != nil || len(fs) != 1 || !strings.Contains(fs[0].msg, "may expand to shell syntax") {
		t.Fatalf("%v %v", fs, err)
	}
}

func TestFindingsMessagesRound3(t *testing.T) {
	step := "    steps:\n      - run: " + fz + "\n"
	for name, c := range map[string]struct{ wf, want string }{
		"merge key": {"on: push\njobs:\n  fuzz:\n    <<: {x: 1}\n    runs-on: x\n" + step, "merge key"},
		"job if":    {strictHead + "    if: failure()\n" + step, "job's if:"},
	} {
		fs, err := toleranceFindings([]byte(c.wf))
		if err != nil || len(fs) != 1 || !strings.Contains(fs[0].msg, c.want) {
			t.Errorf("%s: %v %v", name, fs, err)
		}
	}
	for sh, want := range map[string]string{
		"bash -e":                "does not end with {0}",
		"bash -e -c true {0}":    "only -e",
		"bash -o {0}":            "-o must be followed by pipefail",
		"bash -o nounset -e {0}": "-o must be followed by pipefail",
	} {
		if got := shellProblem(sh); !strings.Contains(got, want) {
			t.Errorf("shellProblem(%q) = %q, want %q", sh, got, want)
		}
	}
}
