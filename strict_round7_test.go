package main

import (
	"fmt"
	"strings"
	"testing"
)

// M1: a matrix value may supply the -C flag itself; the root is not credited and
// the step is not strict.
func TestRound7MatrixSuppliesTheFlag(t *testing.T) {
	wf := strictHead + "    strategy:\n      matrix:\n        d: ['-C']\n    steps:\n      - run: go ${{ matrix.d }} sub run github.com/go-fleettools/fuzzrun@v0.10.0 run --time 3m\n"
	out, code := auditFiles(t, map[string]string{"go.mod": "module m\n", "sub/go.mod": "module s\n", ".github/workflows/fuzz.yml": wf})
	if code != 1 || !strings.Contains(out, "GAP ./. FuzzA") || !strings.Contains(out, "NOT STRICT") {
		t.Errorf("exit %d:\n%s", code, out)
	}
	if got := fuzzrunWorkDir("go ${{ matrix.d }} sub run github.com/x/fuzzrun@v1 run"); got != "${{ expression }}" {
		t.Errorf("fuzzrunWorkDir: %q", got)
	}
	if got := fuzzrunWorkDir(`go -C "${{ github.workspace }}/t" install github.com/x/fuzzrun`); got != "." {
		t.Errorf("an install credits nothing and refuses nothing: %q", got)
	}
}

func matrixWF(matrix, run string) string {
	return strictHead + "    strategy:\n      matrix:\n" + matrix + "    steps:\n      - run: " + run + "\n"
}

func TestRound7MatrixShapes(t *testing.T) {
	const run = "go test -fuzz=${{ matrix.f }} -fuzztime=1m ."
	for name, tc := range map[string]struct {
		matrix string
		run    string
		strict bool
	}{
		"plain":            {"        f: [FuzzA, FuzzB]\n", run, true},
		"dash value":       {"        f: ['-run']\n", run, false},
		"odd value":        {"        f: ['FuzzA|FuzzB']\n", run, false},
		"expression value": {"        f: ['${{ inputs.x }}']\n", run, false},
		"flag position":    {"        f: [test]\n", "go ${{ matrix.f }} -fuzz=FuzzA -fuzztime=1m .", false},
		"include scalar":   {"        include:\n          - f: FuzzA\n", run, true},
		"include nested":   {"        include:\n          - f: [FuzzA]\n", run, false},
		"include string":   {"        include: ${{ fromJSON(inputs.m) }}\n", run, false},
		"exclude nested":   {"        f: [FuzzA, FuzzB]\n        exclude:\n          - f: [FuzzA]\n", run, false},
		"list expression":  {"        f: ${{ fromJSON(inputs.m) }}\n", run, false},
	} {
		fs, err := toleranceFindings([]byte(matrixWF(tc.matrix, tc.run)))
		if err != nil {
			t.Fatal(err)
		}
		if tc.strict != (len(fs) == 0) {
			t.Errorf("%s: strict=%v, findings %v", name, tc.strict, fs)
		}
	}
}

func TestRound7MatrixBound(t *testing.T) {
	list := func(n int) string {
		var b strings.Builder
		b.WriteString("        f: [")
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "F%d", i)
		}
		b.WriteString("]\n")
		return b.String()
	}
	const run = "go test -fuzz=${{ matrix.f }} -fuzztime=1m ."
	if fs, _ := toleranceFindings([]byte(matrixWF(list(64), run))); len(fs) != 0 {
		t.Errorf("64 combinations are within the bound: %v", fs)
	}
	fs, _ := toleranceFindings([]byte(matrixWF(list(65), run)))
	if len(fs) != 1 || !strings.Contains(fs[0].msg, "65 combinations") {
		t.Errorf("65 combinations: %v", fs)
	}
}

// M2: env: on a step before the fuzz step reaches the action's INPUT_*.
func TestRound7EnvBeforeFuzzStep(t *testing.T) {
	for name, wf := range map[string]string{
		"step env on checkout": strictHead + "    steps:\n      - uses: actions/checkout@v4\n        env:\n          INPUT_REF: other\n      - run: " + fz + "\n",
		"job env INPUT":        strictHead + "    env:\n      INPUT_REPOSITORY: other/repo\n    steps:\n      - uses: actions/checkout@v4\n      - run: " + fz + "\n",
		"workflow env INPUT":   "on: push\nenv:\n  INPUT_REF: x\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n      - run: " + fz + "\n",
		"step env on setup-go": strictHead + "    steps:\n      - uses: actions/setup-go@v5\n        env:\n          INPUT_GO-VERSION: x\n      - run: " + fz + "\n",
	} {
		fs, err := toleranceFindings([]byte(wf))
		if err != nil || len(fs) == 0 {
			t.Errorf("%s: want a finding, got %v %v", name, fs, err)
		}
	}
	ok := strictHead + "    steps:\n      - uses: actions/checkout@v4\n      - run: " + fz + "\n"
	if fs, _ := toleranceFindings([]byte(ok)); len(fs) != 0 {
		t.Errorf("no env: %v", fs)
	}
}

// The guards hold per combination: a bad value in the LAST one is refused, and
// the helper predicates answer on both sides of each condition.
func TestRound7Guards(t *testing.T) {
	const run = "go test -fuzz=${{ matrix.f }} -fuzztime=1m ."
	fs, _ := toleranceFindings([]byte(matrixWF("        f: [FuzzA, '-run']\n", run)))
	if len(fs) != 1 || !strings.Contains(fs[0].msg, "plain identifier") {
		t.Errorf("late bad value: %v", fs)
	}
	fs, _ = toleranceFindings([]byte(matrixWF("        t: [1m, 0s]\n", "go test -fuzz=FuzzA -fuzztime=${{ matrix.t }} .")))
	if len(fs) != 1 || !strings.Contains(fs[0].msg, "below the floor") {
		t.Errorf("late short budget: %v", fs)
	}
	if got := matrixValueProblem("x ${{ matrix.f }}", combination{"f": "-x"}); got == "" {
		t.Error("dash value accepted")
	}
	if got := matrixValueProblem("x ${{ matrix.f }}", combination{"f": "ok"}); got != "" {
		t.Errorf("plain value refused: %s", got)
	}
	if got := matrixValueProblem("x ${{ matrix.f }}", combination{}); got != "" {
		t.Errorf("absent key refused: %s", got)
	}
	for script, want := range map[string]bool{
		"":                              false,
		"${{ matrix.a }} test":          false,
		"make ${{ matrix.a }}":          false,
		"FOO=1 go ${{ matrix.a }} test": true,
		"gotip ${{ matrix.a }} sub run": true,
		"go test ${{ matrix.a }}":       false,
		"go build ${{ matrix.a }}":      true,
	} {
		if got := exprBeforeSubcommand(script); got != want {
			t.Errorf("exprBeforeSubcommand(%q) = %v", script, got)
		}
	}
	for line, want := range map[string]string{
		"go -C ${{ matrix.d }} run github.com/x/fuzzrun@v1":     "${{ expression }}",
		"go -C ${{ matrix.d }} tool fuzzrun":                    "${{ expression }}",
		"go -C ${{ matrix.d }} tool -n fuzzrun":                 "${{ expression }}",
		"go -C ${{ matrix.d }} install github.com/x/fuzzrun@v1": ".",
		"go -C ${{ matrix.d }} run":                             ".",
	} {
		if got := fuzzrunWorkDir(line); got != want {
			t.Errorf("fuzzrunWorkDir(%q) = %q, want %q", line, got, want)
		}
	}
}
