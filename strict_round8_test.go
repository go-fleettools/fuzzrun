package main

import (
	"strings"
	"testing"
)

// Round 8: the directory and the subcommand are read from the text EACH matrix
// combination runs, never from the raw script.
func TestRound8DirFromSubstitutedScript(t *testing.T) {
	for name, tc := range map[string]struct{ matrix, run, dir string }{
		"program word is a matrix value": {"        d: [go]\n", "${{ matrix.d }} -C sub run github.com/go-fleettools/fuzzrun@v0.10.0 run --time 3m", "sub"},
		"directory named like a command": {"        d: [run]\n", "go -C test ${{ matrix.d }} github.com/go-fleettools/fuzzrun@v0.10.0 run --time 3m", "test"},
	} {
		wf := strictHead + "    strategy:\n      matrix:\n" + tc.matrix + "    steps:\n      - run: " + tc.run + "\n"
		out, code := auditFiles(t, map[string]string{"go.mod": "module m\n", tc.dir + "/go.mod": "module s\n", ".github/workflows/fuzz.yml": wf})
		if code != 1 || !strings.Contains(out, "GAP ./. FuzzA") {
			t.Errorf("%s: the root was credited (exit %d):\n%s", name, code, out)
		}
		if !strings.Contains(out, "fuzzrun runs in "+tc.dir) {
			t.Errorf("%s: the directory %s was not read:\n%s", name, tc.dir, out)
		}
	}
}

func TestRound8ComboWorkDir(t *testing.T) {
	const s = "go -C test ${{ matrix.d }} github.com/x/fuzzrun@v1 run"
	if got := comboWorkDir(s, []combination{{"d": "install"}, {"d": "run"}}); got != "test" {
		t.Errorf("one combination that runs in test: %q", got)
	}
	if got := comboWorkDir(s, []combination{{"d": "install"}}); got != "." {
		t.Errorf("an install credits nothing: %q", got)
	}
	if got := comboWorkDir("go test .", []combination{nil}); got != "." {
		t.Errorf("no matrix: %q", got)
	}
	if got := fuzzrunWorkDir("${{ matrix.d }} -C sub run github.com/x/fuzzrun@v1 run"); got != "${{ expression }}" {
		t.Errorf("an unresolved program word: %q", got)
	}
	if got := fuzzrunWorkDir("${{ matrix.d }} install github.com/x/fuzzrun@v1"); got != "." {
		t.Errorf("an unresolved program word that only installs: %q", got)
	}
}

// A matrix value of go in the program position is judged like a literal go.
func TestRound8ProgramWordJudgedAsLiteral(t *testing.T) {
	const tail = " test -fuzz=FuzzA -fuzztime=1m ."
	for name, tc := range map[string]struct {
		v      string
		strict bool
	}{"go": {"go", true}, "make": {"make", false}} {
		fs, err := toleranceFindings([]byte(matrixWF("        d: ["+tc.v+"]\n", "${{ matrix.d }}"+tail)))
		if err != nil {
			t.Fatal(err)
		}
		if tc.strict != (len(fs) == 0) {
			t.Errorf("%s: strict=%v, findings %v", name, tc.strict, fs)
		}
	}
	lit, _ := toleranceFindings([]byte(matrixWF("        f: [A]\n", "go"+tail)))
	if len(lit) != 0 {
		t.Errorf("the literal go is strict: %v", lit)
	}
	if got := leadProgram("FOO=1 ${{ matrix.d }} test", combination{"d": "go"}); got != "FOO=1 go test" {
		t.Errorf("leadProgram: %q", got)
	}
	if got := leadProgram("${{ matrix.d }} test", combination{}); got != "${{ matrix.d }} test" {
		t.Errorf("leadProgram with no value: %q", got)
	}
	if got := leadProgram("go test", combination{"d": "x"}); got != "go test" {
		t.Errorf("leadProgram on a literal: %q", got)
	}
	if got := leadProgram("${{ github.x }} test", combination{"d": "x"}); got != "${{ github.x }} test" {
		t.Errorf("leadProgram on another expression: %q", got)
	}
}

// A dash inside a value is fine; only a LEADING dash supplies a flag.
func TestRound8DashInsideAValue(t *testing.T) {
	const run = "go test -fuzz=FuzzA -fuzztime=1m ${{ matrix.p }}"
	fs, _ := toleranceFindings([]byte(matrixWF("        p: ['./cmd/lz4-cli', ./a-b]\n", run)))
	if len(fs) != 0 {
		t.Errorf("a dash inside a value is refused: %v", fs)
	}
	fs, _ = toleranceFindings([]byte(matrixWF("        p: ['./ok', '-x']\n", run)))
	if len(fs) != 1 || !strings.Contains(fs[0].msg, "plain identifier") {
		t.Errorf("a leading dash is accepted: %v", fs)
	}
}

// The cap is applied before the cross product is built.
func TestRound8HugeMatrixIsRefusedBeforeItIsBuilt(t *testing.T) {
	var b strings.Builder
	// 9^4 = 6561 combinations: over the bound, small enough that an unguarded
	// build finishes at once and the test fails instead of hanging.
	for _, k := range []string{"a", "b", "c", "d"} {
		b.WriteString("        " + k + ": [")
		for i := 0; i < 9; i++ {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString("v")
			b.WriteString(string(rune('a' + i%26)))
			b.WriteString(string(rune('a' + i/26)))
		}
		b.WriteString("]\n")
	}
	m := b.String()
	wf := []byte(matrixWF(m, "go test -fuzz=FuzzA -fuzztime=1m ${{ matrix.a }}"))
	fs, _ := toleranceFindings(wf)
	if len(fs) != 1 {
		t.Errorf("a 46-million combination matrix: %v", fs)
	}
	if n := testing.AllocsPerRun(3, func() { toleranceFindings(wf) }); n > 2000 {
		t.Errorf("%v allocations: the product was built", n)
	}
	// Ten keys of three values: 59049 combinations, left unexpanded.
	many := map[string]any{}
	for i := 0; i < 10; i++ {
		many[string(rune('A'+i))] = []any{"x", "y", "z"}
	}
	if c, exact := matrixCombinations(many); c != nil || exact {
		t.Errorf("59049 combinations were expanded: %d %v", len(c), exact)
	}
	// Up to the bound it is still expanded: 4 keys of 8 values is 4096.
	ok := map[string]any{}
	for i := 0; i < 4; i++ {
		ok[string(rune('A'+i))] = []any{"1", "2", "3", "4", "5", "6", "7", "8"}
	}
	if c, exact := matrixCombinations(ok); len(c) != 4096 || !exact {
		t.Errorf("4096 combinations: %d %v", len(c), exact)
	}
}
