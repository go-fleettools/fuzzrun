package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round 5 (fuzzrun#28 security review of 6f6e57b): G1 the program `go tool`
// runs, G2 the directory the command runs in, G3 the steps before it, and the
// SHOULDs (time floor, scalar env, main's exit status).

const goodMod = "module m\n\ngo 1.27\n\nrequire github.com/go-fleettools/fuzzrun v0.10.0\n\ntool github.com/go-fleettools/fuzzrun\n"

// auditFiles writes files (relative path -> content) and audits the directory.
func auditFiles(t *testing.T, files map[string]string) (string, int) {
	t.Helper()
	d := t.TempDir()
	write(t, filepath.Join(d, "a_test.go"), "package m\nimport \"testing\"\nfunc FuzzA(f *testing.F) {}\n")
	for p, c := range files {
		write(t, filepath.Join(d, filepath.FromSlash(p)), c)
	}
	out, _, code := execute(t, "audit", "--dir", d)
	return out, code
}

func toolWF(run string) string { return stepWF("", run) }

func TestGoToolUse(t *testing.T) {
	for _, c := range []struct {
		in, dir, name string
		ok            bool
	}{
		{"go tool fuzzrun run", ".", "fuzzrun", true},
		{"go -C tools/x tool fuzzrun run", "tools/x", "fuzzrun", true},
		{"go -C ./tools//x/ tool github.com/go-fleettools/fuzzrun run", "tools/x", "github.com/go-fleettools/fuzzrun", true},
		{"GOMEMLIMIT=2GiB go tool fuzzrun run", ".", "fuzzrun", true},
		{"gotip tool fuzzrun run", ".", "fuzzrun", true},
		{"go run github.com/go-fleettools/fuzzrun@v0.10.0 run", "", "", false},
		{"go test -fuzz=FuzzA .", "", "", false},
		{"go -C", "", "", false},
		{"go -C d", "", "", false},
		{"go -C d tool", "", "", false},
		{"go tool", "", "", false},
		{"go", "", "", false},
		{"", "", "", false},
		{"fuzzrun run", "", "", false},
	} {
		dir, name, ok := goToolUse(c.in)
		if dir != c.dir || name != c.name || ok != c.ok {
			t.Errorf("%q: got (%q, %q, %v), want (%q, %q, %v)", c.in, dir, name, ok, c.dir, c.name, c.ok)
		}
	}
}

// G1: the module the step runs under is read, and every way go.mod can make
// `go tool fuzzrun` run something else is refused, with a message that names it.
func TestToolModuleProblem(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		dir   string
		tool  string
		want  string // "" = strict, else a substring of the reason
	}{
		{"good, root", map[string]string{"go.mod": goodMod}, ".", "fuzzrun", ""},
		{"good, full name", map[string]string{"go.mod": goodMod}, ".", "github.com/go-fleettools/fuzzrun", ""},
		// M2: the module has no cmd/fuzzrun package, so a prefix module could supply it
		{"cmd path is refused", map[string]string{"go.mod": strings.Replace(goodMod, "tool github.com/go-fleettools/fuzzrun\n", "tool github.com/go-fleettools/fuzzrun/cmd/fuzzrun\n", 1)}, ".", "fuzzrun", "not github.com/go-fleettools/fuzzrun"},
		// M1: a replace of a DEPENDENCY, an exclude
		{"replace of a dependency", map[string]string{"go.mod": goodMod + "\nrequire github.com/spf13/cobra v1.10.2\n\nreplace github.com/spf13/cobra => ./cobra\n"}, ".", "fuzzrun", "replaces github.com/spf13/cobra"},
		{"replace of x/sys by a module", map[string]string{"go.mod": goodMod + "\nreplace golang.org/x/sys => example.com/sys v1.0.0\n"}, ".", "fuzzrun", "replaces golang.org/x/sys"},
		{"exclude", map[string]string{"go.mod": goodMod + "\nexclude github.com/spf13/cobra v1.9.0\n"}, ".", "fuzzrun", "excludes"},
		{"good, -C DIR", map[string]string{"go.mod": "module r\n", "tools/go.mod": goodMod}, "tools", "fuzzrun", ""},
		{"good, DIR below the module", map[string]string{"go.mod": goodMod, "sub/x.go": "package sub\n"}, "sub", "fuzzrun", ""},
		{"local program named fuzzrun", map[string]string{"go.mod": "module m\n\ngo 1.27\n\ntool m/internal/fuzzrun\n"}, ".", "fuzzrun", "m/internal/fuzzrun"},
		{"two tools named fuzzrun", map[string]string{"go.mod": goodMod + "tool example.com/x/fuzzrun\n"}, ".", "fuzzrun", "example.com/x/fuzzrun"},
		{"no fuzzrun tool", map[string]string{"go.mod": "module m\n\nrequire github.com/go-fleettools/fuzzrun v0.10.0\n"}, ".", "fuzzrun", "0 tool directives"},
		{"tool of another module", map[string]string{"go.mod": "module m\n\nrequire github.com/go-fleettools/fuzzrun v0.10.0\n\ntool example.com/y/fuzzrun\n"}, ".", "fuzzrun", "example.com/y/fuzzrun"},
		{"replace by a local path", map[string]string{"go.mod": goodMod + "\nreplace github.com/go-fleettools/fuzzrun => ./evil\n"}, ".", "fuzzrun", "replaces"},
		{"replace by a module", map[string]string{"go.mod": goodMod + "\nreplace github.com/go-fleettools/fuzzrun v0.10.0 => example.com/fork v1.0.0\n"}, ".", "fuzzrun", "replaces"},
		{"replace of the cmd path", map[string]string{"go.mod": goodMod + "\nreplace github.com/go-fleettools/fuzzrun/cmd/fuzzrun => ./evil\n"}, ".", "fuzzrun", "replaces"},
		{"version below the floor", map[string]string{"go.mod": strings.Replace(goodMod, "v0.10.0", "v0.6.9", 1)}, ".", "fuzzrun", "older than"},
		{"floor itself", map[string]string{"go.mod": strings.Replace(goodMod, "v0.10.0", "v0.7.0", 1)}, ".", "fuzzrun", ""},
		{"pseudo-version", map[string]string{"go.mod": strings.Replace(goodMod, "v0.10.0", "v0.10.1-0.20261203000000-abcdefabcdef", 1)}, ".", "fuzzrun", "not a release"},
		{"not required", map[string]string{"go.mod": "module m\n\ntool github.com/go-fleettools/fuzzrun\n"}, ".", "fuzzrun", "does not require"},
		{"a sub-module of fuzzrun required", map[string]string{"go.mod": goodMod + "require github.com/go-fleettools/fuzzrun/cmd v1.0.0\n"}, ".", "fuzzrun", "could provide"},
		{"the module is fuzzrun", map[string]string{"go.mod": "module github.com/go-fleettools/fuzzrun\n\ntool github.com/go-fleettools/fuzzrun\n"}, ".", "fuzzrun", "fuzzrun itself"},
		{"full name differs from the tool", map[string]string{"go.mod": goodMod}, ".", "github.com/go-fleettools/fuzzrun/cmd/fuzzrun", "not github.com"},
		{"another full name", map[string]string{"go.mod": goodMod}, ".", "example.com/other/fuzzrun", "not example.com/other/fuzzrun"},
		{"vendor directory", map[string]string{"go.mod": goodMod, "vendor/modules.txt": "# x\n"}, ".", "fuzzrun", "vendor"},
		{"go.work at the root", map[string]string{"go.mod": goodMod, "go.work": "go 1.27\n\nuse .\n"}, ".", "fuzzrun", "go.work"},
		{"go.work above -C DIR", map[string]string{"go.work": "go 1.27\n\nuse ./tools\n", "tools/go.mod": goodMod}, "tools", "fuzzrun", "go.work"},
		{"no go.mod", map[string]string{"x.txt": "x"}, ".", "fuzzrun", "no go.mod"},
		{"go.mod does not parse", map[string]string{"go.mod": "module m\nrequire (\n"}, ".", "fuzzrun", "does not parse"},
		{"go.mod too large", map[string]string{"go.mod": "module m\n// " + strings.Repeat("x", maxModBytes) + "\n"}, ".", "fuzzrun", "over 1 MB"},
		{"-C DIR missing", map[string]string{"go.mod": goodMod}, "nope", "fuzzrun", "could not be read"},
		{"root good, DIR bad", map[string]string{"go.mod": goodMod, "tools/go.mod": "module t\n\ntool t/fuzzrun\n"}, "tools", "fuzzrun", "t/fuzzrun"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := t.TempDir()
			for p, content := range c.files {
				write(t, filepath.Join(d, filepath.FromSlash(p)), content)
			}
			got := toolModuleProblem(d, c.dir, c.tool)
			if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
	if got := toolModuleProblem(filepath.Join(t.TempDir(), "absent"), ".", "fuzzrun"); !strings.Contains(got, "could not be read") {
		t.Errorf("missing repository: %q", got)
	}
}

// A symlinked -C directory that leaves the repository is refused.
func TestToolModuleProblemSymlinkEscape(t *testing.T) {
	outside := t.TempDir()
	write(t, filepath.Join(outside, "go.mod"), goodMod)
	d := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(d, "tools")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	if got := toolModuleProblem(d, "tools", "fuzzrun"); !strings.Contains(got, "outside the repository") {
		t.Errorf("got %q", got)
	}
}

// G1 end to end: the reviewer's repro. A go.mod whose tool directive names a
// local program, a fuzz target that always fails, and a canonical command line.
func TestAuditG1LocalToolIsNotStrict(t *testing.T) {
	wf := toolWF("go tool fuzzrun run --time 3m")
	out, code := auditFiles(t, map[string]string{
		"go.mod":                     "module m\n\ngo 1.27\n\ntool m/internal/fuzzrun\n",
		"internal/fuzzrun/main.go":   "package main\n\nfunc main() {}\n",
		".github/workflows/fuzz.yml": wf,
	})
	if code != 1 || !strings.Contains(out, "NOT STRICT") || !strings.Contains(out, "m/internal/fuzzrun") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	out, code = auditFiles(t, map[string]string{"go.mod": goodMod, ".github/workflows/fuzz.yml": wf})
	if code != 0 || strings.Contains(out, "NOT STRICT") {
		t.Fatalf("the pinned fuzzrun is strict: exit %d:\n%s", code, out)
	}
}

// G1, matrix: a value pasted into -C is judged by ITS directory.
func TestAuditG1MatrixDirIsJudged(t *testing.T) {
	wf := strictHead + "    strategy:\n      matrix:\n        d: [good, bad]\n    steps:\n      - run: go -C ${{ matrix.d }} tool fuzzrun run --time 3m\n"
	out, code := auditFiles(t, map[string]string{
		"good/go.mod":                goodMod,
		"bad/go.mod":                 "module b\n\ntool b/fuzzrun\n",
		".github/workflows/fuzz.yml": wf,
		"go.mod":                     "module r\n",
	})
	if code != 1 || !strings.Contains(out, "NOT STRICT") || !strings.Contains(out, "-C directory") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

// The scan and the generator cannot read go.mod: the go tool forms are not strict.
func TestScanFindingsGoToolNotRead(t *testing.T) {
	fs, err := scanFindings([]byte(toolWF("go tool fuzzrun run --time 3m")))
	if err != nil || len(fs) != 1 || !strings.Contains(fs[0].msg, "go.mod was not read") {
		t.Fatalf("%v %v", fs, err)
	}
	fs, err = scanFindings([]byte(toolWF(fz)))
	if err != nil || len(fs) != 0 {
		t.Fatalf("the pinned go run form needs no go.mod: %v %v", fs, err)
	}
}

// G2: working-directory anywhere it can apply to the fuzz step.
func TestAuditG2WorkingDirectory(t *testing.T) {
	for name, wf := range map[string]string{
		"step":                stepWF("        working-directory: sub\n", fz),
		"job defaults":        strictHead + "    defaults:\n      run:\n        working-directory: sub\n    steps:\n      - run: " + fz + "\n",
		"workflow defaults":   "on: push\ndefaults:\n  run:\n    working-directory: sub\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n      - run: " + fz + "\n",
		"with the tool form":  stepWF("        working-directory: sub\n", "go tool fuzzrun run --time 3m"),
		"with go -C and test": stepWF("        working-directory: sub\n", "go -C sub test -fuzz=FuzzA -fuzztime=1m ."),
	} {
		t.Run(name, func(t *testing.T) {
			fs, err := toleranceFindings([]byte(wf))
			if err != nil || len(fs) != 1 || !strings.Contains(fs[0].msg, "working-directory") {
				t.Fatalf("%v %v", fs, err)
			}
		})
	}
	// a working-directory on a job that does not fuzz is none of our business
	wf := "on: push\njobs:\n  lint:\n    runs-on: x\n    defaults:\n      run:\n        working-directory: sub\n    steps:\n      - run: go vet ./...\n  fuzz:\n    runs-on: x\n    steps:\n      - run: " + fz + "\n"
	if fs, _ := toleranceFindings([]byte(wf)); len(fs) != 0 {
		t.Errorf("another job's defaults: %v", fs)
	}
}

// G2: `go -C DIR tool fuzzrun run` starts fuzzrun in DIR, so the repository's
// root targets are NOT counted as fuzzed; DIR's go.mod is the one judged.
func TestAuditG2GoCDirDoesNotCoverTheRoot(t *testing.T) {
	out, code := auditFiles(t, map[string]string{
		"go.mod":                     goodMod,
		"tools/go.mod":               goodMod,
		".github/workflows/fuzz.yml": toolWF("go -C tools tool fuzzrun run --time 3m"),
	})
	if code != 1 || !strings.Contains(out, "GAP ./. FuzzA") || !strings.Contains(out, "fuzzrun runs in tools") || strings.Contains(out, "NOT STRICT") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	// the same line at the root covers the target
	out, code = auditFiles(t, map[string]string{
		"go.mod":                     goodMod,
		".github/workflows/fuzz.yml": toolWF("go tool fuzzrun run --time 3m"),
	})
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	// and the go run form with -C is not credited either
	out, code = auditFiles(t, map[string]string{
		"go.mod":                     "module m\n",
		".github/workflows/fuzz.yml": toolWF("go -C sub run github.com/go-fleettools/fuzzrun@v0.10.0 run --time 3m"),
	})
	if code != 1 || !strings.Contains(out, "GAP ./. FuzzA") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestFuzzrunWorkDir(t *testing.T) {
	for in, want := range map[string]string{
		"go tool fuzzrun run":          ".",
		"go -C tools tool fuzzrun run": "tools",
		"GOMEMLIMIT=1GiB go -C ./a/../b run github.com/x/fuzzrun@v1 run": "b",
		"go -C tools install github.com/go-fleettools/fuzzrun@v1":        ".",
		"go -C tools tool -n fuzzrun":                                    ".",
		"go -C tools test -fuzz=FuzzA .":                                 ".",
		"go -C . tool fuzzrun run":                                       ".",
		"go -C tools tool":                                               ".",
		"echo go -C tools tool fuzzrun run":                              ".",
		"go version\ngo -C a tool fuzzrun run":                           "a",
		"go -C a \\\n tool fuzzrun run":                                  "a",
		"":                                                               ".",
	} {
		if got := fuzzrunWorkDir(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// G3: a step before the fuzz step may write GITHUB_ENV / GITHUB_PATH.
func TestStrictStepsBeforeTheFuzzStep(t *testing.T) {
	sha := strings.Repeat("a", 40)
	pre := func(steps string) string {
		return strictHead + "    steps:\n" + steps + "      - run: " + fz + "\n"
	}
	refused := map[string]string{
		"run step":                       pre("      - run: echo GOFLAGS=-n >> $GITHUB_ENV\n"),
		"run step, path":                 pre("      - run: echo /evil >> \"$GITHUB_PATH\"\n"),
		"run step, innocent":             pre("      - run: go version\n"),
		"other action":                   pre("      - uses: owner/setup@v1\n"),
		"local action":                   pre("      - uses: ./.github/actions/x\n"),
		"checkout on main":               pre("      - uses: actions/checkout@main\n"),
		"checkout minor":                 pre("      - uses: actions/checkout@v4.1.0\n"),
		"checkout short sha":             pre("      - uses: actions/checkout@abc123\n"),
		"setup-node":                     pre("      - uses: actions/setup-node@v4\n"),
		"docker":                         pre("      - uses: docker://alpine:3\n"),
		"uses with no value":             pre("      - uses:\n"),
		"a NOT strict earlier fuzz step": pre("      - run: go test -fuzz=FuzzA . || true\n"),
	}
	for name, wf := range refused {
		t.Run("refuse "+name, func(t *testing.T) {
			fs, _ := toleranceFindings([]byte(wf))
			if len(fs) == 0 {
				t.Fatalf("accepted:\n%s", wf)
			}
		})
	}
	for name, wf := range map[string]string{
		"checkout and setup-go by major tag": pre("      - uses: actions/checkout@v4\n      - uses: actions/setup-go@v5\n        with:\n          go-version: stable\n"),
		"checkout by sha":                    pre("      - uses: actions/checkout@" + sha + "\n"),
		"an earlier strict fuzz step":        pre("      - run: go test -fuzz=FuzzA -fuzztime=1m .\n"),
		"steps AFTER the fuzz step":          strictHead + "    steps:\n      - run: " + fz + "\n      - run: echo GOFLAGS=-n >> $GITHUB_ENV\n      - uses: actions/upload-artifact@v7\n",
		"a step with neither run nor uses":   pre("      - name: nothing\n"),
	} {
		t.Run("accept "+name, func(t *testing.T) {
			if fs, _ := toleranceFindings([]byte(wf)); len(fs) != 0 {
				t.Fatalf("%v\n%s", fs, wf)
			}
		})
	}
	// a step is reported once even when several fuzz steps follow it
	wf := strictHead + "    steps:\n      - run: go version\n      - run: " + fz + "\n      - run: go test -fuzz=FuzzA -fuzztime=1m .\n"
	if fs, _ := toleranceFindings([]byte(wf)); len(fs) != 1 {
		t.Errorf("want one finding for the one offending step: %v", fs)
	}
}

// The floor of --time and -fuzztime.
func TestFuzzTimeProblem(t *testing.T) {
	for val, want := range map[string]string{
		"10s": "", "3m": "", "1h30m": "", "9s": "below the floor", "9999ms": "below the floor",
		"0": "below the floor", "0s": "below the floor", "1x": "count of executions", "100000x": "count of executions",
		"x": "count of executions", "": "not a duration", "fast": "not a duration", "-5m": "below the floor", "10": "not a duration",
	} {
		got := fuzzTimeProblem("--time", val)
		if want == "" && got != "" || want != "" && !strings.Contains(got, want) {
			t.Errorf("%q: %q, want %q", val, got, want)
		}
	}
	for _, c := range []struct{ line, want string }{
		{"go test -fuzz=FuzzA -fuzztime=1x .", "count of executions"},
		{"go test -fuzz=FuzzA -fuzztime 5s .", "below the floor"},
		{"go test -fuzz=FuzzA -fuzztime=10s .", ""},
		{"go run github.com/go-fleettools/fuzzrun@v0.10.0 run --time 1x", "count of executions"},
		{"go run github.com/go-fleettools/fuzzrun@v0.10.0 run --time=2s", "below the floor"},
		{"go run github.com/go-fleettools/fuzzrun@v0.10.0 run --time 10s --jobs 1", ""},
		{"go run github.com/go-fleettools/fuzzrun@v0.10.0 run --jobs 1", ""},
	} {
		if got := commandCore(c.line); want(c.want, got) {
			t.Errorf("%q: %q, want %q", c.line, got, c.want)
		}
	}
}

func want(sub, got string) bool {
	return sub == "" && got != "" || sub != "" && !strings.Contains(got, sub)
}

// SHOULD: an env that is not a mapping names its variables at run time.
func TestScalarEnvIsNotStrict(t *testing.T) {
	for name, extra := range map[string]string{
		"step": "        env: ${{ fromJSON(inputs.e) }}\n",
	} {
		fs, err := toleranceFindings([]byte(stepWF(extra, fz)))
		if err != nil || len(fs) != 1 || !strings.Contains(fs[0].msg, "not a mapping") {
			t.Errorf("%s: %v %v", name, fs, err)
		}
	}
	for name, wf := range map[string]string{
		"job":      strictHead + "    env: ${{ fromJSON(inputs.e) }}\n    steps:\n      - run: " + fz + "\n",
		"workflow": "on: push\nenv: ${{ fromJSON(inputs.e) }}\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n      - run: " + fz + "\n",
	} {
		fs, _ := toleranceFindings([]byte(wf))
		if len(fs) != 1 || !strings.Contains(fs[0].msg, "not a mapping") {
			t.Errorf("%s: %v", name, fs)
		}
	}
}

// SHOULD: the refusal is the message, not a panic, on every short input.
func TestShortInputsAreRefusedByMessage(t *testing.T) {
	for _, c := range []struct{ line, want string }{
		{"go", "the go command is not"},
		{"go run", "not `go test`"},
		{"go run x", "not `go test`"},
		{"go run github.com/go-fleettools/fuzzrun@v0.10.0", "the go command is not"},
		{"go run github.com/go-fleettools/fuzzrun@v0.10.0 run --time", "has no value"},
		{"go tool", "not `go test`"},
		{"go tool fuzzrun", "not `go test`"},
		{"go -C", "no directory"},
		{"go -C d", "not `go test`"},
		{"go -C d tool", "not `go test`"},
		{"go test", "fuzzes nothing"},
		{"go test -fuzz", "has no value"},
		{"go test -fuzz=", "empty value"},
		{"go test -fuzztime", "has no value"},
		{"GOMEMLIMIT=1GiB", "empty after"},
		{"go run github.com/go-fleettools/fuzzrun@v0.10.0 run --", "are allowed"},
	} {
		if got := commandCore(c.line); !strings.Contains(got, c.want) {
			t.Errorf("%q: %q, want it to contain %q", c.line, got, c.want)
		}
	}
}

// SHOULD: main maps a crash to process status 1, which every strict workflow
// rests on; the removed `planted` CI job was the only check through the
// binary's entry point.
func TestMainExitStatus(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go tool for several seconds")
	}
	mod := filepath.Join(t.TempDir(), "planted")
	copyTree(t, filepath.Join("testdata", "planted"), mod)
	oldArgs, oldExit := os.Args, osExit
	t.Cleanup(func() { os.Args, osExit = oldArgs, oldExit })
	var codes []int
	osExit = func(c int) { codes = append(codes, c) }

	os.Args = []string{"fuzzrun", "run", "--dir", mod, "--time", "5s", "--jobs", "2", "--logs", filepath.Join(t.TempDir(), "logs")}
	main()
	if len(codes) != 1 || codes[0] != 1 {
		t.Fatalf("a crasher: exit codes %v, want [1]", codes)
	}
	codes = nil
	os.Args = []string{"fuzzrun", "run", "--dir", t.TempDir()}
	main()
	if len(codes) != 1 || codes[0] != 2 {
		t.Fatalf("no module: exit codes %v, want [2]", codes)
	}
	codes = nil
	os.Args = []string{"fuzzrun", "no-such-command"}
	main()
	if len(codes) != 1 || codes[0] != 2 {
		t.Fatalf("a usage error: exit codes %v, want [2]", codes)
	}
	codes = nil
	os.Args = []string{"fuzzrun", "--help"}
	main()
	if len(codes) != 0 {
		t.Fatalf("--help: exit codes %v, want none", codes)
	}
}

// readSmall refuses what it cannot stat, read or afford, by an error.
func TestReadSmall(t *testing.T) {
	d := t.TempDir()
	if _, err := readSmall(filepath.Join(d, "absent")); err == nil {
		t.Error("a missing file was read")
	}
	write(t, filepath.Join(d, "ok"), "x")
	if b, err := readSmall(filepath.Join(d, "ok")); err != nil || string(b) != "x" {
		t.Errorf("%q %v", b, err)
	}
	write(t, filepath.Join(d, "big"), strings.Repeat("x", maxModBytes+1))
	if _, err := readSmall(filepath.Join(d, "big")); err == nil {
		t.Error("a file over the bound was read")
	}
}

// A static matrix is substituted; an inexact one or an empty one is refused.
func TestCommandProblemInRefusesWithoutCombos(t *testing.T) {
	s := "go test -fuzz=FuzzA -fuzztime=${{ matrix.t }} ."
	if got := commandProblemIn(s, nil, true); got != exprProblem {
		t.Errorf("no combinations: %q", got)
	}
	if got := commandProblemIn(s, []combination{{"t": "1m"}}, false); got != exprProblem {
		t.Errorf("inexact matrix: %q", got)
	}
	if got := commandProblemIn(s, []combination{{"t": "1m"}}, true); got != "" {
		t.Errorf("exact matrix: %q", got)
	}
}

// The rewrite carries plain words only: a command substitution and any other
// argument outside the plain alphabet are errors with their own message.
func TestCarriedArgsRefusals(t *testing.T) {
	ws, err := carriedArgs("go run github.com/go-fleettools/fuzzrun@v0.5.0 run --time 3m --package ./x")
	if err != nil || len(ws) == 0 {
		t.Fatalf("plain: %v %v", ws, err)
	}
	if _, err := carriedArgs("go run github.com/go-fleettools/fuzzrun@v0.5.0 run --time $(echo 3m)"); err == nil || !strings.Contains(err.Error(), "command substitution") {
		t.Errorf("$(: %v", err)
	}
	if _, err := carriedArgs("go run github.com/go-fleettools/fuzzrun@v0.5.0 run --time 3m --package `pwd`"); err == nil || !strings.Contains(err.Error(), "command substitution") {
		t.Errorf("backquote: %v", err)
	}
	if _, err := carriedArgs("go run github.com/go-fleettools/fuzzrun@v0.5.0 run --package \"./x y\""); err == nil || !strings.Contains(err.Error(), "cannot carry") || strings.Contains(err.Error(), "command substitution") {
		t.Errorf("quote: %v", err)
	}
}

// M3: a -C directory that holds an expression is not a literal DIR: the audit
// does not know which directory is fuzzed, so the root is never credited.
func TestRound6MatrixDirIsNotTheRoot(t *testing.T) {
	for _, dir := range []string{"${{ matrix.d }}", "${{matrix.d}}"} {
		wf := strictHead + "    strategy:\n      matrix:\n        d: [sub]\n    steps:\n      - run: go -C " + dir + " run github.com/go-fleettools/fuzzrun@v0.10.0 run --time 3m\n"
		out, code := auditFiles(t, map[string]string{"go.mod": "module m\n", "sub/go.mod": "module s\n", ".github/workflows/fuzz.yml": wf})
		if code != 1 || !strings.Contains(out, "GAP ./. FuzzA") || !strings.Contains(out, "NOT STRICT") {
			t.Errorf("%s: exit %d:\n%s", dir, code, out)
		}
	}
	for in, want := range map[string]string{
		"go -C ${{ matrix.d }} run github.com/x/fuzzrun@v1 run": "${{ expression }}",
		"go -C a${{matrix.d}} tool fuzzrun run":                 "${{ expression }}",
	} {
		if got := fuzzrunWorkDir(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	if !dirExpression("go -C ${{ matrix.d }} test") || dirExpression("go test -fuzz=${{ matrix.f }} .") || dirExpression("go -C sub test") || dirExpression("go -C") {
		t.Error("dirExpression")
	}
}

// M4: a pinned checkout or setup-go may carry only the with: keys that cannot
// move the tree or the toolchain.
func TestRound6CheckoutWith(t *testing.T) {
	pre := func(step string) string {
		return strictHead + "    steps:\n" + step + "      - run: " + fz + "\n"
	}
	for name, step := range map[string]string{
		"repository":            "      - uses: actions/checkout@v4\n        with:\n          repository: other/repo\n",
		"ref":                   "      - uses: actions/checkout@v4\n        with:\n          ref: some-branch\n",
		"path":                  "      - uses: actions/checkout@v4\n        with:\n          path: elsewhere\n",
		"sparse-checkout":       "      - uses: actions/checkout@v4\n        with:\n          sparse-checkout: x\n",
		"submodules":            "      - uses: actions/checkout@v4\n        with:\n          submodules: true\n",
		"with not a mapping":    "      - uses: actions/checkout@v4\n        with: ${{ fromJSON(inputs.w) }}\n",
		"setup-go token":        "      - uses: actions/setup-go@v5\n        with:\n          go-version: stable\n          token: x\n",
		"setup-go check-latest": "      - uses: actions/setup-go@v5\n        with:\n          check-latest: true\n",
	} {
		fs, _ := toleranceFindings([]byte(pre(step)))
		if len(fs) != 1 {
			t.Errorf("%s: want one finding, got %v", name, fs)
		}
	}
	for name, step := range map[string]string{
		"no with":               "      - uses: actions/checkout@v4\n",
		"fetch-depth":           "      - uses: actions/checkout@v4\n        with:\n          fetch-depth: 0\n          persist-credentials: false\n",
		"setup-go keys":         "      - uses: actions/setup-go@v5\n        with:\n          go-version: stable\n          cache: false\n",
		"setup-go version file": "      - uses: actions/setup-go@v5\n        with:\n          go-version-file: go.mod\n",
		"empty with":            "      - uses: actions/checkout@v4\n        with: {}\n",
	} {
		if fs, _ := toleranceFindings([]byte(pre(step))); len(fs) != 0 {
			t.Errorf("%s: %v", name, fs)
		}
	}
	// the message names the key
	fs, _ := toleranceFindings([]byte(pre("      - uses: actions/checkout@v4\n        with:\n          repository: o/r\n")))
	if len(fs) != 1 || !strings.Contains(fs[0].msg, "with: repository") {
		t.Errorf("%v", fs)
	}
}
