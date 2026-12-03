package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

// stepWF is a one-step workflow: extra are step keys, script the run: lines.
func stepWF(extra, script string) string {
	body := ""
	for _, l := range strings.Split(strings.TrimRight(script, "\n"), "\n") {
		body += "          " + l + "\n"
	}
	return strictHead + "    steps:\n      - name: fuzz\n" + extra + "        run: |\n" + body
}

// Each shape is a way a fuzz step finishes green over a crasher (the first
// group: fuzzrun#23; the second and third: the fuzzrun#28 reviews). The audit
// must refuse every one, and say which line to write instead.
func TestAuditRefusesNonStrictFuzzSteps(t *testing.T) {
	for _, c := range []struct{ name, extra, script string }{
		{"status -ge 2 (the go-simd/floats#66 form)", "", "set +e\n" + fz + "\nstatus=$?\nif [ \"$status\" -ge 2 ]; then\n  exit \"$status\"\nfi"},
		{"status -gt 1", "", fz + "\nrc=$?\n[ $rc -gt 1 ] && exit $rc\nexit 0"},
		{"status -lt 2", "", "set +e\n" + fz + "\nstatus=$?\nif [ \"$status\" -lt 2 ]; then exit 0; fi\nexit \"$status\""},
		{"|| true", "", fz + " || true"},
		{"|| :", "", fz + " || :"},
		{"|| exit 0", "", fz + " || exit 0"},
		{"|| echo", "", fz + " || echo crasher found"},
		{"; true", "", fz + "; true"},
		{"trailing exit 0", "", fz + "\nexit 0"},
		{"set +e, nothing tests the status", "", "set +e\n" + fz + "\necho done"},
		{"pipe", "", fz + " | tee fuzz.log"},
		{"pipe with PIPESTATUS", "", fz + " | tee fuzz.log\nexit \"${PIPESTATUS[0]}\""},
		{"go-fft/fft ci.yml:136", "", "go test -run '^$' -fuzz '^FuzzPublicAPIScalar$' -fuzztime 30s . || test \"$(go env GOARCH)\" != amd64"},
		{"|| rc=$?", "", fz + " || rc=$?"},
		{"|| { ...; }", "", fz + " || { echo failed; }"},
		{"|| { true; }", "", fz + " || { true; }"},
		{"|| /bin/true", "", fz + " || /bin/true"},
		{"fuzz in $( )", "", "out=$(" + fz + " || true)"},
		{"echo $( )", "", "echo \"$(" + fz + ")\""},
		{"if ! fuzz", "", "if ! " + fz + "; then echo ::warning::; fi"},
		{"if fuzz; then", "", "if " + fz + "; then echo ok; fi"},
		{"! fuzz", "", "! " + fz},
		{"background and wait", "", fz + " &\nwait"},
		{"trap exit 0", "", "trap 'exit 0' EXIT\n" + fz},
		{"&& echo then more lines", "", fz + " && echo ok\necho done"},
		{"function then || true", "", "f() { " + fz + "; }\nf || true"},
		{"case $?", "", fz + "\ncase $? in 0|1) exit 0;; esac"},
		{"set -euo pipefail then set +e", "", "set -euo pipefail\nset +e\n" + fz + "\necho done"},
		{"set +eu", "", "set +eu\n" + fz + "\necho done"},
		{"set +o errexit", "", "set +o errexit\n" + fz + "\necho done"},
		{"set +o pipefail", "", "set +o pipefail\n" + fz + " | tee log"},
		{"two commands", "", "go vet ./...\n" + fz},
		{"env wrapper", "", "env FOO=1 " + fz},
		{"redirection", "", fz + " > fuzz.log"},
		{"expression other than matrix/inputs", "", fz + " --logs ${{ github.event.head_commit.message }}"},
		{"go test -exec wrapper", "", "go test -exec 'sh -c true' -fuzz FuzzA ."},
		{"command not go or fuzzrun", "", "make fuzz-fuzzrun-run"},
		{"shell: bash {0}", "        shell: bash {0}\n", fz},
		{"shell: sh {0}", "        shell: sh {0}\n", fz},
		{"shell: pwsh", "        shell: pwsh\n", fz},
		{"shell: bash +e", "        shell: bash +e -o pipefail {0}\n", fz},
		{"shell: bash -e -c true {0}", "        shell: bash -e -c true {0}\n", fz},
		{"N3 go test -n", "", "go test -n -fuzz FuzzA ."},
		{"N3 go test -list", "", "go test -list . -fuzz FuzzA ."},
		{"N3 go test -c", "", "go test -c -o f -fuzz FuzzA ."},
		{"N3 go test -skip", "", "go test -skip . -fuzz FuzzA ."},
		{"N3 go run -n", "", "go run -n github.com/go-fleettools/fuzzrun@v0.10.0 run"},
		{"N3 GOFLAGS prefix", "", "GOFLAGS=-n go test -fuzz FuzzA ."},
		{"N3 relative fuzzrun", "", "./fuzzrun run"},
		{"N3 go run a repository tool", "", "go run ./tools/x fuzzrun run"},
		{"N3 go vet", "", "go vet -fuzz=x ./..."},
		{"N1 trap", "", "trap 'exit 0' EXIT\n" + fz},
		{"continue-on-error: true", "        continue-on-error: true\n", fz},
		{"continue-on-error: expression", "        continue-on-error: ${{ matrix.experimental }}\n", fz},
		{"step if: false", "        if: false\n", fz},
		{"step if: failure()", "        if: failure()\n", fz},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, code := strictAudit(t, stepWF(c.extra, c.script))
			if code != 1 || !strings.Contains(out, "NOT STRICT .github/workflows/fuzz.yml:") {
				t.Fatalf("exit %d, want 1 with NOT STRICT:\n%s", code, out)
			}
			if !strings.Contains(out, " not strict") {
				t.Errorf("summary does not count it:\n%s", out)
			}
		})
	}
}

// Findings name the line of the construct, and the run: to write.
func TestAuditNamesLineAndStrictRun(t *testing.T) {
	out, _ := strictAudit(t, stepWF("", fz+" || true"))
	if !strings.Contains(out, "fuzz.yml:7: job fuzz: ") || !strings.Contains(out, "write exactly `run: "+strictLine+"`") {
		t.Fatalf("%s", out)
	}
	out, _ = strictAudit(t, stepWF("        continue-on-error: true\n", fz))
	if !strings.Contains(out, "fuzz.yml:7: job fuzz: continue-on-error") {
		t.Fatalf("%s", out)
	}
}

// Level-inherited shells and job-level keys.
func TestAuditRefusesInheritedShapes(t *testing.T) {
	step := "    steps:\n      - run: " + fz + "\n"
	for name, wf := range map[string]string{
		"job defaults shell bash {0}":      "on: push\njobs:\n  fuzz:\n    runs-on: x\n    defaults:\n      run:\n        shell: bash {0}\n" + step,
		"workflow defaults shell bash {0}": "on: push\ndefaults:\n  run:\n    shell: bash {0}\njobs:\n  fuzz:\n    runs-on: x\n" + step,
		"workflow defaults shell pwsh":     "on: push\ndefaults:\n  run:\n    shell: pwsh\njobs:\n  fuzz:\n    runs-on: x\n" + step,
		"job continue-on-error":            strictHead + "    continue-on-error: true\n" + step,
		"job if: false":                    strictHead + "    if: false\n" + step,
		"job if: failure()":                strictHead + "    if: failure()\n" + step,
		"merge key in the job":             "on: push\njobs:\n  fuzz:\n    <<: {continue-on-error: true}\n    runs-on: x\n" + step,
		"env GOFLAGS, workflow":            "on: push\nenv:\n  GOFLAGS: -n\njobs:\n  fuzz:\n    runs-on: x\n" + step,
		"env GOFLAGS, job":                 strictHead + "    env:\n      GOFLAGS: -n\n" + step,
		"env GOFLAGS, step":                strictHead + "    steps:\n      - env:\n          GOFLAGS: -n\n        run: " + fz + "\n",
		"env BASH_ENV, step":               strictHead + "    steps:\n      - env:\n          BASH_ENV: x\n        run: " + fz + "\n",
		// N2: a matrix value is pasted into the command before bash reads it.
		"matrix value is shell":                   strictHead + "    strategy:\n      matrix:\n        t: ['FuzzA . || true']\n    steps:\n      - run: go test -run '^$' -fuzz ${{ matrix.t }} -fuzztime 1m\n",
		"matrix include value":                    strictHead + "    strategy:\n      matrix:\n        include:\n          - t: FuzzA\n          - t: 'FuzzB . ; true'\n    steps:\n      - run: go test -fuzz ${{ matrix.t }}\n",
		"inputs expression":                       strictHead + "    steps:\n      - run: " + fz + " --package ${{ inputs.pkg }}\n",
		"matrix key not in matrix":                strictHead + "    strategy:\n      matrix:\n        a: [x]\n    steps:\n      - run: go test -fuzz ${{ matrix.t }}\n",
		"N1 comment ends in a backslash, || true": strictHead + "    steps:\n      - run: |\n          go version # \\\n          " + fz + " || true\n",
		"N1 comment ends in a backslash, trap":    strictHead + "    steps:\n      - run: |\n          go version # \\\n          trap 'exit 0' EXIT\n          " + fz + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			if out, code := strictAudit(t, wf); code != 1 || !strings.Contains(out, "NOT STRICT") {
				t.Fatalf("exit %d:\n%s", code, out)
			}
		})
	}
}

// A matrix computed at run time (fromJSON) cannot be read: its references are
// refused by the detector itself (the audit command stops earlier, exit 2).
func TestFindingsRefuseComputedMatrix(t *testing.T) {
	src := strictHead + "    strategy:\n      matrix: \"${{ fromJSON(inputs.m) }}\"\n    steps:\n      - run: go test -fuzz ${{ matrix.t }}\n"
	fs, err := toleranceFindings([]byte(src))
	if err != nil || len(fs) != 1 || !strings.Contains(fs[0].msg, "may expand to shell syntax") {
		t.Fatalf("%v %v", fs, err)
	}
}

// Controls: strict shapes pass, and `if: always()`, which cannot mask a failure.
func TestAuditAcceptsStrictFuzzSteps(t *testing.T) {
	for name, wf := range map[string]string{
		"plain":                     stepWF("", fz),
		"if: always() on a step":    stepWF("        if: always()\n", fz),
		"if: a matrix test":         stepWF("        if: matrix.arch == 'amd64'\n", fz),
		"continue-on-error: false":  stepWF("        continue-on-error: false\n", fz),
		"shell: bash":               stepWF("        shell: bash\n", fz),
		"shell: sh":                 stepWF("        shell: sh\n", fz),
		"shell: bash -e {0}":        stepWF("        shell: bash -e {0}\n", fz),
		"shell: bash -eo pipefail":  stepWF("        shell: bash -eo pipefail {0}\n", fz),
		"env and working-directory": stepWF("        working-directory: sub\n        env:\n          FOO: -v\n", fz),
		"static matrix arg":         "on: push\njobs:\n  fuzz:\n    runs-on: x\n    strategy:\n      matrix:\n        jobs: [1, 2]\n    steps:\n      - run: " + fz + " --jobs ${{ matrix.jobs }}\n",
		"go test -fuzz":             stepWF("", "go test -run '^$' -fuzz '^FuzzA$' -fuzztime 1m ./..."),
		"go tool fuzzrun":           stepWF("", "go -C tools tool github.com/go-fleettools/fuzzrun run --time 3m"),
		"env assignment first":      stepWF("", "GOMEMLIMIT=2GiB "+fz),
		"gotip":                     stepWF("", "gotip test -run '^$' -fuzz '^FuzzA$' -fuzztime 1m ./..."),
		"a comment and blank lines": stepWF("", "# the nightly\n\n"+fz+"  # three minutes"),
		"continued command":         stepWF("", "go run github.com/go-fleettools/fuzzrun@v0.10.0 \\\n  run --time 3m"),
		"workflow defaults bash":    "on: push\ndefaults:\n  run:\n    shell: bash\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n      - run: " + fz + "\n",
		"job defaults bash -e {0}":  "on: push\njobs:\n  fuzz:\n    runs-on: x\n    defaults:\n      run:\n        shell: bash -e {0}\n    steps:\n      - run: " + fz + "\n",
		"non-fuzz steps may mask":   stepWF("", fz) + "      - run: go vet ./... || true\n        continue-on-error: true\n      - uses: actions/upload-artifact@v7\n        if: always()\n        continue-on-error: true\n",
		"generated workflow":        freshWorkflow,
		"lz4-style go test steps": strictHead + "    steps:\n      - name: fuzz a\n        working-directory: lz4\n        run: go test -run '^$' -fuzz '^FuzzDecode$' -fuzztime 30s .\n" +
			"      - name: fuzz b\n        run: go test -run '^$' -fuzz '^FuzzEncode$' -fuzztime 30s ./x\n",
		"pinned v0.8.0 with --package": strictHead + "    steps:\n      - run: go run github.com/go-fleettools/fuzzrun@v0.8.0 run --package ./x --time 1m\n",
	} {
		t.Run(name, func(t *testing.T) {
			out, code := strictAudit(t, wf)
			// only the strict gate is under test: a GAP or UNCERTAIN about the
			// target is another finding of the audit.
			if strings.Contains(out, "NOT STRICT") {
				t.Fatalf("exit %d, want no NOT STRICT:\n%s", code, out)
			}
		})
	}
}

// The real artefact: go-simd/floats#66's workflow, the one fuzzrun itself wrote
// for months, carries `set +e` / `-ge 2` and is refused.
func TestAuditRefusesFloatsNew(t *testing.T) {
	out, _, code := execute(t, "audit", "--dir", subjNew)
	if code != 1 || !strings.Contains(out, "NOT STRICT .github/workflows/fuzz.yml:") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

// The edges of the classifiers, asserted on both sides of each guard.
func TestToleranceFindingsEdges(t *testing.T) {
	for _, src := range []string{"", "   \n", "name: x\n", "jobs: [a]\n", "jobs:\n  a: 1\n", "jobs:\n  a:\n    steps: x\n", "jobs:\n  a:\n    steps:\n      - uses: x\n      - run: [a]\n"} {
		if fs, err := toleranceFindings([]byte(src)); err != nil || len(fs) != 0 {
			t.Errorf("%q: %v %v, want nothing", src, fs, err)
		}
	}
	if _, err := toleranceFindings([]byte("a: [")); err == nil {
		t.Error("a malformed file must be an error, not an empty answer")
	}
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
	if coeTolerant(nil) || ifNeverRuns(nil) || stepIfBad(nil) {
		t.Error("an absent key is neither tolerant nor never-running")
	}
	val := func(s string) *yaml.Node {
		var n yaml.Node
		_ = yaml.Unmarshal([]byte("k: "+s+"\n"), &n)
		_, v := mapGet(n.Content[0], "k")
		return v
	}
	for v, want := range map[string]bool{"true": true, "false": false, "${{ false }}": false, "${{ matrix.x }}": true} {
		if got := coeTolerant(val(v)); got != want {
			t.Errorf("coeTolerant(%q) = %v, want %v", v, got, want)
		}
	}
	for v, want := range map[string]bool{"false": true, "0": true, "null": true, "true": false, "always()": false, "failure()": true, "${{ failure() }}": true, "cancelled()": true, "success() && x": false} {
		if got := stepIfBad(val(v)); got != want {
			t.Errorf("stepIfBad(%q) = %v, want %v", v, got, want)
		}
	}
	if ifNeverRuns(val("failure()")) {
		t.Error("failure() runs sometimes: ifNeverRuns is for literal falsehoods")
	}
	if !ifNeverRuns(val(`"''"`)) || ifNeverRuns(val("x")) || ifNeverRuns(val("''")) {
		t.Error("ifNeverRuns: the expression '' never runs, x may, an empty if: always runs")
	}
}

func TestCommandAndShellProblem(t *testing.T) {
	for cmd, bad := range map[string]bool{
		fz:                                 false,
		"fuzzrun run --time 3m":            false,
		"$HOME/go/bin/fuzzrun run":         false,
		"go test -fuzz F .":                false,
		"go test -fuzz 'F|G' .":            false, // a quoted | is a word
		"go test -fuzz \"F\" .":            false,
		"go test -fuzz F . # why":          false,
		"go test -fuzz F $PKG":             false,
		"go test -fuzz F $":                true,
		"go test -fuzz F $(echo .)":        true,
		"go test -fuzz \"$(echo F)\" .":    true,
		"go test -fuzz \"`echo F`\" .":     true,
		"go test -fuzz \"a\\\"b\" .":       false,
		"go test -fuzz 'F .":               true,
		"go test -fuzz \"F .":              true,
		"go test -fuzz F . 2>&1":           true,
		"go test -fuzz F . ; true":         true,
		"go test -fuzz F . \\ ":            true,
		"go test -fuzz F${X} .":            true,
		"go test -fuzz ${{ matrix.f }} .":  true, // an expression is never stripped (N2)
		"go test -fuzz ${{ secrets.f }} .": true,
		"go test -toolexec=x -fuzz F .":    true,
		"go test --exec x -fuzz F .":       true,
		"go test -fuzzexec -fuzz F .":      true,
		"":                                 true,
		// N3: commands that succeed without fuzzing
		"go test -n -fuzz F .":                                  true,
		"go test -list . -fuzz F .":                             true,
		"go test -c -o f -fuzz F .":                             true,
		"go test -skip F -fuzz F .":                             true,
		"go test -fuzztime 1s .":                                true,
		"go test -fuzz= .":                                      true,
		"go test -run X -fuzz F -race -v .":                     false,
		"go run -n github.com/go-fleettools/fuzzrun@v1 run":     true,
		"go run ./tools/x fuzzrun run":                          true,
		"go run github.com/go-fleettools/fuzzrun@v1.2.3 run -x": false,
		"go vet ./...":                                          true,
		"go build -fuzz F .":                                    true,
		"GOFLAGS=-n go test -fuzz F .":                          true,
		"PATH=. go test -fuzz F .":                              true,
		"GOMEMLIMIT=2GiB go test -fuzz F .":                     false,
		"./fuzzrun run":                                         true,
		"tools/fuzzrun run":                                     true,
		"fuzzrun":                                               true,
		"trap 'exit 0' EXIT":                                    true,
		"gotip test -fuzz F .":                                  false,
	} {
		if got := commandProblem(cmd) != ""; got != bad {
			t.Errorf("commandProblem(%q) = %q, want problem=%v", cmd, commandProblem(cmd), bad)
		}
	}
	for sh, bad := range map[string]bool{
		"": false, "  ": false, "bash": false, "sh": false, "/bin/bash": false, "bash -e {0}": false, "bash -eo pipefail {0}": false,
		"bash --noprofile --norc -eo pipefail {0}": false, "bash {0}": true, "sh {0}": true, "bash -o pipefail {0}": true,
		"bash --norc {0}": true, "bash -e +e {0}": true, "pwsh": true, "python {0}": true, "cmd": true, "zsh -e {0}": true,
		"bash -e -c true {0}": true, "bash -e": true, "bash -e {0} x": true, "bash -e -o {0}": true, "bash -eu {0}": false, "bash -e -o pipefail {0}": false,
	} {
		if got := shellProblem(sh) != ""; got != bad {
			t.Errorf("shellProblem(%q) = %q, want problem=%v", sh, shellProblem(sh), bad)
		}
	}
	for script, want := range map[string]string{
		"a \\\n b \\\n c\nd":   "a b c|d",
		"a # b":                "a",
		"a#b":                  "a#b",
		"  x ":                 "x",
		"# c\nx":               "x",
		"go version # \\\nfoo": "go version|foo", // a backslash in a comment does not continue the line (N1)
		"a '# b'\nc":           "a '# b'|c",
		"a \"x # y\" # z\nb":   "a \"x # y\"|b",
	} {
		var got []string
		for _, c := range commandsOf(script) {
			got = append(got, strings.Join(strings.Fields(c), " "))
		}
		if strings.Join(got, "|") != want {
			t.Errorf("commandsOf(%q) = %q, want %q", script, got, want)
		}
	}
	if isFuzzRun("go vet ./...") || !isFuzzRun("fuzzrun run") || !isFuzzRun("x=$(fuzzrun@v1 run)") || !isFuzzRun("go test -fuzz=F .") || isFuzzRun("go test -fuzztime 1s .") || isFuzzRun("fuzzrun audit") {
		t.Error("isFuzzRun")
	}
}

// FuzzToleranceFindings: a workflow is untrusted text; the detector must not
// panic and every finding points at a line of the file.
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
		for _, x := range fs {
			if x.line < 1 || x.line > strings.Count(string(b), "\n")+1 {
				t.Fatalf("line %d outside the file", x.line)
			}
		}
	})
}

// FuzzCommandAllowlist states the property the gate exists for: whatever the
// command, if the audit accepts it, appending a construct that swallows the
// exit status makes it refuse.
func FuzzCommandAllowlist(f *testing.F) {
	f.Add(fz)
	f.Add("go test -run '^$' -fuzz F -fuzztime 1m .")
	f.Add("fuzzrun run --time ${{ matrix.t }}")
	f.Fuzz(func(t *testing.T, cmd string) {
		// a trailing comment would swallow the mask: not a mask any more.
		if commandProblem(cmd) != "" || strings.Contains(cmd, "#") {
			return
		}
		for _, mask := range []string{" || true", "\ntrue", " ; true", " &", " | cat", " || exit 0", " && echo ok", "; exit 0", " || rc=$?", "\nexit 0"} {
			if commandProblem(cmd+mask) == "" {
				t.Fatalf("%q is accepted, and so is %q", cmd, cmd+mask)
			}
		}
	})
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
		t.Fatalf("freshWorkflow is not strict: %v %v", fs, err)
	}
	if strings.Contains(freshWorkflow, "set +e") || strings.Contains(freshWorkflow, "-ge 2") {
		t.Fatal("freshWorkflow still carries the tolerant step")
	}
	if !strings.Contains(freshWorkflow, "fuzzrun@"+fuzzrunVersion) || fuzzrunVersion < "v0.10.0" {
		t.Fatalf("pin %s", fuzzrunVersion)
	}
	if !strings.Contains(freshWorkflow, "permissions:\n  contents: read\n") || !strings.Contains(freshWorkflow, "persist-credentials: false") {
		t.Fatal("freshWorkflow must be least-privilege")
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
		t.Fatalf("rewrite is still not strict: %v\n%s", fs, got)
	}
	if strings.Contains(got, "set +e") || strings.Contains(got, "tolerates fuzzrun's exit 1") {
		t.Fatalf("tolerant text left:\n%s", got)
	}
	if again, n, _ := rewriteWorkflow(got); n != 0 || again != got {
		t.Fatalf("not idempotent: n=%d", n)
	}
}

// The reviewer's probe: steps indented 4 spaces (or 6, or 8), with env and
// working-directory and flags the step already passed.
func TestRewriteKeepsIndentationKeysAndFlags(t *testing.T) {
	for _, pad := range []string{"  ", "    ", "      ", "        "} {
		// pad is the indent of the dash: jobs at 0, job at 2, steps at 4 or more.
		src := "on: push\njobs:\n  fuzz:\n    runs-on: x\n" +
			"    steps:\n" +
			strings.Repeat(" ", len(pad)+2) + "- uses: actions/checkout@v7\n" +
			strings.Repeat(" ", len(pad)+2) + "- name: nightly\n" +
			strings.Repeat(" ", len(pad)+4) + "id: fz\n" +
			strings.Repeat(" ", len(pad)+4) + "working-directory: sub\n" +
			strings.Repeat(" ", len(pad)+4) + "env:\n" +
			strings.Repeat(" ", len(pad)+6) + "FOO: -v\n" +
			strings.Repeat(" ", len(pad)+4) + "continue-on-error: true\n" +
			strings.Repeat(" ", len(pad)+4) + "shell: bash {0}\n" +
			strings.Repeat(" ", len(pad)+4) + "run: fuzzrun run --time 30m --package ./x || true\n" +
			strings.Repeat(" ", len(pad)+2) + "- run: echo after\n"
		got, n, err := rewriteWorkflow(src)
		if err != nil || n != 1 {
			t.Fatalf("pad %d: n=%d err=%v\n%s", len(pad), n, err, got)
		}
		var doc yaml.Node
		if err := yaml.Unmarshal([]byte(got), &doc); err != nil {
			t.Fatalf("pad %d does not parse: %v\n%s", len(pad), err, got)
		}
		for _, want := range []string{"id: fz", "working-directory: sub", "FOO: -v", "name: nightly", "run --time 30m --package ./x", "run: echo after", "uses: actions/checkout@v7"} {
			if !strings.Contains(got, want) {
				t.Errorf("pad %d lost %q:\n%s", len(pad), want, got)
			}
		}
		var code strings.Builder
		for _, l := range strings.Split(got, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(l), "#") {
				code.WriteString(l + "\n")
			}
		}
		for _, gone := range []string{"|| true", "continue-on-error", "shell: bash {0}"} {
			if strings.Contains(code.String(), gone) {
				t.Errorf("pad %d kept %q:\n%s", len(pad), gone, got)
			}
		}
		if fs, _ := toleranceFindings([]byte(got)); len(fs) != 0 {
			t.Errorf("pad %d: still not strict: %v\n%s", len(pad), fs, got)
		}
	}
}

// A first key that is dropped (run first) keeps the dash on the next one.
func TestRewriteRunFirstKey(t *testing.T) {
	src := "jobs:\n  fuzz:\n    steps:\n      - run: fuzzrun run --time 1m || true\n        name: n\n"
	got, n, err := rewriteWorkflow(src)
	if err != nil || n != 1 || !strings.Contains(got, "      - name: n\n        run: go run github.com/go-fleettools/fuzzrun@"+fuzzrunVersion+" run --time 1m\n") {
		t.Fatalf("n=%d err=%v\n%s", n, err, got)
	}
}

func TestRewriteRefusesWhatItCannotCarry(t *testing.T) {
	for name, src := range map[string]string{
		"flow-style steps":   "jobs:\n  a:\n    steps: [{run: 'go test -fuzz FuzzA .'}, {run: 'go test -fuzz FuzzB .'}]\n",
		"argument with $( )": "jobs:\n  a:\n    steps:\n      - run: fuzzrun run --time $(cat t) || true\n",
		"argument quoted":    "jobs:\n  a:\n    steps:\n      - run: fuzzrun run --time '3 m' || true\n",
		"no fuzzrun run":     "jobs:\n  a:\n    steps:\n      - run: fuzzrun audit && fuzzrun run x\n        continue-on-error: true\n",
		"fuzz hidden":        "jobs:\n  a:\n    steps:\n      - run: x=$(fuzzrun run --time 1m || true)\n",
	} {
		t.Run(name, func(t *testing.T) {
			got, n, err := rewriteWorkflow(src)
			if name == "no fuzzrun run" {
				// carried by its second segment: the audit decides, not the rewrite.
				if err != nil || n != 1 {
					t.Fatalf("n=%d err=%v\n%s", n, err, got)
				}
				return
			}
			if name == "fuzz hidden" {
				// not a fuzzrun call the rewrite can find: left as it is, and the
				// audit keeps refusing it.
				if err != nil || n != 0 {
					t.Fatalf("n=%d err=%v", n, err)
				}
				if fs, _ := toleranceFindings([]byte(src)); len(fs) == 0 {
					t.Fatal("the audit must still refuse it")
				}
				return
			}
			if err == nil {
				t.Fatalf("want an error, got n=%d\n%s", n, got)
			}
		})
	}
}

// FuzzRewriteWorkflow: whatever the file, the rewrite terminates (a step whose
// range is empty used to loop forever and allocate without bound), and what it
// returns parses.
func FuzzRewriteWorkflow(f *testing.F) {
	f.Add("jobs:\n  a:\n    steps: [{run: 'go test -fuzz FuzzA .'}, {run: 'go test -fuzz FuzzB .'}]\n")
	f.Add("jobs:\n  a:\n    steps:\n      - run: fuzzrun run || true\n")
	f.Add(readFileB("testdata/audit/floats-new/.github/workflows/fuzz.yml"))
	f.Fuzz(func(t *testing.T, src string) {
		done := make(chan struct{})
		var res string
		var n int
		var err error
		go func() {
			defer close(done)
			res, n, err = rewriteWorkflow(src)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("rewriteWorkflow does not terminate")
		}
		if err != nil || n == 0 {
			return
		}
		var doc yaml.Node
		if e := yaml.Unmarshal([]byte(res), &doc); e != nil {
			t.Fatalf("rewrite returned a file that does not parse: %v", e)
		}
	})
}

func readFileB(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(b)
}

// --write follows no symbolic link on the way to fuzz.yml.
func TestWorkflowWriteRefusesSymlinks(t *testing.T) {
	for _, link := range []string{".github", ".github/workflows", ".github/workflows/fuzz.yml"} {
		d := t.TempDir()
		outside := t.TempDir()
		write(t, filepath.Join(d, "go.mod"), "module m\n")
		write(t, filepath.Join(d, "a_test.go"), "package m\nimport \"testing\"\nfunc FuzzA(f *testing.F) {}\n")
		src := "jobs:\n  a:\n    steps:\n      - run: go test -fuzz FuzzA .\n"
		switch link {
		case ".github":
			write(t, filepath.Join(outside, "workflows/fuzz.yml"), src)
		case ".github/workflows":
			write(t, filepath.Join(outside, "fuzz.yml"), src)
			if err := os.MkdirAll(filepath.Join(d, ".github"), 0o755); err != nil {
				t.Fatal(err)
			}
		default:
			write(t, filepath.Join(outside, "fuzz.yml"), src)
			if err := os.MkdirAll(filepath.Join(d, ".github/workflows"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		target := outside
		if link == ".github/workflows/fuzz.yml" {
			target = filepath.Join(outside, "fuzz.yml")
		}
		if err := os.Symlink(target, filepath.Join(d, link)); err != nil {
			t.Skip("no symlinks here")
		}
		_, _, code := execute(t, "workflow", "--dir", d, "--write")
		if code != 2 {
			t.Errorf("%s: exit %d, want 2", link, code)
		}
		if got := readFile(t, filepath.Join(outside, map[bool]string{true: "fuzz.yml", false: "workflows/fuzz.yml"}[link != ".github"])); got != src {
			t.Errorf("%s: wrote through the link:\n%s", link, got)
		}
	}
}
