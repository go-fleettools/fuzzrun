package main

import "testing"

// withGate turns the strict gate on or off for one test and restores it.
func withGate(t *testing.T, on bool) {
	t.Helper()
	old := strictGate
	strictGate = on
	t.Cleanup(func() { strictGate = old })
}

// Round 4 (fuzzrun#28 reviews): the strict command is a closed list of forms.
func TestStrictClosedForms(t *testing.T) {
	refused := []string{
		// R1: a quote in the run: value.
		`go test -run "x\" -fuzz FuzzA ." .`,
		`go test -run=x -fuzz=FuzzA -fuzztime=1m "."`,
		// R2: backslash-newline then a comment, or any second line.
		"go test -fuzz=FuzzA \\\n# x\n.",
		"go test -fuzz=FuzzA .\ngo version",
		// R4: help, --dir outside the repo, $PWD, version floor, unknown flags.
		"go tool fuzzrun run --help",
		"go tool fuzzrun run -h",
		"go tool fuzzrun run --dir /tmp/elsewhere",
		"go tool fuzzrun run --dir ../other",
		"go tool fuzzrun run --dir=../other",
		"go tool fuzzrun run --nope=1",
		"$PWD/fuzzrun run",
		"$GITHUB_WORKSPACE/ci/fuzzrun run",
		"go run github.com/go-fleettools/fuzzrun/cmd/fuzzrun@v0.1.0 run",
		"go run github.com/go-fleettools/fuzzrun/cmd/fuzzrun@latest run",
		// go -C: relative and without ..
		"go -C ../x tool fuzzrun run",
		"go -C /abs tool fuzzrun run",
		// env assignments off the allowlist.
		"GOFLAGS=-exec=x go tool fuzzrun run",
		"PATH=x go tool fuzzrun run",
		// the $(...) form is not in the alphabet.
		`"$(go -C tools tool -n fuzzrun)" run`,
	}
	for _, c := range refused {
		if commandProblem(c) == "" {
			t.Errorf("accepted %q", c)
		}
	}
	accepted := []string{
		"go test -run=NoSuchTest -fuzz=FuzzA -fuzztime=1m .",
		"go tool fuzzrun run --time 30m",
		"go tool fuzzrun run --dir .",
		"go -C tools tool fuzzrun run --time 30m --package ./x",
		"go -C tools tool github.com/go-fleettools/fuzzrun run",
		"go run github.com/go-fleettools/fuzzrun/cmd/fuzzrun@v0.8.0 run --time 3m",
		"GOMEMLIMIT=2GiB go tool fuzzrun run",
	}
	for _, c := range accepted {
		if p := commandProblem(c); p != "" {
			t.Errorf("refused %q: %s", c, p)
		}
	}
}

func fuzzJob(extraJob, extraStep string) string {
	return "on: push\njobs:\n  fuzz:\n    runs-on: x\n" + extraJob +
		"    steps:\n      - run: go tool fuzzrun run --time 1m\n" + extraStep
}

func TestStrictWorkflowShapesRound4(t *testing.T) {
	notStrict := map[string]string{
		// R3: anchor, alias and merge key.
		"merge key step": "on: push\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n" +
			"      - &b\n        run: go version\n      - <<: *b\n        run: go tool fuzzrun run\n",
		"anchor in fuzz job": "on: push\njobs:\n  fuzz: &j\n    runs-on: x\n    steps:\n" +
			"      - run: go tool fuzzrun run --time 1m\n",
		"alias job": "on: push\njobs:\n  a: &j\n    runs-on: x\n    steps:\n      - run: go tool fuzzrun run --time 1m\n" +
			"  fuzz: *j\n",
		// R5: if: other than the three plain forms.
		"if event": fuzzJob("    if: github.event_name == 'never'\n", ""),
		// R6: shell as a path.
		"shell path": "on: push\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n" +
			"      - shell: ./ci/bash -e {0}\n        run: go tool fuzzrun run --time 1m\n",
		// R7: env not on the allowlist, any case.
		"env GOPROXY": fuzzJob("    env:\n      GOPROXY: x\n", ""),
		"env goflags": fuzzJob("    env:\n      goflags: -exec=x\n", ""),
	}
	for name, src := range notStrict {
		fs, err := toleranceFindings([]byte(src))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(fs) == 0 {
			t.Errorf("%s: judged strict", name)
		}
	}
	strict := map[string]string{
		"plain":      fuzzJob("", ""),
		"always":     fuzzJob("    if: always()\n", ""),
		"cancelled":  fuzzJob("    if: ${{ !cancelled() }}\n", ""),
		"shell bash": "on: push\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n      - shell: bash -e {0}\n        run: go tool fuzzrun run --time 1m\n",
		"env memory": fuzzJob("    env:\n      GOMEMLIMIT: 2GiB\n", ""),
	}
	for name, src := range strict {
		fs, err := toleranceFindings([]byte(src))
		if err != nil || len(fs) != 0 {
			t.Errorf("%s: err=%v findings=%v", name, err, fs)
		}
	}
}
