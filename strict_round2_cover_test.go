package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"
)

// Blocks of the round-2 files that no earlier test entered (covblocks).

func TestRunWithMaxLoadChecksTheLoadBeforeEachTarget(t *testing.T) {
	fakeGo(t, "echo 'fuzz: elapsed: 1s, execs: 10 (10/sec), new interesting: 0 (total: 1)'\nexit 0")
	d := goModule(t)
	old := loadAvg
	defer func() { loadAvg = old }()
	calls := 0
	loadAvg = func() (float64, error) { calls++; return 1, nil }
	out, errb, c := execute(t, "run", "--dir", d, "--time", "1x", "--jobs", "1", "--max-load", "4", "--logs", filepath.Join(t.TempDir(), "logs"))
	if c != 0 || !strings.Contains(out, "PASS ./. FuzzA") {
		t.Fatalf("status %d\n%s\n%s", c, out, errb)
	}
	// once to verify the bound, once before the target.
	if calls < 2 {
		t.Fatalf("the load was read %d time(s): the per-target check did not run", calls)
	}
}

func TestWaitForLoadUnreadableStartsTheTarget(t *testing.T) {
	old := loadAvg
	defer func() { loadAvg = old }()
	loadAvg = func() (float64, error) { return 0, errNoLoad }
	var errb bytes.Buffer
	var mu sync.Mutex
	returns(t, func() { waitForLoad(&errb, &mu, target{"./sub", "FuzzQ"}, 2) })
	for _, want := range []string{"load average unreadable", "no load", "./sub FuzzQ", "without the load check"} {
		if !strings.Contains(errb.String(), want) {
			t.Errorf("stderr lacks %q: %q", want, errb.String())
		}
	}
}

type loadErr struct{}

func (loadErr) Error() string { return "no load" }

var errNoLoad error = loadErr{}

func TestCommandCoreNamesACharacterOutsideTheAlphabet(t *testing.T) {
	for _, s := range []string{"go test -fuzz F *", "go test -fuzz F é", "go test -fuzz F ~"} {
		if got := commandCore(s); !strings.Contains(got, "outside the token alphabet") {
			t.Errorf("%q: %q", s, got)
		}
	}
	if got := commandCore("fuzzrun run --dir ."); got != "" && strings.Contains(got, "alphabet") {
		t.Errorf("a plain command is inside the alphabet: %q", got)
	}
}

func TestRebuildStepDropsABadIfAndKeepsTheRest(t *testing.T) {
	l, st := stepOf(t, "- name: my fuzz\n  if: failure()\n  env:\n    A: b\n  run: go test -fuzz F .\n")
	out, err := rebuildStep(l, st, len(l), "fuzzrun run", false)
	if err != nil || strings.Contains(out, "if:") || !strings.Contains(out, "name: my fuzz\n") || !strings.Contains(out, "    A: b\n") || !strings.Contains(out, "run: fuzzrun run\n") {
		t.Fatalf("%q %v", out, err)
	}
	// a good if: stays.
	l, st = stepOf(t, "- if: github.event_name == 'push'\n  run: go test -fuzz F .\n")
	if out, err = rebuildStep(l, st, len(l), "fuzzrun run", false); err != nil || !strings.Contains(out, "if: github.event_name == 'push'") {
		t.Fatalf("a good if: dropped: %q %v", out, err)
	}
}

func TestRebuildStepRenamesTheStepOnlyWhenAsked(t *testing.T) {
	l, st := stepOf(t, "- name: old name\n  run: go test -fuzz F .\n")
	out, err := rebuildStep(l, st, len(l), "fuzzrun run", true)
	if err != nil || !strings.Contains(out, "name: "+fuzzStepName+"\n") || strings.Contains(out, "old name") {
		t.Fatalf("rename: %q %v", out, err)
	}
	out, err = rebuildStep(l, st, len(l), "fuzzrun run", false)
	if err != nil || !strings.Contains(out, "name: old name\n") {
		t.Fatalf("no rename: %q %v", out, err)
	}
}

func TestRebuildStepQuotesACommandYamlWouldReadAsAMapping(t *testing.T) {
	l, st := stepOf(t, "- run: x\n")
	for _, cmd := range []string{"fuzzrun run --note a: b", "fuzzrun run # c", "fuzzrun run a:"} {
		out, err := rebuildStep(l, st, len(l), cmd, false)
		if err != nil || !strings.Contains(out, "run: |\n    "+cmd+"\n") {
			t.Errorf("%q: %q %v", cmd, out, err)
		}
		var back yaml.Node
		if err := yaml.Unmarshal([]byte(out), &back); err != nil {
			t.Errorf("%q does not parse: %v", cmd, err)
		}
	}
	out, _ := rebuildStep(l, st, len(l), "fuzzrun run --dir .", false)
	if !strings.Contains(out, "run: fuzzrun run --dir .\n") || strings.Contains(out, "|") {
		t.Errorf("a plain command is written inline: %q", out)
	}
}

func TestPatchStepAddsAWithWhenThereIsNone(t *testing.T) {
	l, st := stepOf(t, "- uses: actions/upload-artifact@v4\n")
	out, err := patchStep(l, st, len(l), nil, map[string]string{"path": "p/", "name": "n"})
	if err != nil {
		t.Fatal(err)
	}
	want := "- uses: actions/upload-artifact@v4\n  with:\n    name: n\n    path: p/\n"
	if out != want {
		t.Fatalf("got %q, want %q", out, want)
	}
}

func TestPatchWithAddsAKeyTheWithLacks(t *testing.T) {
	chunk := []string{"with:\n", "  a: 1\n"}
	out, err := patchWith(chunk, mapAt(2), 0, map[string]string{"z": "9", "a": "2"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(out, ""); got != "with:\n  a: 2\n  z: 9\n" {
		t.Fatalf("got %q", got)
	}
}

func TestRewriteGivesALogsUploadAnAlwaysIf(t *testing.T) {
	src := wfHead + "    steps:\n      - run: go test -run=NoSuchTest -fuzz=FuzzA -fuzztime=1m ./...\n" +
		"      - uses: actions/upload-artifact@v4\n        with:\n          name: logs\n          path: fuzz-logs/\n"
	out, n, err := rewriteLF(src, 1)
	if err != nil || n != 1 {
		t.Fatalf("%d %v\n%s", n, err, out)
	}
	if !strings.Contains(out, "        if: always()\n") {
		t.Fatalf("the logs upload has no `if: always()`:\n%s", out)
	}
	// one that already has it is left as it is.
	src = strings.Replace(src, "        with:\n          name: logs", "        if: always()\n        with:\n          name: logs", 1)
	out, _, err = rewriteLF(src, 1)
	if err != nil || strings.Count(out, "if: always()") != 1 {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestRewriteSkipsAJobWithNoSteps(t *testing.T) {
	src := "name: x\non: push\njobs:\n  empty:\n    runs-on: ubuntu-latest\n    steps: []\n  reuse:\n    uses: ./.github/workflows/other.yml\n  fuzz:\n    runs-on: ubuntu-latest\n    steps:\n      - run: go test -run=NoSuchTest -fuzz=FuzzA -fuzztime=1m ./...\n"
	out, n, err := rewriteLF(src, 1)
	if err != nil || n != 1 || !strings.Contains(out, "steps: []\n") || !strings.Contains(out, "uses: ./.github/workflows/other.yml\n") {
		t.Fatalf("%d %v\n%s", n, err, out)
	}
}

func TestWidePermissionsOfAnEmptyBlock(t *testing.T) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte("permissions:\njobs: {}\n"), &doc); err != nil {
		t.Fatal(err)
	}
	if widePermissions(doc.Content[0]) {
		t.Fatal("a null permissions: grants nothing")
	}
}

func TestPatchStepTerminatesALastLineThatHasNoNewline(t *testing.T) {
	l, st := stepOf(t, "- uses: actions/upload-artifact@v4\n  with:\n    name: n\n    path: p/\n")
	l[len(l)-1] = strings.TrimSuffix(l[len(l)-1], "\n")
	out, err := patchStep(l, st, len(l), map[string]string{"if": "always()"}, nil)
	if err != nil || !strings.Contains(out, "    path: p/\n  if: always()\n") || strings.Contains(out, "\n\n") {
		t.Fatalf("%q %v", out, err)
	}
}
