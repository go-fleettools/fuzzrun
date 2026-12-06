package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Mutation-sweep tests for workflow.go (fuzzrun#36 round 2): every guard is
// asserted on both sides, by its own message.

var stepLines = []string{"- a: 1\n", "  b: 2\n", "  c: 3\n", "  d: 4\n", "  e: 5\n"}

func scalar(v string, line int) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Value: v, Line: line, Column: 3}
}

// mapAt builds a block mapping starting on line 1 with one key per given line.
func mapAt(keyLines ...int) *yaml.Node {
	n := &yaml.Node{Kind: yaml.MappingNode, Line: 1, Column: 3}
	for i, l := range keyLines {
		n.Content = append(n.Content, scalar(string(rune('a'+i)), l), scalar("v", l))
	}
	return n
}

// stepOf parses a one-step sequence and returns its lines and the step node.
func stepOf(t *testing.T, text string) ([]string, *yaml.Node) {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatal(err)
	}
	all := strings.SplitAfter(text, "\n")
	return all[:len(all)-1], doc.Content[0].Content[0]
}

func wantErr(t *testing.T, what string, err error, msg string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), msg) {
		t.Errorf("%s: want an error containing %q, got %v", what, msg, err)
	}
}

// Both step writers refuse a step that is not a block mapping with keys, each
// condition alone, and never panic.
func TestStepWritersRefuseWhatIsNotABlockMapping(t *testing.T) {
	flow := func() ([]string, *yaml.Node) { return stepOf(t, "- {a: 1}\n") }
	empty := &yaml.Node{Kind: yaml.MappingNode, Line: 1, Column: 3}
	notMap := &yaml.Node{Kind: yaml.ScalarNode, Line: 1, Column: 3, Content: []*yaml.Node{scalar("a", 1), scalar("v", 1)}}
	call := map[string]func(l []string, st *yaml.Node) error{
		"patchStep": func(l []string, st *yaml.Node) error {
			_, err := patchStep(l, st, len(l), map[string]string{"if": "x"}, nil)
			return err
		},
		"rebuildStep": func(l []string, st *yaml.Node) error {
			_, err := rebuildStep(l, st, len(l), "fuzzrun run", false)
			return err
		},
	}
	for name, f := range call {
		fl, fst := flow()
		noPanic(t, name+" flow", func() { wantErr(t, name+" flow", f(fl, fst), "flow style") })
		noPanic(t, name+" empty", func() { wantErr(t, name+" empty", f(stepLines, empty), "flow style") })
		noPanic(t, name+" not a mapping", func() { wantErr(t, name+" scalar", f(stepLines, notMap), "flow style") })
		noPanic(t, name+" valid", func() {
			if err := f(stepLines, mapAt(1, 2, 3, 4, 5)); err != nil {
				t.Errorf("%s valid: %v", name, err)
			}
		})
	}
}

func TestStepWritersRefuseAStepNotStartingWithADash(t *testing.T) {
	// the mapping sits on line 2, the `- ` on line 1.
	l, st := stepOf(t, "-\n  a: 1\n  b: 2\n")
	_, err := patchStep(l, st, len(l), map[string]string{"if": "x"}, nil)
	wantErr(t, "patchStep", err, "does not start with `- key:`")
	_, err = rebuildStep(l, st, len(l), "fuzzrun run", false)
	wantErr(t, "rebuildStep", err, "does not start with `- key:`")
	// a `- ` line whose first key is on another line (a tag on the dash line).
	l, st = stepOf(t, "- !!map\n  a: 1\n")
	_, err = patchStep(l, st, len(l), map[string]string{"if": "x"}, nil)
	wantErr(t, "patchStep tag", err, "does not start with `- key:`")
	_, err = rebuildStep(l, st, len(l), "fuzzrun run", false)
	wantErr(t, "rebuildStep tag", err, "does not start with `- key:`")
	// the plain step is accepted.
	l, st = stepOf(t, "- a: 1\n  b: 2\n")
	if _, err = patchStep(l, st, len(l), map[string]string{"if": "x"}, nil); err != nil {
		t.Errorf("plain step: %v", err)
	}
}

func TestStepWritersRefuseAnImpossibleLayout(t *testing.T) {
	// two keys on one line: the first one's range is empty.
	top := map[string]string{"if": "x"}
	patch := func(n *yaml.Node, end int) func() error {
		return func() error { _, err := patchStep(stepLines, n, end, top, nil); return err }
	}
	rebuild := func(n *yaml.Node, end int) func() error {
		return func() error { _, err := rebuildStep(stepLines, n, end, "x", false); return err }
	}
	const msg = "layout cannot be rewritten"
	refuses(t, "patchStep same line", msg, patch(mapAt(1, 1), len(stepLines)))
	refuses(t, "rebuildStep same line", msg, rebuild(mapAt(1, 1), len(stepLines)))
	// a key that ends past the step's end.
	refuses(t, "patchStep past end", msg, patch(mapAt(1, 5), 2))
	refuses(t, "rebuildStep past end", msg, rebuild(mapAt(1, 5), 2))
	// a descending key.
	refuses(t, "patchStep descending", msg, patch(mapAt(1, 4, 2), len(stepLines)))
	refuses(t, "rebuildStep descending", msg, rebuild(mapAt(1, 4, 2), len(stepLines)))
	// the same keys in order are fine, the last one ending exactly at end.
	accepts(t, "patchStep ordered", patch(mapAt(1, 2, 5), 5))
	accepts(t, "rebuildStep ordered", rebuild(mapAt(1, 2, 5), 5))
}

// refuses runs f, which must return an error containing msg; a crash behind
// the guard is an assertion too, never the end of the test binary.
func refuses(t *testing.T, what, msg string, f func() error) {
	t.Helper()
	noPanic(t, what, func() { wantErr(t, what, f(), msg) })
}

func accepts(t *testing.T, what string, f func() error) {
	t.Helper()
	noPanic(t, what, func() {
		if err := f(); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	})
}

func TestPatchWithRefusesEachUnwritableWith(t *testing.T) {
	chunk := []string{"with:\n", "  a: 1\n", "  b: 2\n"}
	set := map[string]string{"a": "9"}
	ok := func() *yaml.Node {
		n := mapAt(2, 3)
		n.Line = 1
		return n
	}
	if out, err := patchWith(chunk, ok(), 0, set); err != nil || !strings.Contains(strings.Join(out, ""), "  a: 9\n") || !strings.Contains(strings.Join(out, ""), "  b: 2\n") {
		t.Fatalf("a with: of two keys: %v %v", out, err)
	}
	notMap := ok()
	notMap.Kind = yaml.ScalarNode
	flow := ok()
	flow.Style = yaml.FlowStyle
	empty := &yaml.Node{Kind: yaml.MappingNode, Line: 1, Column: 3}
	inline := mapAt(1, 2) // the first key on the line of `with:` itself
	for name, w := range map[string]*yaml.Node{"not a mapping": notMap, "flow": flow, "empty": empty, "inline": inline} {
		noPanic(t, name, func() {
			_, err := patchWith(chunk, w, 0, set)
			wantErr(t, name, err, "cannot be rewritten")
		})
	}
	// a key on the line after `with:` is the smallest block mapping.
	with := func(c []string, n *yaml.Node) func() error {
		return func() error { _, err := patchWith(c, n, 0, set); return err }
	}
	accepts(t, "one key on the next line", with(chunk[:2], mapAt(2)))
	// ranges inside the chunk.
	refuses(t, "same line", "cannot be rewritten", with(chunk, mapAt(2, 2)))
	refuses(t, "past the chunk", "cannot be rewritten", with(chunk, mapAt(2, 9)))
	accepts(t, "in range", with(chunk, mapAt(2, 3)))
}

func TestPatchStepSurfacesTheErrorOfItsWith(t *testing.T) {
	l, st := stepOf(t, "- uses: x\n  with: {path: p}\n")
	out, err := patchStep(l, st, len(l), nil, map[string]string{"path": "q"})
	wantErr(t, "flow with", err, "with: of the step")
	if out != "" {
		t.Errorf("an error must come with no text, got %q", out)
	}
	l, st = stepOf(t, "- uses: x\n  with:\n    path: p\n")
	out, err = patchStep(l, st, len(l), nil, map[string]string{"path": "q"})
	if err != nil || !strings.Contains(out, "path: q") || strings.Contains(out, "path: p") {
		t.Errorf("block with: %q %v", out, err)
	}
}

func TestBadRange(t *testing.T) {
	for _, c := range []struct {
		start, end, last int
		bad              bool
	}{
		{3, 5, 0, false},
		{3, 5, 3, false}, // starts exactly where the last edit ended
		{3, 5, 4, true},  // overlaps
		{3, 3, 0, true},  // empty
		{3, 2, 0, true},  // backwards
		{3, 4, 0, false},
	} {
		if got := badRange(c.start, c.end, c.last); got != c.bad {
			t.Errorf("badRange(%d,%d,%d) = %v", c.start, c.end, c.last, got)
		}
	}
}

const wfHead = "name: fuzz\non: push\njobs:\n  fuzz:\n    runs-on: ubuntu-latest\n"

func TestRewriteRefusesWhatIsNotAWorkflow(t *testing.T) {
	for name, src := range map[string]string{
		"empty":    "",
		"sequence": "- a\n- b\n",
		"scalar":   "just text\n",
	} {
		noPanic(t, name, func() {
			_, n, err := rewriteLF(src, 1)
			wantErr(t, name, err, "not a workflow")
			if n != 0 {
				t.Errorf("%s: %d replaced", name, n)
			}
		})
	}
	for name, src := range map[string]string{
		"no jobs":       "name: x\n",
		"jobs null":     "jobs:\n",
		"jobs a list":   "jobs: [a]\n",
		"jobs a scalar": "jobs: x\n",
	} {
		noPanic(t, name, func() {
			_, _, err := rewriteLF(src, 1)
			wantErr(t, name, err, "no top-level jobs")
		})
	}
}

func TestRewriteCRLF(t *testing.T) {
	plain := "name: x\r\non: push\r\njobs:\r\n  a:\r\n    steps:\r\n      - run: echo hi\r\n"
	out, n, err := rewriteWorkflowFor(plain, 1)
	if err != nil || n != 0 || out != plain {
		t.Fatalf("nothing to replace: %q %d %v", out, n, err)
	}
	_, _, err = rewriteWorkflowFor("a: [\r\n", 1)
	if err == nil {
		t.Fatal("a CRLF file that does not parse must be an error")
	}
	out, n, err = rewriteWorkflowFor("", 1)
	if err == nil || out != "" || n != 0 {
		t.Fatalf("empty: %q %d %v", out, n, err)
	}
	fuzz := "name: x\r\non: push\r\njobs:\r\n  a:\r\n    steps:\r\n      - run: go test -run=NoSuchTest -fuzz=FuzzA -fuzztime=1m ./...\r\n"
	out, n, err = rewriteWorkflowFor(fuzz, 1)
	if err != nil || n != 1 || strings.Count(out, "\r\n") != strings.Count(out, "\n") || !strings.Contains(out, "fuzzrun") {
		t.Fatalf("a CRLF rewrite: %q %d %v", out, n, err)
	}
}

func TestRewriteUploadRefusals(t *testing.T) {
	fuzz := "      - run: go test -run=NoSuchTest -fuzz=FuzzA -fuzztime=1m ./...\n"
	// a flow steps list on one line: the upload's own range is empty.
	flowSteps := wfHead + "    steps: [{uses: actions/upload-artifact@v4, with: {path: testdata/fuzz}}, {run: \"go test -run=NoSuchTest -fuzz=FuzzA -fuzztime=1m ./...\"}]\n"
	_, _, err := rewriteLF(flowSteps, 1)
	wantErr(t, "one-line steps", err, "cannot be rewritten")
	// the upload step is met first and refused by its own message, not the fuzz step's.
	if err == nil || !strings.Contains(err.Error(), "the step's layout cannot be rewritten: edit it by hand") {
		t.Errorf("the upload step's range must be refused with its own message: %v", err)
	}

	// the crasher upload names the whole directory but its with: is a flow map.
	crasher := wfHead + "    steps:\n" + fuzz +
		"      - uses: actions/upload-artifact@v4\n        with: {name: x, path: testdata/fuzz}\n"
	_, _, err = rewriteLF(crasher, 1)
	wantErr(t, "crasher with", err, "with: of the step")

	// a logs upload already exists, so no second patch can raise the error: the
	// refusal must come from the first (crasher) patch and return no text.
	haveLogs := wfHead + "    steps:\n" + fuzz +
		"      - uses: actions/upload-artifact@v4\n        with: {name: x, path: testdata/fuzz}\n" +
		"      - uses: actions/upload-artifact@v4\n        if: always()\n        with:\n          path: fuzz-logs/\n"
	noPanic(t, "crasher patch refused", func() {
		out, n, err := rewriteLF(haveLogs, 1)
		wantErr(t, "crasher patch refused", err, "with: of the step")
		if out != "" || n != 0 {
			t.Errorf("a refused patch returned text %q (n=%d)", out, n)
		}
	})

	// the path needs no change and the if: is right, so the first patch writes
	// nothing and the logs step is the one that meets the flow with:.
	logs := wfHead + "    steps:\n" + fuzz +
		"      - uses: actions/upload-artifact@v4\n        if: failure() || cancelled()\n        with: {name: x, path: \"**/testdata/fuzz/**\"}\n"
	// The logs step is built from a template, not cloned from the crasher step, so
	// the crasher's flow with: cannot make it fail (and its id:/env: are not copied).
	out, _, err := rewriteLF(logs, 1)
	if err != nil || !strings.Contains(out, "path: fuzz-logs/") {
		t.Errorf("a template logs step needs no patch of the crasher's with: %v\n%s", err, out)
	}
}

func TestRefuseSymlinksReadError(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, ".github"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	noPanic(t, ".github is a file", func() {
		if err := refuseSymlinks(d); err == nil {
			t.Error(".github is a file: Lstat fails with ENOTDIR, which is not absence and must be returned")
		}
	})
	if err := refuseSymlinks(t.TempDir()); err != nil {
		t.Errorf("nothing there: %v", err)
	}
}
