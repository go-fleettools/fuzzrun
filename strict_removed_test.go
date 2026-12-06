package main

import "testing"

// A key whose line lies before its step, or before the with: it belongs to, would
// be refused by a clause `s < st.Line-1` / `s < 0`. The clause is gone because
// the refusal of the key BEFORE it (its range e <= s) always fires first: the
// first key sits on the step's own line, and each later key starts where the
// previous range ended. These tests prove it: every descending key, wherever it
// sits, is refused by name and writes nothing.
func TestDescendingStepKeyIsRefusedByItsPredecessor(t *testing.T) {
	for _, idx := range []int{2, 4} { // the second and the third key
		l, st := stepOf(t, "- uses: x\n  with:\n    path: p\n  name: n\n")
		st.Content[idx].Line = 0
		noPanic(t, "descending step key", func() {
			out, err := patchStep(l, st, len(l), map[string]string{"name": "m"}, nil)
			wantErr(t, "descending step key", err, "layout cannot be rewritten")
			if out != "" {
				t.Errorf("an error must come with no text, got %q", out)
			}
		})
	}
}

func TestDescendingWithKeyIsRefusedByItsPredecessor(t *testing.T) {
	l, st := stepOf(t, "- uses: x\n  with:\n    path: p\n    q: r\n    s: t\n")
	w := st.Content[3]
	for _, idx := range []int{2, 4} { // the second and the third key of with:
		l2, st2 := stepOf(t, "- uses: x\n  with:\n    path: p\n    q: r\n    s: t\n")
		st2.Content[3].Content[idx].Line = 1
		noPanic(t, "descending with key", func() {
			out, err := patchStep(l2, st2, len(l2), nil, map[string]string{"path": "z"})
			wantErr(t, "descending with key", err, "with: of the step cannot be rewritten")
			if out != "" {
				t.Errorf("an error must come with no text, got %q", out)
			}
		})
	}
	// the untouched step is rewritten.
	out, err := patchStep(l, st, len(l), nil, map[string]string{"path": "z"})
	if err != nil || w == nil || out == "" {
		t.Errorf("an ordinary with: must be rewritten: %q %v", out, err)
	}
}

// A CRLF workflow with nothing to replace comes back byte for byte, and counts 0:
// the round trip LF -> CRLF restores the file, so no early return is needed for it.
func TestCRLFWorkflowWithNothingToReplaceIsUntouched(t *testing.T) {
	src := "name: x\r\non: push\r\njobs:\r\n  a:\r\n    runs-on: ubuntu-latest\r\n    steps:\r\n      - run: go build ./...\r\n"
	got, n, err := rewriteWorkflowFor(src, 3)
	if err != nil || n != 0 || got != src {
		t.Errorf("got %q, %d, %v", got, n, err)
	}
}
