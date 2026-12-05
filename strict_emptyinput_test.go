package main

import (
	"strings"
	"testing"
)

// Each guard below refuses an empty or short input; a mutant without it must
// fail an assertion that names the refusal, not crash somewhere downstream.
func TestEmptyShapesAreRefusedByName(t *testing.T) {
	run := fuzzrunModule + "@" + fuzzrunVersion
	cases := []struct {
		name string
		f    func() string
		want string
	}{
		{"empty command", func() string { return grammarProblem(nil) }, "empty after its NAME=value words"},
		{"go -C without a directory", func() string { return grammarProblem([]string{"go", "-C"}) }, "go -C has no directory"},
		{"go run of another package", func() string { return grammarProblem([]string{"go", "run", "example.com/x@v1.0.0", "run"}) }, "go run is strict only for"},
		{"go run without the run word", func() string { return grammarProblem([]string{"go", "run", run, "test"}) }, "go run is strict only for"},
		{"a flag without its value at the end", func() string { return fuzzrunFlagsProblem([]string{"--time"}) }, "--time has no value"},
		{"a flag whose value is a flag", func() string { return fuzzrunFlagsProblem([]string{"--time", "--jobs"}) }, "--time has no value"},
		{"go test flag without its value", func() string { return goTestProblem([]string{"-fuzz"}) }, "go test -fuzz has no value"},
	}
	for _, c := range cases {
		var got string
		noPanic(t, c.name, func() { got = c.f() })
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: got %q, want it to contain %q", c.name, got, c.want)
		}
	}
}

func TestEmptyShapesAreInert(t *testing.T) {
	noPanic(t, "ifNeverRuns", func() {
		if ifNeverRuns(nil) {
			t.Error("an absent if: never runs nothing")
		}
	})
	noPanic(t, "firstWord", func() {
		if w := firstWord(nil); w != "" {
			t.Errorf("firstWord(nil) = %q", w)
		}
	})
	noPanic(t, "uploadPath", func() {
		if p := uploadPath(parseStep(t, "- uses: actions/upload-artifact@v4\n")); p != "" {
			t.Errorf("a step without with: has path %q", p)
		}
		if p := uploadPath(parseStep(t, "- uses: actions/upload-artifact@v4\n  with:\n    name: x\n")); p != "" {
			t.Errorf("a with: without path has path %q", p)
		}
	})
}
