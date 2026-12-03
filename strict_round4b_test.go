package main

import (
	"fmt"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Mutation survivors of round 4: each assertion holds one side of a guard.
func TestRound4GuardMessages(t *testing.T) {
	for _, c := range []struct{ cmd, want string }{
		{"", "is empty"},
		{"   ", "is empty"},
		{"go test -fuzz=F .\ngo version", "more than one line"},
		{"go test -fuzz=F .\rgo version", "more than one line"},
		{"go -C", "has no directory"},
		{"go -C ../x tool fuzzrun run", "must not leave the repository"},
		{"go -C -x tool fuzzrun run", "relative path"},
		{"go tool fuzzrun run --time", "has no value"},
		{"go tool fuzzrun run --time --jobs 2", "has no value"},
		{"go tool fuzzrun run --time=3m --dir ..", "module root"},
		{"go test -run=-x -fuzz=F .", "reads as a flag"},
		{"go test -fuzz=F -run -x .", "reads as a flag"},
		{"go test -run", "has no value"},
		{"go run github.com/go-fleettools/fuzzrun@v0.8.0 audit x", "go run is strict only"},
		{"go run example.com/x@v0.8.0 run x", "go run is strict only"},
		{"go run github.com/go-fleettools/fuzzrun@v0.6.9 run", "older than"},
	} {
		if got := commandProblem(c.cmd); !strings.Contains(got, c.want) {
			t.Errorf("commandProblem(%q) = %q, want %q", c.cmd, got, c.want)
		}
	}
	if got := commandCore(""); got != "the run: is empty" {
		t.Errorf("commandCore empty: %q", got)
	}
	if got := grammarProblem(nil); !strings.Contains(got, "empty") {
		t.Errorf("grammarProblem(nil): %q", got)
	}
	if shellProblem("") != "" || shellProblem("   ") != "" {
		t.Error("an empty shell is the default")
	}
}

// versionBelow reads a parse failure of either side as below (refused), even
// when the failure leaves a partly filled number.
func TestVersionBelowParseFailures(t *testing.T) {
	if !versionBelow("v9.x", "v0.7.0") {
		t.Error("a version that does not parse is below the floor")
	}
	if !versionBelow("v0.7.0", "v0.x") {
		t.Error("a floor that does not parse refuses")
	}
	if versionBelow("v0.7.0", "v0.7.0") || versionBelow("v0.8.0", "v0.7.0") || !versionBelow("v0.6.9", "v0.7.0") {
		t.Error("ordering")
	}
}

func rootOf(t *testing.T, src string) *yaml.Node {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Content[0]
}

// yamlTrick and mentionsFuzz are bounded, and a bound that is hit fails closed.
func TestYamlTrickBudgetFailsClosed(t *testing.T) {
	var b strings.Builder
	b.WriteString("steps:\n")
	for i := 0; i < 20100; i++ {
		fmt.Fprintf(&b, "  - run: go version %d\n", i)
	}
	big := rootOf(t, b.String())
	if yamlTrick(big) == nil {
		t.Error("a document past the node budget must read as a trick, not as clean")
	}
	if !mentionsFuzz(big) {
		t.Error("a document past the node budget must read as a fuzz job")
	}
	small := rootOf(t, "steps:\n  - run: go version\n")
	if yamlTrick(small) != nil || mentionsFuzz(small) {
		t.Error("a small clean document is neither")
	}
}

func TestMentionsFuzzFollowsAliasesAndNesting(t *testing.T) {
	doc := rootOf(t, "x: &f go tool fuzzrun run\nj:\n  - *f\nk:\n  - - deep\n    - go test -FUZZ=A .\nm:\n  - nothing here\n")
	get := func(key string) *yaml.Node {
		_, v := mapGet(doc, key)
		return v
	}
	if !mentionsFuzz(get("j")) {
		t.Error("an alias to a fuzz scalar is a fuzz mention")
	}
	if !mentionsFuzz(get("k")) {
		t.Error("a nested, upper-case mention is found")
	}
	if mentionsFuzz(get("m")) {
		t.Error("no mention")
	}
	if !mentionsFuzz(&yaml.Node{Kind: yaml.AliasNode}) {
		t.Error("a dangling alias reads as a mention (fail closed)")
	}
	if !mentionsFuzz(&yaml.Node{Kind: yaml.ScalarNode, Value: "fuzz"}) {
		t.Error("a plain scalar")
	}
	if !mentionsFuzz(&yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{{Kind: yaml.ScalarNode, Value: "a"}, {Kind: yaml.ScalarNode, Value: "fuzz"}}}) {
		t.Error("a scalar under a sequence")
	}
}
