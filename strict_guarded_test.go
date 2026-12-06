package main

import (
	"strings"
	"testing"
)

// A workflow is untrusted input: a crash in the audit is an error, not a dead
// process, and a crash inside a tool checker is reported the same way.
func TestAuditCrashIsAnError(t *testing.T) {
	fs, err := toleranceFindingsIn([]byte(toolWF("go tool fuzzrun run --time 3m")),
		func(dir, name string) string { panic("boom") })
	if err == nil || !strings.Contains(err.Error(), "internal error in the workflow audit: boom") || len(fs) != 0 {
		t.Fatalf("got %v, %v", fs, err)
	}
}

func TestGuardedKeepsAnOrdinaryError(t *testing.T) {
	var err error
	guarded(&err, "x", func() {})
	if err != nil {
		t.Fatalf("no panic must leave err alone, got %v", err)
	}
	guarded(&err, "the rewrite", func() { var m map[string]int; m["a"] = 1 })
	if err == nil || !strings.Contains(err.Error(), "internal error in the rewrite") {
		t.Fatalf("got %v", err)
	}
}
