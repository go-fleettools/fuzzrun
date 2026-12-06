package main

import (
	"os"
	"testing"
)

// TestMain leaves out the "a fuzzing job must upload the crasher" finding: most
// fixtures of this package are about something else and carry no upload step.
// The tests of that finding turn it back on with withCrasherUpload.
func TestMain(m *testing.M) {
	needCrasherUpload = false
	os.Exit(m.Run())
}

// withCrasherUpload turns the missing-upload finding on for one test.
func withCrasherUpload(t *testing.T) {
	t.Helper()
	needCrasherUpload = true
	t.Cleanup(func() { needCrasherUpload = false })
}
