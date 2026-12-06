//go:build unix

package main

import (
	"errors"
	"os"
	"os/exec"
	"testing"
)

func TestKillProcessGroupOfAProcessThatIsGone(t *testing.T) {
	cmd := exec.Command("true")
	cmd.SysProcAttr = ownProcessGroup()
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	// the group of a reaped process no longer exists: exec.Cmd expects
	// os.ErrProcessDone from Cancel, not ESRCH.
	if err := killProcessGroup(cmd); !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("got %v, want os.ErrProcessDone", err)
	}
}
