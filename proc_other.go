//go:build !unix

package main

import (
	"os/exec"
	"strconv"
	"syscall"
)

// ownProcessGroup: no process groups here; the tree is killed by taskkill.
func ownProcessGroup() *syscall.SysProcAttr { return nil }

// killProcessGroup kills the tree rooted at cmd (the test binary and its fuzz
// workers, not only `go`) with `taskkill /T /F`, and falls back to killing the
// direct child. Not exercised by the test suite on a Windows host: the template
// is Linux-only.
func killProcessGroup(cmd *exec.Cmd) error {
	if err := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run(); err == nil {
		return nil
	}
	return cmd.Process.Kill()
}
