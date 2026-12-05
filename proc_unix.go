//go:build unix

package main

import (
	"os/exec"
	"syscall"
)

// ownProcessGroup makes `go test` the leader of a new process group, so the
// kill at the budget reaches the test binary and its fuzz workers too.
func ownProcessGroup() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

// killProcessGroup sends SIGKILL to the whole group of cmd.
func killProcessGroup(cmd *exec.Cmd) error {
	return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}
