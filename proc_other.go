//go:build !unix

package main

import (
	"os/exec"
	"syscall"
)

// ownProcessGroup: no process groups here; only the direct child is killed.
func ownProcessGroup() *syscall.SysProcAttr { return nil }

func killProcessGroup(cmd *exec.Cmd) error { return cmd.Process.Kill() }
