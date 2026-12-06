package main

import (
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"
)

// ⛔ `go test` runs in its own process group (ownProcessGroup), so a ^C or a
// SIGTERM sent to fuzzrun no longer reaches it: without a handler fuzzrun died
// and left the test binary and its workers running, bounded by nothing. The
// live commands are registered here and killed, group and all, when a signal
// arrives; fuzzrun then exits non-zero.

var live = struct {
	sync.Mutex
	cmds map[*exec.Cmd]struct{}
}{cmds: map[*exec.Cmd]struct{}{}}

func registerLive(c *exec.Cmd) {
	live.Lock()
	live.cmds[c] = struct{}{}
	live.Unlock()
}

func unregisterLive(c *exec.Cmd) {
	live.Lock()
	delete(live.cmds, c)
	live.Unlock()
}

// killLive kills the process group of every registered command.
func killLive() {
	live.Lock()
	defer live.Unlock()
	for c := range live.cmds {
		if c.Process != nil {
			_ = killProcessGroup(c)
		}
	}
}

// exitOnSignal waits for one signal on ch, kills every live group and calls
// exit(code): 130 for SIGINT, 143 for SIGTERM. It returns when ch yields or
// stop is closed.
func exitOnSignal(ch <-chan os.Signal, stop <-chan struct{}, exit func(int)) {
	select {
	case s := <-ch:
		killLive()
		if s == syscall.SIGTERM {
			exit(143)
			return
		}
		exit(130)
	case <-stop:
	}
}

// watchSignals installs the handler for SIGINT and SIGTERM and returns the
// function that removes it.
func watchSignals() func() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	stop := make(chan struct{})
	go exitOnSignal(ch, stop, osExit)
	return func() {
		signal.Stop(ch)
		close(stop)
	}
}
