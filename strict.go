package main

import (
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// ⛔ A FUZZ STEP IS STRICT OR IT IS REFUSED: AN ALLOWLIST, NOT A LIST OF MASKS.
//
// Since v0.7.0 fuzzrun exits 1 for a CRASH or an unexplained FAIL, 0 for the
// benign -fuzztime deadline, 2 for a run that could not be made. The workflow
// older versions of `fuzzrun workflow` wrote (go-simd/floats#66) tolerated exit
// 1 (`set +e` ... `if [ "$status" -ge 2 ]`), so a nightly that FOUND a crasher
// finished green: go-authn/scim FuzzFoldKey, 2026-12-03.
//
// The first version of this gate listed the shapes that swallow a status
// (`|| true`, `-ge 2`, ...). Shell has unboundedly many (`|| rc=$?`,
// `|| { ...; }`, `$(fuzz || true)`, `! fuzz`, `fuzz &`, `trap 'exit 0' EXIT`, a
// `bash {0}` shell with no -e, ...), and one real instance (go-fft/fft ci.yml
// `... || test "$(go env GOARCH)" != amd64`) went through it (fuzzrun#28 review).
// So the gate is inverted and fails closed. A step that runs fuzzrun or
// `go test -fuzz` is ACCEPTED only when ALL hold:
//
//  1. its run: is ONE simple command (commandProblem): `go ...` or `fuzzrun ...`,
//     arguments only words, flags, quotes, $NAME and ${{ matrix.* / inputs.* }};
//  2. the effective shell (step, else job defaults.run.shell, else workflow
//     defaults.run.shell) is the default, bash, sh, or has -e (shellProblem);
//  3. neither the step nor its job has a continue-on-error other than false, and
//     neither has an if: that never runs (the step's if: may not be failure() or
//     cancelled() either: it would run only after another step failed).
//
// Everything else is `NOT STRICT file:line: <why>`, with the exact line to write.
// `if: always()` stays allowed: a failed step still fails its job (GitHub
// workflow syntax); only continue-on-error prevents that.

// finding is one non-strict construct, at a line of the workflow file.
type finding struct {
	line int
	msg  string
}

// strictLine is the run: the generator writes and the audit asks for.
const strictLine = "go run github.com/go-fleettools/fuzzrun@" + fuzzrunVersion + " run --time 3m --jobs 2 --parallel 2 --logs fuzz-logs"

var (
	assignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	okExpr     = regexp.MustCompile(`\$\{\{\s*(matrix|inputs)\.[A-Za-z0-9_.-]+\s*\}\}`)
	// a step is a fuzz step when it names fuzzrun before a `run` word, or passes
	// -fuzz: deliberately wide (it also sees fuzzrun inside $(...)).
	fuzzMention = regexp.MustCompile(`(?s)fuzzrun.*?\brun\b|(^|\s)-{1,2}fuzz(\s|=|$)`)
)

func resolve(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

func mapGet(m *yaml.Node, key string) (k, v *yaml.Node) {
	m = resolve(m)
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i], resolve(m.Content[i+1])
		}
	}
	return nil, nil
}

// exprText is a scalar with its ${{ }} wrapper removed.
func exprText(v *yaml.Node) string {
	s := strings.TrimSpace(v.Value)
	return strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(s, "${{"), "}}"))
}

// coeTolerant: a continue-on-error value that is not the literal false. An
// expression (`${{ matrix.experimental }}`) is tolerant until proven otherwise:
// it can be true, and the audit cannot evaluate it.
func coeTolerant(v *yaml.Node) bool {
	if v == nil {
		return false
	}
	s := exprText(v)
	return s != "" && s != "false"
}

func ifNeverRuns(v *yaml.Node) bool {
	if v == nil {
		return false
	}
	s := exprText(v)
	return s == "false" || s == "0" || s == "''" || s == "null"
}

// stepIfBad: an if: on the fuzz step that makes it never run, or run only after
// another step failed.
func stepIfBad(v *yaml.Node) bool {
	if v == nil {
		return false
	}
	s := exprText(v)
	return ifNeverRuns(v) || strings.Contains(s, "failure()") || strings.Contains(s, "cancelled()")
}

// logicalLines joins backslash continuations; each line carries the index of its
// first physical line.
func logicalLines(script string) (lines []string, first []int) {
	phys := strings.Split(script, "\n")
	for i := 0; i < len(phys); i++ {
		start := i
		var sb strings.Builder
		cur := phys[i]
		for {
			t := strings.TrimRight(cur, " \t")
			if strings.HasSuffix(t, "\\") && i+1 < len(phys) {
				sb.WriteString(strings.TrimSuffix(t, "\\"))
				sb.WriteByte(' ')
				i++
				cur = strings.TrimSpace(phys[i])
				continue
			}
			sb.WriteString(cur)
			break
		}
		lines = append(lines, sb.String())
		first = append(first, start)
	}
	return lines, first
}

func stripComment(s string) string {
	if i := strings.Index(s, " #"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// isFuzzRun: the script runs, or may run, fuzzrun or `go test -fuzz`.
func isFuzzRun(script string) bool {
	invs, fz, _ := scanRun(script)
	return len(invs) > 0 || fz || fuzzMention.MatchString(script)
}

// commandProblem reports why a run: script is not ONE simple command, or "".
func commandProblem(script string) string {
	lines, _ := logicalLines(script)
	var cmds []string
	for _, l := range lines {
		if t := stripComment(l); t != "" && !strings.HasPrefix(t, "#") {
			cmds = append(cmds, t)
		}
	}
	if len(cmds) != 1 {
		return fmt.Sprintf("the run: holds %d commands, not one: anything around the fuzz command can swallow its exit status", len(cmds))
	}
	cmd := okExpr.ReplaceAllString(cmds[0], "X")
	if strings.Contains(cmd, "${{") {
		return "an expression other than matrix.* or inputs.* in the command"
	}
	var quote byte
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case quote == '"':
			switch {
			case c == '"':
				quote = 0
			case c == '`' || (c == '$' && i+1 < len(cmd) && cmd[i+1] == '('):
				return "a command substitution in the command"
			case c == '\\':
				i++
			}
		case c == '\'' || c == '"':
			quote = c
		case strings.IndexByte("|&;!`<>{}()\\", c) >= 0:
			return fmt.Sprintf("%q is shell syntax: it can swallow the exit status", string(c))
		case c == '$':
			if i+1 >= len(cmd) || !(cmd[i+1] == '_' || cmd[i+1] >= 'A' && cmd[i+1] <= 'Z' || cmd[i+1] >= 'a' && cmd[i+1] <= 'z') {
				return "a $ that is not $NAME in the command"
			}
		}
	}
	if quote != 0 {
		return "an unterminated quote in the command"
	}
	ws := words(cmd)
	// leading NAME=value words are the command's environment: they cannot
	// change its exit status (a substitution in one was refused above).
	for len(ws) > 0 && assignment.MatchString(ws[0]) {
		ws = ws[1:]
	}
	if len(ws) == 0 || (ws[0] != "go" && ws[0] != "gotip" && programName(ws[0]) != "fuzzrun") {
		return fmt.Sprintf("the command starts with %q, not go or fuzzrun", firstWord(ws))
	}
	for _, w := range ws {
		name := strings.TrimLeft(w, "-")
		name, _, _ = strings.Cut(name, "=")
		if w != name && (name == "exec" || name == "toolexec") {
			return "a -exec/-toolexec program wraps the fuzz run"
		}
	}
	return ""
}

func firstWord(ws []string) string {
	if len(ws) == 0 {
		return ""
	}
	return ws[0]
}

// shellProblem reports why a shell: value can lose the fuzz command's failure,
// or "". Empty is the default (bash -e on Linux and macOS, pwsh on Windows:
// one native command's exit status is the step's in both).
func shellProblem(shell string) string {
	shell = strings.TrimSpace(shell)
	if shell == "" {
		return ""
	}
	ws := words(shell)
	if len(ws) == 0 {
		return ""
	}
	prog := programName(ws[0])
	if prog != "bash" && prog != "sh" {
		return fmt.Sprintf("shell %q: only the default, bash and sh keep a failing command's status", shell)
	}
	if len(ws) == 1 {
		return ""
	}
	// bash "{0}" runs the file as is: errexit must be asked for, and never undone.
	e := false
	for _, w := range ws[1:] {
		switch {
		case strings.HasPrefix(w, "+"):
			return fmt.Sprintf("shell %q turns an option off", shell)
		case strings.HasPrefix(w, "-") && !strings.HasPrefix(w, "--") && strings.Contains(w, "e"):
			e = true
		}
	}
	if !e {
		return fmt.Sprintf("shell %q runs without -e: a failing command does not stop the step", shell)
	}
	return ""
}

func defaultShell(n *yaml.Node) string {
	_, d := mapGet(n, "defaults")
	_, r := mapGet(d, "run")
	if _, s := mapGet(r, "shell"); s != nil {
		return s.Value
	}
	return ""
}

// toleranceFindings parses one workflow and returns its non-strict fuzz steps.
func toleranceFindings(src []byte) ([]finding, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return nil, nil
	}
	top := doc.Content[0]
	wfShell := defaultShell(top)
	_, jobs := mapGet(top, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return nil, nil
	}
	var out []finding
	for ji := 0; ji+1 < len(jobs.Content); ji += 2 {
		job := resolve(jobs.Content[ji+1])
		jname := jobs.Content[ji].Value
		_, steps := mapGet(job, "steps")
		if steps == nil || steps.Kind != yaml.SequenceNode {
			continue
		}
		jobShell := defaultShell(job)
		if jobShell == "" {
			jobShell = wfShell
		}
		jobFuzz := false
		for _, st := range steps.Content {
			st = resolve(st)
			rk, run := mapGet(st, "run")
			if run == nil || !isFuzzRun(run.Value) {
				continue
			}
			jobFuzz = true
			where := "job " + jname + ": "
			if why := commandProblem(run.Value); why != "" {
				out = append(out, finding{rk.Line, where + why + "; write exactly `run: " + strictLine + "`"})
			}
			shell := jobShell
			if _, s := mapGet(st, "shell"); s != nil {
				shell = s.Value
			}
			if why := shellProblem(shell); why != "" {
				out = append(out, finding{rk.Line, where + why})
			}
			if k, v := mapGet(st, "continue-on-error"); coeTolerant(v) {
				out = append(out, finding{k.Line, where + "continue-on-error on the fuzz step: it cannot fail the job"})
			}
			if k, v := mapGet(st, "if"); stepIfBad(v) {
				out = append(out, finding{k.Line, where + "the fuzz step's if: never runs it, or runs it only after another step failed"})
			}
		}
		if jobFuzz {
			if k, v := mapGet(job, "continue-on-error"); coeTolerant(v) {
				out = append(out, finding{k.Line, "job " + jname + ": continue-on-error on a job that fuzzes: no step of it can fail it"})
			}
			if k, v := mapGet(job, "if"); ifNeverRuns(v) {
				out = append(out, finding{k.Line, "job " + jname + ": the job's if: never runs it"})
			}
		}
	}
	return out, nil
}
