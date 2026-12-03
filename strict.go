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

// commandsOf splits a script into its commands the way bash reads it: a newline
// outside quotes ends a command, a backslash-newline outside quotes and outside a
// comment continues it, and a # at the start of a word (outside quotes) begins a
// comment that runs to the end of the physical line, a trailing backslash of the
// comment included (it does NOT continue the line: `go version # \` then a second
// line runs the second line, fuzzrun#28 review N1). Comments are dropped.
func commandsOf(script string) []string {
	var cmds []string
	var cur strings.Builder
	var quote byte
	flush := func() {
		if t := strings.TrimSpace(cur.String()); t != "" {
			cmds = append(cmds, t)
		}
		cur.Reset()
	}
	for i := 0; i < len(script); i++ {
		c := script[i]
		switch {
		case quote == '\'':
			cur.WriteByte(c)
			if c == '\'' {
				quote = 0
			}
		case quote == '"':
			cur.WriteByte(c)
			if c == '\\' && i+1 < len(script) {
				i++
				cur.WriteByte(script[i])
			} else if c == '"' {
				quote = 0
			}
		case c == '\\' && i+1 < len(script) && script[i+1] == '\n':
			i++
			cur.WriteByte(' ')
		case c == '\'' || c == '"':
			quote = c
			cur.WriteByte(c)
		case c == '#' && (cur.Len() == 0 || strings.HasSuffix(cur.String(), " ") || strings.HasSuffix(cur.String(), "\t")):
			for i+1 < len(script) && script[i+1] != '\n' {
				i++
			}
		case c == '\n':
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return cmds
}

// isFuzzRun: the script runs, or may run, fuzzrun or `go test -fuzz`.
func isFuzzRun(script string) bool {
	invs, fz, _ := scanRun(script)
	return len(invs) > 0 || fz || fuzzMention.MatchString(script)
}

// commandProblem reports why a run: script is not ONE simple command, or "".
func commandProblem(script string) string {
	if strings.Contains(script, "${{") {
		return exprProblem
	}
	return commandCore(script)
}

const exprProblem = "an expression in the command may expand to shell syntax (only a matrix value written in the file is checked, after substitution)"

// commandProblemIn: like commandProblem, but a ${{ matrix.KEY }} is allowed when
// the job's matrix is static and exact: the command is checked once per
// combination, with the value pasted in as GitHub does. Any other expression
// (inputs.*, a fromJSON matrix, an unknown key) is refused, never stripped.
func commandProblemIn(script string, combos []combination, exact bool) string {
	if !strings.Contains(script, "${{") {
		return commandCore(script)
	}
	if !exact || len(combos) == 0 {
		return exprProblem
	}
	for _, c := range combos {
		s, ok := substitute(script, c)
		if !ok {
			return exprProblem
		}
		if why := commandCore(s); why != "" {
			return why
		}
	}
	return ""
}

// commandCore judges a script that holds no expression.
func commandCore(script string) string {
	cmds := commandsOf(script)
	if len(cmds) != 1 {
		return fmt.Sprintf("the run: holds %d commands, not one: anything around the fuzz command can swallow its exit status", len(cmds))
	}
	cmd := cmds[0]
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
		name, _, _ := strings.Cut(ws[0], "=")
		if !allowedAssign[name] {
			return fmt.Sprintf("the %s= prefix can change what the command does (GOFLAGS=-n makes go test run nothing)", name)
		}
		ws = ws[1:]
	}
	return grammarProblem(ws)
}

// allowedAssign: the NAME=value prefixes that cannot change what runs.
var allowedAssign = map[string]bool{"GOMEMLIMIT": true, "GOMAXPROCS": true, "CGO_ENABLED": true, "GOAMD64": true}

// goTestValueOK / goTestBoolOK: the closed set of `go test` flags a fuzz step may
// pass. -n, -list, -c, -skip, -exec, -toolexec, -o, -json... are not in it: each
// can make the command succeed without fuzzing (fuzzrun#28 review N3).
var (
	goTestValueOK = map[string]bool{"run": true, "fuzz": true, "fuzztime": true, "fuzzminimizetime": true, "parallel": true, "timeout": true, "tags": true, "count": true, "cpu": true, "p": true}
	goTestBoolOK  = map[string]bool{"race": true, "v": true}
	fuzzrunPkg    = regexp.MustCompile(`^github\.com/go-fleettools/fuzzrun(/[A-Za-z0-9_./-]+)?@[A-Za-z0-9._-]+$`)
)

// grammarProblem: the command is `go test` with allowed flags and a -fuzz, `go
// run github.com/go-fleettools/fuzzrun@VERSION run ...`, or an installed
// fuzzrun (a bare name or an absolute / $NAME path, never a path in the
// repository) followed by run.
func grammarProblem(ws []string) string {
	if len(ws) == 0 {
		return `the command is empty after its NAME=value words`
	}
	switch {
	case ws[0] == "go" || ws[0] == "gotip":
		g := ws[1:]
		if len(g) > 2 && g[0] == "-C" { // go -C dir ...: the directory changes nothing about what runs
			g = g[2:]
		}
		switch {
		case len(g) > 0 && g[0] == "test":
			if why := goTestProblem(g[1:]); why != "" {
				return why
			}
		case ws[0] == "go" && len(g) > 2 && g[0] == "run" && fuzzrunPkg.MatchString(g[1]) && g[2] == "run":
		case ws[0] == "go" && len(g) > 2 && g[0] == "tool" && g[1] == "github.com/go-fleettools/fuzzrun" && g[2] == "run":
			// pinned by the module's go.mod and go.sum; a short name such as
			// `fuzzrun` resolves to whatever tool the repository declares.
		default:
			return "the go command is not `go test`, `go run github.com/go-fleettools/fuzzrun@VERSION run` or `go tool github.com/go-fleettools/fuzzrun run`"
		}
	case programName(ws[0]) == "fuzzrun" && (ws[0] == "fuzzrun" || strings.HasPrefix(ws[0], "/") || strings.HasPrefix(ws[0], "$")):
		if len(ws) < 2 || ws[1] != "run" {
			return "fuzzrun is not followed by run"
		}
	default:
		return fmt.Sprintf("the command starts with %q, not go or fuzzrun (a path in the repository is not trusted)", ws[0])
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

func goTestProblem(args []string) string {
	fuzz := false
	for i := 0; i < len(args); i++ {
		w := args[i]
		if !strings.HasPrefix(w, "-") {
			continue // a package
		}
		name, val, hasVal := strings.Cut(strings.TrimLeft(w, "-"), "=")
		switch {
		case goTestBoolOK[name]:
		case goTestValueOK[name]:
			if !hasVal {
				if i++; i >= len(args) {
					return fmt.Sprintf("go test -%s has no value", name)
				}
				val = args[i]
			}
			if name == "fuzz" {
				if val == "" {
					return "go test -fuzz has an empty value: nothing is fuzzed"
				}
				fuzz = true
			}
		default:
			return fmt.Sprintf("go test %s: only -run -fuzz -fuzztime -fuzzminimizetime -parallel -timeout -tags -race -v -count -cpu -p are allowed (others can make it succeed without fuzzing)", w)
		}
	}
	if !fuzz {
		return "go test without -fuzz fuzzes nothing"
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
	ws := words(strings.TrimSpace(shell))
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
	// bash "{0}" runs the file as is: errexit must be asked for, and never
	// undone. Only these words may sit between the shell and {0}: -c, +e, a
	// bare script word would each run something else (fuzzrun#28 review).
	if ws[len(ws)-1] != "{0}" {
		return fmt.Sprintf("shell %q does not end with {0}", shell)
	}
	e := false
	args := ws[1 : len(ws)-1]
	for i := 0; i < len(args); i++ {
		w := args[i]
		switch {
		case w == "--noprofile" || w == "--norc":
		case w == "-o" || (shortFlags.MatchString(w) && strings.HasSuffix(w, "o")):
			if i+1 >= len(args) || args[i+1] != "pipefail" {
				return fmt.Sprintf("shell %q: -o must be followed by pipefail", shell)
			}
			i++
			e = e || strings.Contains(w, "e")
		case shortFlags.MatchString(w):
			e = e || strings.Contains(w, "e")
		default:
			return fmt.Sprintf("shell %q: only -e, -u, -E, -o pipefail, --noprofile and --norc may precede {0}", shell)
		}
	}
	if !e {
		return fmt.Sprintf("shell %q runs without -e: a failing command does not stop the step", shell)
	}
	return ""
}

var shortFlags = regexp.MustCompile(`^-[eEu]+o?$`)

// decodeMatrix is a seam: a test forces a decode that fills raw and still fails.
var decodeMatrix = func(m *yaml.Node, raw *map[string]any) error { return m.Decode(raw) }

// jobCombinations decodes the job's static matrix; a matrix that is not a
// mapping (a fromJSON string) yields none, which commandProblemIn refuses.
func jobCombinations(job *yaml.Node) ([]combination, bool) {
	_, strat := mapGet(job, "strategy")
	_, m := mapGet(strat, "matrix")
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, false
	}
	var raw map[string]any
	if err := decodeMatrix(m, &raw); err != nil {
		return nil, false
	}
	return matrixCombinations(raw)
}

var hostileEnvNames = []string{"GOFLAGS", "PATH", "BASH_ENV", "ENV", "GOTOOLCHAIN", "GOENV", "GOROOT"}

// hostileEnv names the first env: variable of n that can redirect or neuter
// the fuzz command (GOFLAGS=-n makes go test run nothing), or "".
func hostileEnv(n *yaml.Node) string {
	_, env := mapGet(n, "env")
	if env == nil || env.Kind != yaml.MappingNode {
		return ""
	}
	for i := 0; i+1 < len(env.Content); i += 2 {
		for _, h := range hostileEnvNames {
			if env.Content[i].Value == h {
				return h
			}
		}
	}
	return ""
}

// mergeKey returns a << key anywhere under n, or nil.
func mergeKey(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == "<<" {
				return n.Content[i]
			}
		}
	}
	for _, c := range n.Content {
		if k := mergeKey(c); k != nil {
			return k
		}
	}
	return nil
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
		combos, exact := jobCombinations(job)
		for _, st := range steps.Content {
			st = resolve(st)
			rk, run := mapGet(st, "run")
			if run == nil || !isFuzzRun(run.Value) {
				continue
			}
			jobFuzz = true
			where := "job " + jname + ": "
			for _, scope := range []*yaml.Node{top, job, st} {
				if name := hostileEnv(scope); name != "" {
					out = append(out, finding{rk.Line, where + "env " + name + " changes what the fuzz command does"})
				}
			}
			if why := commandProblemIn(run.Value, combos, exact); why != "" {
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
			if k, v := mapGet(job, "if"); stepIfBad(v) {
				out = append(out, finding{k.Line, "job " + jname + ": the job's if: never runs it, or runs it only after another job failed"})
			}
			if k := mergeKey(job); k != nil {
				out = append(out, finding{k.Line, "job " + jname + ": a << merge key in a job that fuzzes: the audit does not follow it"})
			}
		}
	}
	return out, nil
}
