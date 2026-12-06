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

// strictGate is a test seam: the coverage tests (matrix expansion, uncertain
// steps) read fixtures written in the shell forms the gate refuses, and switch
// the gate off to look at coverage alone. Nothing else assigns it.
var strictGate = true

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
	if dirExpression(script) {
		return "an expression in the -C directory: DIR must be a literal relative path, so the audit knows which directory is fuzzed"
	}
	if len(combos) > maxCombinations {
		return fmt.Sprintf("the matrix has %d combinations, more than the %d the audit expands", len(combos), maxCombinations)
	}
	for _, c := range combos {
		s, ok := substitute(script, c)
		if !ok {
			return exprProblem
		}
		// ⛔ round 8: the program word may itself be a matrix value (d = go): it is
		// judged as the literal it becomes, and any expression left before the
		// subcommand is refused.
		if exprBeforeSubcommand(leadProgram(script, c)) {
			return "an expression where a flag or the subcommand of go goes: it may supply -C or another subcommand"
		}
		if why := matrixValueProblem(script, c); why != "" {
			return why
		}
		if why := commandCore(s); why != "" {
			return why
		}
	}
	return ""
}

// ⛔ ROUND 4: NO SHELL IS PARSED. Three rounds each found a new disagreement
// between our tokeniser and bash (quotes, backslash-newline, comments). A run:
// is STRICT only when, trimmed, it is ONE physical line of space-separated
// tokens drawn from tokenAlphabet and it matches one of the canonical forms of
// grammarProblem exactly. A character outside the alphabet (a quote, a
// backslash, a #, a $, a tab, a Unicode space) is refused before any grammar,
// so there is nothing left for a tokeniser to get wrong.
var tokenAlphabet = regexp.MustCompile(`^[A-Za-z0-9._/@=:,+-]+$`)

// commandCore judges a script that holds no expression.
func commandCore(script string) string {
	s := strings.TrimSpace(script)
	if s == "" {
		return "the run: is empty"
	}
	if strings.ContainsAny(s, "\n\r") {
		return "the run: holds more than one line: anything around the fuzz command can swallow its exit status"
	}
	for _, r := range s {
		switch {
		case r == ' ' || r < 0x80 && tokenAlphabet.MatchString(string(r)):
		case strings.ContainsRune("|&;!`<>{}()", r):
			return fmt.Sprintf("%q is shell syntax: it can swallow the exit status", string(r))
		case r == '\\' || r == '\'' || r == '"' || r == '#' || r == '$':
			return fmt.Sprintf("%q is not allowed in a strict command: no quote, backslash, comment or expansion (only ${{ matrix.KEY }} with a literal value)", string(r))
		default:
			return fmt.Sprintf("%q is outside the token alphabet [A-Za-z0-9._/@=:,+-]", string(r))
		}
	}
	var ws []string
	for _, w := range strings.Split(s, " ") {
		if w != "" {
			ws = append(ws, w)
		}
	}
	// leading NAME=value words are the command's environment (allowlist only).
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
	fuzzrunPkg    = regexp.MustCompile(`^github\.com/go-fleettools/fuzzrun(?:/cmd/fuzzrun)?@(v[0-9]+\.[0-9]+\.[0-9]+)$`)
)

// grammarProblem: the command is `go test` with allowed flags and a -fuzz, `go
// run github.com/go-fleettools/fuzzrun@VERSION run ...`, or an installed
// fuzzrun (a bare name or an absolute / $NAME path, never a path in the
// repository) followed by run.
func grammarProblem(ws []string) string {
	if len(ws) == 0 {
		return `the command is empty after its NAME=value words`
	}
	if ws[0] != "go" && ws[0] != "gotip" {
		return fmt.Sprintf("the command starts with %q: only `go test`, `go run github.com/go-fleettools/fuzzrun@vX.Y.Z run`, `go tool fuzzrun run` and `go -C DIR tool fuzzrun run` are strict", ws[0])
	}
	g := ws[1:]
	if len(g) > 0 && g[0] == "-C" { // go -C dir ...: a relative directory inside the repository
		if len(g) < 2 {
			return "go -C has no directory"
		}
		if why := relDirProblem(g[1]); why != "" {
			return "go -C " + g[1] + ": " + why
		}
		g = g[2:]
	}
	switch {
	case len(g) > 0 && g[0] == "test":
		return goTestProblem(g[1:])
	case ws[0] == "go" && len(g) > 2 && g[0] == "run":
		m := fuzzrunPkg.FindStringSubmatch(g[1])
		if m == nil || g[2] != "run" {
			return "go run is strict only for github.com/go-fleettools/fuzzrun[/cmd/fuzzrun]@vX.Y.Z followed by run"
		}
		if versionBelow(m[1], minFuzzrunVersion) {
			return fmt.Sprintf("fuzzrun %s is older than %s, which did not exit 1 on a crash", m[1], minFuzzrunVersion)
		}
		return fuzzrunFlagsProblem(g[3:])
	case ws[0] == "go" && len(g) > 2 && g[0] == "tool" && (g[1] == "fuzzrun" || g[1] == "github.com/go-fleettools/fuzzrun") && g[2] == "run":
		// the version is pinned by the module's go.mod and go.sum.
		return fuzzrunFlagsProblem(g[3:])
	}
	return "the go command is not `go test`, `go run github.com/go-fleettools/fuzzrun@vX.Y.Z run`, `go tool fuzzrun run` or `go -C DIR tool fuzzrun run`"
}

// minFuzzrunVersion: the first fuzzrun that exits 1 for a crash (see above).
const minFuzzrunVersion = "v0.7.0"

// versionBelow compares two vX.Y.Z strings; the first is already matched by
// fuzzrunPkg, so a parse failure of either reads as below (refused).
func versionBelow(v, floor string) bool {
	var a, b [3]int
	if _, err := fmt.Sscanf(v, "v%d.%d.%d", &a[0], &a[1], &a[2]); err != nil {
		return true
	}
	if _, err := fmt.Sscanf(floor, "v%d.%d.%d", &b[0], &b[1], &b[2]); err != nil {
		return true
	}
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// relDirProblem: a directory that stays inside the repository.
func relDirProblem(d string) string {
	if d == "" || strings.HasPrefix(d, "/") || strings.HasPrefix(d, "-") {
		return "must be a relative path inside the repository"
	}
	for _, seg := range strings.Split(d, "/") {
		if seg == ".." {
			return "must not leave the repository (..)"
		}
	}
	return ""
}

// fuzzrunFlagsOK: the closed set of `fuzzrun run` flags. --help, -h and any
// other word are refused; --dir only as the module root ("."), because the
// coverage audit counts the repository's targets as fuzzed.
var fuzzrunFlagsOK = map[string]bool{"time": true, "jobs": true, "parallel": true, "logs": true, "max-load": true, "package": true, "dir": true}

func fuzzrunFlagsProblem(args []string) string {
	for i := 0; i < len(args); i++ {
		w := args[i]
		if !strings.HasPrefix(w, "--") {
			return fmt.Sprintf("fuzzrun run takes only --flags from a closed set, not %q", w)
		}
		name, val, hasVal := strings.Cut(strings.TrimPrefix(w, "--"), "=")
		if !fuzzrunFlagsOK[name] {
			return fmt.Sprintf("fuzzrun run %s: only --time --jobs --parallel --logs --max-load --package --dir are allowed", w)
		}
		if !hasVal {
			if i++; i >= len(args) || strings.HasPrefix(args[i], "-") {
				return fmt.Sprintf("fuzzrun run --%s has no value", name)
			}
			val = args[i]
		}
		if name == "time" {
			if why := fuzzTimeProblem("--time", val); why != "" {
				return why
			}
		}
		if name == "dir" && val != "." && val != "./" {
			return "fuzzrun run --dir must be the module root (.): another directory is fuzzed while the audit counts this repository's targets as covered"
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
			if strings.HasPrefix(val, "-") {
				return fmt.Sprintf("go test -%s has the value %q, which reads as a flag", name, val)
			}
			if name == "fuzztime" {
				if why := fuzzTimeProblem("-fuzztime", val); why != "" {
					return why
				}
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
	prog := ws[0] // the bare word: ./ci/bash is a program of the repository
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

// hostileEnv names the first env: variable of n that is not on the allowlist
// (the same one as the NAME=value prefix): GOFLAGS=-n makes go test run
// nothing, GOPROXY decides which code `go run @v` fetches, and a lower-case
// goflags is GOFLAGS on Windows. Or "".
func hostileEnv(n *yaml.Node) string {
	_, env := mapGet(n, "env")
	if env == nil {
		return ""
	}
	if env.Kind != yaml.MappingNode {
		return nonMappingEnv // `env: ${{ fromJSON(...) }}` names its variables at run time
	}
	for i := 0; i+1 < len(env.Content); i += 2 {
		if !allowedAssign[env.Content[i].Value] {
			return env.Content[i].Value
		}
	}
	return ""
}

// yamlTrick returns an anchor, an alias or a << merge key anywhere under n,
// following aliases within a budget, or nil. The audit reads a step's run: with
// mapGet, which follows none of the three the way GitHub's parser may, so a job
// that uses one is judged by nobody (fuzzrun#28 round 3 R3).
func yamlTrick(n *yaml.Node) *yaml.Node {
	budget := 20000
	var walk func(n *yaml.Node) *yaml.Node
	walk = func(n *yaml.Node) *yaml.Node {
		if budget--; budget < 0 {
			return n
		}
		if n.Anchor != "" || n.Kind == yaml.AliasNode {
			return n
		}
		if n.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(n.Content); i += 2 {
				if n.Content[i].Value == "<<" {
					return n.Content[i]
				}
			}
		}
		for _, c := range n.Content {
			if k := walk(c); k != nil {
				return k
			}
		}
		return nil
	}
	return walk(n)
}

// mentionsFuzz: some scalar under n, aliases followed within a budget, names
// fuzz. It decides whether a job that uses a YAML trick is a fuzz job.
func mentionsFuzz(n *yaml.Node) bool {
	budget := 20000
	var walk func(n *yaml.Node) bool
	walk = func(n *yaml.Node) bool {
		if budget--; budget < 0 {
			return true
		}
		if n.Kind == yaml.AliasNode {
			return n.Alias == nil || walk(n.Alias)
		}
		if strings.Contains(strings.ToLower(n.Value), "fuzz") {
			return true
		}
		for _, c := range n.Content {
			if walk(c) {
				return true
			}
		}
		return false
	}
	return walk(n)
}

// ifNotStrict: an if: other than absent, always(), success() or !cancelled().
// A condition the audit cannot evaluate may never run the step.
func ifNotStrict(v *yaml.Node) bool {
	if v == nil {
		return false
	}
	switch exprText(v) {
	case "always()", "success()", "!cancelled()":
		return false
	}
	return true
}

func defaultShell(n *yaml.Node) string {
	_, d := mapGet(n, "defaults")
	_, r := mapGet(d, "run")
	if _, s := mapGet(r, "shell"); s != nil {
		return s.Value
	}
	return ""
}

// isUpload: the step is actions/upload-artifact.
func isUpload(st *yaml.Node) bool {
	_, u := mapGet(st, "uses")
	return u != nil && strings.HasPrefix(strings.TrimSpace(u.Value), "actions/upload-artifact")
}

// uploadPath is the with.path of an upload step ("" when absent).
func uploadPath(st *yaml.Node) string {
	_, w := mapGet(st, "with")
	_, p := mapGet(w, "path")
	if p == nil {
		return ""
	}
	return p.Value
}

// uploadIfProblem: an upload of a crasher must run when the job failed or was
// cancelled (the job timeout cancels it): `if:` absent, or without both
// failure() and cancelled() (or always()), skips it on exactly the run that has
// a crasher to keep. An upload of the logs must run always.
func uploadIfProblem(st *yaml.Node) string {
	p := uploadPath(st)
	_, v := mapGet(st, "if")
	s := ""
	if v != nil {
		s = exprText(v)
	}
	switch {
	case strings.Contains(p, "testdata/fuzz"):
		if !crasherIfOK(s) {
			return "the crasher upload (path " + p + ") must have `if: failure() || cancelled()` or `if: always()`: without it a failed or timed-out run does not upload the crasher"
		}
	case strings.Contains(p, "fuzz-logs"):
		if !logsIfOK(s) {
			return "the logs upload (path " + p + ") must have `if: always()`"
		}
	}
	return ""
}

// crasherIfOK: the condition (its ${{ }} removed) is exactly one of the three
// that run on a failed or cancelled job. A substring test accepted `!failure()`.
func crasherIfOK(cond string) bool {
	switch strings.Join(strings.Fields(cond), " ") {
	case "always()", "failure() || cancelled()", "cancelled() || failure()":
		return true
	}
	return false
}

// logsIfOK: the logs upload runs always, exactly.
func logsIfOK(cond string) bool { return strings.TrimSpace(cond) == "always()" }

// permsWide: a permissions value that grants more than read or none: read-all
// is the only scalar that does not, and a mapping is wide when any value (after
// aliases and merge keys) is not read or none. What cannot be read is wide.
func permsWide(pv *yaml.Node) bool {
	pv = resolve(pv)
	if pv == nil {
		return true
	}
	if pv.Kind == yaml.ScalarNode {
		if pv.Tag == "!!null" {
			return false // an empty permissions: grants nothing
		}
		return strings.TrimSpace(pv.Value) != "read-all"
	}
	var m map[string]any
	if err := pv.Decode(&m); err != nil {
		return true
	}
	for _, v := range m {
		if s, ok := v.(string); !ok || (s != "read" && s != "none") {
			return true
		}
	}
	return false
}

// needCrasherUpload: a job that fuzzes must upload the crasher. A variable only
// so that the many one-purpose fixtures of the tests, which are about something
// else, can leave it out (see TestMain); the production value is never changed.
var needCrasherUpload = true

// scanFindings is toleranceFindingsIn for a caller that cannot read the
// repository's go.mod (the scan, the generator): the go tool forms are then not
// strict, because the program they run is not known.
func scanFindings(src []byte) ([]finding, error) { return toleranceFindingsIn(src, nil) }

// jobScripts are the scripts a run: becomes, one per matrix combination.
func jobScripts(script string, combos []combination, exact bool) []string {
	if !strings.Contains(script, "${{") || !exact || len(combos) == 0 {
		return []string{script}
	}
	var out []string
	for _, c := range combos {
		if s, ok := substitute(script, c); ok {
			out = append(out, s)
		}
	}
	return out
}

// toleranceFindingsIn parses one workflow and returns its non-strict fuzz steps;
// tc judges the go.mod that a `go tool` step runs under (nil: not readable).
func toleranceFindingsIn(src []byte, tc toolChecker) (fs []finding, err error) {
	guarded(&err, "the workflow audit", func() { fs, err = toleranceFindingsRaw(src, tc) })
	return fs, err
}

// guarded runs f and turns a panic into *errp: the workflow is untrusted input,
// and a shape the guards did not foresee must be an error, not a crash.
func guarded(errp *error, what string, f func()) {
	defer func() {
		if r := recover(); r != nil {
			*errp = fmt.Errorf("internal error in %s: %v", what, r)
		}
	}()
	f()
}

func toleranceFindingsRaw(src []byte, tc toolChecker) ([]finding, error) {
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
			// steps may arrive through a merge key: a trick in a fuzz job is refused
			if k := yamlTrick(job); k != nil && mentionsFuzz(job) {
				out = append(out, finding{k.Line, "job " + jname + ": an anchor, alias or << merge key in a job that fuzzes: the audit does not follow it"})
			}
			continue
		}
		jobShell := defaultShell(job)
		if jobShell == "" {
			jobShell = wfShell
		}
		jobFuzz := false
		combos, exact := jobCombinations(job)
		reported := map[int]bool{}
		for si, st := range steps.Content {
			st = resolve(st)
			rk, run := mapGet(st, "run")
			if run == nil || !isFuzzRun(run.Value) {
				continue
			}
			jobFuzz = true
			where := "job " + jname + ": "
			for _, scope := range []*yaml.Node{top, job, st} {
				switch name := hostileEnv(scope); name {
				case "":
				case nonMappingEnv:
					out = append(out, finding{rk.Line, where + "env: is not a mapping, so the audit cannot read its variable names"})
				default:
					out = append(out, finding{rk.Line, where + "env " + name + " is not on the allowlist (GOMEMLIMIT GOMAXPROCS CGO_ENABLED GOAMD64): it can change what the fuzz command does"})
				}
			}
			if k := workingDirKey(top, job, st); k != nil {
				out = append(out, finding{k.Line, where + "working-directory (on the step, the job or in defaults.run) moves the fuzz command to a directory the audit does not follow: not strict, remove it and use `go -C DIR` or --dir ."})
			}
			// ⛔ G3: a step BEFORE the fuzz step can write GITHUB_ENV or GITHUB_PATH
			// and set GOFLAGS=-n or a PATH that wins. Only a pinned checkout or
			// setup-go, or another strict fuzz step, may come first.
			for _, pst := range steps.Content[:si] {
				pst = resolve(pst)
				if pk, u := mapGet(pst, "uses"); pk != nil {
					// ⛔ M2: env: on a pinned action reaches its INPUT_* variables and
					// bypasses the with: allowlist (INPUT_REF, INPUT_REPOSITORY).
					if ek, e := mapGet(pst, "env"); ek != nil && e != nil && !reported[ek.Line] {
						reported[ek.Line] = true
						out = append(out, finding{ek.Line, where + "a step before the fuzz step has an env: it can set INPUT_* and change what the action does, so it is not strict"})
					}
					use := ""
					if u != nil {
						use = strings.TrimSpace(u.Value)
					}
					if m := allowedUses.FindStringSubmatch(use); m == nil {
						if !reported[pk.Line] {
							reported[pk.Line] = true
							out = append(out, finding{pk.Line, where + "a step before the fuzz step uses an action other than actions/checkout or actions/setup-go (pinned by full SHA or major tag): it may write GITHUB_ENV or GITHUB_PATH and change what the fuzz command runs"})
						}
					} else if why := withProblem(pst, m[1]); why != "" && !reported[pk.Line] {
						reported[pk.Line] = true
						out = append(out, finding{pk.Line, where + "a step before the fuzz step: " + why})
					}
					continue
				}
				if pk, pr := mapGet(pst, "run"); pk != nil {
					if pr != nil && isFuzzRun(pr.Value) && commandProblemIn(pr.Value, combos, exact) == "" {
						continue
					}
					if !reported[pk.Line] {
						reported[pk.Line] = true
						out = append(out, finding{pk.Line, where + "a run: step before the fuzz step can write GITHUB_ENV or GITHUB_PATH (GOFLAGS=-n makes go test run nothing): only a pinned actions/checkout, actions/setup-go or another strict fuzz step may come first"})
					}
				}
			}
			if why := commandProblemIn(run.Value, combos, exact); why != "" {
				out = append(out, finding{rk.Line, where + why + "; write exactly `run: " + strictLine + "`"})
			} else {
				for _, s := range jobScripts(run.Value, combos, exact) {
					dir, name, ok := goToolUse(s)
					if !ok {
						continue
					}
					why := "go.mod was not read (this scan sees one file): the program `go tool " + name + "` runs is not known"
					if tc != nil {
						why = tc(dir, name)
					}
					if why != "" {
						out = append(out, finding{rk.Line, where + "go tool " + name + " in " + dir + ": " + why + "; use `go run " + fuzzrunModule + "@" + fuzzrunVersion + " run`"})
						break
					}
				}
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
			if k, v := mapGet(st, "if"); ifNotStrict(v) {
				out = append(out, finding{k.Line, where + "the fuzz step's if: must be absent, always(), success() or !cancelled(): any other condition may never run it"})
			}
		}
		if jobFuzz {
			crasherUpload := false
			for _, st := range steps.Content {
				st = resolve(st)
				if !isUpload(st) {
					continue
				}
				if strings.Contains(uploadPath(st), "testdata/fuzz") {
					crasherUpload = true
				}
				if why := uploadIfProblem(st); why != "" {
					k, _ := mapGet(st, "uses")
					out = append(out, finding{k.Line, "job " + jname + ": " + why})
				}
			}
			if needCrasherUpload && !crasherUpload {
				k, _ := mapGet(job, "steps")
				out = append(out, finding{k.Line, "job " + jname + ": no step uploads the crasher (an actions/upload-artifact of testdata/fuzz with `if: failure() || cancelled()`): a failed run would lose it"})
			}
			if k, v := mapGet(job, "permissions"); k != nil && permsWide(v) {
				out = append(out, finding{k.Line, "job " + jname + ": the job's permissions grant more than read to a job that runs repository code: use `contents: read`"})
			}
			if k, v := mapGet(job, "continue-on-error"); coeTolerant(v) {
				out = append(out, finding{k.Line, "job " + jname + ": continue-on-error on a job that fuzzes: no step of it can fail it"})
			}
			if k, v := mapGet(job, "if"); ifNotStrict(v) {
				out = append(out, finding{k.Line, "job " + jname + ": the job's if: must be absent, always(), success() or !cancelled(): any other condition may never run it"})
			}
		}
		if k := yamlTrick(job); k != nil && (jobFuzz || mentionsFuzz(job)) {
			out = append(out, finding{k.Line, "job " + jname + ": an anchor, alias or << merge key in a job that fuzzes: the audit does not follow it"})
		}
	}
	return out, nil
}
