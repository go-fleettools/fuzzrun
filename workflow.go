package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

// fuzzrunVersion is the release the generated workflows run: THE RELEASE THAT
// CONTAINS THIS CODE. A binary cannot name the tag it will be given, so the
// constant is bumped in the same pull request as the change that needs it (this
// one: v0.11.0 was the latest, the next MINOR below v1 is v0.12.0), and
// TestPinIsTheBuildVersion refuses a binary built from a release tag whose
// version differs from the constant. ghrelease tags the merged commit, so a
// release cut with another number fails that test on the tag's own CI.
const fuzzrunVersion = "v0.12.0"

// uploadGlob collects the crasher inputs of EVERY package: `go test -fuzz` writes
// a failing input to <package dir>/testdata/fuzz/<Target>/<hash>, not only to the
// module root's testdata/fuzz.
const uploadGlob = "**/testdata/fuzz/**"

// Timeout bounds, see timeoutMinutes. The job gets the time every target can
// take at worst (budget + the grace after which fuzzrun kills `go test`) over
// the rounds the targets need at --jobs 2, plus a margin for checkout, setup
// and the go build of each target.
const (
	templateJobs   = 2
	templateBudget = 3  // minutes, the --time of strictLine
	timeoutMargin  = 10 // minutes
	timeoutUnknown = 120
	timeoutCeiling = 360 // GitHub's own default and maximum for a hosted job
)

// timeoutMinutes is the job's timeout-minutes for n fuzz targets; n <= 0 (the
// count is unknown) gives timeoutUnknown.
func timeoutMinutes(n int) int {
	if n <= 0 {
		return timeoutUnknown
	}
	rounds := (n + templateJobs - 1) / templateJobs
	m := rounds*(templateBudget+int(defaultKillGrace/time.Minute)) + timeoutMargin
	return min(m, timeoutCeiling)
}

// ⛔ THE FUZZ STEP IS STRICT: ANY NON-ZERO EXIT OF fuzzrun FAILS IT.
//
// Since v0.7.0 fuzzrun exits 0 for a pass or the benign -fuzztime deadline, 1 for
// a CRASH or an unexplained FAIL, 2 for a run that could not be made. The step
// of go-simd/floats#66 tolerated exit 1 (`set +e`, `-ge 2`) from when exit 1 also
// meant the deadline flake; afterwards it hid exactly what the lane exists to
// find, and a nightly that found a crasher finished green (go-authn/scim
// FuzzFoldKey, 2026-12-03; fuzzrun#23). `fuzzrun audit` now refuses that form.
const fuzzComment = `      # fuzzrun exits 0 for a pass or the benign deadline, 1 for a CRASH or a
      # failure, 2 when the run could not be made: any non-zero exit is red, and the
      # crasher input is uploaded below. The run: is ONE command, with no shell
      # around it (no "|| true", no status test, no continue-on-error): anything
      # else can lose the crasher. fuzzrun audit refuses it.
`

const fuzzStepName = "fuzz every target (found by parsing, not listed)"

const fuzzStepText = fuzzComment + `      - name: ` + fuzzStepName + `
        run: ` + strictLine + `
`

// reindent moves a block written at 6 spaces to indent spaces.
func reindent(s string, indent int) string {
	var sb strings.Builder
	for _, l := range strings.SplitAfter(s, "\n") {
		if l == "" {
			continue
		}
		sb.WriteString(strings.Repeat(" ", indent))
		sb.WriteString(strings.TrimPrefix(l, "      "))
	}
	return sb.String()
}

const oldComment = `# Steps are continue-on-error so the benign deadline flake never reds this workflow;
# any real crasher is printed in the log and its input is uploaded as an artifact
# (add it under testdata/fuzz to turn it into a permanent ci.yml regression case).
`

// tolerantComment is the header older fuzzrun versions wrote above the tolerant step.
const tolerantComment = `# The fuzz step tolerates fuzzrun's exit 1 (a crasher, or the benign deadline
# flake) so the flake never reds this workflow; any real crasher is printed in the
# summary and its input is uploaded as an artifact (add it under testdata/fuzz to
# turn it into a permanent ci.yml regression case). Exit 2, a run that could not
# be made, is red.
`

const strictNote = `# The fuzz step is strict: any non-zero exit of fuzzrun (1 = a crasher or a
# failure, 2 = a run that could not be made) is red. The benign deadline is exit 0.
# A crasher's input is uploaded as an artifact (add it under testdata/fuzz to
# turn it into a permanent ci.yml regression case).
`

const newComment = strictNote + `#
# The targets are NOT listed here. fuzzrun finds every ` + "`func FuzzXxx(f *testing.F)`" + `
# by parsing the test files, so a new target is fuzzed without anyone remembering
# to add a step.
`

// freshTemplate is the nightly workflow of a repository that has none; the two
// markers are filled by freshWorkflowFor.
//
// GOWORK=off is not set here: fuzzrun sets it itself on every `go test` it starts
// (runOne), so a go.work in the checkout cannot change what is fuzzed, and an
// env: GOWORK in the workflow would be refused by the audit's env allowlist.
// CGO_ENABLED is NOT set: a value copied from ci.yml text (a lone cross-compile
// line, a comment) made a `//go:build cgo` target build to nothing and PASS. A
// target that never ran is a failure in runOne (vNotRun) whatever the setting.
const freshTemplate = `name: fuzz
# Nightly time-boxed randomized fuzzing. This deliberately does NOT run on pull
# requests: ` + "`go test -fuzz`" + ` is wall-clock time-boxed and the Go fuzzing engine
# intermittently exits non-zero with "context deadline exceeded" when a worker does
# not wind down within -fuzztime even though no crasher was found, which made it a
# false-red PR gate. The deterministic seed-corpus run stays in ci.yml (blocking).
` + newComment + `on:
  schedule:
    - cron: '0 3 * * *'
  workflow_dispatch:
jobs:
  fuzz:
    permissions:
      contents: read
    strategy:
      fail-fast: false
      matrix:
        include:
          - { os: ubuntu-latest, arch: amd64 }
          - { os: ubuntu-24.04-arm, arch: arm64 }
    runs-on: ${{ matrix.os }}
    timeout-minutes: ` + timeoutMarker + `
    steps:
      - uses: actions/checkout@v7
        with: { persist-credentials: false }
      - uses: actions/setup-go@v7
        with: { go-version: '1.27.4' }
` + fuzzStepText + `      - name: upload any fuzz-discovered corpus
        if: failure() || cancelled()
        uses: actions/upload-artifact@v7
        with:
          name: fuzz-findings-${{ matrix.arch }}
          path: "` + uploadGlob + `"
          if-no-files-found: ignore
      - name: upload the per-target logs
        if: always()
        uses: actions/upload-artifact@v7
        with:
          name: fuzz-logs-${{ matrix.arch }}
          path: fuzz-logs/
          if-no-files-found: ignore
`

const timeoutMarker = "@@TIMEOUT@@"

// freshWorkflowFor renders the template for a module with n fuzz targets.
func freshWorkflowFor(n int) string {
	return strings.NewReplacer(timeoutMarker, fmt.Sprint(timeoutMinutes(n))).Replace(freshTemplate)
}

// freshWorkflow is the template for a module whose target count is not known.
var freshWorkflow = freshWorkflowFor(0)

var (
	goTestFuzzRun = regexp.MustCompile(`(?s)^\s*go test\b.*-fuzz`)
	oldGoVersion  = regexp.MustCompile(`go-version: '1\.27\.[0-3]'`)
)

func stepField(st *yaml.Node, key string) string {
	for k := 0; st.Kind == yaml.MappingNode && k+1 < len(st.Content); k += 2 {
		if st.Content[k].Value == key {
			return st.Content[k+1].Value
		}
	}
	return ""
}

func isGoTestFuzz(st *yaml.Node) bool { return goTestFuzzRun.MatchString(stepField(st, "run")) }

// notStrictStep: a step that fuzzes in a form the audit refuses at step level
// (the same predicates as toleranceFindings, so the rewrite and the audit agree).
func notStrictStep(st *yaml.Node) bool {
	run := stepField(st, "run")
	if run == "" || !isFuzzRun(run) {
		return false
	}
	// Lenient on expressions (the audit, which knows the matrix, is the
	// authority): a matrixed strict step must not be rewritten into an error.
	if commandCore(okExpr.ReplaceAllString(run, "X")) != "" || shellProblem(stepField(st, "shell")) != "" {
		return true
	}
	_, coe := mapGet(st, "continue-on-error")
	_, iff := mapGet(st, "if")
	return coeTolerant(coe) || stepIfBad(iff)
}

// needsRewrite: a step the rewrite replaces by the strict fuzzrun step.
func needsRewrite(st *yaml.Node) bool {
	if isGoTestFuzz(st) {
		return true
	}
	if !notStrictStep(st) {
		return false
	}
	_, err := carriedArgs(stepField(st, "run"))
	return !errors.Is(err, errNoFuzzrun)
}

// carriedArgs returns the arguments the step passes to `fuzzrun run`, to keep
// them in the strict command. A step that passes anything but plain words
// cannot be rewritten without changing what it runs: an error, not a guess.
func carriedArgs(run string) ([]string, error) {
	script := strings.ReplaceAll(run, "\\\n", " ")
	for _, line := range strings.Split(script, "\n") {
		for _, seg := range cmdSep.Split(strings.TrimSpace(line), -1) {
			ws, ok := fuzzrunArgs(seg)
			if !ok {
				continue
			}
			if strings.Contains(seg, "$(") || strings.Contains(seg, "`") {
				return nil, errors.New("the fuzzrun step passes a command substitution, which the rewrite cannot carry into the strict command: edit it by hand")
			}
			for _, w := range ws {
				if !plainArg.MatchString(w) {
					return nil, fmt.Errorf("the fuzzrun step passes %q, which the rewrite cannot carry into the strict command: edit it by hand", w)
				}
			}
			return ws, nil
		}
	}
	return nil, errNoFuzzrun
}

// errNoFuzzrun: the step is not a `fuzzrun run` call. The rewrite leaves such a
// step as it is (a gotip lane, a script) and the audit keeps refusing it.
var errNoFuzzrun = errors.New("a fuzz step is not strict and is not a fuzzrun run or per-target go test -fuzz step the rewrite understands: edit it by hand")

var plainArg = regexp.MustCompile(`^[A-Za-z0-9_./:=@%+,*^-]+$`)

// rebuildStep writes the step st (block mapping at lines[st.Line-1:end]) again
// with `run:` replaced by cmd, keeping every other key (name, id, env,
// working-directory, with, ...) and dropping the keys that can mask the exit
// status: shell, continue-on-error, and an if: that never runs it.
func rebuildStep(lines []string, st *yaml.Node, end int, cmd string, rename bool) (string, error) {
	if st.Kind != yaml.MappingNode || st.Style&yaml.FlowStyle != 0 || len(st.Content) == 0 {
		return "", fmt.Errorf("line %d: a step in flow style cannot be rewritten: edit it by hand", st.Line)
	}
	first := lines[st.Line-1]
	trim := strings.TrimLeft(first, " ")
	if !strings.HasPrefix(trim, "- ") || st.Content[0].Line != st.Line {
		return "", fmt.Errorf("line %d: the step does not start with `- key:`: edit it by hand", st.Line)
	}
	indent := len(first) - len(trim)
	kpad := strings.Repeat(" ", st.Content[0].Column-1)
	var chunks [][]string
	if _, nm := mapGet(st, "name"); rename && nm == nil {
		chunks = append(chunks, []string{kpad + "name: " + fuzzStepName + "\n"})
	}
	for i := 0; i+1 < len(st.Content); i += 2 {
		k := st.Content[i]
		s, e := k.Line-1, end
		if i+2 < len(st.Content) {
			e = st.Content[i+2].Line - 1
		}
		if e <= s || e > end {
			return "", fmt.Errorf("line %d: the step's layout cannot be rewritten: edit it by hand", st.Line)
		}
		switch {
		case k.Value == "run" || k.Value == "shell" || k.Value == "continue-on-error":
		case k.Value == "if" && stepIfBad(resolve(st.Content[i+1])):
		case k.Value == "name" && rename:
			chunks = append(chunks, []string{kpad + "name: " + fuzzStepName + "\n"})
		default:
			chunks = append(chunks, lines[s:e])
		}
	}
	if strings.Contains(cmd, ": ") || strings.Contains(cmd, " #") || strings.HasSuffix(cmd, ":") {
		chunks = append(chunks, []string{kpad + "run: |\n", kpad + "  " + cmd + "\n"})
	} else {
		chunks = append(chunks, []string{kpad + "run: " + cmd + "\n"})
	}
	return joinChunks(chunks, indent), nil
}

// joinChunks writes the chunks of a step, the first line of the first one
// carrying the `- ` of the sequence entry at indent.
func joinChunks(chunks [][]string, indent int) string {
	var sb strings.Builder
	for ci, c := range chunks {
		for li, l := range c {
			if ci == 0 && li == 0 {
				l = strings.Repeat(" ", indent) + "- " + strings.TrimLeft(strings.TrimPrefix(strings.TrimLeft(l, " "), "- "), " ")
			}
			sb.WriteString(l)
			if !strings.HasSuffix(l, "\n") {
				sb.WriteByte('\n')
			}
		}
	}
	return sb.String()
}

// patchStep writes the step st (block mapping at lines[st.Line-1:end]) again
// with the step keys in top and the with: keys in with set to the given one-line
// values (replaced when present, added when not). Every other key is kept as it
// was. A flow-style step or with: that needs a change is an error, not a guess.
func patchStep(lines []string, st *yaml.Node, end int, top, with map[string]string) (string, error) {
	if st.Kind != yaml.MappingNode || st.Style&yaml.FlowStyle != 0 || len(st.Content) == 0 {
		return "", fmt.Errorf("line %d: a step in flow style cannot be rewritten: edit it by hand", st.Line)
	}
	first := lines[st.Line-1]
	trim := strings.TrimLeft(first, " ")
	if !strings.HasPrefix(trim, "- ") || st.Content[0].Line != st.Line {
		return "", fmt.Errorf("line %d: the step does not start with `- key:`: edit it by hand", st.Line)
	}
	indent := len(first) - len(trim)
	kpad := strings.Repeat(" ", st.Content[0].Column-1)
	var chunks [][]string
	seen := map[string]bool{}
	withSeen := false
	for i := 0; i+1 < len(st.Content); i += 2 {
		k := st.Content[i]
		s, e := k.Line-1, end
		if i+2 < len(st.Content) {
			e = st.Content[i+2].Line - 1
		}
		if s < st.Line-1 || e <= s || e > end {
			return "", fmt.Errorf("line %d: the step's layout cannot be rewritten: edit it by hand", st.Line)
		}
		if v, ok := top[k.Value]; ok {
			seen[k.Value] = true
			chunks = append(chunks, []string{kpad + k.Value + ": " + v + "\n"})
			continue
		}
		if k.Value == "with" && len(with) > 0 {
			withSeen = true
			c, err := patchWith(lines[s:e], st.Content[i+1], s, with)
			if err != nil {
				return "", err
			}
			chunks = append(chunks, c)
			continue
		}
		chunks = append(chunks, lines[s:e])
	}
	for _, key := range sortedKeys(top) {
		if !seen[key] {
			chunks = append(chunks, []string{kpad + key + ": " + top[key] + "\n"})
		}
	}
	if !withSeen && len(with) > 0 {
		c := []string{kpad + "with:\n"}
		for _, key := range sortedKeys(with) {
			c = append(c, kpad+"  "+key+": "+with[key]+"\n")
		}
		chunks = append(chunks, c)
	}
	return joinChunks(chunks, indent), nil
}

// patchWith is patchStep for the with: key: chunk holds its lines, which start at
// lines[base].
func patchWith(chunk []string, w *yaml.Node, base int, set map[string]string) ([]string, error) {
	if w.Kind != yaml.MappingNode || w.Style&yaml.FlowStyle != 0 || len(w.Content) == 0 || w.Content[0].Line-1 <= base {
		return nil, fmt.Errorf("line %d: the with: of the step cannot be rewritten (flow style, empty or inline): edit it by hand", w.Line)
	}
	cpad := strings.Repeat(" ", w.Content[0].Column-1)
	out := append([]string(nil), chunk[:w.Content[0].Line-1-base]...)
	seen := map[string]bool{}
	for i := 0; i+1 < len(w.Content); i += 2 {
		k := w.Content[i]
		s, e := k.Line-1-base, len(chunk)
		if i+2 < len(w.Content) {
			e = w.Content[i+2].Line - 1 - base
		}
		if s < 0 || e <= s || e > len(chunk) {
			return nil, fmt.Errorf("line %d: the with: of the step cannot be rewritten: edit it by hand", w.Line)
		}
		if v, ok := set[k.Value]; ok {
			seen[k.Value] = true
			out = append(out, cpad+k.Value+": "+v+"\n")
			continue
		}
		out = append(out, chunk[s:e]...)
	}
	for _, key := range sortedKeys(set) {
		if !seen[key] {
			out = append(out, cpad+key+": "+set[key]+"\n")
		}
	}
	return out, nil
}

// logsStep is the logs upload written beside the crasher upload st: the template
// step with st's pinned `uses:` and nothing else of st (an id:, an env: with a
// secret, retention-days and the like stay on the crasher step only).
var plainUses = regexp.MustCompile(`^[A-Za-z0-9_./@-]+$`)

func logsStep(lines []string, st *yaml.Node, name string) string {
	first := lines[st.Line-1]
	indent := len(first) - len(strings.TrimLeft(first, " "))
	kpad := strings.Repeat(" ", st.Content[0].Column-1)
	_, u := mapGet(st, "uses")
	uses := strings.TrimSpace(u.Value)
	if !plainUses.MatchString(uses) {
		uses = strconv.Quote(uses)
	}
	return strings.Repeat(" ", indent) + "- name: upload the per-target logs\n" +
		kpad + "if: always()\n" +
		kpad + "uses: " + uses + "\n" +
		kpad + "with:\n" +
		kpad + "  name: " + strconv.Quote(name) + "\n" +
		kpad + "  path: fuzz-logs/\n" +
		kpad + "  if-no-files-found: ignore\n"
}

func sortedKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// stepBlockEnd is the line index where the last step of a job stops: the first
// line after it that is indented less than the step's `- ` (a job key written
// after steps:, or a top-level key after jobs:). A block scalar cannot hold a
// line indented less than its key, so this never cuts a step short.
func stepBlockEnd(lines []string, st *yaml.Node, limit int) int {
	first := lines[st.Line-1]
	dash := len(first) - len(strings.TrimLeft(first, " "))
	for i := st.Line; i < limit && i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		if t == "" {
			continue
		}
		ind := len(lines[i]) - len(strings.TrimLeft(lines[i], " "))
		if ind < dash || (ind == dash && !strings.HasPrefix(t, "- ")) {
			return i
		}
	}
	return limit
}

// widePermissions: the workflow's top-level permissions give a job that has none
// of its own more than the contents read the fuzz job needs.
func widePermissions(top *yaml.Node) bool {
	pk, pv := mapGet(top, "permissions")
	return pk == nil || permsWide(pv)
}

// keyPaths lists the keys of a workflow that a rewrite must not lose: the
// top-level keys, every job, and every key of every job.
func keyPaths(src string) ([]string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		return nil, err
	}
	var out []string
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, nil
	}
	top := doc.Content[0]
	for i := 0; i+1 < len(top.Content); i += 2 {
		out = append(out, top.Content[i].Value)
		if top.Content[i].Value != "jobs" || top.Content[i+1].Kind != yaml.MappingNode {
			continue
		}
		jobs := top.Content[i+1]
		for j := 0; j+1 < len(jobs.Content); j += 2 {
			id := "jobs." + jobs.Content[j].Value
			out = append(out, id)
			if job := resolve(jobs.Content[j+1]); job != nil && job.Kind == yaml.MappingNode {
				for k := 0; k+1 < len(job.Content); k += 2 {
					out = append(out, id+"."+job.Content[k].Value)
				}
			}
		}
	}
	return out, nil
}

// checkKeys is lostKey, replaceable by a test that needs the refusal itself.
var checkKeys = lostKey

// checkGained is gainedKey, replaceable by a test that needs the refusal itself.
var checkGained = gainedKey

// gainedKey compares the parsed workflows before and after the rewrite, steps
// aside, and returns the path of the first thing after has that before did not:
// a new key, or a value that changed. The only additions the rewrite makes are a
// job's timeout-minutes and a job-level `permissions: contents: read`. Text that
// was inside a scalar before and is a key after (an under-indented continuation
// line of a multi-line run:) is such a gain, and so is a widened permission.
func gainedKey(before, after string) (string, error) {
	var b, a map[string]any
	if err := yaml.Unmarshal([]byte(before), &b); err != nil {
		return "", err
	}
	if err := yaml.Unmarshal([]byte(after), &a); err != nil {
		return "", err
	}
	for _, k := range sortedAny(a) {
		bv, had := b[k]
		if k != "jobs" || !had {
			if !had || !reflect.DeepEqual(bv, a[k]) {
				return k, nil
			}
			continue
		}
		bj, bok := bv.(map[string]any)
		aj, aok := a[k].(map[string]any)
		if !bok || !aok {
			if !reflect.DeepEqual(bv, a[k]) {
				return k, nil
			}
			continue
		}
		for _, id := range sortedAny(aj) {
			bjob, hadJob := bj[id].(map[string]any)
			ajob, ok := aj[id].(map[string]any)
			if !hadJob || !ok {
				if !reflect.DeepEqual(bj[id], aj[id]) {
					return "jobs." + id, nil
				}
				continue
			}
			for _, jk := range sortedAny(ajob) {
				if jk == "steps" {
					continue
				}
				v, had := bjob[jk]
				switch {
				case had && reflect.DeepEqual(v, ajob[jk]):
				case !had && jk == "timeout-minutes":
				case !had && jk == "permissions" && reflect.DeepEqual(ajob[jk], map[string]any{"contents": "read"}):
				default:
					return "jobs." + id + "." + jk, nil
				}
			}
		}
	}
	return "", nil
}

func sortedAny(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// lostKey returns the first key of before that after no longer has, or "".
func lostKey(before, after string) (string, error) {
	b, err := keyPaths(before)
	if err != nil {
		return "", err
	}
	a, err := keyPaths(after)
	if err != nil {
		return "", err
	}
	have := map[string]bool{}
	for _, p := range a {
		have[p] = true
	}
	for _, p := range b {
		if !have[p] {
			return p, nil
		}
	}
	return "", nil
}

// extraCommand returns the first command of a go test -fuzz run: that is neither
// a fuzz segment, nor blank, a comment, `set ...` or `true`: the strict step
// replaces the whole run:, so such a command would be lost without a word.
func extraCommand(run string) string {
	script := strings.ReplaceAll(run, "\\\n", " ")
	for _, line := range strings.Split(script, "\n") {
		for _, seg := range cmdSep.Split(strings.TrimSpace(line), -1) {
			seg = strings.TrimSpace(seg)
			switch {
			case seg == "", seg == "true", strings.HasPrefix(seg, "#"), strings.HasPrefix(seg, "set "):
			case strings.HasPrefix(seg, "go test") && strings.Contains(seg, "-fuzz"):
			default:
				return seg
			}
		}
	}
	return ""
}

// dropsCommand: a go test -fuzz step whose run: also runs another command, which
// the one-line strict step would drop silently.
func dropsCommand(st *yaml.Node, run string) error {
	if !isGoTestFuzz(st) {
		return nil
	}
	if extra := extraCommand(run); extra != "" {
		return fmt.Errorf("the run: also runs %q, which the one-line strict step would drop silently: edit it by hand", extra)
	}
	return nil
}

// strictCommand is the run: that replaces step st.
func strictCommand(st *yaml.Node) (string, error) {
	run := stepField(st, "run")
	if err := dropsCommand(st, run); err != nil {
		return "", err
	}
	if isGoTestFuzz(st) {
		return strictLine, nil
	}
	args, err := carriedArgs(run)
	if err != nil {
		return "", err
	}
	cmd := strings.TrimSpace("go run github.com/go-fleettools/fuzzrun@" + fuzzrunVersion + " run " + strings.Join(args, " "))
	if why := commandCore(cmd); why != "" {
		return "", errors.New(why)
	}
	return cmd, nil
}

// rewriteWorkflow turns every job of src that fuzzes with one `go test -fuzz`
// step per target into the fuzzrun form. It returns the new text and the number
// of steps replaced (0: nothing to do). The jobs are found by parsing the YAML,
// under the top-level `jobs:` key only; `gotip test` steps are left alone.
func rewriteWorkflow(src string) (string, int, error) { return rewriteWorkflowFor(src, 0) }

// rewriteWorkflowFor is rewriteWorkflow for a module with n fuzz targets (n <= 0:
// unknown), which sizes the timeout-minutes added to a rewritten job. Besides the
// strict step it brings a workflow whose fuzz step it replaces up to the
// template (a workflow with nothing to replace is returned untouched): the crasher upload
// takes every package's testdata/fuzz and runs on failure only, the job gets a
// timeout-minutes, and the workflow gets `permissions: contents: read` when it
// has no top-level permissions.
func rewriteWorkflowFor(src string, targets int) (string, int, error) {
	if !strings.Contains(src, "\r\n") {
		return rewriteLF(src, targets)
	}
	// a CRLF file is rewritten as LF and written back as CRLF, so the text added
	// has the file's own line endings; a file with both is refused.
	if strings.Count(src, "\r\n") != strings.Count(src, "\n") {
		return "", 0, errors.New("the file mixes LF and CRLF line endings: make them one, or edit it by hand")
	}
	res, n, err := rewriteLF(strings.ReplaceAll(src, "\r\n", "\n"), targets)
	if err != nil || n == 0 {
		// nothing to replace: the file comes back untouched, with its own endings.
		if err != nil {
			return "", 0, err
		}
		return src, 0, nil
	}
	return strings.ReplaceAll(res, "\n", "\r\n"), n, nil
}

// badRange: the step's lines [start, end) are empty or backwards, or begin
// before the previous edit ended.
func badRange(start, end, lastEnd int) bool {
	return end <= start || start < lastEnd
}

// rewriteLF rewrites an LF workflow; a crash on an input shape the guards did
// not foresee is an error (exit 2), not a dead process half-way through --write.
func rewriteLF(src string, targets int) (out string, n int, err error) {
	guarded(&err, "the workflow rewrite", func() { out, n, err = rewriteLFRaw(src, targets) })
	return out, n, err
}

func rewriteLFRaw(src string, targets int) (string, int, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		return "", 0, err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return "", 0, errors.New("not a workflow: the document is not a mapping")
	}
	var jobs *yaml.Node
	top := doc.Content[0]
	for i := 0; i+1 < len(top.Content); i += 2 {
		if top.Content[i].Value == "jobs" {
			jobs = top.Content[i+1]
		}
	}
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return "", 0, errors.New("no top-level jobs: mapping")
	}
	lines := strings.SplitAfter(src, "\n")
	type edit struct {
		end  int
		text string
	}
	edits := map[int]edit{}
	replaced, lastEnd := 0, 0
	for ji := 0; ji+1 < len(jobs.Content); ji += 2 {
		job := jobs.Content[ji+1]
		jobEnd := len(lines)
		if ji+2 < len(jobs.Content) {
			jobEnd = jobs.Content[ji+2].Line - 1
		}
		var steps *yaml.Node
		for k := 0; job.Kind == yaml.MappingNode && k+1 < len(job.Content); k += 2 {
			if job.Content[k].Value == "steps" {
				steps = job.Content[k+1]
			}
		}
		if steps == nil || steps.Kind != yaml.SequenceNode || len(steps.Content) == 0 {
			continue
		}
		type blk struct {
			start, end int
			node       *yaml.Node
		}
		var bs []blk
		anyFuzz := false
		for si, st := range steps.Content {
			end := jobEnd
			if si+1 < len(steps.Content) {
				end = steps.Content[si+1].Line - 1
			} else {
				// ⛔ the last step stops where its own text stops: the job keys
				// written after steps: (permissions:, if:, env:) and the top-level
				// keys after jobs: are not part of it and are kept byte for byte.
				end = stepBlockEnd(lines, st, jobEnd)
			}
			// blank lines and comments before the next step belong to it.
			for end > st.Line && (strings.TrimSpace(lines[end-1]) == "" || strings.HasPrefix(strings.TrimSpace(lines[end-1]), "#")) {
				end--
			}
			bs = append(bs, blk{st.Line - 1, end, st})
			if needsRewrite(st) {
				anyFuzz = true
			}
		}
		if !anyFuzz {
			continue
		}
		// timeout-minutes before the steps key, unless the job has one.
		if tk, _ := mapGet(job, "timeout-minutes"); tk == nil {
			if sk, _ := mapGet(job, "steps"); sk != nil && steps.Style&yaml.FlowStyle == 0 && sk.Line-1 < len(lines) {
				lines[sk.Line-1] = strings.Repeat(" ", sk.Column-1) + "timeout-minutes: " + fmt.Sprint(timeoutMinutes(targets)) + "\n" + lines[sk.Line-1]
			}
		}
		// a logs upload is a step that UPLOADS fuzz-logs: the fuzz command's own
		// `--logs fuzz-logs` argument is not one.
		haveLogs, logsAdded := false, false
		for _, b := range bs {
			if isUpload(b.node) && strings.Contains(uploadPath(b.node), "fuzz-logs") {
				haveLogs = true
			}
		}
		inserted := false
		for _, b := range bs {
			switch {
			case needsRewrite(b.node):
				// an empty or backwards range, or one overlapping the previous edit,
				// would never advance the emit loop below: refuse it (exit 2).
				if badRange(b.start, b.end, lastEnd) {
					return "", 0, fmt.Errorf("line %d: the step's layout cannot be rewritten (a flow-style or one-line steps list?): edit it by hand", b.node.Line)
				}
				replaced++
				txt := ""
				if inserted && isGoTestFuzz(b.node) {
					if _, hasIf := mapGet(b.node, "if"); hasIf != nil {
						return "", 0, fmt.Errorf("line %d: this fuzz step has an if: that would be dropped with the step: edit it by hand", b.node.Line)
					}
					if extra := extraCommand(stepField(b.node, "run")); extra != "" {
						return "", 0, fmt.Errorf("line %d: the run: also runs %q, which would be dropped with the step: edit it by hand", b.node.Line, extra)
					}
				}
				if !inserted || !isGoTestFuzz(b.node) {
					cmd, err := strictCommand(b.node)
					if err != nil {
						return "", 0, fmt.Errorf("line %d: %w", b.node.Line, err)
					}
					body, err := rebuildStep(lines, b.node, b.end, cmd, isGoTestFuzz(b.node))
					if err != nil {
						return "", 0, err
					}
					txt = body
					if !inserted {
						txt = reindent(fuzzComment, len(lines[b.start])-len(strings.TrimLeft(lines[b.start], " "))) + body
					}
					inserted = true
				}
				edits[b.start] = edit{b.end, txt}
				lastEnd = b.end
			case isUpload(b.node) && (strings.Contains(uploadPath(b.node), "testdata/fuzz") || strings.Contains(uploadPath(b.node), "fuzz-logs")):
				// found by what it uploads, not by its name: any crasher upload runs
				// on failure or cancellation (the job timeout cancels), any logs
				// upload always.
				if badRange(b.start, b.end, lastEnd) {
					return "", 0, fmt.Errorf("line %d: the step's layout cannot be rewritten: edit it by hand", b.node.Line)
				}
				lastEnd = b.end
				p := uploadPath(b.node)
				crasher := strings.Contains(p, "testdata/fuzz")
				_, iv := mapGet(b.node, "if")
				cond := ""
				if iv != nil {
					cond = exprText(iv)
				}
				top, with := map[string]string{}, map[string]string{}
				if crasher {
					if c := strings.Join(strings.Fields(cond), " "); !crasherIfOK(c) || c == "always()" {
						top["if"] = "failure() || cancelled()"
					}
					if t := strings.TrimSpace(p); t == "testdata/fuzz" || t == "testdata/fuzz/" {
						with["path"] = strconv.Quote(uploadGlob)
					}
				} else if !logsIfOK(cond) {
					top["if"] = "always()"
				}
				up, err := patchStep(lines, b.node, b.end, top, with)
				if err != nil {
					return "", 0, err
				}
				if crasher && !haveLogs && !logsAdded {
					logsAdded = true
					name := "fuzz-logs"
					if _, w := mapGet(b.node, "with"); w != nil {
						if _, nv := mapGet(w, "name"); nv != nil {
							name = strings.TrimSpace(nv.Value) + "-logs"
							if strings.Contains(nv.Value, "findings") {
								name = strings.ReplaceAll(nv.Value, "findings", "logs")
							}
						}
					}
					up += logsStep(lines, b.node, name)
				}
				edits[b.start] = edit{b.end, up}
			}
		}
		if wide := widePermissions(top); wide {
			if pk, _ := mapGet(job, "permissions"); pk == nil {
				if sk, _ := mapGet(job, "steps"); sk != nil && steps.Style&yaml.FlowStyle == 0 && sk.Line-1 < len(lines) {
					pad := strings.Repeat(" ", sk.Column-1)
					lines[sk.Line-1] = pad + "permissions:\n" + pad + "  contents: read\n" + lines[sk.Line-1]
				}
			}
		}
		for i := bs[0].start; i < bs[len(bs)-1].end; i++ {
			if m := oldGoVersion.FindString(lines[i]); m != "" {
				lines[i] = strings.Replace(lines[i], m, "go-version: '1.27.4'", 1)
			}
		}
	}
	if replaced == 0 {
		return src, 0, nil
	}
	var sb strings.Builder
	for i := 0; i < len(lines); {
		if e, ok := edits[i]; ok {
			sb.WriteString(e.text)
			// progress by construction: a loop that never advances cannot be written
			i = max(e.end, i+1)
			continue
		}
		sb.WriteString(lines[i])
		i++
	}
	res := strings.Replace(sb.String(), oldComment, newComment, 1)
	res = strings.Replace(res, tolerantComment, strictNote, 1)
	// never hand back a file that does not parse
	if err := reparse(res); err != nil {
		return "", 0, fmt.Errorf("the rewritten workflow does not parse (%v): edit the file by hand", err)
	}
	// ⛔ never drop what was there: every top-level key and job key of the input
	// must still be in the output, or the file is refused.
	if lost, err := checkKeys(src, res); err != nil {
		return "", 0, fmt.Errorf("the rewritten workflow does not parse (%v): edit the file by hand", err)
	} else if lost != "" {
		return "", 0, fmt.Errorf("the rewrite would drop %q: edit the file by hand", lost)
	}
	// ⛔ and never gain what was not there: text that was inside a scalar before
	// (a quoted run: continued on an under-indented line) must not become a key.
	if gained, err := checkGained(src, res); err != nil {
		return "", 0, fmt.Errorf("the rewritten workflow does not parse (%v): edit the file by hand", err)
	} else if gained != "" {
		return "", 0, fmt.Errorf("the rewrite would add or change %q: edit the file by hand", gained)
	}
	return res, replaced, nil
}

// reparse checks that text is YAML; a variable so a test can make the check fail
// (no input the rewrite accepts yields text that does not parse).
var reparse = func(s string) error {
	var n yaml.Node
	return yaml.Unmarshal([]byte(s), &n)
}

func workflowCmd() *cobra.Command {
	var dir string
	var write bool
	cmd := &cobra.Command{
		Use:   "workflow",
		Short: "Rewrite the nightly fuzz workflow to run fuzzrun (or create it)",
		Long: `Rewrites .github/workflows/fuzz.yml so that every job fuzzing with one
"go test -fuzz" step per target runs "fuzzrun run" instead, the form of
go-simd/floats#66, but STRICT: the targets are found by parsing, any non-zero
exit of fuzzrun (1 a crasher, 2 a run that could not be made) is red, the
crasher is uploaded on failure and the per-target logs always. A fuzzrun step an
earlier version wrote that tolerates exit 1 (set +e / -ge 2, || true) is
replaced too; "fuzzrun audit" refuses that form. Jobs are found by parsing the
YAML under the top-level jobs key; "gotip test" steps are left alone. A
job-level continue-on-error is reported by audit, not rewritten. When there is
no fuzz.yml, a nightly one is created.

Without --write, says what would change and writes nothing.

Exit status: 0 changed (or would change), 1 nothing to change, 2 could not.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			if !isModule(dir) {
				return &exitError{2, fmt.Errorf("no go.mod in %s", dir)}
			}
			ts, err := discover(dir, nil)
			if err != nil {
				return &exitError{2, err}
			}
			if len(ts) == 0 {
				return &exitError{2, errors.New("no fuzz targets found")}
			}
			path := filepath.Join(dir, ".github", "workflows", "fuzz.yml")
			b, err := os.ReadFile(path)
			var res string
			stillBad := false
			switch {
			case errors.Is(err, os.ErrNotExist):
				res = freshWorkflowFor(len(ts))
				fmt.Fprintf(out, "create %s (%d targets)\n", path, len(ts))
			case err != nil:
				return &exitError{2, err}
			default:
				var n int
				res, n, err = rewriteWorkflowFor(string(b), len(ts))
				if err != nil {
					return &exitError{2, fmt.Errorf("%s: %w", path, err)}
				}
				if n == 0 {
					fmt.Fprintf(out, "%s: no go test -fuzz step to replace\n", path)
					return &exitError{code: 1}
				}
				fmt.Fprintf(out, "rewrite %s: %d steps replaced by one fuzzrun step (%d targets)\n", path, n, len(ts))
				for _, f := range mustFindings(res) {
					fmt.Fprintf(out, "still NOT STRICT %s:%d: %s\n", path, f.line, f.msg)
					stillBad = true
				}
			}
			if !write {
				return nil
			}
			if err := refuseSymlinks(dir); err != nil {
				return &exitError{2, err}
			}
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return &exitError{2, err}
			}
			if err := os.WriteFile(path, []byte(res), 0o644); err != nil {
				return &exitError{2, err}
			}
			if stillBad {
				return &exitError{2, errors.New("the written workflow is still NOT STRICT: fix the lines above by hand")}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&dir, "dir", ".", "module root")
	cmd.Flags().BoolVar(&write, "write", false, "write the file (default: only say what would change)")
	return cmd
}

func mustFindings(src string) []finding {
	fs, _ := scanFindings([]byte(src))
	return fs
}

// refuseSymlinks: --write follows no symlink on the way to fuzz.yml, so a
// repository cannot make it write outside the module (fuzzrun#28 review).
func refuseSymlinks(dir string) error {
	p := dir
	for _, part := range []string{".github", "workflows", "fuzz.yml"} {
		p = filepath.Join(p, part)
		fi, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symbolic link: refusing to write through it", p)
		}
	}
	return nil
}
