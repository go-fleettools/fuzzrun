package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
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
// CGO_ENABLED is copied from the repository's ci.yml when that file sets it one
// way everywhere (ciCGO); without one the Go default stands.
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
permissions:
  contents: read
` + envMarker + `jobs:
  fuzz:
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
        if: failure()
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

const (
	envMarker     = "@@ENV@@"
	timeoutMarker = "@@TIMEOUT@@"
)

// freshWorkflowFor renders the template for a module with n fuzz targets; cgo is
// "0", "1" or "" (not set).
func freshWorkflowFor(n int, cgo string) string {
	env := ""
	if cgo != "" {
		env = "env:\n  CGO_ENABLED: \"" + cgo + "\"\n"
	}
	return strings.NewReplacer(envMarker, env, timeoutMarker, fmt.Sprint(timeoutMinutes(n))).Replace(freshTemplate)
}

// freshWorkflow is the template for a module whose target count and ci.yml are
// not known.
var freshWorkflow = freshWorkflowFor(0, "")

var cgoSetting = regexp.MustCompile(`\bCGO_ENABLED(?:=|:\s*)["']?([01])\b`)

// ciCGO reads the CGO_ENABLED the repository's own ci.yml uses, either written
// inline (`CGO_ENABLED=0 go build`) or in an env: block. It returns "" when ci.yml
// is absent, never sets it, or sets it both ways: adopt then writes no value
// rather than choosing one.
func ciCGO(dir string) string {
	// an unreadable ci.yml reads as empty: no value either way.
	b, _ := os.ReadFile(filepath.Join(dir, ".github", "workflows", "ci.yml"))
	val := ""
	for _, m := range cgoSetting.FindAllStringSubmatch(string(b), -1) {
		if val != "" && val != m[1] {
			return ""
		}
		val = m[1]
	}
	return val
}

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
		if s < st.Line-1 || e <= s || e > end {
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
	return sb.String(), nil
}

// strictCommand is the run: that replaces step st.
func strictCommand(st *yaml.Node) (string, error) {
	run := stepField(st, "run")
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
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		return "", 0, err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return "", 0, errors.New("not a workflow: the document is not a mapping")
	}
	var jobs, jobsKey *yaml.Node
	top := doc.Content[0]
	for i := 0; i+1 < len(top.Content); i += 2 {
		if top.Content[i].Value == "jobs" {
			jobs = top.Content[i+1]
			jobsKey = top.Content[i]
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
		haveLogs := strings.Contains(strings.Join(lines[bs[0].start:jobEnd], ""), "fuzz-logs")
		inserted := false
		for _, b := range bs {
			switch {
			case needsRewrite(b.node):
				// an empty or backwards range, or one overlapping the previous edit,
				// would never advance the emit loop below: refuse it (exit 2).
				if b.end <= b.start || b.start < lastEnd {
					return "", 0, fmt.Errorf("line %d: the step's layout cannot be rewritten (a flow-style or one-line steps list?): edit it by hand", b.node.Line)
				}
				replaced++
				txt := ""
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
			case stepField(b.node, "name") == "upload any fuzz-discovered corpus":
				if b.end <= b.start || b.start < lastEnd {
					return "", 0, fmt.Errorf("line %d: the step's layout cannot be rewritten: edit it by hand", b.node.Line)
				}
				lastEnd = b.end
				block := strings.Join(lines[b.start:b.end], "")
				// the crasher upload of the template: every package's testdata/fuzz,
				// on failure only (a green run has no crasher to keep).
				up := strings.NewReplacer(
					"path: testdata/fuzz/\n", "path: \""+uploadGlob+"\"\n",
					"if: always()\n", "if: failure()\n",
				).Replace(block)
				if !haveLogs {
					up += strings.NewReplacer(
						"upload any fuzz-discovered corpus", "upload the per-target logs",
						"fuzz-findings", "fuzz-logs",
						"testdata/fuzz/", "fuzz-logs/",
						"if: failure()", "if: always()",
					).Replace(block)
				}
				edits[b.start] = edit{b.end, up}
			}
		}
		for i := bs[0].start; i < jobEnd; i++ {
			if m := oldGoVersion.FindString(lines[i]); m != "" {
				lines[i] = strings.Replace(lines[i], m, "go-version: '1.27.4'", 1)
			}
		}
	}
	if replaced == 0 {
		return src, 0, nil
	}
	// a workflow with no top-level permissions runs with the repository default
	// token; the template reads the contents and nothing else.
	if pk, _ := mapGet(top, "permissions"); pk == nil && jobsKey != nil && jobsKey.Line-1 < len(lines) {
		lines[jobsKey.Line-1] = "permissions:\n  contents: read\n" + lines[jobsKey.Line-1]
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
				res = freshWorkflowFor(len(ts), ciCGO(dir))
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
