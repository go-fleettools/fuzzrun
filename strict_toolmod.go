package main

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/mod/modfile"
	"gopkg.in/yaml.v3"
)

// ⛔ ROUND 5 (fuzzrun#28 security G1): `go tool fuzzrun run` runs WHATEVER the
// go.mod that applies calls fuzzrun. The command line is canonical, the program
// it names is not. So a step of the go tool form is strict only when the go.mod
// of the directory it runs in (the repository root, or the one found from
// `-C DIR`) pins the real fuzzrun, and fails closed otherwise.

const fuzzrunModule = "github.com/go-fleettools/fuzzrun"

var versionExact = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

// toolChecker judges the module a `go tool NAME` step resolves NAME in: dir is
// "." or the relative DIR of `go -C DIR`. It returns why the step is not
// strict, or "". A nil checker is a caller that cannot read the repository (the
// scan reads one file over HTTP): the go tool forms are then not strict.
type toolChecker func(dir, name string) string

// toolUse is the `go [-C DIR] tool NAME` a script runs: dir is cleaned.
func goToolUse(script string) (dir, name string, ok bool) {
	ws := strings.Fields(script)
	for len(ws) > 0 && assignment.MatchString(ws[0]) {
		ws = ws[1:]
	}
	if len(ws) < 2 || (ws[0] != "go" && ws[0] != "gotip") {
		return "", "", false
	}
	g := ws[1:]
	dir = "."
	if g[0] == "-C" {
		if len(g) < 2 {
			return "", "", false
		}
		dir = path.Clean(g[1])
		g = g[2:]
	}
	if len(g) < 2 || g[0] != "tool" {
		return "", "", false
	}
	return dir, g[1], true
}

// dirToolChecker reads the go.mod files below root.
func dirToolChecker(root string) toolChecker {
	return func(dir, name string) string { return toolModuleProblem(root, dir, name) }
}

const maxModBytes = 1 << 20

func readSmall(p string) ([]byte, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxModBytes {
		return nil, fmt.Errorf("over 1 MB")
	}
	return os.ReadFile(p)
}

func underFuzzrun(p string) bool {
	return p == fuzzrunModule || strings.HasPrefix(p, fuzzrunModule+"/")
}

// toolModuleProblem: why `go [-C dir] tool name` is not known to run the real
// fuzzrun at a pinned version, or "".
func toolModuleProblem(root, dir, name string) string {
	rr, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "the repository could not be read to check go.mod: " + err.Error()
	}
	start, err := filepath.EvalSymlinks(filepath.Join(rr, filepath.FromSlash(dir)))
	if err != nil {
		return fmt.Sprintf("the directory %s could not be read to check go.mod: %v", dir, err)
	}
	if rel, err := filepath.Rel(rr, start); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Sprintf("the directory %s is outside the repository", dir)
	}
	modDir := ""
	for d := start; ; d = filepath.Dir(d) {
		if _, err := os.Lstat(filepath.Join(d, "go.work")); err == nil {
			return fmt.Sprintf("a go.work at %s changes which modules `go tool` reads: not checked, so not strict", d)
		}
		if modDir == "" {
			if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
				modDir = d
			}
		}
		if d == rr || filepath.Dir(d) == d {
			break
		}
	}
	if modDir == "" {
		return fmt.Sprintf("no go.mod from %s up to the repository root: `go tool %s` has nothing to resolve it in", dir, name)
	}
	if _, err := os.Stat(filepath.Join(modDir, "vendor")); err == nil {
		return "a vendor directory is used instead of the module cache: its fuzzrun is not checked"
	}
	b, err := readSmall(filepath.Join(modDir, "go.mod"))
	if err != nil {
		return "go.mod could not be read: " + err.Error()
	}
	f, err := modfile.Parse("go.mod", b, nil)
	if err != nil {
		return "go.mod does not parse: " + err.Error()
	}
	return modFileToolProblem(f, name)
}

// modFileToolProblem is the judgement over a parsed go.mod.
func modFileToolProblem(f *modfile.File, name string) string {
	if f.Module != nil && underFuzzrun(f.Module.Mod.Path) {
		return "this module is fuzzrun itself: `go tool` would run the repository's own code"
	}
	named := 0
	for _, t := range f.Tool {
		if path.Base(t.Path) != "fuzzrun" {
			continue
		}
		named++
		if t.Path != fuzzrunModule {
			return fmt.Sprintf("go.mod declares the tool %s, not %s: `go tool fuzzrun` would run it", t.Path, fuzzrunModule)
		}
		if strings.Contains(name, "/") && t.Path != name {
			return fmt.Sprintf("go.mod declares the tool %s, not %s", t.Path, name)
		}
	}
	if named != 1 {
		return fmt.Sprintf("go.mod has %d tool directives named fuzzrun: exactly one, %s, is strict", named, fuzzrunModule)
	}
	pinned := false
	for _, r := range f.Require {
		switch {
		case r.Mod.Path == fuzzrunModule:
			if !versionExact.MatchString(r.Mod.Version) {
				return fmt.Sprintf("go.mod requires fuzzrun %s, not a release vX.Y.Z", r.Mod.Version)
			}
			if versionBelow(r.Mod.Version, minFuzzrunVersion) {
				return fmt.Sprintf("go.mod requires fuzzrun %s, older than %s, which did not exit 1 on a crash", r.Mod.Version, minFuzzrunVersion)
			}
			pinned = true
		case underFuzzrun(r.Mod.Path):
			return fmt.Sprintf("go.mod requires %s, a module that could provide the fuzzrun command", r.Mod.Path)
		}
	}
	if !pinned {
		return "go.mod does not require " + fuzzrunModule
	}
	// ⛔ `go tool` links the WHOLE build list of the main module into fuzzrun, so a
	// replace of any dependency (cobra, yaml, x/sys...) changes the program that
	// runs, and so does an exclude that moves MVS: any of them is refused.
	for _, r := range f.Replace {
		return fmt.Sprintf("go.mod replaces %s (by %s): `go tool` builds fuzzrun with the whole build list of this module, so the code that runs is not the release", r.Old.Path, r.New.Path)
	}
	for _, x := range f.Exclude {
		return fmt.Sprintf("go.mod excludes %s %s: it changes the build list `go tool` builds fuzzrun with", x.Mod.Path, x.Mod.Version)
	}
	return ""
}

// allowedWith: the only `with:` keys a pinned checkout or setup-go may carry
// before a strict fuzz step. repository, ref, path, sparse-checkout and
// submodules make the step fuzz another tree than the one whose targets the
// audit counts.
var allowedWith = map[string]map[string]bool{
	"checkout": {"fetch-depth": true, "persist-credentials": true},
	"setup-go": {"go-version": true, "go-version-file": true, "cache": true},
}

// withProblem judges the with: of an allowed action, or "".
func withProblem(st *yaml.Node, action string) string {
	_, w := mapGet(st, "with")
	if w == nil {
		return ""
	}
	if w.Kind != yaml.MappingNode {
		return "actions/" + action + " has a with: that is not a mapping"
	}
	for i := 0; i+1 < len(w.Content); i += 2 {
		if !allowedWith[action][w.Content[i].Value] {
			return "actions/" + action + " with: " + w.Content[i].Value + " is not on the allowlist (it may check out or set up something else than this repository)"
		}
	}
	return ""
}

// maxCombinations bounds the matrix a strict step may expand.
const maxCombinations = 64

// maxExpandable bounds the cross product matrixCombinations builds at all; a
// larger one is left unexpanded (not exact), which refuses a strict step.
const maxExpandable = 4096

// matrixValueShape: a value pasted into a command is a plain identifier, a
// number, a duration or a relative path: it never starts with `-` (a flag), and
// holds nothing else.
var matrixValueShape = regexp.MustCompile(`^[A-Za-z0-9_.][A-Za-z0-9._/-]*$`)

// matrixValueProblem judges the values this combination pastes into script, or "".
func matrixValueProblem(script string, c combination) string {
	for _, ref := range matrixRef.FindAllStringSubmatch(script, -1) {
		if v, ok := c[ref[1]]; ok && !matrixValueShape.MatchString(v) {
			return fmt.Sprintf("the matrix value %q of %s is not a plain identifier or relative path (it may supply a flag or a subcommand)", v, ref[1])
		}
	}
	return ""
}

// leadProgram replaces a program word that is a whole `${{ matrix.KEY }}` (after
// the assignments) with this combination's value, and leaves the rest as written.
func leadProgram(script string, c combination) string {
	ws := strings.Fields(script)
	i := 0
	for i < len(ws) && assignment.MatchString(ws[i]) {
		i++
	}
	if i+2 < len(ws) && ws[i] == "${{" && ws[i+2] == "}}" && strings.HasPrefix(ws[i+1], "matrix.") {
		if v, ok := c[strings.TrimPrefix(ws[i+1], "matrix.")]; ok {
			ws = append(append(append([]string{}, ws[:i]...), v), ws[i+3:]...)
		}
	}
	return strings.Join(ws, " ")
}

// exprBeforeSubcommand: a ${{ }} at a place of `go` where a flag or the
// subcommand goes, before the first run, tool or test word.
func exprBeforeSubcommand(script string) bool {
	ws := strings.Fields(script)
	for len(ws) > 0 && assignment.MatchString(ws[0]) {
		ws = ws[1:]
	}
	if len(ws) == 0 || (ws[0] != "go" && ws[0] != "gotip") {
		return false
	}
	for _, w := range ws[1:] {
		if w == "run" || w == "tool" || w == "test" || w == "install" {
			return false
		}
		if strings.Contains(w, "${{") {
			return true
		}
	}
	return false
}

func hasWord(ws []string, names ...string) bool {
	for _, w := range ws {
		for _, n := range names {
			if w == n {
				return true
			}
		}
	}
	return false
}

// dirExpression: a -C argument that holds an expression is not a literal DIR.
func dirExpression(script string) bool {
	ws := strings.Fields(script)
	for i := 0; i+1 < len(ws); i++ {
		if ws[i] == "-C" && strings.Contains(ws[i+1], "${{") {
			return true
		}
	}
	return false
}

// minFuzzTime: the shortest -fuzztime / --time a strict step may ask for. Below
// it (and for any Nx execution count, which is no time budget) a green run says
// almost nothing: `fuzzrun run --time 1x` over a crasher exited 0.
const minFuzzTime = 10 * time.Second

// fuzzTimeProblem judges a --time / -fuzztime value, or "".
func fuzzTimeProblem(flag, val string) string {
	if strings.HasSuffix(val, "x") {
		return fmt.Sprintf("%s %s is a count of executions, not a time budget: write a duration of at least %s", flag, val, minFuzzTime)
	}
	d, err := time.ParseDuration(val)
	if err != nil {
		return fmt.Sprintf("%s %s is not a duration (write for example 3m)", flag, val)
	}
	if d < minFuzzTime {
		return fmt.Sprintf("%s %s is below the floor of %s: a run that short fuzzes almost nothing", flag, val, minFuzzTime)
	}
	return ""
}

// nonMappingEnv stands for an env: the audit cannot read name by name.
const nonMappingEnv = "<not a mapping>"

// allowedUses: the only steps that may precede a strict fuzz step besides the
// fuzz steps themselves, pinned by a full commit SHA or a major tag.
var allowedUses = regexp.MustCompile(`^actions/(checkout|setup-go)@([0-9a-f]{40}|v[0-9]+)$`)

// workingDirKey: a working-directory at the step, the job or the defaults of the
// job or the workflow, which moves the fuzz command to a directory the audit
// does not follow; nil when there is none.
func workingDirKey(scopes ...*yaml.Node) *yaml.Node {
	for _, n := range scopes {
		if k, v := mapGet(n, "working-directory"); k != nil && v != nil {
			return k
		}
		_, d := mapGet(n, "defaults")
		_, r := mapGet(d, "run")
		if k, v := mapGet(r, "working-directory"); k != nil && v != nil {
			return k
		}
	}
	return nil
}
