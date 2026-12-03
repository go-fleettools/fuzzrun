package main

import (
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// ⛔ A FUZZ STEP THAT TOLERATES EXIT 1 IS A LANE THAT CANNOT SAY "CRASH".
//
// Since v0.7.0 fuzzrun exits 1 for a CRASH or an unexplained FAIL, 0 for the
// benign -fuzztime deadline, 2 for a run that could not be made. The workflow
// older versions of `fuzzrun workflow` wrote (go-simd/floats#66) tolerated exit
// 1 (`set +e` ... `if [ "$status" -ge 2 ]`), so a nightly that FOUND a crasher
// finished green: go-authn/scim FuzzFoldKey, 2026-12-03. This file is the gate:
// toleranceFindings reads one workflow and names, with file:line, every fuzz step
// whose failure cannot turn the job red.
//
// GitHub's own semantics (workflow-syntax): a failed step fails its job unless
// the step (or job) has `continue-on-error`, and a step with a status-check
// function in `if:` (always(), failure()) still fails the job when it fails. So
// `if: always()` on the fuzz step is NOT a mask by itself; what masks is the
// shell around the command, `continue-on-error`, or a step that never runs
// (`if: false`).

// finding is one tolerant construct, at a line of the workflow file.
type finding struct {
	line int
	msg  string
}

var (
	// a status test that lets exit 1 pass: -ge 2, -gt 1, -eq 2, >= 2, > 1.
	lenientTest = regexp.MustCompile(`-ge\s+[2-9]\b|-gt\s+[1-9]\b|-eq\s+[2-9]\b|>=\s*[2-9]\b|>\s*[1-9]\b`)
	setPlusE    = regexp.MustCompile(`(^|[;&\s])set\s+\+e\b`)
	// what makes a `set +e` script fail on exit 1 after all.
	strictMarker = regexp.MustCompile(`-ne\s+0\b|-gt\s+0\b|-ge\s+1\b|-eq\s+0\b|!=\s*0\b|exit\s+"?\$\{?(\?|status|rc|ret|code)\b|\bset\s+-[a-z]*e`)
	// a fuzz command followed by something that always succeeds.
	maskTail  = regexp.MustCompile(`(\|\||;)\s*(true|:|exit\s+0|echo\b.*|printf\b.*)\s*$`)
	exitZero  = regexp.MustCompile(`^exit\s+0\s*$|^true\s*$|^:\s*$`)
	pipeAfter = regexp.MustCompile(`[^|]\|[^|]`)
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

// notFalse: a continue-on-error or if value that is not the literal false. An
// expression (`${{ matrix.experimental }}`) is tolerant until proven otherwise:
// it can be true, and the audit cannot evaluate it.
func coeTolerant(v *yaml.Node) bool {
	if v == nil {
		return false
	}
	s := strings.TrimSpace(v.Value)
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(s, "${{"), "}}"))
	return s != "" && s != "false"
}

func ifNeverRuns(v *yaml.Node) bool {
	if v == nil {
		return false
	}
	s := strings.TrimSpace(v.Value)
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(s, "${{"), "}}"))
	return s == "false" || s == "0" || s == "''" || s == "null"
}

// logicalLines joins backslash continuations; each line carries the index of its
// first physical line.
func logicalLines(script string) (lines []string, first []int) {
	phys := strings.Split(script, "\n")
	for i := 0; i < len(phys); i++ {
		start, cur := i, phys[i]
		for strings.HasSuffix(strings.TrimRight(cur, " \t"), "\\") && i+1 < len(phys) {
			cur = strings.TrimSuffix(strings.TrimRight(cur, " \t"), "\\") + " " + strings.TrimSpace(phys[i+1])
			i++
		}
		lines = append(lines, cur)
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

// runFindings reads one run: script of a step known to fuzz. Lines are offsets
// into the script (0 = its first line).
func runFindings(script string, shellBash bool) []finding {
	lines, first := logicalLines(script)
	var out []finding
	lenient := false
	pipefail := shellBash || strings.Contains(script, "pipefail")
	lastFuzz, setE, setELine := -1, false, 0
	haveStrict := false
	for i, l := range lines {
		t := stripComment(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if setPlusE.MatchString(t) {
			setE, setELine = true, first[i]
		}
		if strictMarker.MatchString(t) {
			haveStrict = true
		}
		if strings.Contains(t, "$") || strings.Contains(t, "((") {
			if m := lenientTest.FindString(t); m != "" && !strings.Contains(t, "go test") {
				out = append(out, finding{first[i], fmt.Sprintf("status test %q lets fuzzrun's exit 1 (a crasher) pass", m)})
				lenient = true
			}
		}
		invs, fz, _ := scanRun(t)
		if len(invs) == 0 && !fz {
			if lastFuzz >= 0 && exitZero.MatchString(t) {
				out = append(out, finding{first[i], fmt.Sprintf("%q after the fuzz command makes the step succeed whatever it returned", t)})
			}
			continue
		}
		lastFuzz = i
		if m := maskTail.FindStringSubmatch(t); m != nil {
			out = append(out, finding{first[i], fmt.Sprintf("%q after the fuzz command makes the step succeed whatever it returned", strings.TrimSpace(m[1]+" "+m[2]))})
		}
		if !pipefail && pipeAfter.MatchString(strings.ReplaceAll(t, "||", "  ")) {
			out = append(out, finding{first[i], "the fuzz command is piped without pipefail (use `shell: bash` or `set -o pipefail`): the pipeline exits with the last command's status"})
		}
	}
	if setE && !lenient && !haveStrict && lastFuzz != len(lines)-1 && !lastIsFuzz(lines, lastFuzz) {
		out = append(out, finding{setELine, "set +e with no status test that fails on exit 1: the step exits with the status of its last command, not of the fuzz run"})
	}
	return out
}

// lastIsFuzz: the fuzz command is the last non-blank, non-comment statement, so
// its status is the step's even under set +e.
func lastIsFuzz(lines []string, lastFuzz int) bool {
	if lastFuzz < 0 {
		return false
	}
	for _, l := range lines[lastFuzz+1:] {
		if t := stripComment(l); t != "" && !strings.HasPrefix(t, "#") {
			return false
		}
	}
	return true
}

// toleranceFindings parses one workflow and returns the tolerant fuzz steps.
func toleranceFindings(src []byte) ([]finding, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return nil, nil
	}
	_, jobs := mapGet(doc.Content[0], "jobs")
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
		jobFuzz := false
		for _, st := range steps.Content {
			st = resolve(st)
			_, run := mapGet(st, "run")
			if run == nil {
				continue
			}
			invs, fz, _ := scanRun(run.Value)
			if len(invs) == 0 && !fz {
				continue
			}
			jobFuzz = true
			_, shell := mapGet(st, "shell")
			bash := shell != nil && strings.HasPrefix(strings.TrimSpace(shell.Value), "bash")
			if k, v := mapGet(st, "continue-on-error"); coeTolerant(v) {
				out = append(out, finding{k.Line, fmt.Sprintf("job %s: continue-on-error on the fuzz step: it cannot fail the job", jname)})
			}
			if k, v := mapGet(st, "if"); ifNeverRuns(v) {
				out = append(out, finding{k.Line, fmt.Sprintf("job %s: the fuzz step's if: is false, it never runs", jname)})
			}
			base := run.Line
			if run.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
				base++
			}
			for _, f := range runFindings(run.Value, bash) {
				out = append(out, finding{base + f.line, fmt.Sprintf("job %s: %s", jname, f.msg)})
			}
		}
		if jobFuzz {
			if k, v := mapGet(job, "continue-on-error"); coeTolerant(v) {
				out = append(out, finding{k.Line, fmt.Sprintf("job %s: continue-on-error on a job that fuzzes: no step of it can fail it", jname)})
			}
		}
	}
	return out, nil
}
