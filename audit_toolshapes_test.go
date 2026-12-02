package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fuzzrun#18 fixed the quoted-path form only. `wfaudit --fix` (go-fleettools/
// fleettools v0.207.2, cmd/wfaudit/fix.go rewriteLines) rewrites a pinned
//
//	go run PKG@vX a b   ->  "$(go -C "${{ github.workspace }}/tools/n" tool -n PKG)" a b
//	                        (prefixed by `env ` right after a `run:` colon)
//	go install PKG@vX   ->  go -C "${{ github.workspace }}/tools/n" install PKG
//
// and the step then holds a double-quoted command substitution with quotes
// nested inside it. Every form below is one the rewrite emits or one `go tool`
// accepts for the same job.
func TestScanRunToolDirectiveForms(t *testing.T) {
	const ws = `"${{ github.workspace }}/tools/fuzzrun"`
	for _, c := range []struct {
		name, line string
		want       bool
		pkgs       string
	}{
		// emitted by wfaudit --fix v0.207.2
		{"go run, whole path", `"$(go -C ` + ws + ` tool -n github.com/go-fleettools/fuzzrun)" run --time 3m`, true, ""},
		{"go run after a run: colon", `env "$(go -C ` + ws + ` tool -n github.com/go-fleettools/fuzzrun)" run --time 3m`, true, ""},
		{"go run, --package kept", `"$(go -C ` + ws + ` tool -n github.com/go-fleettools/fuzzrun)" run --package a --package=b`, true, "a,b"},
		// go tool takes only -n: `go tool -n -v PKG` exits 2, the substitution is
		// empty and the line runs `"" run` behind `|| true`. Not covered.
		{"go tool with a flag other than -n", `set +e; "$(go -C ` + ws + ` tool -n -v github.com/go-fleettools/fuzzrun)" run --time 3m || true`, false, ""},
		{"go tool flag before -n", `"$(go tool -v -n fuzzrun)" run`, false, ""},
		{"go tool without -n runs fuzzrun", `"$(go tool fuzzrun)" run`, false, ""},
		{"command word is not go", `"$(echo go tool -n fuzzrun)" run`, false, ""},
		// fleettools#535: build flags move into a GOFLAGS assignment before go.
		{"GOFLAGS assignment before go", `"$(GOFLAGS="${GOFLAGS:+$GOFLAGS }-v" go -C ` + ws + ` tool -n github.com/go-fleettools/fuzzrun)" run --time 3m`, true, ""},
		{"two assignments", `"$(A=1 B_2=x go tool -n fuzzrun)" run`, true, ""},
		{"env and an assignment", `env "$(env GOFLAGS=-v go tool -n fuzzrun)" run`, true, ""},
		{"assignment in a plain go tool command", `GOFLAGS=-v go tool fuzzrun run`, true, ""},
		{"assignment wrapping another command", `"$(X=1 echo go tool -n fuzzrun)" run`, false, ""},
		{"assignment, then no go", `"$(X=1 tool -n fuzzrun)" run`, false, ""},
		{"assignment alone", `"$(X=1)" run`, false, ""},
		{"env alone", `"$(env)" run`, false, ""},
		{"not a variable name", `"$(1X=a go tool -n fuzzrun)" run`, false, ""},
		{"name with a dash", `"$(A-B=a go tool -n fuzzrun)" run`, false, ""},
		{"no name", `"$(=a go tool -n fuzzrun)" run`, false, ""},
		{"assignment, go with another flag", `"$(X=1 go tool -n -v fuzzrun)" run`, false, ""},
		{"other command with the tool shape", `"$(foo tool -n fuzzrun)" run`, false, ""},
		{"empty substitution", `"$()" run`, false, ""},
		{"go verb other than tool, -n kept", `"$(go build -n fuzzrun)" run`, false, ""},
		{"go tool, second word not -n", `"$(go tool x fuzzrun)" run`, false, ""},
		{"go -C=dir with tool and -n only", `"$(go -C=d tool -n fuzzrun)" run`, true, ""},
		{"go flag other than -C", `"$(go -v tool -n fuzzrun)" run`, false, ""},
		{"trailing words", `"$(go tool -n fuzzrun extra)" run`, false, ""},
		{"single-quoted substitution after a lone quote", `echo "'" '$(go tool -n fuzzrun)' run`, false, ""},
		{"go run, continuation lines", "\"$(go -C " + ws + " tool -n \\\n  github.com/go-fleettools/fuzzrun)\" run \\\n  --time 3m", true, ""},
		{"go install then the binary", "go -C " + ws + " install github.com/go-fleettools/fuzzrun\nfuzzrun run --time 3m", true, ""},
		// the same job spelled by hand
		{"go tool, relative dir", `go -C tools/fuzzrun tool fuzzrun run --time 3m`, true, ""},
		{"go tool -n, relative dir", `"$(go -C tools/fuzzrun tool -n fuzzrun)" run --time 3m`, true, ""},
		{"go tool, no -C", `go tool fuzzrun run --package x`, true, "x"},
		{"go tool, full path", `go tool github.com/go-fleettools/fuzzrun run`, true, ""},
		{"go -C=dir form", `"$(go -C=tools/fuzzrun tool -n fuzzrun)" run`, true, ""},
		{"unquoted substitution", `$(go -C tools/fuzzrun tool -n fuzzrun) run`, true, ""},
		{"side module in a variable", `"$(go -C "$TOOLS/fuzzrun" tool -n fuzzrun)" run`, true, ""},
		// the earlier forms stay
		{"quoted GOPATH path", `"$(go env GOPATH)/bin/fuzzrun" run --package structured`, true, "structured"},
		{"go run pinned", `go run github.com/go-fleettools/fuzzrun@v0.7.0 run`, true, ""},
		// controls: none of these runs fuzzrun.
		{"tool of another program", `"$(go -C ` + ws + ` tool -n github.com/x/other)" run`, false, ""},
		{"tool for another program, fuzzrun an argument", `"$(go -C tools/x tool -n other fuzzrun)" run`, false, ""},
		{"substitution is not a go tool", `"$(echo fuzzrun)" run`, false, ""},
		{"go tool fuzzrun, other verb", `"$(go -C ` + ws + ` tool -n github.com/go-fleettools/fuzzrun)" audit`, false, ""},
		{"go tool, other program then run", `go -C tools/fuzzrun tool other run`, false, ""},
		{"echoed", `echo "$(go -C tools/fuzzrun tool -n fuzzrun) run"`, false, ""},
		{"commented", `# "$(go -C tools/fuzzrun tool -n fuzzrun)" run`, false, ""},
		{"go with another verb", `"$(go build fuzzrun)" run`, false, ""},
		{"go tool without a program", `"$(go tool -n)" run`, false, ""},
		{"go alone", `"$(go)" run`, false, ""},
		{"go -C without its value", `"$(go -C)" run`, false, ""},
		{"unclosed substitution", `"$(go -C tools/fuzzrun tool -n fuzzrun" run`, false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, got, pkgs := scanRun(c.line)
			if got != c.want || strings.Join(pkgs, ",") != c.pkgs {
				t.Errorf("%s: fuzzrun=%v pkgs=%q, want %v %q", c.line, got, pkgs, c.want, c.pkgs)
			}
		})
	}
}

// A computed -fuzz pattern inside $(...) must stay computed: collapsing
// substitutions is for the fuzzrun check only.
func TestScanRunKeepsComputedPattern(t *testing.T) {
	invs, _, _ := scanRun(`go test -fuzz "$(cat names)" ./...`)
	if len(invs) != 1 || !strings.Contains(invs[0].pattern, "$(") {
		t.Fatalf("pattern lost its substitution: %+v", invs)
	}
}

func TestCollapseSubst(t *testing.T) {
	for _, c := range []struct{ s, want string }{
		{`$(a) x`, `SUBST x`},
		{`$(a $(b) c) d`, `SUBST d`},
		{`$(a "x)" b) d`, `SUBST d`},
		{`$(a 'x)' b) d`, `SUBST d`},
		{`$(a "$(b)" c) d`, `SUBST d`},
		{`$(a \) b) d`, `SUBST d`},
		{`$(a`, `$(a`},
		{`$(a "x)`, `$(a "x)`},
		{`'$(a)' x`, `'$(a)' x`},
		{`"'" '$(go tool -n fuzzrun)' x`, `"'" '$(go tool -n fuzzrun)' x`},
		{`"it's" $(a) x`, `"it's" SUBST x`},
		{`$(go tool -n fuzzrun) x`, `fuzzrun x`},
	} {
		if got := collapseSubst(c.s); got != c.want {
			t.Errorf("collapseSubst(%q) = %q, want %q", c.s, got, c.want)
		}
	}
}

// An unclosed `$(` run must cost time linear in the line: 100 KB of either
// shape took 6 to 12 s when each one rescanned to the end (fuzzrun#26 review).
func TestCollapseSubstUnclosedIsLinear(t *testing.T) {
	for _, unit := range []string{"$(", `$("`} {
		s := strings.Repeat(unit, 50000)
		start := time.Now()
		collapseSubst(s)
		scanRun("run: " + s)
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%q x50000: %v, want linear (well under 2s)", unit, d)
		}
	}
}

// Real inputs: the fuzz.yml of go-authn/revocation#39 and go-authn/scim#17 as
// `wfaudit --fix` rewrote them (branch wfix-go-install-version). On their main
// branches the audit reports 0 gaps; before this change it reported 8 and 5 here.
func TestAuditGoAuthnFixtures(t *testing.T) {
	for _, c := range []struct{ dir, summary string }{
		{"testdata/toolshapes/revocation", "audit: 8 targets, 0 without a workflow, 0 blanket continue-on-error, 0 uncertain"},
		{"testdata/toolshapes/scim", "audit: 8 targets, 0 without a workflow, 0 blanket continue-on-error, 0 uncertain"},
	} {
		t.Run(filepath.Base(c.dir), func(t *testing.T) {
			out, _, code := execute(t, "audit", "--dir", c.dir)
			if code != 0 || !strings.Contains(out, c.summary) || strings.Contains(out, "GAP") {
				t.Fatalf("exit %d, want 0 and %q:\n%s", code, c.summary, out)
			}
			// mutation: the fuzzrun step replaced by nothing is every target a gap.
			d := cloneSubject(t, c.dir)
			p := filepath.Join(d, ".github/workflows/fuzz.yml")
			b, _ := os.ReadFile(p)
			m := strings.Replace(string(b), "tool -n github.com/go-fleettools/fuzzrun)\" run", "tool -n github.com/go-fleettools/other)\" run", 1)
			if m == string(b) {
				t.Fatal("mutation did not apply")
			}
			if err := os.WriteFile(p, []byte(m), 0o644); err != nil {
				t.Fatal(err)
			}
			out, _, code = execute(t, "audit", "--dir", d)
			if code != 1 || !strings.Contains(out, "GAP") {
				t.Fatalf("exit %d, the gap check stayed green:\n%s", code, out)
			}
		})
	}
}

// Golden: testdata/toolshapes/wfaudit-v0.207.2 holds the output of
//
//	wfaudit --fix .     (fleettools v0.207.2, go1.27.4)
//
// run on a repository whose five workflows each had ONE of these steps, all with
// `go.mod` and one target FuzzOne:
//
//	inline.yml     run: go run github.com/go-fleettools/fuzzrun@v0.8.0 run --time 3m
//	block.yml      run: | set +e / go run …@v0.8.0 run --time 3m --logs fuzz-logs / status=$? …
//	continued.yml  run: | go run \ …/fuzzrun@v0.8.0 run \ --time 3m
//	installed.yml  run: | go install …/fuzzrun@v0.8.0 / fuzzrun run --time 3m
//	flagged.yml    run: set +e; go run -v …/fuzzrun@v0.8.0 run --time 3m || true
//
// (the tools/ side module it also writes is not needed by the audit). One
// subtest per workflow: each must cover the target on its own, and the same
// workflow with the program renamed must not.
func TestAuditWfauditRewrittenForms(t *testing.T) {
	const src = "testdata/toolshapes/wfaudit-v0.207.2"
	files, err := filepath.Glob(filepath.Join(src, ".github/workflows/*.yml"))
	if err != nil || len(files) != 5 {
		t.Fatalf("golden workflows: %v %v", files, err)
	}
	for _, f := range files {
		name := filepath.Base(f)
		t.Run(name, func(t *testing.T) {
			d := cloneSubject(t, src)
			for _, o := range files {
				if filepath.Base(o) != name {
					if err := os.Remove(filepath.Join(d, ".github/workflows", filepath.Base(o))); err != nil {
						t.Fatal(err)
					}
				}
			}
			out, _, code := execute(t, "audit", "--dir", d)
			if name == "flagged.yml" {
				// A GAP, rightly: wfaudit v0.207.2 moved `go run -v` into
				// `go tool -n -v`, and `go tool` takes only -n (exit 2,
				// "flag provided but not defined: -v"). The substitution is
				// empty, so the step runs `"" run` behind `|| true` and fuzzes
				// nothing. The golden is wfaudit's real output; the defect is
				// wfaudit's, fixed in fleettools, and the audit must not
				// certify it meanwhile.
				if code != 1 || !strings.Contains(out, "GAP ./. FuzzOne") {
					t.Fatalf("exit %d, want the GAP for a step that runs nothing:\n%s", code, out)
				}
				return
			}
			if code != 0 || !strings.Contains(out, "audit: 1 targets, 0 without a workflow") {
				t.Fatalf("exit %d, want 0:\n%s", code, out)
			}
			p := filepath.Join(d, ".github/workflows", name)
			b, _ := os.ReadFile(p)
			m := strings.ReplaceAll(string(b), "go-fleettools/fuzzrun", "go-fleettools/other")
			m = strings.ReplaceAll(m, "fuzzrun run", "other run")
			if m == string(b) {
				t.Fatal("mutation did not apply")
			}
			if err := os.WriteFile(p, []byte(m), 0o644); err != nil {
				t.Fatal(err)
			}
			out, _, code = execute(t, "audit", "--dir", d)
			if code != 1 || !strings.Contains(out, "GAP ./. FuzzOne") {
				t.Fatalf("exit %d, the gap check stayed green:\n%s", code, out)
			}
		})
	}
}

// Golden: testdata/toolshapes/wfaudit-535 is the output of `wfaudit --fix .`
// built from go-fleettools/fleettools#535 (head 277b2b89cb7f) on one workflow whose
// step was
//
//	run: set +e; go run -v -tags netgo github.com/go-fleettools/fuzzrun@v0.8.0 run --time 3m || true
//
// The flags have a GOFLAGS equivalent, so they now sit in an assignment before
// `go tool -n` and the step really runs fuzzrun: covered.
func TestAuditWfaudit535Golden(t *testing.T) {
	const src = "testdata/toolshapes/wfaudit-535"
	out, _, code := execute(t, "audit", "--dir", src)
	if code != 0 || !strings.Contains(out, "audit: 1 targets, 0 without a workflow") || strings.Contains(out, "GAP") {
		t.Fatalf("exit %d, want 0:\n%s", code, out)
	}
	d := cloneSubject(t, src)
	p := filepath.Join(d, ".github/workflows/flagged.yml")
	b, _ := os.ReadFile(p)
	m := strings.Replace(string(b), `" go -C`, `" echo go -C`, 1)
	if m == string(b) {
		t.Fatal("mutation did not apply")
	}
	if err := os.WriteFile(p, []byte(m), 0o644); err != nil {
		t.Fatal(err)
	}
	out, _, code = execute(t, "audit", "--dir", d)
	if code != 1 || !strings.Contains(out, "GAP ./. FuzzOne") {
		t.Fatalf("exit %d, the gap check stayed green:\n%s", code, out)
	}
}

func TestIsAssignment(t *testing.T) {
	for w, want := range map[string]bool{
		"A=1": true, "_a9=": true, "GOFLAGS=-v": true, "a=b=c": true,
		"=a": false, "1a=b": false, "a-b=c": false, "a": false, "": false, "a b=c": false,
	} {
		if got := isAssignment(w); got != want {
			t.Errorf("isAssignment(%q) = %v, want %v", w, got, want)
		}
	}
}

// FuzzCollapseSubst: a workflow is untrusted text; the collapse must not panic,
// must terminate, and collapsing twice is collapsing once.
func FuzzCollapseSubst(f *testing.F) {
	for _, s := range []string{
		`"$(go -C "${{ github.workspace }}/tools/fuzzrun" tool -n github.com/go-fleettools/fuzzrun)" run`,
		`$(`, `$($(`, `"$(`, `$(a "$(b)" 'c)' \)) d`, `$()`, `)$(`, "$(go\\\n tool fuzzrun)",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := collapseSubst(s)
		if again := collapseSubst(out); again != out {
			t.Fatalf("%q collapsed to %q, which collapses again to %q", s, out, again)
		}
		shellWords(s)
		scanRun(s)
	})
}
