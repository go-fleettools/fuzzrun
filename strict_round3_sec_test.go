package main

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// permsOf reads the top-level and the fuzz job's permissions of a workflow with
// a real YAML parser, independently of the rewrite's own checks.
func permsOf(t *testing.T, src string) (top, job any) {
	t.Helper()
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		t.Fatalf("the output does not parse: %v\n%s", err, src)
	}
	top = doc["permissions"]
	if jobs, ok := doc["jobs"].(map[string]any); ok {
		if f, ok := jobs["fuzz"].(map[string]any); ok {
			job = f["permissions"]
		}
	}
	return top, job
}

// ⛔ security round 3, MEDIUM: an under-indented continuation of a quoted run:
// is text to the parser but a live key once the run: line is replaced. The
// rewrite must refuse (no text) rather than turn it into permissions: write-all.
func TestRewriteRefusesAKeyTheRewriteWouldMakeLive(t *testing.T) {
	for name, tail := range map[string]string{
		"job": "    permissions: write-all\n    env: {X: 1} # '\n",
		"top": "permissions: write-all\nenv: {X: 1} # '\n",
		"dq":  "    permissions: write-all\n    env: {X: 1} # \"\n",
	} {
		q := "'"
		if name == "dq" {
			q = "\""
		}
		src := "name: fuzz\non:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs:\n  fuzz:\n    runs-on: ubuntu-latest\n    steps:\n" +
			"      - uses: actions/checkout@v7\n" +
			"      - name: fuzz\n        run: " + q + "go test -fuzz=FuzzX -fuzztime=30s ./...\n" + tail
		if name == "top" {
			src = strings.Replace(src, "permissions:\n  contents: read\njobs:", "jobs:", 1)
		}
		if err := yaml.Unmarshal([]byte(src), new(yaml.Node)); err != nil {
			continue // not a document the tool is asked to rewrite
		}
		t0, j0 := permsOf(t, src)
		out, n, err := rewriteLF(src, 1)
		if err == nil {
			t1, j1 := permsOf(t, out)
			if !reflect.DeepEqual(t0, t1) || !reflect.DeepEqual(j0, j1) {
				t.Errorf("%s: the rewrite gained permissions: top %v -> %v, job %v -> %v\n%s", name, t0, t1, j0, j1, out)
			}
			continue
		}
		if out != "" || n != 0 {
			t.Errorf("%s: a refused rewrite returned text %q (n=%d)", name, out, n)
		}
	}
}

// gainedKey names what a rewrite added or changed that is not one of its own edits.
func TestGainedKey(t *testing.T) {
	const head = "on: push\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n      - run: a\n"
	cases := []struct {
		name, after, want string
	}{
		{"unchanged", head, ""},
		{"timeout added", head + "    timeout-minutes: 9\n", ""},
		{"read permissions added", "permissions:\n  contents: read\n" + head, "permissions"},
		{"job read permissions added", strings.Replace(head, "    steps:", "    permissions:\n      contents: read\n    steps:", 1), ""},
		{"job write permissions added", strings.Replace(head, "    steps:", "    permissions:\n      contents: write\n    steps:", 1), "jobs.fuzz.permissions"},
		{"job env added", head + "    env: {A: b}\n", "jobs.fuzz.env"},
		{"top key added", head + "env: {A: b}\n", "env"},
		{"steps changed", strings.Replace(head, "run: a", "run: b", 1), ""},
	}
	for _, c := range cases {
		got, err := gainedKey(head, c.after)
		if err != nil || got != c.want {
			t.Errorf("%s: gained %q, %v; want %q", c.name, got, err, c.want)
		}
	}
	if _, err := gainedKey(head, "a: [\n"); err == nil {
		t.Error("an output that does not parse must be an error")
	}
	if _, err := gainedKey("a: [\n", head); err == nil {
		t.Error("an input that does not parse must be an error")
	}
}

// ⛔ security round 3, LOW-MEDIUM: more than contents: write is wide.
func TestPermsWideScopesAndScalars(t *testing.T) {
	for perm, want := range map[string]bool{
		"permissions:\n  id-token: write\n":                        true,
		"permissions:\n  packages: write\n":                        true,
		"permissions:\n  actions: write\n":                         true,
		"permissions:\n  contents: read\n  pull-requests: write\n": true,
		"permissions: write-all\n":                                 true,
		"permissions: Write-All\n":                                 true,
		"permissions: read-all\n":                                  false,
		"permissions:\n  contents: read\n  id-token: none\n":       false,
		"permissions: {}\n":                                        false,
		"permissions:\n":                                           false,
	} {
		var doc yaml.Node
		if err := yaml.Unmarshal([]byte(perm+"jobs: {}\n"), &doc); err != nil {
			t.Fatal(err)
		}
		if got := widePermissions(doc.Content[0]); got != want {
			t.Errorf("%q: wide = %v, want %v", perm, got, want)
		}
	}
	// no permissions: at all is the repository default, wide.
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte("jobs: {}\n"), &doc); err != nil {
		t.Fatal(err)
	}
	if !widePermissions(doc.Content[0]) {
		t.Error("no permissions: is wide")
	}
}

// what cannot be read is wide: no node, and a permissions: that is a sequence.
func TestPermsWideWhatCannotBeReadIsWide(t *testing.T) {
	if !permsWide(nil) {
		t.Error("a missing node is wide")
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte("permissions: [read]\n"), &doc); err != nil {
		t.Fatal(err)
	}
	if !permsWide(doc.Content[0].Content[1]) {
		t.Error("a sequence that cannot be read as a mapping is wide")
	}
}

// the gain check itself: an unreadable result returns no text.
func TestRewriteReturnsNothingWhenTheGainCheckCannotRead(t *testing.T) {
	old := checkGained
	defer func() { checkGained = old }()
	checkGained = func(string, string) (string, error) { return "", os.ErrInvalid }
	if got, n, err := rewriteWorkflowFor(base("", "", "", "", crasherUpload), 2); err == nil || got != "" || n != 0 {
		t.Errorf("an unreadable result was returned: %q n=%d err=%v", got, n, err)
	}
	if _, err := gainedKey("a: [\n", "a: 1\n"); err == nil {
		t.Error("an unparsable before is not an error")
	}
	if _, err := gainedKey("a: 1\n", "a: [\n"); err == nil {
		t.Error("an unparsable after is not an error")
	}
}

// a jobs: or a job that is not a mapping: a changed value is a gain, an equal one is not.
func TestGainedKeyOnScalarJobs(t *testing.T) {
	for _, c := range []struct{ before, after, want string }{
		{"jobs: x\n", "jobs: y\n", "jobs"},
		{"jobs: x\n", "jobs: x\n", ""},
		{"jobs:\n  a: 1\n", "jobs:\n  a: 2\n", "jobs.a"},
		{"jobs:\n  a: 1\n", "jobs:\n  a: 1\n", ""},
	} {
		got, err := gainedKey(c.before, c.after)
		if err != nil || got != c.want {
			t.Errorf("%q -> %q: gained %q (%v), want %q", c.before, c.after, got, err, c.want)
		}
	}
}

func TestAuditRefusesAJobWithWidePermissions(t *testing.T) {
	for _, p := range []string{"write-all", "{contents: read, id-token: write}", "{contents: read, packages: write}", "{actions: write}"} {
		src := base("permissions:\n  contents: read\n", "    permissions: "+p+"\n", "", "", crasherUpload)
		fs := mustFindings(src)
		found := false
		for _, f := range fs {
			if strings.Contains(f.msg, "the job's permissions grant more than read") {
				found = true
			}
		}
		if !found {
			t.Errorf("job permissions %s not refused: %v", p, fs)
		}
	}
}

// ⛔ security round 3, LOW: the logs step is built from a template; it never
// inherits the crasher step's id:, env: or continue-on-error.
func TestLogsStepDoesNotCopyTheCrasherStepsKeys(t *testing.T) {
	up := "      - name: crashers\n        id: up\n        continue-on-error: true\n        env:\n          TOKEN: ${{ secrets.X }}\n        uses: actions/upload-artifact@v7\n        with:\n          name: findings\n          path: testdata/fuzz/\n          retention-days: 90\n"
	out, _, err := rewriteLF(base("permissions:\n  contents: read\n", "", "", "", up), 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"id: up", "TOKEN:", "continue-on-error: true", "retention-days: 90"} {
		if n := strings.Count(out, key); n != 1 {
			t.Errorf("%q appears %d times, want 1 (the crasher step only):\n%s", key, n, out)
		}
	}
	if !strings.Contains(out, "path: fuzz-logs/") {
		t.Errorf("no logs upload:\n%s", out)
	}
}

// ⛔ security round 3, LOW: commands the one-line strict step would drop.
func TestRewriteRefusesCommandsItWouldDrop(t *testing.T) {
	pre := "name: fuzz\non:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs:\n  fuzz:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v7\n"
	t.Run("a second command in the run", func(t *testing.T) {
		src := pre + "      - name: fuzz\n        run: |\n          go test -fuzz=FuzzX -fuzztime=30s ./...\n          go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...\n" + crasherUpload
		out, _, err := rewriteLF(src, 1)
		wantErr(t, "extra command", err, "govulncheck")
		if out != "" {
			t.Errorf("text returned with the error: %q", out)
		}
	})
	t.Run("a second fuzz step with an if", func(t *testing.T) {
		src := pre + "      - name: fuzz\n        run: go test -fuzz=FuzzX -fuzztime=30s ./a\n" +
			"      - name: fuzz2\n        if: github.repository == 'o/r'\n        run: go test -fuzz=FuzzY -fuzztime=30s ./b\n" + crasherUpload
		out, _, err := rewriteLF(src, 1)
		wantErr(t, "dropped if", err, "if:")
		if out != "" {
			t.Errorf("text returned with the error: %q", out)
		}
	})
	t.Run("a second fuzz step with a command", func(t *testing.T) {
		src := pre + "      - name: fuzz\n        run: go test -fuzz=FuzzX -fuzztime=30s ./a\n" +
			"      - name: fuzz2\n        run: |\n          go test -fuzz=FuzzY -fuzztime=30s ./b\n          make report\n" + crasherUpload
		_, _, err := rewriteLF(src, 1)
		wantErr(t, "dropped command", err, "make report")
	})
	t.Run("harmless lines are fine", func(t *testing.T) {
		src := pre + "      - name: fuzz\n        run: |\n          go test -fuzz=FuzzX -fuzztime=30s ./a && true\n\n          # done\n          set -e\n" + crasherUpload
		if _, n, err := rewriteLF(src, 1); err != nil || n != 1 {
			t.Errorf("n=%d err=%v", n, err)
		}
	})
}

func TestExtraCommand(t *testing.T) {
	for run, want := range map[string]string{
		"go test -fuzz=FuzzX ./...":                    "",
		"go test -fuzz=FuzzX ./... && true":            "",
		"set -e\n# c\n\ngo test -fuzz=FuzzX ./...":     "",
		"go test -fuzz=FuzzX ./...\nmake x":            "make x",
		"go test -fuzz=FuzzX ./... ; rm -rf out":       "rm -rf out",
		"go test -fuzz=FuzzX ./... \\\n  -fuzztime=1m": "",
		"echo hi && go test -fuzz=FuzzX ./...":         "echo hi",
	} {
		if got := extraCommand(run); got != want {
			t.Errorf("%q: %q, want %q", run, got, want)
		}
	}
}

// ⛔ correctness #5: the upload if: is matched exactly, not by substring.
func TestUploadIfIsMatchedExactly(t *testing.T) {
	for cond, want := range map[string]bool{
		"always()":                          true,
		"failure() || cancelled()":          true,
		"cancelled()  ||  failure()":        true,
		"!failure() || cancelled()":         false,
		"failure() && cancelled()":          false,
		"failure()":                         false,
		"always() && false":                 false,
		"failure() || cancelled() || false": false,
	} {
		if got := crasherIfOK(cond); got != want {
			t.Errorf("crasherIfOK(%q) = %v, want %v", cond, got, want)
		}
	}
	for cond, want := range map[string]bool{"always()": true, " always() ": true, "!failure()": false, "always() || x": false, "failure() || cancelled()": false} {
		if got := logsIfOK(cond); got != want {
			t.Errorf("logsIfOK(%q) = %v, want %v", cond, got, want)
		}
	}
}

// ⛔ correctness #2: a fuzzing job with no crasher upload is not strict.
func TestAuditFlagsAJobWithNoCrasherUpload(t *testing.T) {
	withCrasherUpload(t)
	const noUpload = "name: fuzz\non:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs:\n  fuzz:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v7\n      - name: fuzz\n        run: go run github.com/go-fleettools/fuzzrun@" + fuzzrunVersion + " run --time 3m --jobs 2 --parallel 2 --logs fuzz-logs\n"
	fs := mustFindings(noUpload)
	if len(fs) != 1 || !strings.Contains(fs[0].msg, "no step uploads the crasher") {
		t.Fatalf("findings = %v", fs)
	}
	withUpload := noUpload + "      - uses: actions/upload-artifact@v7\n        if: failure() || cancelled()\n        with:\n          name: f\n          path: testdata/fuzz/\n"
	if fs := mustFindings(withUpload); len(fs) != 0 {
		t.Errorf("a job with the crasher upload: %v", fs)
	}
	// a logs upload alone is not a crasher upload.
	logsOnly := noUpload + "      - uses: actions/upload-artifact@v7\n        if: always()\n        with:\n          name: f\n          path: fuzz-logs/\n"
	if fs := mustFindings(logsOnly); len(fs) != 1 {
		t.Errorf("a logs upload is not a crasher upload: %v", fs)
	}
}
