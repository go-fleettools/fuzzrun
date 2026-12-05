# fuzzrun

Run every Go fuzz target of a module, in parallel within a load budget, and
report crashers.

`go test -fuzz` runs one target of one package at a time. A module with thirty
targets needs thirty commands, and a run left unattended either overloads the
machine or leaves it idle. `fuzzrun` finds the targets, runs a few at once,
waits for the machine to be quiet enough before starting each one, keeps one log
per target, and says in a summary which target crashed and where the corpus file
that reproduces it was written.

## Install

```sh
GOBIN=~/.local/bin go install github.com/go-fleettools/fuzzrun@latest
```

## `fuzzrun run`

```sh
fuzzrun run [--dir .] [--time 10m] [--jobs 3] [--parallel 2] \
            [--max-load 0] [--logs DIR] [--package pattern...]
```

- Targets are found by parsing the `*_test.go` files (`go/parser`, not a regexp):
  top-level `func FuzzXxx(f *testing.F)`. `.git` and `testdata` are skipped. A
  test file that does not parse is an error, never silently zero targets.
- Each target runs as `go test -run=^$ -fuzz=^Name$ -fuzztime=D -parallel=P ./pkg`
  with `GOWORK=off`, at most `--jobs` at a time, output in
  `<logs>/<pkg>-<Name>.log` (default: a new temporary directory, printed).
- `--max-load L` (L > 0): before starting each target, wait while the 1-minute
  load average is above L. It is read from `sysctl vm.loadavg` on darwin and
  `/proc/loadavg` on linux. Where it cannot be read, `run` exits 2 up front
  instead of pretending the machine was quiet.
- `--package` keeps only matching packages (`path.Match` on the module-relative
  directory, or `dir/...` for a subtree); repeatable.
- A target that fails with a `Failing input written to testdata/fuzz/<Name>/<hash>`
  line is a `CRASH`, and the summary gives that path relative to the module.
- A target that fails with `context deadline exceeded` and wrote **no** failing
  input is a `DEADLINE`: the fuzz coordinator's own deadline arrived while a
  worker was still inside an input, with nothing found. It is printed with its
  log and counted, and it does **not** make the run exit 1. ⛔ The crasher is
  checked first: a target can reach the deadline after writing a failing input,
  its output then holds both strings, and it is a `CRASH`.
- The `context deadline exceeded` is only that deadline when it is the fuzzing
  engine's own line (`fuzzing process hung or terminated unexpectedly: context
  deadline exceeded`, alone on its line); the same words in a test's own error are
  a `FAIL` (fuzzrun#33).
- `go test` is bounded: if it is still running `--time` plus a grace of 3 minutes
  after the start, the whole process group (the test binary and its workers) is
  killed and the target is a `TIMEOUT`, which counts as a failure and exits 1,
  never as a deadline. A crasher already printed wins over the timeout.
  On Windows the tree is killed with `taskkill /T /F` (not exercised by the test
  suite, which has no Windows runner for it).
- A target that never ran (the log shows no fuzz execution: a `//go:build cgo`
  target under `CGO_ENABLED=0`, no tests to run) is `NOTRUN`: a failure, exit 1,
  never `PASS`.
- `SIGINT` / `SIGTERM` kill every live process group, then fuzzrun exits 130 /
  143.
- Any other failing exit is a `FAIL` with the log to read.

Summary:

```text
PASS     ./. FuzzGood 5s
CRASH    ./. FuzzBad  1.2s testdata/fuzz/FuzzBad/6f1c...
DEADLINE ./. FuzzSlow 30.4s (exit status 1; log …/root-FuzzSlow.log)
3 targets: 1 PASS, 0 FAIL, 1 CRASH, 1 DEADLINE
```

Exit status: `0` every target passed or reached the deadline, `1` at least one
`FAIL` or `CRASH`, `2` the run could not be made (no `go.mod`, no targets, `go`
missing, bad flags, unreadable load with `--max-load`).

⛔ **Why the deadline has a verdict of its own.** Until v0.7.0 it was a `FAIL`, so
exit 1 could not tell a crash from weather, and the workflow `fuzzrun workflow`
writes had to tolerate exit 1 — which keeps a lane green on the benign deadline
**and on a real crasher**, visible then only in the log. A lane that wants
"a crash is red, a deadline warns" had to keep its own shell loop: go-crdt/crdt's
hostile lane does exactly that (go-crdt/crdt#184), and could not move to `run`
without losing it. The `DEADLINE` count is appended after `CRASH` rather than
inserted, so `adopt`'s parser of this line keeps reading it, and a deadline now
reads there as `0 FAIL` instead of masquerading as one.

## `fuzzrun wait`

```sh
fuzzrun wait FILE SUBSTRING [--timeout 10m] [--interval 2s]
```

Blocks until FILE contains SUBSTRING, for example a log written by a background
`fuzzrun run`. Prints `found` (exit `0`) or `timeout` (exit `1`); exit `2` on a
read error other than the file not existing yet.

## `fuzzrun audit`

```sh
fuzzrun audit --dir <repo>
```

Finds the fuzz targets no workflow fuzzes. It parses the test files for the
`FuzzXxx` targets (as `run` does), reads `.github/workflows/*.yml` and prints a
`GAP` line per target that no step fuzzes, and a `BLANKET` line per fuzz step
under `continue-on-error: true` (a step that cannot fail cannot say that nothing
was fuzzed). A step running `fuzzrun run` covers every target (or those of its
`--package`); the program is any shell word whose last path element is
`fuzzrun`, quoted or not — `fuzzrun`, `"$(go env GOPATH)/bin/fuzzrun"`,
`go run github.com/go-fleettools/fuzzrun@vX run` — and the forms
`wfaudit --fix` (fleettools) rewrites a pinned `go run` to, with a `tool`
directive in a `tools/fuzzrun` side module: `"$(go -C DIR tool -n
github.com/go-fleettools/fuzzrun)" run` (with an `env` prefix after `run:`),
`go -C DIR tool fuzzrun run`, and `go -C DIR install …/fuzzrun` followed by
`fuzzrun run`. These are read for the NOTE and GAP report, but they cover DIR
only, never the root, and the strict list below accepts few of them. A `$(…)` that is not exactly `go [-C DIR] tool -n …fuzzrun` is one
opaque word (`go tool` takes only `-n`: with another flag it fails and the step
runs nothing, so that is a GAP). `echo "fuzzrun run"`,
a `# … fuzzrun run` comment or `xfuzzrun run` are not calls. Otherwise only a `go test -fuzz` that go test would really run
counts: the pattern is an unanchored regexp, a pattern matching more than one
target of the package fuzzes none, and `-fuzz` with several packages (`./...` over
a multi-package module) is refused by the go tool. Those steps are reported as
`NOTE`s and their targets stay gaps.

`${{ matrix.KEY }}` is expanded from the job's `strategy.matrix` **anywhere in
the step's script** — the `-fuzz` pattern, the package operand, both — because a
matrix lane names them together: `-fuzz '^${{ matrix.target }}$' ${{ matrix.pkg }}`.
Expanding only the pattern left the package literal, so the step read as
computed at run time and every target it covers came out `UNCERTAIN`: measured
on go-crdt/crdt, **35 targets, 35 uncertain, exit 0** — a lane green while
deciding nothing, over a matrix written out in full in the file. With the
package expanded the same repository reports 20 covered and 15 uncertain, the
15 being a lane whose pattern a shell loop builds.

⛔ The combinations are **paired, not crossed**. The list keys give the cross
product, `exclude` removes what it matches, and each `include` entry is a job of
its own — so twenty `include` entries pairing a package with a target stay
twenty jobs rather than becoming sixty. Coverage is keyed by (package, target),
so an invented job could mark a target covered when the same target name exists
in the other package, and a false "covered" is the one answer an audit must not
produce. A matrix holding **both** a list and `include` is not a pairing this
reads: the two are crossed and the report says so in a `NOTE`.

A step the audit cannot read (a pattern computed by the shell, `make fuzz`, a
script, a `working-directory`) makes the uncovered targets `UNCERTAIN` instead
of `GAP`; they do not fail the audit — unless **every** target is uncertain.
Then the audit decided nothing, and that is exit `2`, not the `0` it gave before
v0.8.0: an answer not obtained is not a negative.

⛔ **A fuzz step is strict or it is refused: an allowlist, not a list of masks.**
fuzzrun's exit 1 is a crash or a failure; a step written so that it cannot go
red on it finishes a nightly GREEN over a crasher (go-authn/scim `FuzzFoldKey`,
2026-12-03: the `set +e` … `if [ "$status" -ge 2 ]` form that `fuzzrun workflow`
wrote until v0.8.0). Shell has unboundedly many ways to swallow a status
(`|| true`, `|| rc=$?`, `|| { …; }`, `$(… || true)`, `! cmd`, `cmd &`,
`trap 'exit 0' EXIT`, `… || test "$(go env GOARCH)" != amd64`), so the gate
fails closed. A step that runs `fuzzrun` or `go test -fuzz` is accepted only
when ALL of these hold:

1. its `run:` is **one of a closed list of forms, matched exactly after
   trimming** (fuzzrun#28 round 4: the gate no longer parses shell; whatever
   is not on the list is NOT STRICT). One physical line; no backslash, no
   quote of any kind, no `#`; no `$` except a whole token `${{ matrix.KEY }}`
   of a static matrix whose values are literal (checked once per combination
   with the value pasted in; `inputs.*` and `fromJSON` matrices are refused);
   every token from `[A-Za-z0-9._/@=:,+-]`. The forms:
   - `go test` with only `-run -fuzz -fuzztime -fuzzminimizetime -parallel
     -timeout -tags -race -v -count -cpu -p`, written `-flag=value` or `-flag
     value` (a value never starts with `-`), a non-empty `-fuzz`, and a
     package (`-n -list -c -skip -o -exec -toolexec` are refused); `gotip
     test` follows `go test`;
   - `go run github.com/go-fleettools/fuzzrun@vX.Y.Z run …` (or
     `…/fuzzrun/cmd/fuzzrun@vX.Y.Z`), at v0.7.0 or later;
   - `go tool fuzzrun run …` or `go tool github.com/go-fleettools/fuzzrun run …`,
     and `go -C DIR tool fuzzrun run …` (DIR relative, without `..`), **only
     when the audit has read the go.mod that applies** (the repository's, or
     DIR's for `-C`; the scan, which sees one file, cannot, so it counts these
     NOT STRICT): `go tool` runs whatever that go.mod names `fuzzrun`. The
     `tool` directive must be EXACTLY `github.com/go-fleettools/fuzzrun` (not
     `…/cmd/fuzzrun`, which a prefix module could supply), it must
     be the ONLY tool whose last element is `fuzzrun`, `require` must name a
     released `vX.Y.Z` of the module at v0.7.0 or later (no pseudo-version),
     there must be NO `replace` and no `exclude` at all (`go tool` links the
     whole build list, so a replaced dependency changes the program), no
     `vendor` directory, and no `go.work` at or above the directory (any,
     whether or not it `use`s the module: refused, which is stricter than
     needed). A go.mod that fails any of these is NOT STRICT with the reason.
     The `"$(go -C DIR tool -n fuzzrun)" run` form is NOT STRICT (a `$(`, a
     quote and a `)` are outside the alphabet);
   - **`go -C DIR` fuzzes DIR**, not the root: the targets of the repository
     are then NOT counted as fuzzed by that step (a `GAP`, plus a `NOTE`). A
     repository that keeps fuzzrun in a tools side module has no strict form
     but `go run github.com/go-fleettools/fuzzrun@vX.Y.Z run`; `wfaudit --fix`
     (fleettools) has to stop writing the `go -C` form. DIR is a literal
     relative path: a `${{ … }}` in the `-C` argument (`go -C ${{ matrix.d }}`)
     is NOT STRICT and credits no directory, the root included; so is a
     `${{ }}` anywhere in `go` before the subcommand (a matrix value `-C` could
     supply the flag), a matrix value that does not match
     `[A-Za-z0-9_.][A-Za-z0-9._/-]*` (no LEADING `-`: `./cmd/lz4-cli` is fine),
     a matrix of more than 64 combinations, and an `include`/`exclude` or a
     list that is not written out statically. The program word may itself be a
     matrix value (`${{ matrix.d }} test`, d = go): each combination is judged,
     and its directory read, on the text it actually runs;
   - the `fuzzrun run` flags are a closed set, only `--long` flags: `--time
     --jobs --parallel --logs --max-load --package --dir`, `--dir` only as `.`.
     `--help`, `-h`, a bare `fuzzrun`, `./fuzzrun`, `$PWD/fuzzrun` and any
     other path are refused;
   - the duration of `--time` and `-fuzztime` is a Go duration of **at least
     10s**: `1x` or any `Nx` count of executions, `0` and `5s` are refused (a
     step that fuzzes for nothing is green over everything);
   - an optional leading `NAME=value` with NAME in `GOMEMLIMIT GOMAXPROCS
     CGO_ENABLED GOAMD64` and nothing else; `env:` (step, job or workflow)
     may set those names only, and is a mapping (a scalar such as
     `env: ${{ fromJSON(…) }}` names its variables at run time: refused).
   Consequence: an anchored pattern (`-fuzz '^FuzzA$'`), quotes and `$VAR`
   cannot be written, so a `go test` step that needs them is NOT STRICT: use
   `fuzzrun run`;
2. the effective shell (step `shell:`, else the job's, else the workflow's
   `defaults.run.shell`) is the default, `bash`, `sh`, or `bash|sh` with only
   `-e -u -E -o pipefail --noprofile --norc` before a final `{0}` and an `-e`,
   the program a bare name, never a path (`bash {0}` without `-e`, `bash -e -c
   true {0}` and `./ci/bash -e {0}` are refused);
3. neither the step nor its job has a `continue-on-error` other than `false`
   (an expression such as `${{ matrix.experimental }}` counts: it may be true),
   and neither has an `if:` other than absent, `always()`, `success()` or
   `!cancelled()` (also as `${{ … }}`);
4. the job and its steps use no YAML anchor, alias or `<<` merge key where
   the job fuzzes: the audit does not follow them;
5. no `working-directory` on the step, on the job's or the workflow's
   `defaults.run`: it is refused whenever present (the audit does not follow
   it): run the step from the root, which `go run …@vX.Y.Z run` does;
6. the steps BEFORE the fuzz step are a pinned `actions/checkout` (no `with:`,
   or only `fetch-depth` and `persist-credentials`) or `actions/setup-go`
   (`with:` only `go-version`, `go-version-file`, `cache`), full 40-hex SHA or
   a major tag `@vN` (`repository`, `ref`, `path`, `sparse-checkout` and
   `submodules` change the tree that is fuzzed); an `env:` on such a step is
   refused (it can set `INPUT_REF` and the like), and so is a job or workflow
   `env:` outside the four names. `actions/setup-go` caches by default: pass
   `cache: false` to avoid it; poisoning that cache needs write access to the
   default branch, which the audit does not defend against. Or another
   strict fuzz step: any other `run:` (it can write `GITHUB_ENV` or
   `GITHUB_PATH`: `GOFLAGS=-n` makes `go test` run nothing) or `uses:` (a
   local action, `docker://`, another action, `@main`, `@v4.1.0`) is refused.
   Steps AFTER the fuzz step are not judged (`upload-artifact` after it is
   the intended shape). A local action or a `container:` is outside what the
   audit can see: it reads the workflow file, not what the runner executes.

Anything else is `NOT STRICT file:line: why`, followed by the exact line to
write (`run: go run github.com/go-fleettools/fuzzrun@… run --time 3m …`); the
summary counts `N not strict` and the exit is `1`. `if: always()` on the fuzz
step is **not** refused (nor `success()` or `!cancelled()`): a failed step
still fails its job (only `continue-on-error` prevents that); on the upload
steps it is what you want. Any other `if:` is refused.
The classifier is `toleranceFindings` (`strict.go`), fuzzed with committed
corpora (`FuzzToleranceFindings`, `FuzzCommandAllowlist`, `FuzzRewriteWorkflow`).
`fuzzrun scan` uses it too.

Exit status: `0` everything covered, or some covered and the rest uncertain (a
repository with no targets is `0` with a note), `1` gaps, a blanket
`continue-on-error` or a not strict fuzz step, `2` nothing could be read (no `go.mod`, no workflows, a
parse error, or every target uncertain).

`fuzzrun census --root <dir> [--report file]` runs the audit over every
`<dir>/<org>/<repo>` clone (the layout of `gorequires --clone-dir`) and writes a
report with the counts.

## `fuzzrun workflow`

```sh
fuzzrun workflow --dir <repo> [--write]
```

Rewrites `.github/workflows/fuzz.yml` into the form of go-simd/floats#66 with a
**strict** step (`fuzzrun@v0.12.0`, the release that carries the template: the
pin is a constant that a test compares to the release tag; no `set +e`, no
status test: any non-zero exit is red; the deadline is exit 0), the crasher
uploaded `if: failure() || cancelled()` from **every** package (`**/testdata/fuzz/**`, since
`go test -fuzz` writes it under the target's package) and the per-target logs
`if: always()`. A rewritten job also gets a `timeout-minutes` sized from the
number of targets (a bound for the job, not a verdict), and the fuzz job gets
`permissions: contents: read` of its own when the workflow's top level is absent
or wide (`write-all`, `contents: write`); an existing top-level `permissions:` is
never touched and other jobs are never narrowed. The audit refuses a crasher or
logs upload with a missing or wrong `if:`. This upgrades the tolerant
`fuzzrun@v0.5.0` form (`set +e`, `-ge 2`) of go-webp/webp#8, kramdown#19,
go-numerics/special#116 and odf#24. Every job fuzzing with one `go test -fuzz`
step per target gets that one `fuzzrun run` step, and a `fuzzrun run` step the
audit refuses (`NOT STRICT`) is replaced the same way, key by key: the indent,
`name`, `id`, `env` and the flags the step passed are kept (a `working-directory`
is kept too and the result is then reported `still NOT STRICT`);
`run`, `shell`, `continue-on-error` and a bad `if:` are replaced or dropped. A
step whose arguments cannot be carried (a `$(…)`, a quoted argument) is an
error: edit it by hand. A step that is not a `fuzzrun run` or `go test -fuzz`
call (a `gotip` lane with `continue-on-error`) is left as it is, and `--write`
prints it as `still NOT STRICT`. A job-level `continue-on-error` is reported by
`audit`, not rewritten. The result is re-parsed before it is written, and
`--write` refuses a symlinked `.github`, `workflows` or `fuzz.yml`. Jobs are
found by parsing the YAML under the top-level `jobs:` key. With no `fuzz.yml`, a
nightly one is created (job-level `permissions: contents: read`, no persisted
credentials). `CGO_ENABLED` is not copied from the repository's `ci.yml`: text
scraped from another workflow is not a fact about this one, and a wrong copy
silently excluded `//go:build cgo` targets; a target that did not run is now
`NOTRUN` and red (see `run`). A key after `steps:` or after `jobs:` is kept byte
for byte, CRLF files stay CRLF, and the rewrite is refused (exit `2`, nothing
written) if any key of the original would be missing from the result.
Limit: the workflow runs the module's own code with `GOWORK=off`; a `go.work`
workspace is not exercised (fuzzrun#32).
Without `--write` it only says what would change. Exit `0` changed, `1` nothing
to change, `2` could not, or the written file is still `NOT STRICT`.

## `fuzzrun adopt`

```sh
fuzzrun adopt open   --dir <clone>
fuzzrun adopt finish --dir <clone>
```

`open` branches `fuzzrun-workflow` from `origin/HEAD`, runs the `workflow`
rewrite, commits it, adds a temporary `push` trigger in a second commit, pushes
with `gitpush` and opens the pull request with `gh pr create`; it prints the URL.
Once the run on the branch has finished, `finish` reads the latest push run of
`fuzz.yml` for the SHA of the branch head (`git rev-parse`) and refuses (exit
`2`) unless every job concluded success and every job log carries
`N targets: N PASS, 0 FAIL, 0 CRASH`. A crasher is printed and exits `1`.
Otherwise the trigger is removed, committed and pushed (exit `0`); merging stays
with `prwait` and `ghmerge`.

## `fuzzrun seedcorpus`

```sh
fuzzrun run --time 20s          # fills the Go fuzz cache
fuzzrun seedcorpus [--dir .] [--cache DIR] [--max 40] [--max-bytes 65536]
```

Copies the inputs the fuzz engine cached (`$GOCACHE/fuzz/<module path>`, which
`go test -fuzz` fills; only crashers are written under `testdata/fuzz`) into
`testdata/fuzz/<Target>/`: per target the `--max` smallest files, none over
`--max-bytes`. The corpus stays small and holds inputs only, so the blocking CI
run replays what a nightly run would otherwise rediscover.

## `fuzzrun scan`

```sh
fuzzrun scan --org ORG [--file NAME]... REPO...
```

Reads `.github/workflows/fuzz.yml` (or each `--file`, repeatable: list a
repository's workflows with `ghget`) of each repo from raw.githubusercontent.com
(no REST budget) and prints `fuzzrun=… tolerant=… continue-on-error=…`.
`tolerant=true` means the file has a `NOT STRICT` step (the audit's allowlist),
which lets a crasher finish green (#23). A file that could not be read, is over
1 MB or does not parse is `NOT READ file: why`, never an absence. Exit 1 when a
repo is not strict or not read.

## Why

The fuzz targets of a module are a security control only if they are actually
run, all of them, for long enough, without taking the machine down. This tool
came out of the go-llmflow/gateway security audit, where thirty targets were
run by hand with a shell loop that could not tell a crash from a timeout.

The tests plant a failing target (`testdata/planted`) and require `run` to report
it with its corpus path and exit 1; CI does the same through the built binary.
The module is copied to a temporary directory first, so the corpus a crash
writes never lands in the repository.

## Development

```sh
go vet ./... && go test -race ./...
```

Fleet CLI shape: cobra, `RootCmd()` driven by tests with `SetArgs`/`SetOut`/
`SetErr`, an `osExit` variable. Releases are semver tags.
