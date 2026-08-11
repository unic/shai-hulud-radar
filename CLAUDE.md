# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A malware scanner for the Shai-Hulud npm worm, shipped as two standalone engines
over one plain-text IoC set. No build step, no package manager, no dependencies —
`pnpm`, `npm` and `node` are irrelevant here.

```
get.sh   (POSIX sh)  ─┐   fetch + verify + cache the newest release, then exec
get.ps1  (PS 5.1+)   ─┘                    │
                                           ▼
radar.sh   (bash 3.2+, POSIX utils)  ─┐
                                      ├─► iocs/*.txt  ──► text | --json | --sarif
radar.ps1  (Windows PowerShell 5.1+) ─┘
```

The two `get.*` scripts are a bootstrap, not an engine. They exist because
`radar.sh` resolves `iocs/` from its own directory, so it cannot be piped into a
shell, and because a clone is the copy people forget to update.

## Commands

```bash
# Test suites. Both run in containers, install nothing, need no network.
docker run --rm -v "$PWD:/w" -w /w bash:5.2 bash tests/run-tests.sh
bash tests/run-tests.sh                              # also runs natively

docker build -f tests/Dockerfile.pwsh -t hulud-radar-pwsh .
docker run --rm -v "$PWD:/w" -w /w hulud-radar-pwsh  # run-tests.ps1, incl. parity

# Isolate one behaviour. The suites have no per-test filter — run the engine
# against the fixture instead and read the JSON.
./radar.sh --json --no-colour --no-git test-cases/infected-2026-08

# Inject a synthetic process list for the host-process check.
HULUD_PS_COMMAND=test-cases/fake-ps.sh ./radar.sh --host-only --json

# Exercise the bootstrap without a published release: HULUD_ASSET_DIR takes the
# archive from disk, so download, checksum, unpack and exec all run offline.
HULUD_ASSET_DIR=/tmp/assets HULUD_VERSION=9.9.9 HULUD_CACHE=/tmp/c sh get.sh --version

./radar.sh --update                # refresh iocs/packages-merged.txt
./radar.sh --verify keyv@6.0.0     # one version against OSV
./radar.sh --timing ~/Sites        # per-phase cost on stderr
```

No linter and no formatter are configured. Indentation is tabs in both engines.

## Architecture

**The two engines are a parity contract.** They emit the same `check` values and
the same severity counts on the same input, and `tests/run-tests.ps1` section 13
asserts it by running both and comparing reports. Any change to a check, a
severity, or a detail string must land in `radar.sh` *and* `radar.ps1`, plus both
suites.

The two suites deliberately differ, so do not expect the totals to match: the three
parity checks exist only in `run-tests.ps1`, because that is the image carrying both
interpreters, and the stripped-environment assertion exists only in `run-tests.sh`,
because `env -i` has no PowerShell equivalent.

**Both suites assert stderr is empty.** An earlier version of this file claimed
that check was shell-specific — "they catch `set -u` and awk failures specific to
the shell engine" — and that was wrong. `radar.ps1` threw on every clean
application bundle for three releases while `run-tests.ps1` passed:
`$ErrorActionPreference = 'Continue'` sent the exception to stderr, findings stayed
at zero, and the "clean .asar" assertions were satisfied by an engine that had
crashed mid-check. Only a Windows user running it noticed. Silent failure is not a
shell property.

**Checks are data-driven.** `iocs/*.txt` is `|`-delimited and read by both
engines, so a new filename, hash, signature or package version is a data edit, not
a code change. A new *mechanism* needs a new check function in both engines.

| File | Holds |
| --- | --- |
| `manifest.txt` | `ioc_set_version`, `first_seen_epoch` used to date-discriminate app bundles, and `released_epoch` — the release day of the *tool*, read by the `engine-age` check. It lives here because this is the one data file both engines already parse |
| `files.txt` | Filenames and path suffixes; the `SUSPECT` tier is graded by content |
| `hashes.txt`, `strings.txt`, `network.txt` | SHA-256s, content signatures, C2 addresses |
| `packages.txt`, `packages-families.txt`, `go-modules.txt` | Exact versions, affected scopes, Go modules |
| `allowlist.txt` | Legitimate paths that collide with an artefact name |
| `feeds.txt` | Upstream lists merged by `--update` |

`iocs/packages-merged.txt` and its `.meta` are git-ignored on purpose: a committed
`.meta` would make every fresh clone claim a refresh it never performed and so
suppress its own staleness warning.

**Regexes in `iocs/strings.txt` must sit in the subset shared by POSIX ERE and
.NET** — no lookaround, no non-greedy, no `\d`.

**Severity discipline in `strings.txt`:** only near-zero-false-positive signatures
may sit at HIGH or above, because `--fail-on MEDIUM` is a documented CI gate.

**Scan flow in `radar.sh`** (main block at the end of the file):

```
resolve_self_dir → parse args → --update / --verify / --version exit early
  → discover() writes ARTEFACT_FILES and SOURCE_FILES
  → drop .hulud-radar-ignore subtrees, then --exclude substrings
  → check_* functions, each wrapped in phase_begin
  → report_text | report_json | report_sarif
  → exit 1 if worst severity ≥ --fail-on
```

Findings accumulate as tab-delimited lines in `$WORK/findings.tsv` via
`add_finding SEVERITY CHECK LOCATION DETAIL`, which strips tabs and newlines from
the last two fields.

## Constraints that have already broken this code

**Read this first: the failure modes here are asymmetric.** A false positive wastes
an afternoon; a false negative is a clean report on a compromised machine. Two
changes have made this tool *faster* and *quieter* while silently breaking
detection — an awk error that emptied the bundle prefilter, and a PowerShell null
that crashed a check for three releases. Both read as improvements in the summary.
Prefer a noisy check you can tune over a quiet one you cannot audit, and assert on
stderr.

- **Never verify with stderr piped away.** This is the meta-lesson: two 1.7.0
  regressions reached a user because every check ran as `... 2>/dev/null` or
  `2>&1 | grep something`. Both shouted on stderr. Sections 9c and 9d of
  `run-tests.sh` now assert the channel is empty rather than trusting anyone to
  look. When timing or debugging, write the two streams to separate *files* —
  zsh MULTIOS makes `2>&1 1>/dev/null` tee stdout to both destinations, which
  will convince you the report is leaking onto stderr when it is not.
- **Define shared helpers above the `--version` / `--verify` / `--update`
  branches.** Those branches exit before the IoC-loading section. Three bugs came
  from a helper defined below a branch that needed it. See the comment at
  `radar.sh:256`.
- **`set -uo pipefail` is on.** Guard every environment reference —
  `${LOCALAPPDATA:-}`, not `$LOCALAPPDATA`. An unguarded one aborted the whole
  host check on non-Windows hosts in 1.7.1.
- **bash 3.2 is a target** (macOS system bash). No associative arrays, no
  `mapfile`, no `readarray`, no `<<<`. None appear in `radar.sh` today.
- **stderr must stay empty on a normal run.** `--timing` is opt-in; `warn` and the
  `--update` / `--verify` error paths are exceptional. A scan that reaches its
  report must have written nothing there.
- **`grep | grep -q` is a trap here.** The upstream `grep` takes SIGPIPE and
  `pipefail` reports a false failure. Use a single `awk` pass — that is why
  `assert_has` looks the way it does.
- **Escape `/` inside an awk bracket expression.** `[A-Za-z0-9_.:/-]` closes the
  regex literal and awk reports `nonterminated character class`. In 1.7.1 that
  killed the bundle prefilter's awk pass, which then silently fell back to eleven
  hardcoded entries with no campaign literals in it — a false negative introduced
  while optimising.
- **Check the value, not the exit code, of a platform-divergent utility.** GNU and
  BusyBox take `stat -c %Y`, BSD and macOS take `stat -f %m`; trying them in
  sequence is not enough, because BusyBox reads `-f` as *filesystem status* and
  exits 0 with something that is not a timestamp. `date -r EPOCH` is BSD while GNU
  and BusyBox want `date -d @EPOCH`. BusyBox `tr -c '[:print:]'` mangles binary
  input, so binary matching uses `grep -a`. Every one of these was a real bug.
- **A filename is not a verdict.** The payload was named after files that already
  exist across npm: `regenerate-unicode-properties/General_Category/Math_Symbol.js`
  is Unicode data present in most JavaScript projects, and `motion-dom`'s
  `gestures/utils/setup.mjs` is a real module. Both names carry the `SUSPECT` tier
  and are graded by content, with `iocs/allowlist.txt` dropping known-legitimate
  paths. Fixtures for both live in `test-cases/false-positives/`.
- **An agent directory can contain a whole repository.** Claude Code puts git
  worktrees in `.claude/worktrees/<name>/`, so `node_modules` ends up inside a
  directory the persistence check reads as an auto-run surface. Check 4c then
  graded every parser in the tree: `Math_Symbol` is a Unicode general category
  carried by acorn, typescript, prismjs, monaco-editor, regexpp and oniguruma,
  and bundler output names `setup.mjs`. A developer's scan returned 149 HIGH
  findings with no infection in it. Both the discovery walk and check 4c now
  skip `node_modules` under an agent directory — two guards, because the
  artefact-name pass lists every `package.json` in the tree regardless of the
  discovery prune. The exemption is for dependency trees only: agent config
  nested inside a worktree still reports, and
  `test-cases/infected-2026-08/.claude/worktrees/…/.cursor/rules/` holds that
  boundary.
- **A fixture that only exists in your working copy makes the suite lie.** Three
  separate mechanisms, all found the hard way, all invisible until someone ran the
  suite somewhere else:
  1. **A global gitignore.** `node_modules` appears in nearly every developer's
     `~/.gitignore`, and six `test-cases/` fixtures were never committed because of
     it. `.gitignore` now re-includes `test-cases/**/node_modules/**`.
  2. **git cannot track a path named `.git`,** and refuses without an error.
     `test-cases/broken-git/.git` therefore existed in one working copy and in no
     clone, so section 8b passed locally and failed the first time CI ran — for the
     whole time the assertion existed. The test now writes that file into `$WORK`.
  3. **git stores no mtime.** A checkout stamps every file with the checkout time, so
     the "backdated" bundle in `app-bundles/dated` read as built today and section 5e
     failed the same way. The test now copies the fixture and sets the date itself.
     Anything date-dependent must set the date in the test.

  Section 15b of `run-tests.sh` and 16b of `run-tests.ps1` now assert that every file
  under `test-cases/` is tracked and that each named fixture exists, which is the only
  cheap way to catch classes 1 and 2. After adding a fixture, check `git status
  --short` lists it.
- **Never report the act of scanning.** `ps ax | grep 'math_init|Math_Symbol'`
  matched a `ugrep` searching for those names and produced a CRITICAL on a clean
  machine. The check now requires an interpreter executing the file and excludes
  search and shell tooling. Same principle behind the root `.hulud-radar-ignore`.
- **A `.ps1` that is not pure ASCII needs a UTF-8 BOM.** Windows PowerShell 5.1
  decodes a BOM-less script with the ANSI code page, and the engine does this for
  source files, not only for `Get-Content`. Our em-dashes then arrive as `â€”`,
  and U+201D is a closing double quote to the tokenizer, so every string holding
  one ends early. `radar.ps1 -Update` died with thirteen parse errors on a user's
  machine while PowerShell 7.4 — which defaults to UTF-8 — ran it fine here for
  eleven releases. Section 13 of `run-tests.sh` and section 14 of `run-tests.ps1`
  assert the first three bytes, because no image ships 5.1 and executing the
  script on a correct decoder can never reveal this.
- **PowerShell enumerates a collection on output.** `return $found` from a function
  emits the set's *elements*, and an empty set emits nothing, so the caller gets
  `$null` rather than an empty collection. Write `return ,$found`. This produced
  "You cannot call a method on a null-valued expression" for every application
  bundle with no matches, which is most of them, and the suite did not catch it.
- **`ConvertFrom-Json` cannot read an npm lockfile.** Every `lockfileVersion` 2 and
  3 file carries a `""` key for the root package, and `ConvertFrom-Json` rejects
  the whole document over it unless `-AsHashtable` is available, which Windows
  PowerShell 5.1 lacks. Both engines walk lockfiles structurally instead, tracking
  the key that introduced each object, which also makes minified and
  pretty-printed input give identical results — a line scan reported the root
  version for a minified file and said nothing about it.
- **An override must work where it is needed.** `HULUD_PS_COMMAND` was ignored
  because the guard tested for `ps` before consulting it, so it failed on
  `debian:12-slim`, which ships no procps — the one environment that needs an
  override. Guard on the command actually used.
- **Fixtures in `test-cases/` are inert** — no real payload, no obfuscated code,
  no network calls. They cannot match the published hashes in `iocs/hashes.txt`,
  so the hash test injects a fixture's own hash into a temporary IoC set.
- **The root `.hulud-radar-ignore` stops the tool reporting itself.** Keep it. The
  suites point at individual fixture directories, so they are unaffected.
- **A content-addressed package store cannot tell you a package's scope.** pnpm, yarn
  and bun keep only `name-version.tgz`, so `@scope/x` and `x` are indistinguishable
  there, and the `package-cache` finding says so rather than guessing. Do not "fix"
  this by stripping the scope from the pattern: that produced a MEDIUM on a clean
  machine, naming an unrelated package. The npm `index-v5` path has no such limit,
  because it matches the full registry URL.
- **Never push to GHCR by hand.** A package created by a user push is owned by that
  user. It still links to the repository — the `org.opencontainers.image.source`
  label does that on its own — but linkage is not permission, and the repository
  cannot be added under the package's Manage Actions access, because a package's own
  linked repository is excluded from that picker. The workflow's `GITHUB_TOKEN` could
  then neither read nor write it: the push failed with `403 Forbidden` on a blob
  `HEAD`, and the release gate's *authenticated* `docker manifest inspect` reported an
  image that demonstrably existed as missing. Enabling **Inherit access from source
  repository** did not clear it; deleting the package did, because a workflow-created
  package belongs to the repository from birth. If the image is missing, fix the
  workflow and let it publish.
- **GHCR package visibility is fixed at the organisation level here, and the image is
  private for good.** The control reads *"Setting is disabled by organization
  administrators"* for a repository admin and for the package owner alike, so an
  anonymous pull returns 403 even though the repository is public. The README leads
  outsiders to a registry-free container line — a public base image plus `get.sh` —
  and treats `ghcr.io` as the internal route. Do not reopen this as a task.
- **A tag pushed with `GITHUB_TOKEN` triggers no workflow.** GitHub suppresses that
  to prevent recursion, so a tag-triggered publisher can never fire from a
  tag-creating workflow. That is why `release.yml` triggers on a push to `main` and
  does everything in one run — validate, test, tag, publish, verify. The alternative
  is a PAT, which is one more secret to hold and rotate. It also means the release
  gate must test the *release*, not the tag: a tag with no release behind it is a
  half-finished run, and the next push has to finish it rather than skip it for ever.
- **A committed date is a time bomb in the test suite.** `released_epoch` only gets
  older, so once the `engine-age` check escalates at 90 days, every
  `assert_count medium 0` in both suites would fail on the calendar with no commit
  behind it — and a suite that fails for reasons nobody caused is a suite people
  learn to ignore. Both suites pin `HULUD_MAX_ENGINE_AGE_DAYS=36500` at the top and
  set explicit values in the engine-age section. Any future check that reads a
  committed date needs the same treatment.
- **Release archives exclude `tests/` and `test-cases/`.** The fixtures are named
  after the payload — `math_init.js`, `setup.mjs`, `bun_environment.js` — so an
  archive carrying them would trip the downloader's own scanner and EDR. `git
  archive` in `release.yml` lists the runtime set explicitly. Adding a file the
  engines need at runtime means adding it to that list too, or the one-liner breaks
  while the clone keeps working.
- **`get.sh` is POSIX `sh`, never reads stdin, and writes only to stderr.** It runs
  under dash, BusyBox ash and macOS `/bin/sh`, so a bashism reaches strangers as a
  syntax error; stdin is the `curl` pipe, so a `read` would consume the script
  itself and a prompt would hang; and stdout belongs to the report, so
  `curl … | sh -s -- --json | jq .` breaks the moment a note lands there. Section 15
  of `run-tests.sh` asserts all three. `get.ps1` mirrors it and stays **pure ASCII**
  rather than carrying a BOM, because text fetched over HTTP and piped into `iex`
  has no BOM to rely on.

## Writing tests here

- **Bind the check and the expected text to the same finding.** `assert_has`
  greps for both on one line, because checking them independently let an assertion
  pass on two unrelated findings.
- **Do not assert on totals when a finding has no path.** `ioc-freshness` describes
  the IoC set rather than a scanned file, so no path-based marker or `--exclude`
  can suppress it. Assert on locations instead.
- **Exit 1 means findings, not failure.** Host mode legitimately exits 1 once
  earlier tests have copied malicious fixtures into the temp directory.
- **Never read the repository's own `iocs/` for a "no merged list" case.** That
  test broke the moment anyone ran `--update`. Copy the directory and strip what
  the test needs absent.
- **Gate on the tool, not on the platform.** Assertions needing `git`, `curl` or
  `ps` print `SKIP` when it is missing, which is why the totals differ per image.
  A missing tool must never look like a failure — nor like a pass.
- **Prove a regression test fails against the broken code** before keeping it.

## Releasing a change

A merge to `main` releases. `.github/workflows/release.yml` validates, runs the
suites, tags, publishes the archives and the image, and checks that the one-liner
resolves the new version. Do not tag by hand.

1. Bump `VERSION` in `radar.sh:25` and `$RadarVersion` in `radar.ps1:90` together.
2. Bump `released_epoch` in `iocs/manifest.txt` to the release day. The workflow
   refuses a value over 7 days old, because a forgotten bump dates every user's copy
   from the previous release and so reports the wrong `engine-age`.
3. Bump `ioc_set_version` in `iocs/manifest.txt` when the IoC set changes.
4. Add a `CHANGELOG.md` entry — Keep a Changelog format, semver, and the existing
   entries explain *why* a fix mattered, not only what changed. The workflow refuses
   a release with no `## [VERSION]` section, and both suites assert it too, so the
   drift shows up locally first.
5. Run both suites across the images, not just one. Counts differ by environment
   because assertions that need a missing tool skip rather than fail:

   ```bash
   for img in bash:5.2 bash:3.2 debian:12-slim; do
     docker run --rm -v "$PWD:/w" -w /w "$img" bash tests/run-tests.sh | tail -1
   done
   docker run --rm --network none -v "$PWD:/w" -w /w bash:5.2 bash tests/run-tests.sh | tail -1
   docker run --rm -v "$PWD:/w" -w /w hulud-radar-pwsh | tail -1
   ```

   `debian:12-slim` earns its place: no `git`, no `curl`, no `ps`, which is how the
   `HULUD_PS_COMMAND` bug surfaced. `--network none` proves the OSV and feed paths
   degrade rather than fail.
6. Update the verified-platforms table in `README.md` with the new counts. It has
   been stale twice.
7. After the workflow finishes, run the one-liner from a machine with no clone and
   confirm it reports the new version. The workflow asserts this too, but only for
   `get.sh` on Linux.

`README.md` documents every option, check identifier and limitation. Treat it as
part of the deliverable: an option or check added without a README row is
incomplete.
