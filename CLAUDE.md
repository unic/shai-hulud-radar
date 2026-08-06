# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A malware scanner for the Shai-Hulud npm worm, shipped as two standalone engines
over one plain-text IoC set. No build step, no package manager, no dependencies —
`pnpm`, `npm` and `node` are irrelevant here.

```
radar.sh   (bash 3.2+, POSIX utils)  ─┐
                                      ├─► iocs/*.txt  ──► text | --json | --sarif
radar.ps1  (Windows PowerShell 5.1+) ─┘
```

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

./radar.sh --update                # refresh iocs/packages-merged.txt
./radar.sh --verify keyv@6.0.0     # one version against OSV
./radar.sh --timing ~/Sites        # per-phase cost on stderr
```

No linter and no formatter are configured. Indentation is tabs in both engines.

## Architecture

**The two engines are a parity contract.** They emit the same `check` values and
the same severity counts on the same input, and `tests/run-tests.ps1` section 11
asserts it by running both and comparing reports. Any change to a check, a
severity, or a detail string must land in `radar.sh` *and* `radar.ps1`, plus both
suites. `tests/run-tests.ps1` carries exactly three assertions more than
`run-tests.sh` — the parity checks — and that difference is deliberate.

**Checks are data-driven.** `iocs/*.txt` is `|`-delimited and read by both
engines, so a new filename, hash, signature or package version is a data edit, not
a code change. A new *mechanism* needs a new check function in both engines.

| File | Holds |
| --- | --- |
| `manifest.txt` | `ioc_set_version`, and `first_seen_epoch` used to date-discriminate app bundles |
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

- **Define shared helpers above the `--version` / `--verify` / `--update`
  branches.** Those branches exit before the IoC-loading section. Three bugs came
  from a helper defined below a branch that needed it. See the comment at
  `radar.sh:253`.
- **`set -uo pipefail` is on.** Guard every environment reference —
  `${LOCALAPPDATA:-}`, not `$LOCALAPPDATA`. An unguarded one aborted the whole
  host check on non-Windows hosts in 1.7.1.
- **bash 3.2 is a target** (macOS system bash). No associative arrays, no
  `mapfile`, no `readarray`, no `<<<`. None appear in `radar.sh` today.
- **stderr must stay empty on a normal run.** Regression tests assert that for
  three fixtures, for host mode, and for host mode under `env -i`. `--timing` and
  `warn` are the only stderr writers, both opt-in or exceptional.
- **`grep | grep -q` is a trap here.** The upstream `grep` takes SIGPIPE and
  `pipefail` reports a false failure. Use a single `awk` pass — that is why
  `assert_has` looks the way it does.
- **Fixtures in `test-cases/` are inert** — no real payload, no obfuscated code,
  no network calls. They cannot match the published hashes in `iocs/hashes.txt`,
  so the hash test injects a fixture's own hash into a temporary IoC set.
- **The root `.hulud-radar-ignore` stops the tool reporting itself.** Keep it. The
  suites point at individual fixture directories, so they are unaffected.

## Releasing a change

1. Bump `VERSION` in `radar.sh:25` and `$RadarVersion` in `radar.ps1:90` together.
2. Bump `ioc_set_version` in `iocs/manifest.txt` when the IoC set changes.
3. Add a `CHANGELOG.md` entry — Keep a Changelog format, semver, and the existing
   entries explain *why* a fix mattered, not only what changed.
4. Run both suites. Counts differ by environment because assertions that need a
   missing tool skip rather than fail; both suite headers state their expected
   counts.

`README.md` documents every option, check identifier and limitation. Treat it as
part of the deliverable: an option or check added without a README row is
incomplete.
