# Changelog

All notable changes to Shai-Hulud Radar are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.10.0] - 2026-08-11

A hand-written `package.json` pinning `"keyv": "6.0.0"` scanned clean. That was found
by testing the new one-liner against a throwaway project, and it is the worst answer a
scanner can give: the version checks resolved dependencies from lockfiles and from
what was on disk, and a manifest with neither contributed nothing but its own name.

### Added

- **Declared dependencies are now graded, where nothing resolves them.** For a
  `package.json` with no lockfile and no `node_modules` beside it, the manifest is the
  only evidence there is, so it is read — and graded below anything a lockfile earns,
  because a declaration is intent rather than proof:

  | In the manifest | Reported as |
  | --- | --- |
  | `"keyv": "6.0.0"`, on the compromised list | MEDIUM `compromised-version` |
  | `"@onereach/sdk": "^2.0.0"`, an affected family | INFO `affected-family` |
  | `"left-pad": "1.3.0"`, not on the list | nothing |

  HIGH stays reserved for a version that is actually resolved. INFO for ranges is
  deliberate: `^6.0.0` names no version, so the finding is a prompt to check rather
  than a claim, and it sits below the documented `--fail-on MEDIUM` gate — nobody's
  pipeline should turn red over a caret. `dependencies`, `devDependencies`,
  `optionalDependencies` and `peerDependencies` are all read; `overrides` and
  `resolutions` are not, because they modify a resolution rather than declare one.

  A lockfile or an installed tree always wins, and a name already resolved from one is
  skipped — otherwise a monorepo, where the root lockfile resolves a workspace
  package's dependencies, would report the same package at HIGH and MEDIUM at once.

  Both engines parse the manifest with the same structural character walk they use for
  lockfiles, so a minified `package.json` reads identically to a pretty-printed one.
  Asserted in both suites, including that shape and that a lockfile suppresses the
  second grade.

- **`assert_lacks` / `Assert-Lacks` in the suites.** "This check must not report *this*"
  had no expression: `assert_absent` asks whether a check fired at all, and using it
  where the check legitimately fires elsewhere in the same report produces a failure
  that reads like a regression.

### Fixed

All three were found reviewing this release's own work, before it shipped.

- **The engines disagreed on a lockfile they both had.** `radar.sh` tested for the
  sibling lockfiles with a single `ls -d a b c`, and `ls` exits non-zero when *any*
  operand is missing — a project has exactly one lockfile, so every project with one
  read as having none. The declared grading then ran anyway and emitted a finding whose
  own text said "there is no lockfile or node_modules here", which was false. It only
  showed where a lockfile failed to resolve the pinned package, because otherwise the
  already-resolved guard hid it; `radar.ps1` looped per sibling and was right all along,
  so the parity check could not see the divergence either. Both engines now loop, and a
  `declared-only/stale-lockfile` fixture separates the two guards.

- **`1.2.3.4` counted as an exact version.** The shell glob could not say "exactly
  three numeric components", so an invalid spec was treated as a pin — which also
  skipped the family check that would otherwise have examined it. Both engines now use
  an anchored pattern with prerelease and build as *separate* optional groups: one
  combined group rejects `1.2.3-beta.1+build`, which is a single version and has to
  pass. Asserted through behaviour, since an exact pin skips the family check and a
  range does not.

- **`Assert-Has` and `Assert-Lacks` treated their substring as a wildcard pattern.**
  `-like` reads `*`, `?` and `[` as syntax, so a detail string carrying a bracket would
  have matched, or failed to match, for reasons no test stated. Both escape now, which
  keeps `-like`'s case-insensitivity so no existing assertion changes meaning.

## [1.9.0] - 2026-08-10

Versions 1.8.3, 1.8.4 and 1.8.5 were released in this file and never tagged. For
three weeks `releases/latest` served 1.8.2, so every path that resolves "the newest
version" — `gh release`, a Renovate pin, a colleague following the README — handed
out an engine three fixes behind, including the one that stopped 149 false HIGH
findings. The tool is now used outside Unic, where nobody will notice that on our
behalf. This release closes both halves of the problem: releases cut themselves, and
a copy that has fallen behind says so.

### Added

- **A one-line install and run, for every platform.** `get.sh` and `get.ps1` resolve
  the newest release, verify its SHA-256, cache it under `~/.cache/shai-hulud-radar`
  or `%LOCALAPPDATA%`, refresh the compromised package list, and exec the engine with
  whatever arguments they were given.

  ```bash
  curl -fsSL https://raw.githubusercontent.com/unic/shai-hulud-radar/main/get.sh | sh -s -- --host ~/Sites
  ```

  `radar.sh` cannot be piped into a shell — it resolves `iocs/` from its own
  directory, and a piped script has no directory — so a bootstrap was the only route
  to a genuine one-liner. Each rule it follows is load-bearing: POSIX `sh`, because
  `/bin/sh` is dash on Debian and BusyBox ash on Alpine; never reads stdin, because
  under `curl | sh` stdin *is* the script; every message to stderr, so
  `… | sh -s -- --json | jq .` still works; and `exec`, so exit 1 still means
  findings. `get.ps1` stays pure ASCII rather than carrying a BOM, because text
  fetched over HTTP and piped into `iex` has no BOM to rely on, and it forwards
  through `$args` because a declared `param()` block would swallow `-HostChecks`
  instead of passing it on.

  Piping a script from the network into a shell is worth stating plainly in a tool
  about supply-chain compromise, so the README says what it trusts, every release
  publishes the SHA-256 of `get.sh` in its notes, and the two-step alternative sits
  beside the one-liner. The archive is checked against the `.sha256` published next
  to it, and a mismatch stops the run before anything is unpacked — asserted by both
  suites, including that nothing reaches the cache.

- **`engine-age`: every scan reports how old its own engine is.** INFO past 30 days,
  MEDIUM past 90, with `HULUD_MAX_ENGINE_AGE_DAYS` moving both. The date comes from
  the new `released_epoch` in `iocs/manifest.txt`, so the check needs no network,
  works air-gapped, and reads the same from a clone, a release archive or the
  container image. File timestamps cannot serve: a clone stamps checkout time, so
  every clone would look new.

  MEDIUM is deliberately delayed. `--fail-on MEDIUM` is a documented CI gate, and
  unlike `ioc-freshness` this cannot be cleared by `--update` — only by upgrading —
  so a pinned pipeline gets a quarter of visible warning before it goes red.

  **The tool still does not update itself, and will not.** A scanner that rewrites
  its own executable code is exactly what `install-hook` and `ide-persistence`
  report; reaching the network on every run would break the guarantee that only
  `--update` and `--verify` do; and a `--fail-on` gate whose engine changes
  mid-pipeline is not a gate. Reporting the age costs nothing and asks the human.

### Fixed

- **A failed image push could never be retried.** The first release run published the
  tag, the archives and their checksums, then failed to push the image with `403
  Forbidden`. The GHCR package had been created by a user push rather than by a
  workflow, and although it *was* linked to this repository — the
  `org.opencontainers.image.source` label does that on its own — linkage is not
  permission. Granting the repository's workflows write access is the package's own
  **Inherit access from source repository** setting, and until that is enabled the
  linked repository cannot even be added under Manage Actions access, because a
  repository already attached to a package is excluded from that list. The
  gate then made that permanent: it asked one question, "does the release exist", so
  every later run skipped the image steps and 1.9.0 could never acquire an image. Two
  artefacts now get two questions, `gh release view` and `docker manifest inspect`, so
  either can be published on its own and a failure in one is recoverable by the next
  run. A publish step that cannot be retried is not a publish step.

  Publishing is also decided by the ref rather than by the event. An earlier version
  of this checked the branch only for a `push`, so a `workflow_dispatch` from a feature
  branch would have tagged and pushed an image built from that branch — a version tag
  whose contents came from somewhere other than `main` is the same traceability failure
  as a moving tag. Found while working out how to test the registry permission without
  merging, which is a poor reason to have looked and a good reason to check.

  The registry login runs *before* that question, which matters more than it looks:
  this organisation keeps GHCR packages private, so an unauthenticated
  `docker manifest inspect` answers `unauthorized`, and an exit code cannot tell that
  from "missing". The gate would have rebuilt and re-pushed on every run to `main`,
  leaving one version tag carrying changing content — the traceability failure that
  pinning tags exists to prevent. Deciding whether a run may publish is now its own
  step, so a fork's pull request never attempts a login it has no token for.

- **The image verification failed on a working image.** `docker run … --version | head -1`
  closes the pipe after the first of two lines, the writer gets EPIPE, and
  `set -o pipefail` reports that as a failed step — `write /dev/stdout: broken pipe`
  and nothing else. This repository already documents the trap for `grep | grep -q`;
  the line was inherited from the tag-triggered workflow and had never executed,
  because no Actions run ever reached it. Both occurrences now capture the whole
  output. The `sed | head -1` pipes elsewhere in the workflow are safe by accident
  rather than by design — each emits exactly one line — so they are named in a comment
  and left alone.

- **The README overstated where versions come from.** It listed `package.json` among
  the sources of exact `name@version` matches. A `package.json` contributes only its
  own top-level `name` and `version` — useful when scanning a checkout of a
  compromised package's source — and never its dependencies' pins, because only a
  lockfile records what is installed. So a project pinning `"keyv": "6.0.0"` with no
  lockfile raised nothing while the documentation implied otherwise. Found by scanning
  exactly that through the published one-liner. The check table now says what each
  source provides, and Limitations carries the gap.

- **`tests/Dockerfile.pwsh` hardcoded `arm64`.** `ARG TARGETARCH=arm64` is only a
  default when the builder does not inject the value, and on the CI runner it won —
  so the first amd64 build of the PowerShell test image fetched an arm64 tarball and
  `pwsh` exited 126, "cannot execute binary file". It had passed for months on an
  arm64 laptop, and the first release run in the repository's history is what found
  it. The architecture now comes from `uname -m`, which cannot disagree with the
  container it runs in. Verified on both: 137/137 on arm64 and on emulated amd64.

  The PowerShell suite also moved out of the release path and now runs on every push
  and pull request. It builds its own image, which is why it was gated in the first
  place, but roughly ninety seconds a run is a fair price for finding this before a
  merge rather than after one.

- **Two assertions had never actually run anywhere but one laptop.** The first CI run
  in this repository's history failed three assertions, none of them new, all for the
  same reason: the fixture existed only in a working copy.

  `test-cases/broken-git/.git` was a file — git cannot track a path named `.git`, and
  refuses without an error — so section 8b asserted against a fixture no clone had.
  And `app-bundles/dated` was backdated by hand, but git stores no mtime, so a fresh
  checkout stamps today's date and the "pre-campaign" bundle read as built today,
  taking two more assertions with it. Both tests now build what they need in their
  temp directory.

  New in both suites: every file under `test-cases/` must be tracked, and each named
  fixture must exist. That is the third time a working copy has run a stronger suite
  than a clone — after the `~/.gitignore` `node_modules` case in 1.8.5 — and the first
  time the repository can detect it.

- **The image no longer ships the builder's own compromised-package list.**
  `deploy/Dockerfile` does `COPY iocs`, and there was no `.dockerignore`, so an image
  built on a workstation baked in that developer's `packages-merged.txt` and a
  `.meta` recording a refresh the person who pulled the image never performed. That
  is the failure `.gitignore` already prevents for clones, and worse in an image,
  because the puller cannot be told to run `--update` retroactively. Found by running
  the first manually pushed image and reading its own summary line: `5647 entries
  from packages-merged.txt, fetched 3d ago`, where a runner's fresh clone would have
  produced `42 entries from packages.txt (seed only)`. The release workflow now scans
  an empty directory with the published image and fails unless the summary says
  `seed only`, because a fresh clone cannot reproduce the fault and so cannot catch it.

### Changed

- **`release-image.yml` is now `release.yml`, and a merge to `main` cuts the
  release.** It validates that both engines agree on the version, that `CHANGELOG.md`
  has an entry for it, and that `released_epoch` is no more than seven days old; runs
  the shell suite; then, if that version has no release yet, runs the PowerShell
  suite, creates the tag, publishes a `.tar.gz` and a `.zip` with their SHA-256 sums,
  pushes the image, and proves the one-liner resolves the new version.

  It has to be one workflow: a tag pushed with the built-in `GITHUB_TOKEN` triggers
  no further workflow, so a separate tag-triggered publisher would never have fired —
  which is one reason the old one did not. The gate tests the *release* rather than
  the tag, so a tag left behind by a half-finished run gets finished by the next push
  instead of skipped for ever. The shell suite now runs on every push to `main`,
  which is this repository's only CI.

  The release archives deliberately exclude `tests/` and `test-cases/`: the fixtures
  are named after the payload, so an archive carrying them would trip the
  downloader's own scanner and EDR.

- **The encoding assertion now finds every `.ps1` instead of naming two.** The
  hand-written list would have missed `get.ps1`, and would miss the next one too.

- Both suites pin `HULUD_MAX_ENGINE_AGE_DAYS=36500`, because `released_epoch` only
  gets older and every `assert_count medium 0` would otherwise fail on the calendar,
  90 days after each release, with no commit behind it. The engine-age sections set
  their own values.

## [1.8.5] - 2026-08-07

A developer ran a scan over two project roots and got 149 HIGH findings. Every
one of them was the same mistake, and not one of them was a worm.

### Added

- **Four more coding-agent config directories: `.codex`, `.agents`, `.agent` and
  `.antigravity`.** Codex loads project-scoped `config.toml`, hooks and rules
  from a repository's `.codex/` once the project is trusted, which is the same
  trust-gated auto-run shape as a VS Code `folderOpen` task. Antigravity reads
  workspace rules from `.agents/rules`, with `.agent/rules` still supported.
  Neither was scanned before.

  Deliberately still not covered: `AGENTS.md`, `GEMINI.md` and `CLAUDE.md`. They
  sit at the repository root rather than in an agent directory, so check 4c never
  sees them, and that is the right default. The two surfaces are not comparable.
  A `folderOpen` task or a `.codex/` hook executes with no model in the loop; an
  instruction file only persuades an agent to act, which needs a permissive
  permission mode to land, and no observed sample of this campaign uses one.
  Against that, these three filenames are where people write *about* the worm —
  this repository's own `README.md` carries 29 artefact literals and its
  `CHANGELOG.md` 24 — so a literal match would reproduce the false-positive class
  fixed below, one directory up. Should the campaign start using them, the check
  has to grade content the way check 1 does: an imperative to execute the
  artefact rather than a mention, reported at INFO, below the `--fail-on MEDIUM`
  CI gate.

### Fixed

- **A dependency tree under an agent directory is no longer treated as agent
  configuration.** Claude Code creates git worktrees at
  `.claude/worktrees/<name>/`, so a whole checkout — `node_modules` included —
  sits inside a directory the persistence check treats as an auto-run surface.
  Check 4c then reported every file in the tree that names a worm artefact.
  Parsers name them constantly: `Math_Symbol` is a Unicode general category, so
  acorn, typescript, prismjs, monaco-editor, regexpp and oniguruma all match it,
  and bundler output names `setup.mjs`. The report ran to 149 HIGH lines across
  five projects with no infection anywhere in it.

  The fix has two halves, because two passes feed the check. Discovery no longer
  walks `node_modules` beneath an agent directory — the agent reads its own
  config, never the tree's dependencies — which also spares the scan tens of
  thousands of files. And check 4c skips any path containing `/node_modules/`,
  because the artefact-name pass lists every `package.json` in the tree
  regardless of where it sits. Content inside `node_modules` is still graded by
  the artefact check and the signature check, which is where it belongs.

  A fixture at `test-cases/infected-2026-08/.claude/worktrees/…/.cursor/rules/`
  holds the boundary: real agent config inside a worktree still reports HIGH.
  The exemption is for dependency trees, not for worktrees.

- **Fixtures under `node_modules` are committed rather than assumed.** None of
  the six existing ones were tracked. A global gitignore listing `node_modules`
  is near-universal and it silently dropped them at `git add`, so a fresh clone
  ran a weaker suite than the working copy — the motion-dom `setup.mjs` case,
  the Unicode allowlist case and the unpacked-`.asar` case all depend on files
  that were never in the repository. `.gitignore` now re-includes
  `test-cases/**/node_modules/**`.

## [1.8.4] - 2026-08-07

`radar.ps1 -Update` failed to parse on Windows PowerShell 5.1 with thirteen
errors and never ran a line. The file was fine; the decoder was not.

### Fixed

- **`radar.ps1` and `tests/run-tests.ps1` now open with a UTF-8 BOM.** Windows
  PowerShell 5.1 decodes a BOM-less script with the ANSI code page rather than
  UTF-8, and the engine does this when reading source files, not only in
  `Get-Content`. Both files carry em-dashes. Under ANSI, `—` (`E2 80 94`) arrives
  as `â€”`, and U+201D is a closing double quote to the PowerShell tokenizer, so
  every string holding one terminates early and the parse collapses into a cascade
  of unbalanced braces and unterminated strings.

  Decoding our own file as Windows-1252 and handing it to the PowerShell parser
  reproduces the report exactly — thirteen errors, the first two being
  `line 258: Expressions are only allowed as the first element of a pipeline` and
  `line 260: Unexpected token 'colon' }`. The reporter's line numbers matched this
  file to the line, which is what ruled out a corrupted copy: mojibake does not
  change a line count.

  PowerShell 7 is unaffected either way — it defaults to UTF-8 and reads the BOM
  without complaint. A scan of the same fixture returns byte-identical JSON before
  and after the change, no BOM reaches stdout, and the suite still passes on 7.4
  including engine parity.

### Added

- **Both suites assert every shipped `.ps1` is pure ASCII or opens with a BOM.**
  This is the second Windows-only fault to reach a user through a suite that runs
  PowerShell 7.4 on Linux, after `return $found` unrolling an empty collection.
  Running the script cannot catch an encoding fault on an interpreter that decodes
  correctly, so the assertion reads the first three bytes instead, which works in
  every environment including the bash images. Verified to fail against the
  BOM-less files before the fix.

  Windows PowerShell 5.1 itself remains untested here: no image ships it, and this
  fix rests on Microsoft's documented behaviour plus a reproduction of the decode,
  not on a 5.1 run.

## [1.8.3] - 2026-08-06

A `--timing` run over 18,224 `package.json` files put `install-hooks` at 301
seconds, ahead of `app-bundles` at 207 and `signatures` at 232. The handoff notes
had named `package-caches` as the phase to fix next; it came in at 131 seconds,
inside its documented band. Measure before optimising.

### Changed

- **`check_install_hooks` reads each manifest once, in `awk`.** The per-file shell
  loop forked `tr`, three `grep`s, a `head` and a second `tr` for every manifest,
  plus two more `grep`s wherever a `"files"` array appeared: roughly 120,000
  processes on this tree, and the process spawns were the whole cost. One `awk`
  pass now reads the files and emits only the candidates; the classification stays
  in the shell, where it runs a few hundred times instead of 18,224. The phase fell
  from 301 s to 7 s over `~/Sites`, and from 56 s to 1 s over a single
  2,856-manifest tree measured on its own.

  Every severity, check identifier and detail string is unchanged, including the
  trailing space that `grep | head -3 | tr '\n' ' '` left on the generic hook
  detail. Old and new engines produce byte-identical JSON on two real trees and on
  hand-built cases for CRLF endings, tab indentation, a minified single-line
  manifest, a manifest with four hook lines, and one carrying both wave signatures.

  That last case is the one worth naming: reading line by line invites deciding the
  verdict at the first match, which would report the 2025-11 signature whenever it
  sits above the 2026-08 one. The original `grep` scanned the whole file for
  `setup.mjs` before looking for `setup_bun.js`. The `awk` records both and picks
  after the loop, so precedence survives.

  `radar.ps1` needs no equivalent change. It already reads each manifest once with
  `Get-Content -Raw` and matches in-process, so the cost was specific to the shell
  engine.

### Fixed

- **The verified-platforms table in `README.md` was stale for the third time.** It
  claimed 90, 81, 83 and 92; the suites report 95, 86, 88 and 96. The note under it
  also said the PowerShell suite runs "three more" assertions than `run-tests.sh`,
  which stopped being true once `run-tests.sh` grew assertions with no PowerShell
  equivalent — the difference is now one. The note describes the arithmetic instead
  of quoting a number that drifts.

## [1.8.2] - 2026-08-06

### Added

- **`.github/workflows/release-image.yml`** builds and publishes the scanner image
  to GitHub Container Registry. It is live rather than a template: the other files
  in `ci/` are templates for consumer repositories to scan their own code, whereas
  this publishes this repository's own image, so a copy sitting in `ci/` would never
  have run. `deploy/k8s-cronjob.yaml` had referenced
  `ghcr.io/unic/shai-hulud-radar:latest` since it was written, but nothing ever
  published there, so the manifest could only ever fail with `ImagePullBackOff` —
  an aspirational reference presented as a working one.

  A workflow rather than documented `docker push` commands, because a workflow's
  built-in `GITHUB_TOKEN` can write packages while pushing from a laptop needs a
  PAT with `write:packages`. It builds `linux/amd64` and `linux/arm64`, runs the
  test suite before publishing, refuses to publish unless the git tag and both
  engines agree on the version, and afterwards runs `--version` inside the
  published image to confirm the tag describes what is in it.

### Changed

- **The manifest pins `1.8.1` instead of `latest`.** A scheduled security scan that
  silently changes engine produces findings that cannot be attributed to a version.
  Bumping it is now a deliberate edit.
- The manifest carries a `BEFORE THIS WILL APPLY` preamble and a commented
  `imagePullSecrets` block, since a private repository yields a private image. The
  README explains publishing, pinning and the pull secret, and states plainly that
  only the CronJob needs a registry at all — every other path clones the repository
  and runs the script.

## [1.8.1] - 2026-08-06

### Fixed

- **The npm cache check ignored package scope, and reported a clean machine.**
  Naming the tarball in 1.8.0 immediately exposed why the finding had been
  unactionable: the pattern was a bare basename, built by stripping the scope, so
  `@uipath/cli:1.0.1` became `cli-1.0.1.tgz` and matched *any* `cli@1.0.1`. A
  Windows VM with an unrelated `cli` in its cache was reported as having downloaded
  a compromised release. Six entries in the merged list collide this way.

  An npm cache index stores the full registry URL, so the check now matches
  `/@uipath/cli/-/cli-1.0.1.tgz` and reports `@uipath/cli@1.0.1` — the scope
  survives, and the finding names something `--verify` can take directly.

  A content-addressed pnpm, yarn or bun store keeps only the basename, so scope
  genuinely cannot be recovered there. Those findings now say so instead of
  implying certainty.

  Making the message honest is what made the bug visible. An unactionable finding
  hides its own defects.

## [1.8.0] - 2026-08-06

The `package-cache` finding survived every scan of this session as the one result
nobody could act on. Two defects were hiding behind that.

### Fixed

- **The finding now names the tarball.** A `_cacache/index-v5` file is named after
  a content hash, so reporting only its path told the reader nothing: not which
  package, not which version, not whether to care. It now reads
  `npm cache index references keyv-6.0.0.tgz`, and points at `--verify` for the
  follow-up.
- **`--host-only` skipped the cache check entirely.** The call hung off the
  project-scan branch, so the mode meant for auditing a machine omitted a piece of
  that machine's state. A package cache belongs to both `--host` and `--host-only`.

### Added

- **`HULUD_NPM_CACHE`** overrides the npm cache location. The cache paths were
  hardcoded, which made this the only check no fixture could reach — and, not
  coincidentally, the one whose message went unexamined for eight releases. There
  is now a fixture at `test-cases/npm-cache/` and an assertion that the tarball is
  named, in both suites.

## [1.7.3] - 2026-08-06

### Fixed

- **`radar.ps1` threw on every application bundle with no matches**, reported from
  a Windows 11 run: "You cannot call a method on a null-valued expression" at
  `$hits.Contains(0)`. PowerShell enumerates a collection on output, so
  `return $found` emits a `HashSet`'s elements and an empty set emits nothing at
  all, leaving the caller with `$null`. The comma in `return ,$found` is
  load-bearing. The call site also guards against null rather than trusting the
  callee.

  The bug had been present for three releases and reproduces on the shipped
  fixtures in one command. `run-tests.ps1` passed throughout, because
  `$ErrorActionPreference = 'Continue'` sent the exception to stderr, the findings
  stayed at zero, and the "clean .asar" assertions were satisfied by an engine that
  had crashed mid-check.

### Added

- **`run-tests.ps1` now asserts stderr is empty**, across four fixtures and host
  mode — the assertion that would have caught the above on the day it was written.
  1.7.2 added it to `run-tests.sh` only, on the stated grounds that it caught
  "`set -u` and awk failures specific to the shell engine". That reasoning was
  wrong: silent failure is not a property of shells. `CLAUDE.md` now records the
  correction rather than the original claim.

## [1.7.2] - 2026-08-06

Two regressions from 1.7.0, both reported from a real run, and both of a kind that
should never have reached a user: they announced themselves loudly on stderr while
I verified with stderr piped away.

### Fixed

- **`awk: nonterminated character class`** in the application-bundle prefilter. An
  unescaped `/` inside `[A-Za-z0-9_.:/-]` closes the regex literal. The
  consequence was not cosmetic: the awk pass died, so the prefilter silently fell
  back to eleven hardcoded entries containing no campaign literals at all. A bundle
  whose only indicator was `npm-cache.com` would have failed the prefilter and
  never reached attribution — a false negative introduced while making the check
  faster.
- **`LOCALAPPDATA: unbound variable`** aborted the run at the package-cache check
  on any non-Windows host, so the host checks after it never ran. `set -u` turns an
  unguarded environment reference into a hard stop.

### Added

- **`-Timing` in `radar.ps1`**, matching `--timing` in `radar.sh`, with
  `HULUD_TIMING=1` honoured by both. Written through `[Console]::Error` so `-Json`
  and `-Sarif` stay clean, which is asserted.
- **Two regression tests for the whole class**, because the specific fixes matter
  less than never shipping this shape of bug again:
  - a scan of three different fixtures and a host-mode run must each leave stderr
    completely empty;
  - host mode must complete under `env -i`, since `$LOCALAPPDATA`, `$APPDATA` and
    friends are absent everywhere but Windows.

  Both were confirmed to fail against the broken code before being kept.

## [1.7.1] - 2026-08-06

### Fixed

- **`HULUD_PS_COMMAND` was ignored on a host without `ps`.** The guard tested for
  `ps` before consulting the override, so an override could not work in exactly
  the environment that needs one. Found because `debian:12-slim` ships no procps
  and two assertions failed there while every other image passed. The guard now
  tests the command actually used, and the skip message names the remedy.

### Documentation

Reviewed the whole README against the code rather than against memory. Corrected:

- The everyday-commands table listed flag *combinations* — `--host-only --json` —
  which are nothing more than the join of two options documented below it. One task
  per row now, one option per row in Options, with a sentence stating that options
  compose exactly as expected. Added rows for scanning several paths at once and
  for `--timing`.
- `--timing`, `-h` and `--help` were undocumented, as were the `HULUD_TIMING`,
  `HULUD_PS_COMMAND` and `NO_COLOR` environment variables. Environment variables
  now have their own table instead of a run-on sentence.
- The dependency list claimed `find, grep, awk, sed`; the engine also needs
  `sort cut tr wc head od du date mktemp xargs`, and degrades gracefully without a
  SHA-256 tool, `git`, `curl`, a process lister or `ss`/`netstat`/`lsof`. All
  listed, with which checks skip when each is absent.
- "Fifteen checks" was wrong and the table mixed real identifiers with a `host-*`
  wildcard while duplicating `host-payload`. There are twenty-two identifiers; each
  is now its own row, verified programmatically against both engines.
- `signature` claimed 30 content signatures; there are 28.
- The JSON sample carried `"version": "1.0.0"` and `"ioc_set": "2026.08.06-1"`.
- The verified-platforms table held pre-1.7.0 counts, and omitted that the numbers
  differ by environment because assertions skip when a tool is missing.
- The bundle known-issue still described the 216-second `grep -E -f` behaviour that
  the previous commit replaced.
- A limitation bullet had two unrelated sentences merged into it.

Also checked and found sound: every internal anchor resolves, every referenced
file exists, and every documented option is one the parser accepts.

## [1.7.0] - 2026-08-06

Everything here came from one question — "is my scan stalled, or is it doing
something?" — asked after `--host ~/Sites` had been running for an hour. It was
running. It should not have needed an hour.

### Added

- **`--timing`**, and `HULUD_TIMING=1`. Prints how long each check takes, on
  stderr so it never contaminates `--json` or `--sarif`. A scan over a large tree
  can run for minutes; without this the only way to tell progress from a stall is
  to inspect the process tree, which is what actually happened.
- **`HULUD_PS_COMMAND`** overrides the process-list command in both engines, so
  the live-process check can be tested against a known list instead of whatever
  happens to be running. Fixture: `test-cases/fake-ps.sh`.

### Fixed

- **The package-cache check grepped 1.4 GB of tarball bodies.** `--update` grew
  the pattern list from 42 entries to 5,641, and the check ran
  `grep -r -F -f patterns ~/.npm/_cacache` across the whole cache. On a real
  machine that burnt 34 minutes of CPU. The tarball name only ever appears in
  `_cacache/index-v5`, which is 9 MB against `content-v2`'s 1.4 GB, and a
  tarball's internal paths are all `package/...` so its body holds nothing
  matchable. Restricted to the index the check takes one second. Other stores are
  matched on filename, never contents.
- **The live-process check reported anything that merely mentioned a payload.**
  `ps ax | grep 'math_init|Math_Symbol|…'` matched a `ugrep` process searching for
  those very names, producing a CRITICAL "running process executes a worm payload"
  on a clean machine. A scanner that flags the act of scanning is worse than
  useless. Both engines now require an interpreter executing the file —
  `(node|bun) …/math_init.js` — and exclude search and shell tooling outright. The
  pid is also extracted correctly from right-aligned `ps` output.
- **git worktrees and submodules were skipped silently.** `check_git` matched
  `-type d -name .git`, but a worktree or submodule has `.git` as a *file* holding
  a `gitdir:` pointer, so those repositories were never visited and reported as
  though they had been checked. Both forms are discovered now.
- Application bundles are read once for the prefilter rather than once per
  pattern. This reduced the work but did not fix the underlying cost; see the
  known issue below.

### Known issue

- Scanning application bundles runs at roughly 0.4 s per megabyte, so nine
  bundles totalling 380 MB take about 216 seconds. The cause is measured and
  understood: an `.asar` is binary with almost no newlines, so a 116 MB archive is
  effectively one line, and `grep -E -f` with 31 patterns over a single enormous
  line degrades badly — BSD grep builds one automaton for `-F` and not for
  multiple `-E` patterns. The fix is a fixed-string prefilter. Only `--host` and
  `--host-only` scan bundles, so project and CI scans are unaffected.

## [1.6.0] - 2026-08-06

### Added

- **An unreadable repository is now reported instead of passing as clean.** git can
  be installed and still refuse — `detected dubious ownership` over a bind mount is
  the common case, reproduced in the Ubuntu test image — and the branch and commit
  loops then simply yielded nothing while the check still counted as run. Both
  engines probe with `git rev-parse --git-dir` first and report a refusal at MEDIUM,
  carrying git's own message. Fixture: `test-cases/broken-git/`.
- **A container section in the README**, covering what a table row could not: the
  `safe.directory` override without which the git checks silently do nothing, that
  `--update` works in the image via BusyBox `wget`, mounting `iocs/` to keep a
  refreshed list, running fully locked down (`--read-only --tmpfs /tmp --user
  65532 --network none`), Docker Desktop's File Sharing restriction on paths such
  as `/Applications`, running detached so a killed client does not discard a long
  scan, and a table for images, running containers and pods.

## [1.5.0] - 2026-08-06

Findings from running the app-bundle check natively against 70 installed macOS
applications. It produced six mid-severity findings, all of them noise, and each
one pointed at a fixable imprecision.

### Added

- **Bundle date discrimination.** An application bundle built before the campaign
  began cannot contain a trojanised release, so its mtime settles a question the
  finding previously left open. A family hit in a pre-campaign bundle is now INFO
  with the date and the reason, instead of MEDIUM with "verify the version". The
  campaign start lives in `iocs/manifest.txt` as `first_seen_epoch`, so it is data
  rather than a constant in code. Notion Calendar ships `keyv` and
  `cacheable-request` and was built 2025-10-06, ten months before the trojanised
  release existed — now stated plainly rather than left to the reader.

### Fixed

- **Family names matched without a word boundary**, so `node_modules/cacheable`
  also matched `node_modules/cacheable-lookup`, a `got` dependency that is not in
  the affected family. Both engines now require `/` or `"` after the name.
- **Bundle content signatures fired at MEDIUM**, which is the wrong threshold for
  an archive holding an app's entire dependency tree: `169.254.169.254` matched
  Claude, Postman and VS Code, all three bundling an AWS SDK. Bundle scanning is
  now HIGH-and-above only. Nothing is lost — a real payload trips the CRITICAL
  campaign markers and the payload filename rule.
- **`mtime_of` returned junk on BusyBox.** Trying `stat -f %m` before `stat -c %Y`
  looked reasonable, but BusyBox reads `-f` as "filesystem status" and exits 0
  with a non-timestamp, so the `||` fallback never fired and every bundle read as
  undated. It now validates that the value is numeric instead of trusting the exit
  code. Verified on BusyBox, GNU coreutils and macOS BSD stat.

## [1.4.0] - 2026-08-06

The compromised package list was the weakest part of the system: `--update`
existed, but nothing reported whether it had ever been run or how long ago.

### Added

- **`ioc-freshness` check.** Every scan now reports the list it used and how old
  it is. No merged list at all is INFO; a merged list older than 7 days is
  MEDIUM, on the grounds that the campaign republishes continuously and a clean
  version result from a stale list is misleading. Configurable with
  `HULUD_MAX_IOC_AGE_DAYS`. The report header carries the same information:
  `packages: 5647 entries from packages-merged.txt, fetched 2d ago`.
- **`iocs/packages-merged.meta`**, written by `--update`: fetch time, entry count,
  and each feed's URL, SHA-256 and line count. Makes a scan traceable to the list
  behind it, and a silent change to an unpinned upstream feed visible after the
  fact.
- **`--verify NAME@VERSION` / `-Verify`** queries OSV for one exact version and
  exits 1 when an advisory exists. This settles the question an
  `affected-family` finding raises. OSV's bulk dump is ~218 MB so it is no use as
  a feed, but its per-package query is ground truth — `keyv@6.0.0` returns
  `MAL-2026-11524`, "Malicious code in keyv (npm)".
- The `deploy/k8s-cronjob.yaml` gained an init container that runs `--update`
  into a shared `emptyDir` before each scheduled scan, so the cluster-side scan
  is no longer limited to the list baked into the image.
- `iocs/feeds.txt` now documents how to add a feed, how to pin one to a commit
  SHA for a locked-down environment, and why a feed is a trust relationship: an
  added false positive is visible, an omission is not.

### Verified

- The configured feed does cover the 2026-08 wave — 6,309 lines, "Last updated:
  August 2026", carrying `keyv:6.0.0`, `flat-cache:6.1.24`,
  `file-entry-cache:11.1.6`, `cacheable:2.5.1`, `cache-manager:7.2.10` and
  `ecto:5.0.1`. Earlier documentation understated this.
- The suites pass with `--network none`: the three OSV assertions skip cleanly
  rather than fail, and `--verify` exits 3 with "treat the result as unknown, not
  clean" rather than reporting a false all-clear.

### Fixed

- **`--update` was broken by this release's own change** and shipped that way for
  one commit: `META_FILE` was defined after the `--update` branch exits, so
  `set -u` killed it. No test exercised `--update`, which is why it got through.
  Both suites now smoke-test it end to end — that the list is written, that the
  provenance records a fetch time and a feed SHA-256, that `keyv:6.0.0` survives
  the merge, and that a freshly written list is not reported as stale.
- **`--update` exited 0 when every feed was unreachable**, writing a seed-only
  list stamped with the current time. That reset the freshness clock while adding
  nothing — a silent downgrade, and the worst kind. It now exits 1, records
  `feeds_ok|0`, and the freshness check reports that state at MEDIUM regardless of
  age. Verified with `--network none`.
- **The package-lock parser mis-read minified lockfiles, silently.** A line scan
  sees `"node_modules/keyv"` and the root package's `"version"` on the same line
  and reports the root version, so `keyv@6.0.0` went undetected while the scan
  said clean. Both engines now walk the JSON structurally, tracking the key that
  introduced each object, so pretty and minified input give identical results.
  Covers lockfileVersion 1 nested `dependencies` and 2/3 `packages` keys,
  including nested `node_modules/a/node_modules/b` paths. Fixtures added for
  minified v1 and v3.
- The `.hulud-radar-ignore` assertion in `run-tests.sh` matched
  `"findings": [` at end of line, which stays true when findings follow, so it
  passed regardless. Both suites now assert on finding *locations*. This surfaced
  a design point worth stating: `ioc-freshness` describes the IoC set rather than
  a scanned path, so no path-based marker can or should suppress it.

## [1.3.0] - 2026-08-06

Detail from a Unic internal IT advisory turned an inference into a confirmed
mechanism and exposed three more checks worth having.

### Added

- **Cross-linked config detection**, the highest-confidence signal for this wave.
  The compromised Keyv repository's `.claude/settings.json` SessionStart hook
  calls `.vscode/setup.mjs`, while its `.vscode/tasks.json` `folderOpen` task
  calls `.claude/setup.mjs` — each config directory points at the *other* one's
  dropper. No legitimate configuration does that, so it fires at CRITICAL on its
  own, independent of filenames and hashes.
- **`publish-manifest` check.** A `package.json` whose `"files"` array lists
  `setup.mjs`, `math_init.js` or `Math_Symbol.js` is configured to ship the
  artefact to the registry. CRITICAL when an install hook also runs it, which is
  exactly the shape `core/keyv/package.json` had. This is the publisher side of
  the worm, which nothing previously covered.
- **`trust-posture` check** under `--host`. The IDE route only fires once a
  workspace is trusted, so the trust configuration decides whether a pulled-in
  hook runs silently or prompts. Reports
  `security.workspace.trust.enabled: false` and `task.allowAutomaticTasks: "on"`
  from VS Code user settings, and the number of projects with
  `hasTrustDialogAccepted` in `~/.claude.json` — trust is granted once and
  remembered, so an already-trusted project runs a newly pulled hook with no
  prompt.
- The task label `Environment Setup` is named in the `folderOpen` finding when
  present, and every IDE-route finding now states that workspace trust gates
  execution.

### Fixed

- `--host` matched Bun binaries with `-name 'bun*'`, which also matches
  `bun.lock` and `bun.lockb`. Any project checkout under `/tmp` produced a false
  HIGH. It now requires an exact binary name and a size over 10 MB.
- The `publish-manifest` and cross-link checks were initially unreachable: both
  sat after `continue` statements in their loops. Caught by the suites, which is
  what they are for.

### Changed

- `runOn: folderOpen` is no longer documented as inferred — the advisory confirms
  it. The remaining limitation is that VS Code stores per-workspace trust
  decisions in SQLite, so the trust check reads global settings and the Claude
  Code project count, not which specific folders are trusted.
- Remediation gained a step: query GitHub for staging repositories whose
  description is `Shai-Hulud: Here We Go Again`, with the `gh` command to do it.

## [1.2.0] - 2026-08-06

Precision pass driven by a scan of 677,692 files across 15 real projects. That
run produced 74 findings, of which **every** critical and high one was a false
positive, and 57 of the rest were pure noise. Both problems are fixed.

### Added

- **`SUSPECT` severity tier** in `iocs/files.txt`. A filename that also exists
  legitimately no longer carries a severity on its own: the file is graded by
  content. Worm indicators inside → CRITICAL, otherwise INFO with a note that
  legitimate files of that name exist. The hash check runs independently, so a
  renamed-but-byte-identical payload is still caught at CRITICAL.
- **`iocs/allowlist.txt`** — known-legitimate paths that collide with a worm
  artefact name are dropped outright. Data-driven, so a team can extend it
  without touching either engine.
- Fixtures in `test-cases/false-positives/` reproducing both real collisions,
  with assertions that the scan stays silent and exits 0.

### Changed

- `Math_Symbol.js` and `setup.mjs` are now `SUSPECT` rather than CRITICAL and
  HIGH. The payload was named after files that already exist across the npm
  ecosystem, which is very likely deliberate camouflage:
  - `regenerate-unicode-properties/General_Category/Math_Symbol.js` is Unicode
    General_Category data. It arrives via `@babel/preset-env`, so it sits in
    most JavaScript projects — it appeared in 4 of 15 projects scanned.
  - `motion-dom/dist/es/gestures/utils/setup.mjs` is a real module in the
    `motion` library.
  `math_init.js` stays CRITICAL on the name alone: it has no natural collisions.
- Claude Code settings that define command hooks dropped from MEDIUM to INFO.
  Hooks are near-universal among Claude Code users, and the content checks
  already report anything malicious inside them.

### Removed

- The `git-artefact` check for uncommitted `.vscode` and `.claude` changes. It
  produced 57 of 74 findings on a real machine and carries no signal of its own —
  `ide-persistence` already reports the content that matters.

## [1.1.0] - 2026-08-06

### Added

- **Coding-agent config directories** are now discovered and checked alongside
  the IDE ones: `.archon`, `.windsurf`, `.continue`, `.gemini`, `.aider`, `.roo`,
  `.cline`, `.kilocode`, `.opencode`. Every one is an auto-run surface in the
  same class as `.claude/settings.json` — the host tool reads the directory and
  executes what it finds, with no `npm install` involved.
- **`app-bundle` check** for Electron `.asar` archives, Tauri resources and
  installed application bundles. It detects a packed payload, the `setup.mjs`
  dropper, worm content signatures inside bundled code, and affected package
  families shipped in the bundle. The archive is searched in place with a
  streaming byte scan, so nothing is unpacked and nothing is executed.
  `--host-only` extends it to `/Applications`, `~/Applications`, `/opt`,
  `%LOCALAPPDATA%\Programs` and `%ProgramFiles%`, and also finds payloads left
  unpacked next to the archive in `app.asar.unpacked`.
- `--max-bundle-mb` / `-MaxBundleMb` bounds bundle inspection, default 512 MB.
  Skipped bundles are reported as skipped rather than passed over silently.
- Fixtures `test-cases/app-bundles/{infected,clean}` with a synthetic `.asar`
  built to the real format — 16-byte prefix, JSON directory listing, concatenated
  bodies — and a matching clean bundle to guard against false positives.

### Fixed

- `assert_has` in `tests/run-tests.sh` checked the check name and the expected
  substring independently, so an assertion could pass on two unrelated findings.
  It now requires both in the same finding. Rewriting it as a pipeline first
  exposed a second problem: `grep | grep -q` makes the upstream grep take
  SIGPIPE, and `set -o pipefail` then turns that into a false failure. It is now
  a single awk pass.
- The `app-bundle` family patterns matched `node_modules/<name>/`, which never
  appears in an `.asar`: the header nests directories, so a package name shows up
  as a JSON key next to `"files"`. Both forms are matched now.

## [1.0.0] - 2026-08-06

First release. Built for the 2026-08 "Shai-Hulud: Here We Go Again" wave, which
neither `Cobenian/shai-hulud-detect` nor `shai-hulud-scanner` covers.

### Added

- **`radar.sh`** — POSIX engine for Linux, macOS, Alpine, WSL and Git Bash.
  Needs bash 3.2 or newer plus find, grep, awk and sed. No `npm`, `node` or
  `jq`.
- **`radar.ps1`** — PowerShell engine for Windows PowerShell 5.1 and
  PowerShell 7+. Reads the same IoC set and emits the same JSON and SARIF.
- **2026-08 wave coverage**:
  - `setup.mjs` dropper, `Math_Symbol.js` and `math_init.js` payloads, including
    inside `node_modules`.
  - The exact install hook `"preinstall": "node setup.mjs"`.
  - **IDE and agent auto-run persistence** — `.vscode/tasks.json` with
    `runOptions.runOn = "folderOpen"` and `.claude/settings.json` command hooks.
    This is the wave's new infection mechanism: it runs on folder open, with no
    `npm install`, and survives `rm -rf node_modules`.
  - `codeql_analysis.yml` workflows carrying worm indicators.
  - 7 new SHA-256 hashes covering the droppers, the payload, both persistence
    files, the workflow and the Actions memory scraper.
  - Content signatures for `npm-cache[.]com`, the attacker Ethereum contract
    `0xE1f2395ee43e45A1556EC6438a88c31B83493103`, its selector `0x53ed5143`,
    `eth-mainnet.nodereal.io`, the pinned `bun-v1.3.13` download, and the
    campaign marker strings.
  - Git artefacts: the branch `dependabot/github_actions/format/setup-formatter`
    and commits authored as `claude@users.noreply.github.com` with subject
    `chore: update config`.
  - Host run lock `/tmp/tmp.dpkg_14527.lock` and the general
    `tmp.dpkg_*.lock` shape.
  - Compromised Go modules from `github.com/jaredwray/*`, read from `go.mod` and
    `go.sum`.
- **Legacy wave coverage** carried forward: 2025-09 (`shai-hulud-workflow.yml`,
  the webhook.site endpoint, 7 hashes) and 2025-11 (`setup_bun.js`,
  `bun_environment.js`, `actionsSecrets.json`, `formatter_*.yml`, `SHA1HULUD`
  runners).
- **Lockfile parsers with no dependencies** for `package-lock.json` v1/v2/v3,
  `npm-shrinkwrap.json`, `pnpm-lock.yaml` v5/v6/v9, `yarn.lock` v1 and Berry,
  `bun.lock` and the binary `bun.lockb`, `go.mod` and `go.sum`, plus every
  `package.json` under `node_modules`.
- **Host and runtime mode** (`--host`, `--host-only`): live processes, payloads
  outside project trees, Bun binaries in temp directories, cron, systemd,
  launchd, Windows Scheduled Tasks and registry Run keys, user-level IDE config,
  package manager caches, live connections to the network IoCs, and a
  credential-exposure rotation list.
- **Deployed-service coverage**: `deploy/scan-containers.sh` copies application
  directories out of running containers and scans the copy, so it works on
  distroless and scratch images with no shell; `deploy/scan-k8s.sh` does the same
  for Kubernetes pods; `deploy/k8s-cronjob.yaml` runs a recurring cluster-side
  scan; `deploy/Dockerfile` builds a scanner image with no Node.js runtime.
- **CI templates** for GitHub Actions, Azure Pipelines (Linux and Windows jobs)
  and GitLab CI.
- **Output formats**: human-readable text, JSON, and SARIF 2.1.0 for GitHub code
  scanning and Azure DevOps.
- **`--update`** merges upstream community package feeds listed in
  `iocs/feeds.txt`, because the wave's ~1,381 compromised versions cannot be
  usefully frozen in a repository.
- **`.hulud-radar-ignore`** markers suppress known-benign trees such as IoC
  databases and attack fixtures, and `--exclude SUBSTR` handles one-off cases.
- **Test suites** for both engines, `tests/run-tests.sh` and
  `tests/run-tests.ps1`, the latter asserting cross-engine parity on check set
  and severity counts. `tests/Dockerfile.pwsh` builds an arm64 PowerShell image,
  which Microsoft does not publish.

### Notes

- The shipped `iocs/packages.txt` holds only publicly confirmed
  `name:version` pairs. The behavioural checks do not depend on it.
- `runOn: folderOpen` as the specific VS Code trigger is inferred from the
  reported behaviour, not quoted from it. See Limitations in the README.
