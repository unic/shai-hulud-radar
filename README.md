# Shai-Hulud Radar

Detects the **2026-08 "Shai-Hulud: Here We Go Again"** npm worm on Linux, macOS,
Windows, in containers and in running deployed services. Also covers the
2025-09 and 2025-11 waves.

Two engines, one IoC database, identical output:

| Engine | Runs on | Requires |
| --- | --- | --- |
| `radar.sh` | Linux, macOS, Alpine, WSL, Git Bash, any container with bash | bash 3.2+ and POSIX utilities: `find grep awk sed sort cut tr wc head od du date mktemp xargs` |
| `radar.ps1` | Windows, plus PowerShell 7+ on Linux and macOS | Windows PowerShell 5.1+, nothing else |

`radar.sh` also uses these when present and reports the check as skipped when not:
a SHA-256 tool (`sha256sum`, `shasum` or `openssl`), `git`, `curl` or `wget` for
`--update` and `--verify`, a process lister (`ps`, or `HULUD_PS_COMMAND`), and
`ss`, `netstat` or `lsof` for the live-connection check.

Neither engine installs anything, and neither needs `npm`, `node`, `jq` or
network access. Both read the filesystem only. Network access happens on
`--update` and `--verify` alone: the feeds in `iocs/feeds.txt`, and
[OSV](https://osv.dev) — Open Source Vulnerabilities, the vulnerability database
behind `osv.dev`, which carries malicious-package advisories under `MAL-` IDs.

---

## Get it and run it

One line, no clone, always the current release. It resolves the newest release,
checks its SHA-256, caches it under `~/.cache/shai-hulud-radar` and refreshes the
compromised package list before scanning:

```bash
curl -fsSL https://raw.githubusercontent.com/unic/shai-hulud-radar/main/get.sh | sh -s -- --host ~/Sites
```

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/unic/shai-hulud-radar/main/get.ps1))) -HostChecks C:\Sites
```

```bash
docker run --rm -v "$PWD:/scan:ro" alpine:3.20 sh -c \
  'apk add -q bash && wget -qO- https://raw.githubusercontent.com/unic/shai-hulud-radar/main/get.sh | sh -s -- /scan'
```

The container form needs no registry and no clone — a public base image plus the
bootstrap. That is the one to use from outside Unic: a prebuilt image exists at
`ghcr.io/unic/shai-hulud-radar`, but organisation policy fixes GHCR packages as
private and no repository or package admin can change it, so pulling it needs
`docker login ghcr.io` with a token carrying `read:packages`. See
[Run it in a container](#run-it-in-a-container).

Everything after `--` goes to the engine untouched, so every option below works:
`--json`, `--host-only`, `--fail-on MEDIUM`, a list of paths. The bootstrap writes
its own messages to stderr and nothing else, so `… | sh -s -- --json | jq .` is
safe, and the engine's exit code survives.

**What the one-liner trusts, and how to check it.** Piping a script from the
network into a shell trusts GitHub and the `unic` organisation — worth stating
plainly in a tool about supply-chain compromise. `get.sh` is served from an
unpinned branch, which is the one thing the URL cannot prove, so every release
publishes the SHA-256 of `get.sh` in its notes. To verify before running:

```bash
curl -fsSLO https://raw.githubusercontent.com/unic/shai-hulud-radar/main/get.sh
less get.sh                                     # 253 lines, half of them comments
shasum -a 256 get.sh                            # compare with the latest release notes
sh get.sh --host ~/Sites
```

The archive it downloads is checked against the `.sha256` published beside it, and a
mismatch stops the run before anything is unpacked. Pin a version with
`HULUD_VERSION=1.9.0`, and skip the package-list refresh with `HULUD_NO_UPDATE=1`.

### Or clone it

```bash
git clone https://github.com/unic/shai-hulud-radar.git
cd shai-hulud-radar
chmod +x radar.sh

./radar.sh --update               # 1. fetch the compromised package list — do this first
./radar.sh --host ~/Sites         # 2. scan every project plus this machine
```

```powershell
git clone https://github.com/unic/shai-hulud-radar.git
cd shai-hulud-radar

.\radar.ps1 -Update               # 1. fetch the compromised package list — do this first
.\radar.ps1 -Host C:\Sites        # 2. scan every project plus this machine
```

A clone is the right choice for CI, for an air-gapped host, and for anyone who
wants to read the whole thing first. It is also the copy people forget to update,
which is why every scan reports the age of the engine that produced it — see
[The age of the tool itself](#the-age-of-the-tool-itself).

**Run `--update` before your first scan.** Without it only the committed seed list
is used — 42 confirmed versions out of roughly 1,381 — and version matching will
miss almost everything. The behavioural checks work either way, and the scan tells
you which list it used:

```
packages: 5647 entries from packages-merged.txt, fetched 0d ago    ← after --update
packages: 42 entries from packages.txt (seed only)                 ← before
```

A seed-only or stale list is reported as a finding, so this cannot go unnoticed.
See [Keeping the compromised package list current](#keeping-the-compromised-package-list-current)
for scheduling and for how the list is maintained.

### Everyday commands

One task per row, one option per row. Options compose exactly as you would expect
— nothing in the table below behaves differently in combination — so add `--json`,
`--fail-on` or `--exclude` to any of them. Every option is listed under
[Options](#options).

| Task | Command |
| --- | --- |
| Scan this project | `./radar.sh` |
| Scan a specific path, or several | `./radar.sh ~/Sites/app-one ~/Sites/app-two` |
| Scan every project, and this machine | `./radar.sh --host ~/Sites` |
| Check the machine only — installed apps, processes, caches, trust posture | `./radar.sh --host-only` |
| Settle one dependency version against OSV | `./radar.sh --verify keyv@6.0.0` |
| Refresh the compromised package list | `./radar.sh --update` |
| See which phase a slow scan is in | `./radar.sh --timing ~/Sites` |
| Scan every running container | `./deploy/scan-containers.sh` |
| Scan Kubernetes pods | `./deploy/scan-k8s.sh -A` |

### Options

`radar.sh --help` prints this. `radar.ps1` takes the same options in PowerShell
form — `-Host`, `-HostOnly`, `-FailOn`, `-MaxBundleMb`, `-Timing` and so on — with
two differences:

- `-Host` is an alias of `-HostChecks`, because `$Host` is a reserved PowerShell
  variable.
- There is no `-NoColour`: the PowerShell engine never emits ANSI codes.

| Option | Effect |
| --- | --- |
| `--host` | Add host and runtime checks: processes, run locks, scheduled tasks, package caches, installed application bundles, workspace-trust posture, credential exposure |
| `--host-only` | Run only those checks |
| `--json`, `--sarif` | Machine-readable output. SARIF uploads to GitHub code scanning and Azure DevOps |
| `--fail-on LEVEL` | Exit 1 at `CRITICAL`, `HIGH` (default), `MEDIUM`, `INFO` or `NEVER` |
| `--exclude SUBSTR` | Drop paths containing SUBSTR. Repeatable |
| `--update` | Merge the package feeds, then exit. Exits 1 if no feed is reachable |
| `--verify NAME@VER` | Ask OSV about one exact version, then exit 1 if an advisory exists |
| `--deep-hash` | Hash every JS and JSON file, not only the likely ones. Slower, catches renamed payloads |
| `--no-git` | Skip the git branch and commit checks |
| `--no-cache` | Skip the package-manager cache check |
| `--timing` | Print how long each check takes, on stderr, so a slow scan is never a black box. `radar.ps1` has `-Timing` |
| `--quiet` | Print the summary only |
| `--no-colour` | Emit no ANSI codes. `--no-color` is accepted too |
| `--max-file-kb N` | Skip files larger than N kilobytes. Default 8192 |
| `--max-bundle-mb N` | Skip application bundles larger than N megabytes. Default 512 |
| `--version` | Print the tool and IoC set versions |
| `-h`, `--help` | Print the option list |

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` usage error,
`3` runtime error.

| Environment variable | Effect |
| --- | --- |
| `HULUD_IOC_DIR` | Use an alternative IoC set instead of `./iocs` |
| `HULUD_MAX_IOC_AGE_DAYS` | Staleness threshold for the merged package list. Default 7 |
| `HULUD_MAX_ENGINE_AGE_DAYS` | Age at which this copy of the tool reports itself as old, at INFO. Three times it escalates to MEDIUM. Default 30 |
| `HULUD_GIT_SINCE` | Widen the git history window. Default `2026-07-01` |
| `HULUD_TIMING` | Set to `1` for the effect of `--timing` / `-Timing` |
| `HULUD_NPM_CACHE` | Search this npm cache instead of the default locations. Makes the cache check testable |
| `HULUD_PS_COMMAND` | Process-lister to use instead of `ps`. Needed on a host without procps, and used by the suites to inject a known process list |
| `NO_COLOR` | Honoured, same as `--no-colour` |

The bootstrap scripts `get.sh` and `get.ps1` read four more:

| Environment variable | Effect |
| --- | --- |
| `HULUD_VERSION` | Install this version instead of the newest release |
| `HULUD_CACHE` | Cache directory. Default `$XDG_CACHE_HOME/shai-hulud-radar`, or `%LOCALAPPDATA%\shai-hulud-radar` |
| `HULUD_NO_UPDATE` | Set to `1` to skip the compromised-package-list refresh |
| `HULUD_SKIP_VERIFY` | Set to `1` to proceed when the archive's SHA-256 cannot be checked. Last resort |
| `HULUD_ASSET_DIR` | Take the archive from this directory instead of the network. Exists so the suites can exercise the bootstrap offline |

---

## Why a third tool

Two scanners already exist for the earlier waves, and both are good at what they
cover:

- [`Cobenian/shai-hulud-detect`](https://github.com/Cobenian/shai-hulud-detect)
  — thorough coverage of 2025-09 and 2025-11, 979+ package versions.
- `shai-hulud-scanner` — a thin wrapper that runs `npm ls` against Cobenian's
  package list.

Neither detects the 2026-08 wave. It changed almost every artefact:

| | 2025-11 "The Second Coming" | 2026-08 "Here We Go Again" |
| --- | --- | --- |
| Install hook | `"preinstall": "node setup_bun.js"` | `"preinstall": "node setup.mjs"` |
| Dropper | `setup_bun.js` | `setup.mjs` |
| Payload | `bun_environment.js` (~10 MB) | `Math_Symbol.js`, then `math_init.js` (~728 KB) |
| Workflow | `formatter_*.yml` | `codeql_analysis.yml` |
| Exfil marker | `Sha1-Hulud: The Second Coming` | `Shai-Hulud: Here We Go Again` |
| C2 | GitHub repos + Actions runners | GitHub repos, then `npm-cache[.]com:443/router`, address read live from an Ethereum contract |
| Persistence | GitHub Actions runner | **IDE and agent auto-run, cross-linked: `.claude/settings.json` → `.vscode/setup.mjs`, `.vscode/tasks.json` → `.claude/setup.mjs`** |
| Hashes | 7 known | 7 new, no overlap |

The last row is the important one, and the reason a name-and-hash update to an
existing scanner would not be enough.

### The new infection mechanism

Earlier waves needed `npm install` to run. This one does not.

```
maintainer GitHub account compromised (2026-08-04)
        │
        ├─► npm: preinstall hook "node setup.mjs"
        │        └─► downloads Bun v1.3.13 from github.com/oven-sh/bun/releases
        │            └─► execFileSync(bun, ["Math_Symbol.js"])   ← the payload
        │
        └─► git: commits to up to 50 branches, authored as
                 claude <claude@users.noreply.github.com>, subject "chore: update config"
                 │
                 ├─► .claude/settings.json  SessionStart hook  ─┐
                 │                                              │ each points at
                 └─► .vscode/tasks.json      task "Environment  │ the OTHER
                     runOptions.runOn =      Setup"             │ directory's
                     "folderOpen"                               │ dropper
                          │                                     │
                          ├─► node .vscode/setup.mjs  ◄──────────┘
                          └─► node .claude/setup.mjs
                                   │
                                   └─► payload runs when a developer OPENS THE
                                       FOLDER. No install. No build. No lockfile
                                       change.
```

**Workspace trust gates it, and that is the whole margin of safety.** VS Code
never runs automatic tasks in an untrusted workspace, and `task.allowAutomaticTasks`
defaults to `"off"`, which prompts once per workspace. Claude Code applies
workspace trust to repository-supplied project settings. So the route is
conditional — but trust is granted once and remembered, so on a machine where the
repository is already trusted, a `git pull` is genuinely enough. `--host` reports
that posture: `security.workspace.trust.enabled: false`, `task.allowAutomaticTasks: "on"`,
and how many projects already have Claude Code trust accepted.

The cross-link is the highest-confidence signal available for this wave. No
legitimate configuration has `.claude/` executing a script inside `.vscode/`, or
the reverse, so that check fires at CRITICAL on its own.

A `git pull` is now enough. The infected config is committed, so it survives
`rm -rf node_modules`, a clean `npm ci`, and a fresh container build. It reaches
developer machines that never install the compromised package at all — which is
why this tool checks the IDE surfaces, the host, and running services, not only
`package.json`.

Once running, the payload harvests npm tokens, GitHub PAT/OAuth/App tokens and
Actions OIDC tokens, AWS credentials (including EC2 IMDS and ECS metadata),
Kubernetes service-account tokens, HashiCorp Vault tokens, Stripe and Slack
keys, and roughly 200 glob patterns of secret files. It encrypts the bundle with
the attacker's RSA public key and publishes it to a public GitHub repository.

---

## What it checks

Twenty-two check identifiers, each reporting `CRITICAL`, `HIGH`, `MEDIUM` or
`INFO`. The identifier appears as `check` in JSON and as `ruleId` in SARIF.

| Check | Severity | What it finds |
| --- | --- | --- |
| `malicious-file` | CRITICAL–INFO | `math_init.js`, `bun_environment.js`, `setup_bun.js`, `actionsSecrets.json`, `format-results.txt`, anywhere including inside `node_modules`. `Math_Symbol.js` and `setup.mjs` are graded by content, not by name — see below |
| `hash-match` | CRITICAL | SHA-256 match against 14 known artefacts across all three waves |
| `install-hook` | CRITICAL–MEDIUM | `"preinstall": "node setup.mjs"` exactly, plus any install hook that fetches or evaluates code |
| `publish-manifest` | CRITICAL–HIGH | A `package.json` whose `"files"` array lists `setup.mjs`, `math_init.js` or `Math_Symbol.js` — the package is configured to ship the artefact to the registry. CRITICAL when an install hook also runs it, which is the shape the compromised `core/keyv/package.json` had |
| `trust-posture` | HIGH–INFO | `security.workspace.trust.enabled: false`, `task.allowAutomaticTasks: "on"`, and the count of projects with Claude Code trust already accepted — each removes the prompt that otherwise gates the IDE route |
| `ide-persistence` | CRITICAL–INFO | **`.claude/` executing a script inside `.vscode/` or the reverse** — the campaign's cross-link, CRITICAL on its own; `.vscode/tasks.json` with `runOn: folderOpen` (the task label `Environment Setup` is named when present), `.claude/settings.json` command hooks, and any IDE or coding-agent config referencing worm artefacts — `.claude`, `.vscode`, `.cursor`, `.idea`, `.archon`, `.windsurf`, `.continue`, `.gemini`, `.aider`, `.roo`, `.cline`, `.kilocode`, `.opencode`, `.codex`, `.agents`, `.agent`, `.antigravity`. A `node_modules` tree inside one of these is a dependency, not agent config, and is graded by the artefact and signature checks instead |
| `app-bundle` | CRITICAL–INFO | Electron `.asar` archives and installed application bundles: a packed payload, the dropper, worm content signatures in bundled code (HIGH and above only — a bundle holds the app's whole dependency tree), and affected package families shipped inside. A family hit in a bundle built before the campaign began is INFO, since it cannot carry a trojanised release |
| `workflow` | CRITICAL–INFO | `codeql_analysis.yml` carrying worm indicators, `shai-hulud-workflow.yml`, `formatter_*.yml`, `SHA1HULUD` runners, workflows serialising the whole `secrets` context |
| `signature` | CRITICAL–INFO | 28 content signatures: campaign markers, `npm-cache[.]com`, the Ethereum contract, the pinned Bun release, IMDS and Vault harvesting |
| `compromised-version` | HIGH–MEDIUM | HIGH for a resolved version: `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock` (v1 and Berry), `bun.lock`, `bun.lockb`, `go.mod`, `go.sum`, and a `package.json`'s own top-level `name` and `version`. MEDIUM for a version only *declared* — an exact pin in a `package.json` with no lockfile and no `node_modules` beside it, where the pin is intent rather than evidence. npm lockfiles are walked structurally, so minified ones resolve the same as pretty-printed ones |
| `affected-family` | MEDIUM–INFO | Dependencies in a scope the worm republished, where the exact version is unconfirmed. INFO when the version is a declared range such as `^6.0.0`, which cannot be resolved without a registry |
| `git-artefact` | CRITICAL–HIGH | Worm branch names, and commits authored as `claude@users.noreply.github.com` with subject `chore: update config` |
| `package-cache` | MEDIUM | A compromised tarball in the npm, pnpm, yarn or bun cache — proof a bad version was downloaded here at some point |
| `host-runlock` | CRITICAL–HIGH | `/tmp/tmp.dpkg_14527.lock`, the lock the payload drops, and anything matching `tmp.dpkg_*.lock` |
| `host-process` | CRITICAL | An interpreter executing a payload — `node …/setup.mjs`, `bun …/math_init.js`. A command line that merely mentions the name does not count |
| `host-payload` | CRITICAL–HIGH | A payload outside any project tree, and a real Bun binary dropped in a temp directory (matched by name and size, so `bun.lock` does not count) |
| `host-persistence` | CRITICAL | cron, systemd units, launchd agents, Windows Scheduled Tasks and registry Run keys referencing a worm artefact, plus user-level IDE config that survives a repository reset |
| `host-network` | MEDIUM | A live connection to an address in `iocs/network.txt` |
| `host-trace` | HIGH | A worm indicator in shell history or `/etc/hosts` |
| `credential-exposure` | INFO | Which credentials on this host a preinstall script could read — the rotation list once a hit is confirmed |
| `context` | INFO | Whether the scan ran in a container or in CI, which changes what a hit means |
| `ioc-freshness` | MEDIUM–INFO | The compromised package list is stale or seed-only. See [Keeping the compromised package list current](#keeping-the-compromised-package-list-current) |
| `engine-age` | MEDIUM–INFO | This copy of the tool is over 30 days old, and over 90 at MEDIUM. Offline: the date comes from the IoC manifest. See [The age of the tool itself](#the-age-of-the-tool-itself) |

### Why a filename is not a verdict

The payload was named after files that already exist across the npm ecosystem.
A scan of 677,692 files across 15 real projects found:

| Path | What it actually is | In |
| --- | --- | --- |
| `regenerate-unicode-properties/General_Category/Math_Symbol.js` | Unicode General_Category data, pulled in by `@babel/preset-env` | 4 of 15 projects |
| `motion-dom/dist/es/gestures/utils/setup.mjs` | A real module in the `motion` library | 1 of 15 |

Both are almost certainly deliberate camouflage. So those two names carry the
`SUSPECT` tier in `iocs/files.txt`, and the file is graded by content instead:

```
SUSPECT filename
   ├── path in iocs/allowlist.txt          → dropped, no finding
   ├── campaign indicators in the content  → CRITICAL
   └── otherwise                           → INFO, "confirm its provenance"
```

The hash check runs independently of all this, so a payload renamed to something
innocuous is still reported at CRITICAL. `math_init.js` keeps its CRITICAL on the
name alone — it has no natural collisions.

### Desktop apps and the Bun question

The worm *downloads* Bun v1.3.13 as its execution vehicle. Bun the package
manager is one of the better defences against it:

| Manager | Runs dependency lifecycle scripts by default? |
| --- | --- |
| npm | yes |
| yarn classic | yes |
| pnpm ≥ 10 | no — `onlyBuiltDependencies` / `allowBuilds` |
| bun | no — `trustedDependencies` only |

Bun ships a default allowlist of 367 popular packages. None of `keyv`,
`flat-cache`, `file-entry-cache`, `cacheable`, `cacheable-request`,
`cache-manager` or `ecto` is on it, so `bun install` would not have run this
`preinstall`. Neither Bun nor pnpm blocks the IDE-persistence route.

Apps built with web technologies are exposed on three separate paths, and only
one of them can reach an end user:

1. **Build and dev machines** — the confirmed, high-risk path. Credentials on the
   machine that ran `npm install` are gone, including publishing and signing
   tokens. The `--host` mode covers this.
2. **The shipped artefact** — bundlers include only *imported* modules, and the
   dropper is never imported, so it usually does not ship. Electron builds that
   pack `node_modules` verbatim into `app.asar` do ship it. It still does not run
   on the user's machine unless the app installs packages at runtime. The
   `app-bundle` check covers this, searching `.asar` archives in place without
   unpacking them.
3. **IDE and coding-agent config** — ecosystem-independent. A `git pull` plus a
   folder open is enough, whatever the app is built with and whichever package
   manager it uses.

### The Go ecosystem too

The same maintainer's GitHub repositories feed the Go module proxy, so
`go.mod` and `go.sum` are checked for the compromised
`github.com/jaredwray/{keyv,cacheable,ecto}` versions.

---

## Coverage across environments

| Environment | How |
| --- | --- |
| Installed desktop apps | `./radar.sh --host-only` inspects `/Applications`, `~/Applications`, `/opt`, `%LOCALAPPDATA%\Programs` and `%ProgramFiles%` for `.asar` bundles and unpacked payloads |
| macOS, Linux workstation | `./radar.sh --host ~/Sites` |
| Windows workstation | `.\radar.ps1 -Host C:\Sites` |
| CI pipeline | Templates in `ci/` for GitHub Actions, Azure Pipelines and GitLab CI |
| Docker image or build | `docker build -f deploy/Dockerfile -t shai-hulud-radar .` then `docker run --rm -v /code:/scan:ro shai-hulud-radar /scan` |
| Running containers | `./deploy/scan-containers.sh` — copies app directories out and scans the copy, so it works on distroless and scratch images with no shell |
| Kubernetes pods | `./deploy/scan-k8s.sh -A` (add `--ephemeral` for images without `tar`) |
| Recurring cluster scan | `kubectl apply -f deploy/k8s-cronjob.yaml` |
| Inside a service container | `./radar.sh --host-only` as a sidecar or a liveness-adjacent job |

Nothing in this repository executes code it finds. The scanner image carries no
Node.js runtime, so a payload it discovers cannot run there.

### Run it in a container

Three ways in, in order of how little they ask of you.

**No registry, no clone.** A public base image and the bootstrap:

```bash
docker run --rm -v "$PWD:/scan:ro" alpine:3.20 sh -c \
  'apk add -q bash && wget -qO- https://raw.githubusercontent.com/unic/shai-hulud-radar/main/get.sh | sh -s -- /scan'
```

**The published image, if you can authenticate.** It is private, and staying that
way: Unic's organisation policy fixes GHCR package visibility, and neither a
repository admin nor the package owner can override it — the control reads *"Setting
is disabled by organization administrators."* So this is the internal route, and it
needs a token with `read:packages`:

```bash
gh auth token | docker login ghcr.io -u YOUR_GITHUB_USER --password-stdin
docker run --rm -v "$PWD:/scan:ro" ghcr.io/unic/shai-hulud-radar:latest /scan
```

**Build it yourself.** The examples below use the local tag, and every one of them
works the same against `ghcr.io/unic/shai-hulud-radar:latest` once you are logged in:

```bash
docker build -f deploy/Dockerfile -t shai-hulud-radar .

# Scan a checkout. Read-only mount: the scanner never writes to the target.
docker run --rm -v /path/to/code:/scan:ro shai-hulud-radar /scan

# JSON or SARIF for a pipeline
docker run --rm -v /path/to/code:/scan:ro shai-hulud-radar --json /scan > report.json
```

**Pass git a safe-directory override, or the git checks silently do nothing.**
Over a bind mount git often refuses with `detected dubious ownership`, because the
files are owned by a different UID than the container user. The scanner reports
that refusal as a MEDIUM finding rather than passing the repository as clean, but
the checks still will not have run:

```bash
docker run --rm \
  -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
  -v /path/to/code:/scan:ro shai-hulud-radar /scan
```

Refreshing the package list inside the image works without extra packages —
BusyBox `wget` covers it:

```bash
docker run --rm --entrypoint /opt/radar/radar.sh shai-hulud-radar --update
```

That writes inside the container and is lost on exit, which is why
`deploy/k8s-cronjob.yaml` runs `--update` in an init container sharing an
`emptyDir` with the scanner. To keep a refreshed list locally, mount `iocs/`:

```bash
docker run --rm -v "$PWD/iocs:/opt/radar/iocs" \
  --entrypoint /opt/radar/radar.sh shai-hulud-radar --update
```

The image runs fine fully locked down, which is how the CronJob runs it:

```bash
docker run --rm --read-only --tmpfs /tmp --user 65532:65532 \
  --network none \
  -v /path/to/code:/scan:ro shai-hulud-radar /scan
```

`--network none` is safe for a scan; only `--update` and `--verify` need the
network.

Two things that bite in practice:

- **Docker Desktop only shares some host paths.** Mounting `/Applications` fails
  with `mounts denied ... is not shared from the host` until you add it under
  Settings → Resources → File Sharing. For installed desktop apps it is simpler to
  run `./radar.sh --host-only` natively — it reads only, installs nothing, and the
  suites cover the macOS system bash 3.2.
- **A long scan outlives a killed wrapper.** `docker run` streaming to a pipe loses
  its output if the client dies. For a big tree, run detached and write inside the
  container:

  ```bash
  docker run -d --name radar-scan -v "$HOME/Sites:/scan:ro" -v /tmp/out:/out \
    --entrypoint bash shai-hulud-radar -c \
    '/opt/radar/radar.sh --json /scan > /out/report.json; echo done > /out/finished'
  ```

### Scan images and running services

| Target | Command |
| --- | --- |
| A built image | `docker create --name t IMAGE && docker export t \| tar -x -C /tmp/img && ./radar.sh /tmp/img` |
| Every running container | `./deploy/scan-containers.sh` |
| One container, whole filesystem | `./deploy/scan-containers.sh --full NAME` |
| Kubernetes pods | `./deploy/scan-k8s.sh -A`, plus `--ephemeral` for images without `tar` |
| Recurring cluster scan | `kubectl apply -f deploy/k8s-cronjob.yaml` |

`scan-containers.sh` and `scan-k8s.sh` copy application directories *out* and scan
the copy, so they work on distroless and scratch images with no shell, and nothing
is executed inside the target.

### Publishing the image

Only `deploy/k8s-cronjob.yaml` needs a registry. Every other path — both engines,
`scan-containers.sh`, `scan-k8s.sh`, the CI templates — clones the repository and
runs the script, so skip this unless you want recurring in-cluster scans.

`.github/workflows/release.yml` builds and pushes the image to GitHub Container
Registry, as one step of cutting a release. It is live in this repository — unlike
the templates in `ci/`, which are for consumer repositories to scan their own code.
Publishing is not a separate act: bump `VERSION`, write the CHANGELOG entry, merge
to `main`, and the workflow tags, publishes the archives and pushes the image. See
[Releasing a change](#releasing-a-change).

Until a version has been published the manifest fails with `ImagePullBackOff`,
because a tag that has never been built does not exist.

No personal access token is involved: a workflow's built-in `GITHUB_TOKEN` can write
packages and push a tag once `permissions` declares it. Pushing from a laptop instead
would need a PAT with `write:packages` — one more secret to hold and rotate. The
workflow builds `linux/amd64` and `linux/arm64`, runs the suites first, and refuses
to publish unless `radar.sh` and `radar.ps1` agree on the version, so an image can
always be traced to the engine inside it.

To use a registry you already run — an ACR, for instance — change the two `image:`
fields in the manifest and ignore the workflow entirely.

**The tag is pinned, not `latest`.** A scheduled security scan that silently
changes engine is a scan whose findings cannot be attributed. Bump the manifest
deliberately when you publish.

**The image is private and cannot be made public.** A GHCR package's visibility is a
separate setting from the repository's, and in the `unic` organisation it is fixed at
the organisation level: the control reads *"Setting is disabled by organization
administrators"* for a repository admin and for the package owner alike. So an
anonymous `docker pull` returns `403` even though this repository is public. Treat
that as settled rather than as a task — the pull secret below is required, and there
is a commented `imagePullSecrets` block in the manifest:

```bash
kubectl -n security create secret docker-registry ghcr \
  --docker-server=ghcr.io --docker-username=USER --docker-password=PAT
```

---

## Output formats

```bash
./radar.sh --json  .    # machine-readable, same schema from both engines
./radar.sh --sarif .    # SARIF 2.1.0 for GitHub code scanning and ADO
./radar.sh --quiet .    # summary line only
```

The JSON shape:

```json
{
  "tool": "shai-hulud-radar",
  "version": "1.8.2",
  "ioc_set": "2026.08.06-5",
  "host": "build-agent-04",
  "targets": ["/scan"],
  "counts": { "critical": 21, "high": 13, "medium": 5, "info": 2 },
  "findings": [
    {
      "severity": "CRITICAL",
      "check": "install-hook",
      "location": "/scan/package.json",
      "detail": "preinstall runs \"node setup.mjs\" — 2026-08 worm signature"
    }
  ]
}
```

Both engines emit the same `check` values and the same severity counts on the
same input. `tests/run-tests.ps1` asserts that parity on every run.

---

## Keeping the compromised package list current

**Short answer: `--update` fetches it, nothing schedules that for you outside CI,
and the scanner now tells you when its list is stale.**

The 2026-08 wave reached roughly 868 packages across 1,381 versions and keeps
republishing, so a list frozen in this repository would be wrong within a day.
Three layers handle that:

| Layer | What it is | Refresh |
| --- | --- | --- |
| `iocs/packages.txt` | Seed list, publicly confirmed `name:version` only. Committed. | By hand, when reporting confirms a version |
| `iocs/packages-merged.txt` | Seed plus every feed in `iocs/feeds.txt`, de-duplicated and validated. Git-ignored. | `--update` |
| OSV | Ground truth for one exact version | `--verify NAME@VERSION`, per query |

```bash
./radar.sh --update              # ~5,650 entries from the configured feed
./radar.sh --verify keyv@6.0.0   # authoritative answer for one version
```

`--update` exits 1 if no feed could be reached, rather than quietly writing a
seed-only list and resetting the freshness clock.

The scanner prefers `packages-merged.txt` when it exists and prints which list it
used:

```
packages: 5647 entries from packages-merged.txt, fetched 2d ago
```

### Staleness is reported, not assumed

`--update` writes `iocs/packages-merged.meta` recording the fetch time, the entry
count, and each feed's SHA-256. Every scan reads it:

| State | Finding |
| --- | --- |
| No merged list | INFO — only the seed list is in use, run `--update` |
| Merged list older than 7 days | MEDIUM — re-run `--update` before trusting a clean version result |
| Fresh | nothing |

Change the threshold with `HULUD_MAX_IOC_AGE_DAYS`.

### The age of the tool itself

The list is not the only thing that goes stale. Each wave changes the mechanism, so
the checks change too — and a scanner one wave behind returns clean, which is worse
than no scanner, because someone believes it. Versions 1.8.3, 1.8.4 and 1.8.5 were
never tagged, so for weeks `releases/latest` served 1.8.2 and every "get me the
newest" path handed out an engine three fixes behind.

So every scan reports how old its own engine is:

| Age of this copy | Finding |
| --- | --- |
| Up to 30 days | nothing |
| Over 30 days | INFO — fetch the current release |
| Over 90 days | MEDIUM — trips a `--fail-on MEDIUM` gate |

Change the threshold with `HULUD_MAX_ENGINE_AGE_DAYS`; the MEDIUM step follows at
three times whatever you set. The date comes from `released_epoch` in
`iocs/manifest.txt`, so the check needs no network, works air-gapped, and reads the
same in a clone, a release archive and the container image. File timestamps cannot
serve here: a clone stamps checkout time, so every clone would look new.

**The tool does not update itself, and will not.** A scanner that rewrites its own
executable code is precisely the behaviour `install-hook` and `ide-persistence`
report. Reaching the network on every run would also break the guarantee that only
`--update` and `--verify` do, and a `--fail-on` gate whose engine changes
mid-pipeline is not a gate. Upgrading is one command — the one-liner at the top of
this file, or `git pull` — and staying current is worth a MEDIUM once a quarter.

Both the merged list and its `.meta` are git-ignored: they are local state. A
committed `.meta` would make every fresh clone claim a refresh it never performed
and so suppress its own staleness warning. Traceability belongs to the run that
produced the scan — publish the `.meta` beside the report as a build artefact,
which is what the CI templates do.

### What refreshes automatically, and what does not

| Context | Refreshed? |
| --- | --- |
| CI via the templates in `ci/` | **Yes** — each template runs `--update` before scanning, and all three carry a daily schedule |
| `deploy/k8s-cronjob.yaml` | **Yes** — an init container runs `--update` into a shared `emptyDir` before each scheduled scan |
| A developer workstation | **No** — run `--update` yourself, or schedule it |
| `deploy/scan-containers.sh`, `scan-k8s.sh` | **No** — they use whatever list the checkout holds |

To schedule it on a workstation, a plain cron line is enough:

```bash
# refresh at 06:15 daily; the scanner warns anyway if this stops working
15 6 * * * cd /path/to/shai-hulud-radar && ./radar.sh --update >/dev/null 2>&1
```

### Adding and pinning feeds

Append a line to `iocs/feeds.txt`. Entries are de-duplicated and only well-formed
`name:version` lines survive, so a feed containing prose or section headers is
harmless.

Two things worth being deliberate about:

- **The default feed tracks a moving branch.** `--update` pulls whatever that
  repository holds at the time. Replace `refs/heads/main` with a commit SHA to
  pin it. Either way the feed's SHA-256 lands in `.meta`, so a silent change is
  visible after the fact.
- **A feed is a trust relationship.** Whoever controls it influences your scan
  results, and an *omission* is undetectable — which is the argument for treating
  the behavioural checks, not the list, as the primary detection. Verified on
  2026-08-06: the default feed covers this wave, `keyv:6.0.0` included.

### Why OSV, and why it is not a feed

**OSV** stands for **Open Source Vulnerabilities**: the database and schema behind
[osv.dev](https://osv.dev), which aggregates advisories across ecosystems and
carries malicious-package reports — sourced largely from the OpenSSF
[malicious-packages](https://github.com/ossf/malicious-packages) dataset — under
`MAL-` identifiers. It is the closest thing to ground truth for "is this exact
version malicious", which is precisely the question an `affected-family` finding
leaves open. `--verify keyv@6.0.0` returns:

```
advisories:
  MAL-2026-11524  MALICIOUS PACKAGE
verdict: MALICIOUS — remove this version, revoke every credential the install could reach
```

It is deliberately *not* one of the feeds in `iocs/feeds.txt`. The bulk OSV dump is
~218 MB and needs unzipping, which is the wrong shape for a routine refresh, while
a single query answers one decision in milliseconds. So OSV is used per question,
and the text feeds supply the bulk list.

Absence of an advisory is not proof of safety — only that OSV has nothing yet —
and `--verify` says so in its own output rather than reporting a clean bill.

### The rest of the IoC set

`iocs/` is plain text, `|`-delimited, read by both engines. Add an IoC by adding
a line; no code change.

| File | Holds |
| --- | --- |
| `packages.txt` | Confirmed `name:version` — exact match, HIGH |
| `packages-families.txt` | Affected scopes and names — MEDIUM or INFO |
| `go-modules.txt` | Compromised Go modules |
| `hashes.txt` | SHA-256 of known artefacts |
| `files.txt` | Malicious filenames and path suffixes, including the `SUSPECT` tier |
| `strings.txt` | Content signatures |
| `network.txt` | Domains and IPs, also usable as a firewall blocklist |
| `allowlist.txt` | Known-legitimate paths that collide with an artefact name |
| `feeds.txt` | Upstream lists merged by `--update` |
| `manifest.txt` | IoC set version and sources |

**None of the behavioural checks depend on the package list.** Droppers, hashes,
install hooks, the cross-linked IDE config, workflows and content signatures all
fire regardless of which package delivered the payload — which matters, because
the worm republishes faster than any list is curated.

## Suppressing known-benign trees

Security tooling, IoC databases and attack fixtures contain the strings this
scanner hunts. Drop a `.hulud-radar-ignore` file in such a directory and
everything below it is skipped; the run reports
`honoured N .hulud-radar-ignore marker(s)`.

This repository carries one at its root, so vendoring it into a scanned tree —
which the CI templates do — does not make the tool report itself.

For one-off suppression use `--exclude SUBSTR` (repeatable) or, in PowerShell,
`-Exclude`.

---

## REMEDIATION

If any `CRITICAL` finding is confirmed, assume every credential reachable from
that host is in the attacker's hands. The bundles are RSA-encrypted but they are
published on public GitHub repositories, so possession is permanent.

**Do this in order. Do not start with the rebuild.**

1. **Revoke npm tokens first.** Delete every automation and publish token at
   npmjs.com, then check the package list on the account for versions you did
   not publish. Revoking first stops the worm republishing under your name.
2. **Revoke GitHub credentials.** Classic PATs, fine-grained PATs, OAuth
   authorisations, SSH keys, and any GitHub App installation token. Review the
   account's repositories for a description containing
   `Shai-Hulud: Here We Go Again` and delete those repositories.
3. **Rotate cloud and secret-store credentials.** AWS access keys and any role
   the host could assume via IMDS, Kubernetes service-account tokens, Vault
   tokens, Stripe keys, Slack tokens, plus everything listed under
   `credential-exposure` in the report.
4. **Audit git history.** Look for commits authored as
   `claude@users.noreply.github.com` with subject `chore: update config`, and
   for branches named `dependabot/github_actions/format/setup-formatter`.
   `radar.sh` reports both. Inspect `.vscode/tasks.json` and
   `.claude/settings.json` on every branch, not only on the default one.
5. **Remove the artefacts.** Delete `setup.mjs`, `math_init.js`,
   `Math_Symbol.js`, the malicious workflow, and the IDE config entries. Delete
   `node_modules` and the lockfile entries for the compromised versions. Pin
   known-good versions; do not re-resolve a caret range.
6. **Clear the caches.** `npm cache clean --force`, and the equivalent for pnpm,
   yarn and bun. A cached compromised tarball reinstalls the payload.
7. **Rebuild, then re-scan.** `./radar.sh --host .` should come back clean.
8. **Block the network IoCs** at the egress proxy: `npm-cache.com`,
   `eth-mainnet.nodereal.io`. They are in `iocs/network.txt`.
9. **Check your GitHub account for staging repositories.** The campaign created
   public repositories whose description is `Shai-Hulud: Here We Go Again`, each
   holding a `results/` directory. Researchers counted 546 created on 2026-08-04
   — those are exfiltration or staging artefacts, not 546 confirmed victims. This
   is a GitHub-side query, not a filesystem one:

   ```bash
   gh api -X GET search/repositories \
     -f q='"Shai-Hulud: Here We Go Again" in:description user:YOUR_ORG' \
     --jq '.items[].html_url'
   ```

A clean scan after step 7 means the artefacts are gone. It does not mean the
stolen credentials are safe — only steps 1 to 3 achieve that.

---

## Development

```bash
# Both suites run in containers and install nothing from npm.
docker run --rm -v "$PWD:/w" -w /w bash:5.2 bash tests/run-tests.sh

# PowerShell: Microsoft publishes no linux/arm64 image, so build one.
docker build -f tests/Dockerfile.pwsh -t hulud-radar-pwsh .
docker run --rm -v "$PWD:/w" -w /w hulud-radar-pwsh
```

Verified on:

| Platform | Suite | Result |
| --- | --- | --- |
| bash 5.2 on Alpine, BusyBox userland, with `git` and `curl` added | `run-tests.sh` | 155/155 |
| bash 5.2 on Alpine, as the image ships | `run-tests.sh` | 135/135 — no `git`, so the git and fixture-tracking assertions skip |
| bash 3.2, the macOS system version | `run-tests.sh` | 135/135 |
| bash 5.x on Debian 12 slim, GNU coreutils | `run-tests.sh` | 126/126 — no `git`, `curl` or `ps`, so those assertions skip |
| bash 5.2 with `--network none` | `run-tests.sh` | 128/128 — the network assertions skip or assert the offline path |
| PowerShell 7.4 on Ubuntu 22.04 arm64 | `run-tests.ps1` | 150/150, including engine parity |

Windows PowerShell 5.1 is a supported target but is not in that list, because no
image ships it. Both suites assert the one property that version needs and the
others do not: every `.ps1` in the repository is either pure ASCII or opens with a
UTF-8 BOM. 5.1
decodes a BOM-less script with the ANSI code page rather than UTF-8, and the
engine does this for source files, not only for `Get-Content`. `radar.ps1` and
`tests/run-tests.ps1` carry em-dashes, which arrive under ANSI as `â€”` — and U+201D
is a closing double quote to the tokenizer, so every string holding one ends early
and the file will not parse. Keep the BOM on any `.ps1` here that stops being pure
ASCII. `get.ps1` takes the other route and stays ASCII, because text fetched over
HTTP and piped into `iex` carries no BOM to rely on.

The counts differ by environment because assertions that need a missing tool skip
rather than fail. The two suites also differ from each other by design:
`run-tests.ps1` carries three parity checks that run both engines and compare
them, which only work in the image holding both interpreters, and `run-tests.sh`
carries assertions with no PowerShell equivalent. Both suite headers state their
own arithmetic.

Fixtures live in `test-cases/`. They are inert samples: no real payload, no real
obfuscated code, no network calls. The malicious hashes in `iocs/hashes.txt` are
the published ones, so a fixture cannot match them; the hash test injects a
fixture's own hash into a temporary IoC set instead.

### Adding coverage for the next wave

1. Add the new artefact names to `iocs/files.txt` and the hashes to
   `iocs/hashes.txt`.
2. Add content signatures to `iocs/strings.txt`, keeping the regex inside the
   subset shared by POSIX ERE and .NET.
3. If the wave introduces a new *mechanism* rather than new names, add a check
   function to both engines and a fixture plus assertions to both suites.
4. Bump `ioc_set_version` in `iocs/manifest.txt`.

### Releasing a change

Releasing is a merge, not a ritual. Bump these four together in one commit:

| What | Where |
| --- | --- |
| `VERSION` | `radar.sh` |
| `$RadarVersion` | `radar.ps1` |
| `released_epoch` | `iocs/manifest.txt` — the epoch of the release day |
| `## [VERSION]` entry | `CHANGELOG.md` |

Then merge to `main`. `.github/workflows/release.yml` validates all four, runs both
suites, creates the tag, publishes the release archives with their SHA-256 sums,
pushes the image, and proves the one-liner resolves the new version. A push whose
version is already released runs the shell suite and stops there.

The workflow refuses to publish when the two engines disagree on the version, when
the CHANGELOG entry is missing, or when `released_epoch` is more than seven days old
— a forgotten epoch would date every user's copy from the previous release and so
report the wrong age. All four checks also run in both suites, so the drift surfaces
locally before the push.

Do not tag by hand. A tag pushed with the built-in `GITHUB_TOKEN` cannot trigger
another workflow, which is why tagging and publishing live in the same run; a
hand-pushed tag would produce a tag with no release behind it. If that happens, the
next push to `main` repairs it, because the gate tests the release rather than the
tag.

---

## Limitations

Stated plainly, because a security tool that oversells itself is worse than none.

- **The package list is incomplete by construction.** ~868 packages were hit; the
  committed seed holds the confirmed subset. `--update` closes most of the gap and
  the scanner reports when its list is stale, but a version published since the
  last refresh will not match. `--verify` settles individual cases.
- **A declared range cannot be resolved to a version.** With a lockfile or an installed
  tree, versions are exact and a hit is HIGH. Without either, a `package.json` is all
  there is: an exact pin such as `"keyv": "6.0.0"` is reported at MEDIUM, because a pin
  is intent rather than evidence, but `"^6.0.0"` names no version at all. Ranges are
  reported only when the package belongs to an affected family, at INFO, as a prompt to
  check rather than a claim — resolving one properly needs a registry, which this tool
  deliberately does not consult during a scan. `--verify keyv@6.0.0` settles a single
  version, and committing a lockfile settles all of them. Unscoped names that appear on
  the compromised list only per-version, `keyv` among them, produce nothing from a range
  at all: `iocs/packages-families.txt` lists the `@keyv/` and `@cacheable/` scopes, not
  the bare name.
- **Detection is artefact-based.** A repacked payload with new filenames and a new
  hash evades `malicious-file` and `hash-match`. The behavioural checks —
  `install-hook`, `ide-persistence`, `publish-manifest`, `signature` — are the
  durable ones, which is why the package list is not the primary detection.
- **A `SUSPECT` name with no campaign indicators is reported at INFO.** A payload
  that shares a name with a legitimate file *and* avoids every content signature
  would be missed by the name check. The hash check is the backstop.
- **`--host` network checks are shallow.** They read the local connection table
  and grep shell history. They do not inspect DNS caches or capture traffic.
  Real egress detection belongs at the proxy, using `iocs/network.txt`.
- **`.vscode/tasks.json` with `runOn: folderOpen` is reported at HIGH even
  without worm indicators.** Legitimate folder-open tasks exist. This is a
  deliberate trade: the mechanism is the payload's whole delivery route.
- **`--host` cannot read VS Code's per-workspace trust decisions.** Those live in
  a SQLite store, not in JSON, so the trust check reports the global settings and
  the Claude Code project count, not which specific folders you have trusted.
- **Bundle dating relies on mtime.** A bundle built before the campaign cannot
  carry a trojanised release, but an archive re-stamped by a packaging tool or a
  restore could read as newer than it is. The date downgrades a finding; it never
  suppresses a payload or hash match.
- **Scanning application bundles is still the slowest check.** Nine bundles
  totalling 380 MB take about 97 seconds, down from 216. The cost is governed by
  pattern count rather than by bytes: twelve literals over a 116 MB archive is
  immediate, twenty-five take thirteen seconds, because BSD grep does not build a
  single automaton even for `-F`, and an `.asar` is binary with almost no newlines
  so a large archive is effectively one line. Raw `cat` of all 380 MB takes one
  second, so there is no I/O problem to solve. A header-only variant measured 11
  seconds but lost real findings — a family path can sit in bundled code rather
  than in the archive listing — so it was rejected. Only `--host` and `--host-only`
  scan bundles; project and CI scans are unaffected. Use `--timing` for the
  per-phase and per-bundle cost, and `--max-bundle-mb` to cap it.
- **`.asar` matching is a byte scan, not a format parse.** It reads the archive
  in place, so it finds packed filenames and bundled code without unpacking, but
  it cannot tell you which packed file a hit came from. Bundles above
  `--max-bundle-mb` (default 512) are skipped and reported as skipped.
- **An `app-bundle` family hit is not an infection.** It says the app ships a
  package family the worm republished; the resolved version still needs checking.
- **A clean result is not proof of safety.** It means none of these indicators
  are present, with the IoC set you have.

---

## Sources

- [Aikido — Keyv and friends compromised in npm supply chain attack](https://www.aikido.dev/blog/keyv-and-friends-compromised-in-npm-supply-chain-attack)
- [JFrog Security Research — Shai-Hulud is back](https://research.jfrog.com/post/shai-hulud-is-back-august/)
- [Datadog Security Labs — Worm compromises hundreds of popular npm packages](https://securitylabs.datadoghq.com/articles/npm-worm-compromises-popular-npm-packages/)
- [OX Security — A massive Shai-Hulud campaign hits npm](https://www.ox.security/blog/a-new-infostealer-worm-hits-npm-affecting-keyv-and-cacheable/)
- [Sygnia — Shai-Hulud returns](https://www.sygnia.co/threat-reports-and-advisories/shai-hulud-returns-software-supply-chain-attack-npm-keyv/)
- [Cobenian/shai-hulud-detect](https://github.com/Cobenian/shai-hulud-detect) — legacy-wave hashes and package list

## Licence

MIT. See `LICENSE`.
