# Changelog

All notable changes to Shai-Hulud Radar are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
