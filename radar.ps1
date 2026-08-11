<#
.SYNOPSIS
	Shai-Hulud Radar — PowerShell engine.

.DESCRIPTION
	Detects the 2026-08 "Shai-Hulud: Here We Go Again" npm worm, plus the
	2025-09 and 2025-11 waves. Reads the same iocs/ directory as radar.sh and
	emits the same JSON and SARIF shapes, so one dashboard consumes both.

	Runs on Windows PowerShell 5.1 and on PowerShell 7+ for Linux and macOS.
	Installs nothing. Reads the filesystem only, except under -Update.

.PARAMETER Path
	One or more directories to scan. Defaults to the current directory.

.PARAMETER Host
	Also run host and runtime checks: processes, run locks, scheduled tasks,
	registry Run keys, global npm roots, package caches, credential exposure.

.PARAMETER HostOnly
	Run only the host and runtime checks.

.PARAMETER DeepHash
	Hash every JavaScript and JSON file under the size limit instead of only
	the interesting ones.

.PARAMETER Exclude
	Drop every path containing any of these substrings.

.PARAMETER Json
	Emit findings as JSON on stdout.

.PARAMETER Sarif
	Emit findings as SARIF 2.1.0 on stdout.

.PARAMETER FailOn
	Exit 1 when a finding at this level or above exists. Default HIGH.

.PARAMETER Update
	Merge the upstream package feeds from iocs/feeds.txt, then exit.

.PARAMETER Timing
	Print how long each check takes, on stderr. Use it when a scan feels stalled:
	every phase announces itself. HULUD_TIMING=1 has the same effect.

.PARAMETER Verify
	Ask OSV (Open Source Vulnerabilities, osv.dev) whether one exact NAME@VERSION
	is malicious, then exit. Exits 1 when an advisory exists. Use it to settle an
	"affected-family" finding, where the family is known but the version is not.

.EXAMPLE
	.\radar.ps1 C:\Sites\my-app

.EXAMPLE
	.\radar.ps1 -Host -Json C:\Sites | Out-File report.json

.NOTES
	Exit codes: 0 clean, 1 findings at or above -FailOn, 2 usage, 3 runtime error.
	SPDX-License-Identifier: MIT
#>

[CmdletBinding()]
param(
	[Parameter(Position = 0, ValueFromRemainingArguments = $true)]
	[string[]]$Path = @('.'),

	[Alias('Host')]
	[switch]$HostChecks,
	[switch]$HostOnly,
	[switch]$DeepHash,
	[string[]]$Exclude = @(),
	[switch]$Json,
	[switch]$Sarif,
	[switch]$NoGit,
	[switch]$NoCache,
	[switch]$Quiet,
	[ValidateSet('CRITICAL', 'HIGH', 'MEDIUM', 'INFO', 'NEVER')]
	[string]$FailOn = 'HIGH',
	[int]$MaxFileKb = 8192,
	[int]$MaxBundleMb = 512,
	[switch]$Update,
	[switch]$Timing,
	[string]$Verify,
	[switch]$Version
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$RadarVersion = '1.10.0'
$SelfDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$IocDir = if ($env:HULUD_IOC_DIR) { $env:HULUD_IOC_DIR } else { Join-Path $SelfDir 'iocs' }
$GitSince = if ($env:HULUD_GIT_SINCE) { $env:HULUD_GIT_SINCE } else { '2026-07-01' }

# ---------------------------------------------------------------------------
# Findings store
# ---------------------------------------------------------------------------

$script:Findings = New-Object System.Collections.ArrayList
$script:ChecksRun = 0
$script:Skipped = New-Object System.Collections.ArrayList

function Add-Finding {
	param([string]$Severity, [string]$Check, [string]$Location, [string]$Detail)
	$null = $script:Findings.Add([PSCustomObject]@{
		severity = $Severity
		check    = $Check
		location = ($Location -replace "[`t`r`n]", ' ')
		detail   = ($Detail -replace "[`t`r`n]", ' ')
	})
}

function Get-SeverityRank {
	param([string]$Severity)
	switch ($Severity) {
		'CRITICAL' { 4 } 'HIGH' { 3 } 'MEDIUM' { 2 } 'INFO' { 1 } default { 0 }
	}
}

function Write-Note {
	param([string]$Message)
	if ($Quiet -or $Json -or $Sarif) { return }
	Write-Output ":: $Message"
}

function Add-Skipped { param([string]$Reason) $null = $script:Skipped.Add($Reason) }

# Test-PathIgnored FILE -> $true when any ancestor directory holds a
# .hulud-radar-ignore marker.
#
# The host checks search the user profile and temp directories directly rather than
# through Invoke-Discovery, so they never saw the marker filter. On a Windows VM
# where a checkout sits under the profile, that reported this tool's own fixtures as
# "worm payload present outside a project tree" — a CRITICAL, on a clean host.
function Test-PathIgnored {
	param([string]$FullPath)
	$d = Split-Path -Parent $FullPath
	while ($d) {
		if (Test-Path -LiteralPath (Join-Path $d '.hulud-radar-ignore')) { return $true }
		$parent = Split-Path -Parent $d
		if ($parent -eq $d) { break }
		$d = $parent
	}
	return $false
}


# Phase timing, matching radar.sh. Written to stderr so it never contaminates
# -Json or -Sarif. A scan over a large tree can run for minutes; without this the
# only way to tell progress from a stall is to inspect the process list.
$script:Timing = $Timing -or ($env:HULUD_TIMING -eq '1')
$script:PhaseName = ''
$script:PhaseStart = $null

function Start-Phase {
	param([string]$Name)
	if (-not $script:Timing) { return }
	Stop-Phase
	$script:PhaseName = $Name
	$script:PhaseStart = [DateTimeOffset]::UtcNow
	[Console]::Error.WriteLine("timing: $Name ...")
}

function Stop-Phase {
	if (-not $script:Timing) { return }
	if (-not $script:PhaseName) { return }
	$secs = [int]([DateTimeOffset]::UtcNow - $script:PhaseStart).TotalSeconds
	[Console]::Error.WriteLine("timing: $($script:PhaseName) took $($secs)s")
	$script:PhaseName = ''
}

# ---------------------------------------------------------------------------
# IoC loading
# ---------------------------------------------------------------------------

function Read-IocLines {
	param([string]$File)
	if (-not (Test-Path -LiteralPath $File)) { return @() }
	Get-Content -LiteralPath $File -ErrorAction SilentlyContinue |
		Where-Object { $_ -notmatch '^\s*#' -and $_ -notmatch '^\s*$' }
}

if (-not (Test-Path -LiteralPath $IocDir)) {
	Write-Error "IoC directory not found: $IocDir"
	exit 3
}

$IocManifest = @{}
foreach ($line in (Read-IocLines (Join-Path $IocDir 'manifest.txt'))) {
	$parts = $line -split '\|', 2
	if ($parts.Count -eq 2 -and -not $IocManifest.ContainsKey($parts[0])) { $IocManifest[$parts[0]] = $parts[1] }
}
$IocSetVersion = if ($IocManifest.ContainsKey('ioc_set_version')) { $IocManifest['ioc_set_version'] } else { 'unknown' }
# Campaign start, used to date-discriminate application bundles.
$CampaignEpoch = $null
if ($IocManifest.ContainsKey('first_seen_epoch')) {
	$parsed = 0
	if ([long]::TryParse($IocManifest['first_seen_epoch'], [ref]$parsed)) { $CampaignEpoch = $parsed }
}
# The day this release was cut, used by Test-EngineAge.
$ReleaseEpoch = $null
if ($IocManifest.ContainsKey('released_epoch')) {
	$parsed = 0
	if ([long]::TryParse($IocManifest['released_epoch'], [ref]$parsed)) { $ReleaseEpoch = $parsed }
}

if ($Version) {
	Write-Output "radar.ps1 $RadarVersion"
	Write-Output "ioc set  $IocSetVersion"
	exit 0
}

# ---------------------------------------------------------------------------
# -Update
# ---------------------------------------------------------------------------

# Point verification against OSV. The bulk OSV dump is 218 MB, so it is no use for
# a routine refresh, but a single query answers precisely the question an
# "affected-family" finding raises: is this exact resolved version malicious?
if ($Verify) {
	if ($Verify -notmatch '@') {
		Write-Error 'the -Verify value must be NAME@VERSION, for example keyv@6.0.0'
		exit 2
	}
	$at = $Verify.LastIndexOf('@')
	$pkgName = $Verify.Substring(0, $at)
	$pkgVersion = $Verify.Substring($at + 1)
	$payload = @{ package = @{ name = $pkgName; ecosystem = 'npm' }; version = $pkgVersion } | ConvertTo-Json -Compress
	try {
		$res = Invoke-RestMethod -Uri 'https://api.osv.dev/v1/query' -Method Post `
			-ContentType 'application/json' -Body $payload -TimeoutSec 30 -ErrorAction Stop
	} catch {
		Write-Error "OSV query failed for $pkgName@$pkgVersion — treat the result as unknown, not clean"
		exit 3
	}
	Write-Output "package: $pkgName@$pkgVersion"
	Write-Output 'source:  https://api.osv.dev/v1/query (OSV, authoritative)'
	$ids = @()
	if ($res.vulns) { $ids = @($res.vulns | ForEach-Object { $_.id } | Sort-Object -Unique) }
	if ($ids.Count -gt 0) {
		Write-Output 'advisories:'
		foreach ($id in $ids) {
			if ($id -like 'MAL-*') { Write-Output "  $id  MALICIOUS PACKAGE" } else { Write-Output "  $id" }
		}
		if ($ids | Where-Object { $_ -like 'MAL-*' }) {
			Write-Output 'verdict: MALICIOUS — remove this version, revoke every credential the install could reach'
		} else {
			Write-Output 'verdict: vulnerable but not flagged as malware'
		}
		exit 1
	}
	Write-Output 'verdict: no OSV advisory for this exact version'
	Write-Output 'note: absence of an advisory is not proof of safety, only that OSV has nothing yet'
	exit 0
}

if ($Update) {
	$merged = New-Object System.Collections.Generic.HashSet[string]
	$feedMeta = New-Object System.Collections.ArrayList
	$feedsConfigured = 0
	$feedsOk = 0
	foreach ($l in (Read-IocLines (Join-Path $IocDir 'packages.txt'))) { $null = $merged.Add($l.Trim()) }
	foreach ($feed in (Read-IocLines (Join-Path $IocDir 'feeds.txt'))) {
		$parts = $feed -split '\|'
		$url = $parts[0]
		$fmt = if ($parts.Count -gt 1) { $parts[1] } else { 'colon' }
		$feedsConfigured++
		Write-Output ":: fetching $url"
		try {
			$body = (Invoke-WebRequest -Uri $url -UseBasicParsing -ErrorAction Stop).Content
		} catch {
			Write-Warning "feed unreachable: $url"
			$null = $feedMeta.Add("feed_unreachable|$url")
			continue
		}
		$sha = [BitConverter]::ToString(
			[System.Security.Cryptography.SHA256]::Create().ComputeHash(
				[System.Text.Encoding]::UTF8.GetBytes($body))).Replace('-', '').ToLower()
		$feedsOk++
		$null = $feedMeta.Add("feed|$url|sha256=$sha|lines=$(($body -split "`r?`n").Count)")
		foreach ($l in ($body -split "`r?`n")) {
			$l = ($l -replace '#.*$', '').Trim()
			if (-not $l) { continue }
			if ($fmt -eq 'at') {
				if ($l -match '^(.*)@([^@]+)$') { $null = $merged.Add("$($Matches[1]):$($Matches[2])") }
			} elseif ($l -match ':[0-9]') {
				$null = $merged.Add($l)
			}
		}
	}
	$out = Join-Path $IocDir 'packages-merged.txt'
	$metaOut = Join-Path $IocDir 'packages-merged.meta'
	# Keep only well-formed name:version lines; feed files carry section headers
	# and prose that would otherwise land in the list as dead entries.
	$clean = $merged | Where-Object { $_ -match '^(@[a-zA-Z0-9._-]+/)?[a-zA-Z0-9._-]+:[0-9][a-zA-Z0-9.+-]*$' } | Sort-Object
	$clean | Set-Content -LiteralPath $out -Encoding UTF8
	$merged = $clean
	# Provenance, so a scan result can be traced to the list that produced it and
	# a stale list announces itself.
	$meta = @(
		'# Provenance for packages-merged.txt. Written by radar.ps1 -Update.',
		'# Fields: key|value',
		"fetched_epoch|$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())",
		"fetched_utc|$([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))",
		"entries|$($clean.Count)",
		"seed_entries|$((Read-IocLines (Join-Path $IocDir 'packages.txt')).Count)",
		"feeds_ok|$feedsOk",
		"feeds_configured|$feedsConfigured"
	) + $feedMeta
	$meta | Set-Content -LiteralPath $metaOut -Encoding UTF8

	Write-Output "merged package list written: $out ($($merged.Count) entries)"
	Write-Output "provenance written: $metaOut"
	if ($feedsConfigured -gt 0 -and $feedsOk -eq 0) {
		# Every feed failed. The list is seed-only, so exiting 0 here would reset
		# the freshness clock while adding nothing — a silent downgrade.
		Write-Error "no feed could be reached: the list is seed-only ($($merged.Count) entries). Fix connectivity and re-run."
		exit 1
	}
	exit 0
}

$MetaFile = Join-Path $IocDir 'packages-merged.meta'
$MaxIocAgeDays = if ($env:HULUD_MAX_IOC_AGE_DAYS) { [int]$env:HULUD_MAX_IOC_AGE_DAYS } else { 7 }
# Age at which this copy of the tool starts reporting itself as old, and at 3x it,
# as stale enough to fail a -FailOn MEDIUM gate. See Test-EngineAge.
$MaxEngineAgeDays = if ($env:HULUD_MAX_ENGINE_AGE_DAYS) { [int]$env:HULUD_MAX_ENGINE_AGE_DAYS } else { 30 }
$PackageListSource = 'packages-merged.txt'
$PackageListAgeDays = $null

$PackageListFile = Join-Path $IocDir 'packages-merged.txt'
if (-not (Test-Path -LiteralPath $PackageListFile)) {
	$PackageListFile = Join-Path $IocDir 'packages.txt'
	$PackageListSource = 'packages.txt (seed only)'
} elseif (Test-Path -LiteralPath $MetaFile) {
	# The merged list ages: the campaign keeps republishing, so a list fetched a
	# fortnight ago under-reports silently. Make that visible.
	$metaLines = Read-IocLines $MetaFile
	$script:FeedsOk = $null
	$feedsOkLine = $metaLines | Where-Object { $_ -like 'feeds_ok|*' } | Select-Object -First 1
	if ($feedsOkLine) { $script:FeedsOk = [int]($feedsOkLine -split '\|')[1] }
	$fetchedLine = $metaLines | Where-Object { $_ -like 'fetched_epoch|*' } | Select-Object -First 1
	if ($fetchedLine) {
		$fetched = 0
		if ([long]::TryParse(($fetchedLine -split '\|')[1], [ref]$fetched) -and $fetched -gt 0) {
			$PackageListAgeDays = [int](([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $fetched) / 86400)
		}
	}
}

$IocPackages = New-Object System.Collections.Generic.HashSet[string]
foreach ($l in (Read-IocLines $PackageListFile)) { $null = $IocPackages.Add($l.Trim()) }

$IocGoModules = New-Object System.Collections.Generic.HashSet[string]
foreach ($l in (Read-IocLines (Join-Path $IocDir 'go-modules.txt'))) { $null = $IocGoModules.Add($l.Trim()) }

$IocHashes = @{}
foreach ($l in (Read-IocLines (Join-Path $IocDir 'hashes.txt'))) {
	$p = $l -split '\|', 2
	if ($p.Count -eq 2) { $IocHashes[$p[0].Trim().ToLower()] = $p[1] }
}

$IocFileNames = @{}
$IocFilePaths = New-Object System.Collections.ArrayList
foreach ($l in (Read-IocLines (Join-Path $IocDir 'files.txt'))) {
	$p = $l -split '\|', 3
	if ($p.Count -lt 3) { continue }
	$pattern = $p[0].Trim()
	if ($pattern.StartsWith('/')) { continue }        # absolute host paths, handled in host mode
	if ($pattern.Contains('/')) {
		$null = $IocFilePaths.Add([PSCustomObject]@{ Pattern = $pattern; Severity = $p[1]; Label = $p[2] })
	} else {
		$IocFileNames[$pattern] = [PSCustomObject]@{ Severity = $p[1]; Label = $p[2] }
	}
}

$IocStrings = New-Object System.Collections.ArrayList
foreach ($l in (Read-IocLines (Join-Path $IocDir 'strings.txt'))) {
	$p = $l -split '\|', 3
	if ($p.Count -eq 3) { $null = $IocStrings.Add([PSCustomObject]@{ Regex = $p[0]; Severity = $p[1]; Label = $p[2] }) }
}

$IocFamilies = New-Object System.Collections.ArrayList
foreach ($l in (Read-IocLines (Join-Path $IocDir 'packages-families.txt'))) {
	$p = $l -split '\|', 3
	if ($p.Count -eq 3) { $null = $IocFamilies.Add([PSCustomObject]@{ Pattern = $p[0].Trim(); Severity = $p[1]; Label = $p[2] }) }
}

$IocAllowlist = New-Object System.Collections.ArrayList
foreach ($l in (Read-IocLines (Join-Path $IocDir 'allowlist.txt'))) {
	$null = $IocAllowlist.Add(($l -split '\|', 2)[0].Trim())
}

# Corroboration for an ambiguous filename. Deliberately campaign-specific: a
# legitimate file that happens to share a name with the payload will not contain
# any of these. Keep in step with $CORROBORATION_REGEX in radar.sh.
$CorroborationRegex = 'npm-cache\.com|0xE1f2395ee43e45A1556EC6438a88c31B83493103|eth-mainnet\.nodereal\.io|bun-v1\.3\.13|oven-sh/bun/releases|Here We Go Again|thebeautifulmarchoftime|thebeautifulsnadsoftime|math_init\.js|Math_Symbol\.js|registry\.npmjs\.org/-/npm/v1/tokens'

$IocNetwork = New-Object System.Collections.ArrayList
foreach ($l in (Read-IocLines (Join-Path $IocDir 'network.txt'))) {
	$p = $l -split '\|', 4
	if ($p.Count -eq 4) { $null = $IocNetwork.Add([PSCustomObject]@{ Indicator = $p[0]; Type = $p[1]; Severity = $p[2]; Label = $p[3] }) }
}

# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

$ArtefactNames = @(
	'setup.mjs', 'math_init.js', 'Math_Symbol.js', 'setup_bun.js', 'bun_environment.js',
	'actionsSecrets.json', 'format-results.txt', 'shai-hulud.yaml',
	'package.json', 'package-lock.json', 'npm-shrinkwrap.json',
	'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb', 'go.mod',
	'tasks.json', 'settings.json', 'settings.local.json', 'launch.json', 'mcp.json'
)
$SourceExtensions = @('.js', '.mjs', '.cjs', '.ts', '.mts', '.json', '.jsonc', '.yml', '.yaml', '.sh', '.ps1', '.py', '.txt', '.md')
$PrunedDirs = @('node_modules', '.git', '.hg', 'dist', 'build', '.next', '.nuxt', '.turbo', 'coverage', 'vendor', '.venv', 'venv', 'target')
$ConfigDirs = @('.claude', '.vscode', '.cursor', '.idea', '.github',
	'.archon', '.windsurf', '.continue', '.gemini', '.aider', '.roo', '.cline',
	'.kilocode', '.opencode', '.codex', '.agents', '.agent', '.antigravity')
# Keep in step with $ConfigDirs, minus .github which is handled by Test-Workflows.
$AgentDirRegex = '/\.(claude|vscode|cursor|idea|archon|windsurf|continue|gemini|aider|roo|cline|kilocode|opencode|codex|agents|agent|antigravity)/'

$script:ArtefactFiles = New-Object System.Collections.ArrayList
$script:SourceFiles = New-Object System.Collections.ArrayList

function Test-Excluded {
	param([string]$FullPath)
	foreach ($ex in $Exclude) { if ($FullPath -like "*$ex*") { return $true } }
	return $false
}

function Get-NormalisedPath {
	param([string]$FullPath)
	# Report forward slashes so paths compare and read the same on every platform.
	$FullPath -replace '\\', '/'
}

function Invoke-Discovery {
	param([string]$Root)
	$maxBytes = $MaxFileKb * 1024

	Get-ChildItem -LiteralPath $Root -Recurse -Force -File -ErrorAction SilentlyContinue | ForEach-Object {
		$full = $_.FullName
		$norm = Get-NormalisedPath $full
		if (Test-Excluded $norm) { return }

		$segments = $norm -split '/'
		$inGit = ($segments -contains '.git') -or ($segments -contains '.hg')
		if ($inGit) { return }

		$inNodeModules = $segments -contains 'node_modules'
		$inConfigDir = $false
		foreach ($c in $ConfigDirs) { if ($segments -contains $c) { $inConfigDir = $true; break } }
		$inPruned = $false
		foreach ($p in $PrunedDirs) { if ($segments -contains $p) { $inPruned = $true; break } }

		# Artefact list: interesting names anywhere, plus everything in a config
		# dir that is not a dependency tree. Claude Code puts a whole checkout in
		# .claude/worktrees/<name>/, and its node_modules is not an auto-run
		# surface — the agent reads its own config, never the tree's
		# dependencies. Keep this condition in step with the node_modules prune
		# in discover() in radar.sh.
		if ($ArtefactNames -contains $_.Name -or $_.Extension -eq '.asar') {
			$null = $script:ArtefactFiles.Add($norm)
		} elseif ($inConfigDir -and -not $inNodeModules -and $_.Length -le $maxBytes) {
			$null = $script:ArtefactFiles.Add($norm)
		}

		# Source list: text files outside pruned trees, for content signatures.
		if (-not $inPruned -and -not $inNodeModules -and $_.Length -le $maxBytes) {
			if ($SourceExtensions -contains $_.Extension.ToLower() -or $_.Name -like 'Dockerfile*' -or $_.Name -eq 'Makefile') {
				$null = $script:SourceFiles.Add($norm)
			}
		}
	}
}

# ---------------------------------------------------------------------------
# Check 1 — malicious file artefacts
# ---------------------------------------------------------------------------

function Test-ArtefactFiles {
	Write-Note 'checking for known malicious file artefacts'
	$script:ChecksRun++
	foreach ($f in $script:ArtefactFiles) {
		$name = ($f -split '/')[-1]
		if ($IocFileNames.ContainsKey($name)) {
			$ioc = $IocFileNames[$name]
			if ($ioc.Severity -eq 'SUSPECT') {
				# A legitimate file of this name exists in the wild, so grade by
				# content rather than by name.
				$allowed = $false
				foreach ($a in $IocAllowlist) { if ($a -and $f.Contains($a)) { $allowed = $true; break } }
				if (-not $allowed) {
					$body = Get-Content -LiteralPath $f -Raw -ErrorAction SilentlyContinue
					if ($body -and $body -match $CorroborationRegex) {
						Add-Finding 'CRITICAL' 'malicious-file' $f "$($ioc.Label) — worm indicators present in the file"
					} else {
						Add-Finding 'INFO' 'malicious-file' $f "$($ioc.Label) — no worm indicators in the file, legitimate files of this name exist; confirm its provenance"
					}
				}
			} else {
				Add-Finding $ioc.Severity 'malicious-file' $f $ioc.Label
			}
		}
		foreach ($p in $IocFilePaths) {
			if ($f.EndsWith('/' + $p.Pattern)) { Add-Finding $p.Severity 'malicious-file' $f $p.Label }
		}
	}
}

# ---------------------------------------------------------------------------
# Check 2 — SHA-256 hash match
# ---------------------------------------------------------------------------

function Test-Hashes {
	Write-Note 'hashing candidate files (sha256)'
	$script:ChecksRun++

	$candidates = New-Object System.Collections.Generic.HashSet[string]
	if ($DeepHash) {
		foreach ($f in $script:ArtefactFiles) { $null = $candidates.Add($f) }
		foreach ($f in $script:SourceFiles) { $null = $candidates.Add($f) }
	} else {
		$interesting = @('setup.mjs', 'math_init.js', 'Math_Symbol.js', 'setup_bun.js', 'bun_environment.js',
			'actionsSecrets.json', 'tasks.json', 'settings.json', 'settings.local.json', 'launch.json', 'mcp.json')
		foreach ($f in $script:ArtefactFiles) {
			$name = ($f -split '/')[-1]
			if ($interesting -contains $name -or $f -match '\.github/workflows/' -or $f -match '/\.(claude|vscode|cursor)/') {
				$null = $candidates.Add($f)
			}
		}
		# The obfuscated payload is roughly 728 KB; hash any JS in that band even
		# after a rename.
		foreach ($f in $script:SourceFiles) {
			if ($f -notmatch '\.(js|mjs|cjs)$') { continue }
			$item = Get-Item -LiteralPath $f -ErrorAction SilentlyContinue
			if ($null -ne $item -and $item.Length -ge 409600 -and $item.Length -le 2097152) { $null = $candidates.Add($f) }
		}
	}

	foreach ($f in $candidates) {
		$h = Get-FileHash -LiteralPath $f -Algorithm SHA256 -ErrorAction SilentlyContinue
		if ($null -eq $h) { continue }
		$key = $h.Hash.ToLower()
		if ($IocHashes.ContainsKey($key)) {
			Add-Finding 'CRITICAL' 'hash-match' $f "$($IocHashes[$key]) (sha256 $key)"
		}
	}
}

# ---------------------------------------------------------------------------
# Check 3 — install hooks
# ---------------------------------------------------------------------------

function Test-InstallHooks {
	Write-Note 'checking npm lifecycle hooks'
	$script:ChecksRun++
	foreach ($f in ($script:ArtefactFiles | Where-Object { $_.EndsWith('/package.json') -or $_ -eq 'package.json' })) {
		$body = Get-Content -LiteralPath $f -Raw -ErrorAction SilentlyContinue
		if (-not $body) { continue }

		# A "files" array that ships the dropper. This is the publisher side of the
		# worm: the package is configured to push the artefact to the registry.
		# The compromised core/keyv/package.json listed both setup.mjs and
		# Math_Symbol.js for publication.
		$compact = $body -replace '[\s]', ''
		if ($compact -match '"files":\[' -and $compact -match '"(setup\.mjs|math_init\.js|Math_Symbol\.js)"') {
			if ($compact -match '"(pre|post)install":"[^"]*(setup\.mjs|math_init\.js)') {
				Add-Finding 'CRITICAL' 'publish-manifest' $f 'the "files" array publishes the dropper and an install hook runs it — this package would ship the worm to the registry'
			} else {
				Add-Finding 'HIGH' 'publish-manifest' $f 'the "files" array lists a worm artefact for publication — confirm the file is yours before publishing'
			}
		}

		if ($body -match '"preinstall"\s*:\s*"[^"]*node[^"]*setup\.mjs') {
			Add-Finding 'CRITICAL' 'install-hook' $f 'preinstall runs "node setup.mjs" — 2026-08 worm signature'
			continue
		}
		if ($body -match '"preinstall"\s*:\s*"[^"]*node[^"]*setup_bun\.js') {
			Add-Finding 'CRITICAL' 'install-hook' $f 'preinstall runs "node setup_bun.js" — 2025-11 worm signature'
			continue
		}
		$hookMatches = [regex]::Matches($body, '"(pre|post)install"\s*:\s*"[^"]*"')
		foreach ($m in $hookMatches) {
			if ($m.Value -match 'curl|wget|eval|base64 -d|Invoke-WebRequest|bun|\.mjs') {
				Add-Finding 'MEDIUM' 'install-hook' $f "install hook fetches or executes code: $($m.Value)"
			}
		}
	}
}

# ---------------------------------------------------------------------------
# Check 4 — IDE and agent auto-run persistence
# ---------------------------------------------------------------------------

$WormArtefactRegex = 'setup\.mjs|math_init|Math_Symbol|bun_environment|npm-cache\.com|execFileSync'

function Test-IdePersistence {
	Write-Note 'checking IDE and agent auto-run persistence'
	$script:ChecksRun++

	foreach ($f in $script:ArtefactFiles) {
		$body = $null
		# Cross-directory dropper reference. In the compromised Keyv repository the
		# .claude/settings.json SessionStart hook calls .vscode/setup.mjs, and the
		# .vscode/tasks.json folderOpen task calls .claude/setup.mjs — each
		# directory points at the other one's dropper. No legitimate configuration
		# does that, so this is the highest-confidence signal for this wave.
		# Two constraints, both learned the hard way on a real tree.
		#
		# Only the files that can actually execute count. Matching anything under
		# .claude/ produced 38 CRITICALs across four ordinary projects, every one of
		# them prose: skill documentation mentioning `.vscode/mcp.js`, and two
		# .gitignore files. Documentation is not a hook.
		#
		# And the reference must be an invocation, not a mention. The campaign's
		# shape is "command": "node .vscode/setup.mjs", so an interpreter has to
		# precede the path — the same correction the live-process check needed.
		if ($f -match '/\.claude/(settings\.json|settings\.local\.json|mcp\.json|tasks\.json|launch\.json)$' -or
			$f -match '/\.vscode/(tasks\.json|launch\.json|settings\.json|mcp\.json)$') {
			$raw = Get-Content -LiteralPath $f -Raw -ErrorAction SilentlyContinue
			if ($raw) {
				if ($f -match '/\.claude/' -and $raw -match '(node|bun|npx|deno)[^"]*\.vscode/[A-Za-z0-9_./-]*\.(mjs|cjs|js)') {
					Add-Finding 'CRITICAL' 'ide-persistence' $f 'Claude Code config executes a script inside .vscode/ — the 2026-08 wave cross-links the two config directories'
				}
				if ($f -match '/\.vscode/' -and $raw -match '(node|bun|npx|deno)[^"]*\.claude/[A-Za-z0-9_./-]*\.(mjs|cjs|js)') {
					Add-Finding 'CRITICAL' 'ide-persistence' $f 'VS Code config executes a script inside .claude/ — the 2026-08 wave cross-links the two config directories'
				}
			}
		}

		if ($f -match '/\.vscode/tasks\.json$') {
			$body = (Get-Content -LiteralPath $f -Raw -ErrorAction SilentlyContinue) -replace '[\s]', ''
			if (-not $body) { continue }
			if ($body -match '"runOn":"folderOpen"') {
				if ($body -match $WormArtefactRegex) {
					Add-Finding 'CRITICAL' 'ide-persistence' $f 'VS Code task auto-runs on folderOpen and references worm artefacts'
				} elseif ($body -match '"label":"EnvironmentSetup"') {
					Add-Finding 'HIGH' 'ide-persistence' $f 'VS Code task labelled "Environment Setup" auto-runs on folderOpen — the label the 2026-08 wave uses; runs once the workspace is trusted'
				} else {
					Add-Finding 'HIGH' 'ide-persistence' $f 'VS Code task auto-runs on folderOpen — confirm this task is yours; it runs once the workspace is trusted'
				}
			} elseif ($body -match 'setup\.mjs|math_init|Math_Symbol|bun_environment') {
				Add-Finding 'CRITICAL' 'ide-persistence' $f 'VS Code task references worm artefacts'
			}
			continue
		}
		if ($f -match '/\.claude/settings(\.local)?\.json$') {
			$body = (Get-Content -LiteralPath $f -Raw -ErrorAction SilentlyContinue) -replace '[\s]', ''
			if (-not $body) { continue }
			if ($body -match 'setup\.mjs|math_init|Math_Symbol|bun_environment|npm-cache\.com') {
				Add-Finding 'CRITICAL' 'ide-persistence' $f 'Claude Code settings reference worm artefacts'
			} elseif ($body -match '"hooks":' -and $body -match '"(SessionStart|PreToolUse|PostToolUse|UserPromptSubmit)"') {
				Add-Finding 'INFO' 'ide-persistence' $f 'Claude Code settings define command hooks — expected if you configured them, worth a read after any pull'
			}
			continue
		}
		# A dependency is not an auto-run surface. Discovery no longer lists
		# node_modules under an agent directory, but the artefact-name pass still
		# lists every package.json in the tree, so the path guard has to stand
		# here too. Without it a single .claude/worktrees/ checkout reported 149
		# HIGH findings on one developer's machine: acorn, typescript, prismjs,
		# monaco and regexpp all carry the Unicode category name Math_Symbol, and
		# bundler output names setup.mjs. Content in node_modules is graded by
		# check 1 and check 5.
		if ($f -match $AgentDirRegex -and $f -notmatch '/node_modules/') {
			$raw = Get-Content -LiteralPath $f -Raw -ErrorAction SilentlyContinue
			if ($raw -and $raw -match 'setup\.mjs|math_init|Math_Symbol|bun_environment|npm-cache\.com') {
				Add-Finding 'HIGH' 'ide-persistence' $f 'IDE or coding-agent config references worm artefacts — this runs when the tool loads the directory'
			}
		}
	}
}


# ---------------------------------------------------------------------------
# Check 4d — application bundles: Electron .asar, Tauri and packaged apps
# ---------------------------------------------------------------------------
#
# A desktop app built from an infected tree can carry the payload inside its
# bundle. The dropper is never imported, so a bundler normally leaves it out,
# but Electron builds that pack node_modules verbatim ship it whole. It does not
# execute on the user's machine unless the app installs packages at runtime, so
# a hit here is reported as a supply-chain contamination of the artefact rather
# than as a live infection.
#
# The archive is searched in place. An .asar is a JSON directory listing
# followed by concatenated file bodies, so every packed path is present as plain
# text and a byte scan finds both filenames and code without unpacking anything.

function Get-BinaryMatches {
	param([string]$File, [string[]]$Patterns)
	# Streams the file in overlapping chunks so a multi-hundred-megabyte archive
	# never lands in memory. Returns the indices of the patterns that matched.
	$found = New-Object System.Collections.Generic.HashSet[int]
	$fs = $null
	try {
		$fs = [System.IO.File]::Open($File, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
		$chunkSize = 4194304
		$overlap = 4096
		$buf = New-Object byte[] $chunkSize
		$carry = ''
		while ($true) {
			$read = $fs.Read($buf, 0, $chunkSize)
			if ($read -le 0) { break }
			$text = $carry + [System.Text.Encoding]::ASCII.GetString($buf, 0, $read)
			for ($i = 0; $i -lt $Patterns.Count; $i++) {
				if ($found.Contains($i)) { continue }
				if ($text -match $Patterns[$i]) { $null = $found.Add($i) }
			}
			if ($found.Count -eq $Patterns.Count) { break }
			$carry = if ($text.Length -gt $overlap) { $text.Substring($text.Length - $overlap) } else { $text }
		}
	} catch {
		# Unreadable or locked archive: report nothing rather than guess.
	} finally {
		if ($null -ne $fs) { $fs.Dispose() }
	}
	# The comma is load-bearing. PowerShell enumerates a collection on output, so
	# `return $found` emits the set's *elements* — and an empty set emits nothing at
	# all, leaving the caller with $null. That threw
	# "You cannot call a method on a null-valued expression" for every bundle with
	# no matches, which is most of them.
	return ,$found
}

$BundleAppDirs = @('/Applications', '/opt', '/usr/lib', '/usr/share')
$AffectedFamiliesInBundle = @('keyv', 'flat-cache', 'file-entry-cache', 'cacheable', 'cacheable-request', 'cache-manager', 'ecto')

function Test-AppBundles {
	$bundles = New-Object System.Collections.Generic.HashSet[string]
	foreach ($f in $script:ArtefactFiles) {
		if ($f -match '\.asar$') { $null = $bundles.Add($f) }
	}

	$userHome = if ($env:HOME) { $env:HOME } else { $env:USERPROFILE }
	if ($HostChecks -or $HostOnly) {
		$dirs = @()
		$dirs += $BundleAppDirs
		if ($userHome) { $dirs += (Join-Path $userHome 'Applications') }
		if ($env:LOCALAPPDATA) { $dirs += (Join-Path $env:LOCALAPPDATA 'Programs') }
		if ($env:ProgramFiles) { $dirs += $env:ProgramFiles }
		if (${env:ProgramFiles(x86)}) { $dirs += ${env:ProgramFiles(x86)} }
		foreach ($d in $dirs) {
			if (-not (Test-Path -LiteralPath $d)) { continue }
			Get-ChildItem -LiteralPath $d -Recurse -Force -File -Depth 6 -Filter '*.asar' -ErrorAction SilentlyContinue |
				ForEach-Object { $null = $bundles.Add((Get-NormalisedPath $_.FullName)) }
		}
	}

	if ($bundles.Count -eq 0) { return }
	Write-Note "inspecting $($bundles.Count) application bundle(s)"
	$script:ChecksRun++

	# One pattern list per bundle, scanned in a single streaming pass.
	$patterns = New-Object System.Collections.ArrayList
	$meta = New-Object System.Collections.ArrayList
	$null = $patterns.Add('math_init\.js|Math_Symbol\.js|bun_environment\.js')
	$null = $meta.Add([PSCustomObject]@{ Severity = 'CRITICAL'; Label = 'application bundle packs a worm payload — the build tree that produced this app was infected' })
	$null = $patterns.Add('node_modules/setup\.mjs|/setup\.mjs"')
	$null = $meta.Add([PSCustomObject]@{ Severity = 'HIGH'; Label = 'application bundle packs the setup.mjs dropper' })
	# Content signatures, HIGH and above only.
	#
	# A bundle carries the app's entire dependency tree, so a mid-confidence string
	# is near-certain to come from a legitimate SDK: 169.254.169.254 matched Claude,
	# Postman and VS Code on a real machine, all of them bundling an AWS SDK.
	# Nothing is lost by the threshold — a real payload trips the CRITICAL campaign
	# markers and the payload filename rule.
	foreach ($sig in $IocStrings) {
		if ($sig.Severity -eq 'INFO' -or $sig.Severity -eq 'MEDIUM') { continue }
		$null = $patterns.Add($sig.Regex)
		$null = $meta.Add([PSCustomObject]@{ Severity = $sig.Severity; Label = "bundled code matches: $($sig.Label)" })
	}
	foreach ($fam in $AffectedFamiliesInBundle) {
		# An .asar header nests directories, so the packed path never appears as
		# "node_modules/keyv" — the name shows up as a JSON key next to "files".
		# Bundled require() strings use the path form. Match either.
		#
		# The path form needs a boundary: without one, node_modules/cacheable also
		# matches node_modules/cacheable-lookup, which belongs to `got` and is not
		# in the affected family — observed on a real machine.
		$e = [regex]::Escape($fam)
		$null = $patterns.Add("node_modules/$e(/|`")|`"$e`"\s*:\s*\{\s*`"files`"")
		$null = $meta.Add([PSCustomObject]@{ Severity = 'MEDIUM'; Family = $fam; Label = "bundle ships node_modules/$fam" })
	}
	$patternArray = $patterns.ToArray()

	foreach ($b in $bundles) {
		$item = Get-Item -LiteralPath $b -ErrorAction SilentlyContinue
		if ($null -eq $item) { continue }
		if ($item.Length -gt ($MaxBundleMb * 1MB)) {
			Add-Skipped "app-bundle $b ($([Math]::Round($item.Length / 1MB))MB over -MaxBundleMb $MaxBundleMb)"
			continue
		}
		$hits = Get-BinaryMatches -File $b -Patterns $patternArray
		# Belt and braces: the callee returns an unenumerated set, but a null here
		# must never become an exception that a Continue error preference hides.
		if ($null -eq $hits) { continue }
		if ($hits.Count -eq 0) { continue }
		$payloadHit = $hits.Contains(0)
		# A bundle built before the campaign started cannot contain a trojanised
		# release, so its date settles the question a family hit would otherwise
		# leave open.
		$bMtime = [int64]([DateTimeOffset]$item.LastWriteTimeUtc).ToUnixTimeSeconds()
		$bDate = $item.LastWriteTimeUtc.ToString('yyyy-MM-dd')
		foreach ($i in $hits) {
			# The dropper line is redundant once the payload itself is present.
			if ($i -eq 1 -and $payloadHit) { continue }
			$m = $meta[$i]
			if ($m.Family) {
				if ($null -ne $CampaignEpoch -and $bMtime -lt $CampaignEpoch) {
					$campaignDate = [DateTimeOffset]::FromUnixTimeSeconds($CampaignEpoch).ToString('yyyy-MM-dd')
					Add-Finding 'INFO' 'app-bundle' $b "$($m.Label), but it was built $bDate, before the campaign began $campaignDate — it cannot contain a trojanised release"
				} else {
					Add-Finding 'MEDIUM' 'app-bundle' $b "$($m.Label) and was built $bDate, on or after the campaign began — verify the version the build resolved against iocs/packages.txt"
				}
			} else {
				Add-Finding $m.Severity 'app-bundle' $b $m.Label
			}
		}
	}

	# Electron leaves native and excluded modules unpacked next to the archive,
	# and some apps ship a plain node_modules tree. Those are ordinary files.
	if ($HostChecks -or $HostOnly) {
		$dirs = @()
		$dirs += $BundleAppDirs
		if ($userHome) { $dirs += (Join-Path $userHome 'Applications') }
		if ($env:LOCALAPPDATA) { $dirs += (Join-Path $env:LOCALAPPDATA 'Programs') }
		foreach ($d in $dirs) {
			if (-not (Test-Path -LiteralPath $d)) { continue }
			Get-ChildItem -LiteralPath $d -Recurse -Force -File -Depth 8 -ErrorAction SilentlyContinue |
				Where-Object { $_.Name -in @('math_init.js', 'Math_Symbol.js', 'bun_environment.js') } |
				ForEach-Object {
					if (Test-PathIgnored $_.FullName) { return }
					Add-Finding 'CRITICAL' 'app-bundle' (Get-NormalisedPath $_.FullName) 'worm payload inside an installed application'
				}
		}
	}
}

# ---------------------------------------------------------------------------
# Check 5 — GitHub Actions workflows
# ---------------------------------------------------------------------------

function Test-Workflows {
	Write-Note 'checking GitHub Actions workflows'
	$script:ChecksRun++
	foreach ($f in ($script:ArtefactFiles | Where-Object { $_ -match '/\.github/workflows/' })) {
		$name = ($f -split '/')[-1]
		$body = Get-Content -LiteralPath $f -Raw -ErrorAction SilentlyContinue
		if ($null -eq $body) { $body = '' }

		if ($name -match '^shai-hulud-workflow\.ya?ml$') {
			Add-Finding 'CRITICAL' 'workflow' $f 'Exfiltration workflow (2025-09 wave)'
			continue
		}
		if ($name -match '^formatter_.*\.ya?ml$') {
			Add-Finding 'HIGH' 'workflow' $f 'formatter_*.yml pattern used by the 2025-11 wave'
		}
		if ($name -match '^codeql_analysis\.ya?ml$') {
			if ($body -match 'npm-cache\.com|math_init|Math_Symbol|setup\.mjs|Here We Go Again|thebeautiful') {
				Add-Finding 'CRITICAL' 'workflow' $f 'codeql_analysis.yml carries 2026-08 worm indicators'
			} else {
				Add-Finding 'INFO' 'workflow' $f 'codeql_analysis.yml — the 2026-08 worm uses this filename, confirm it is yours'
			}
		}
		if ($body -match 'SHA1HULUD') { Add-Finding 'HIGH' 'workflow' $f 'workflow targets a SHA1HULUD self-hosted runner' }
		if ($body -match 'secrets\.\*|toJSON\(secrets\)') { Add-Finding 'MEDIUM' 'workflow' $f 'workflow serialises the whole secrets context' }
	}
}

# ---------------------------------------------------------------------------
# Check 6 — content signatures
# ---------------------------------------------------------------------------

function Test-Strings {
	Write-Note 'matching content signatures'
	$script:ChecksRun++

	$normIoc = Get-NormalisedPath $IocDir
	$normSelf = Get-NormalisedPath $SelfDir
	$targets = New-Object System.Collections.Generic.HashSet[string]
	foreach ($f in $script:SourceFiles) { $null = $targets.Add($f) }
	foreach ($f in $script:ArtefactFiles) { $null = $targets.Add($f) }

	foreach ($f in $targets) {
		if ($f -match '\.asar$') { continue }   # handled by Test-AppBundles
		if ($f.StartsWith($normIoc + '/')) { continue }
		if ($f -eq "$normSelf/radar.ps1" -or $f -eq "$normSelf/radar.sh") { continue }
		if ($f -eq "$normSelf/README.md" -or $f -eq "$normSelf/CHANGELOG.md") { continue }

		$body = Get-Content -LiteralPath $f -Raw -ErrorAction SilentlyContinue
		if (-not $body) { continue }
		foreach ($s in $IocStrings) {
			if ($body -match $s.Regex) { Add-Finding $s.Severity 'signature' $f $s.Label }
		}
	}
}

# ---------------------------------------------------------------------------
# Check 7 — dependency versions
# ---------------------------------------------------------------------------

# Walks the JSON text and returns the top-level "name" and "version". Used when
# ConvertFrom-Json refuses a document, which happens whenever a manifest holds a
# property whose name is the empty string.
function Get-TopLevelNameVersionByWalk {
	param([string]$Body)
	$depth = 0
	$inStr = $false
	$esc = $false
	$buf = New-Object System.Text.StringBuilder
	$pend = ''
	$key = ''
	$expect = $false
	$name = ''
	$ver = ''

	foreach ($ch in $Body.ToCharArray()) {
		$c = [string]$ch
		if ($inStr) {
			if ($esc) { $esc = $false; $null = $buf.Append($c); continue }
			if ($c -eq '\') { $esc = $true; continue }
			if ($c -eq '"') {
				$inStr = $false
				$tok = $buf.ToString()
				if ($expect -and $depth -eq 1) {
					if ($key -eq 'name') { $name = $tok } elseif ($key -eq 'version') { $ver = $tok }
					$expect = $false
				} else {
					$pend = $tok
				}
				continue
			}
			$null = $buf.Append($c)
			continue
		}
		switch ($c) {
			'"' { $inStr = $true; $null = $buf.Clear() }
			'{' { $depth++ }
			'[' { $depth++ }
			'}' { $depth-- }
			']' { $depth-- }
			':' { $key = $pend; if ($depth -eq 1 -and ($key -eq 'name' -or $key -eq 'version')) { $expect = $true } }
			',' { $expect = $false }
		}
	}
	if ($name -and $ver) { return "${name}:${ver}" }
	return $null
}

# Walks the JSON text and returns the dependency ranges a manifest *declares*, as
# "name`trange" strings. Same character machine as the walker above, tracking the key
# that opened each object so a minified manifest reads identically to a pretty-printed
# one, and for the same reason: ConvertFrom-Json refuses any document holding a
# property whose name is the empty string.
#
# Declared is not installed. `"keyv": "6.0.0"` says what a future install would fetch,
# and `"keyv": "^6.0.0"` cannot be resolved to a version at all without a registry, so
# Test-Packages grades these below anything a lockfile produces. "overrides" and
# "resolutions" are deliberately not read: they modify a resolution rather than declare
# one, and a lockfile is present in every project using them seriously.
function Get-DeclaredDependencies {
	param([string]$File)
	$body = Get-Content -LiteralPath $File -Raw -ErrorAction SilentlyContinue
	if (-not $body) { return ,@() }

	$maps = @('dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies')
	$found = New-Object System.Collections.ArrayList
	$depth = 0
	$inStr = $false
	$esc = $false
	$buf = New-Object System.Text.StringBuilder
	$pend = ''
	$curKey = ''
	$expect = $false
	$objKey = @{}

	foreach ($ch in $body.ToCharArray()) {
		$c = [string]$ch
		if ($inStr) {
			if ($esc) { $esc = $false; $null = $buf.Append($c); continue }
			if ($c -eq '\') { $esc = $true; continue }
			if ($c -eq '"') {
				$inStr = $false
				$tok = $buf.ToString()
				if ($expect) { $null = $found.Add("$curKey`t$tok"); $expect = $false }
				else { $pend = $tok }
				continue
			}
			$null = $buf.Append($c)
			continue
		}
		switch ($c) {
			'"' { $inStr = $true; $null = $buf.Clear() }
			'{' { $depth++; $objKey[$depth] = $pend; $pend = '' }
			'[' { $depth++; $objKey[$depth] = $pend; $pend = '' }
			'}' { $objKey.Remove($depth); $depth-- }
			']' { $objKey.Remove($depth); $depth-- }
			':' {
				$curKey = $pend
				if ($depth -eq 2 -and $objKey.ContainsKey(2) -and $maps -contains $objKey[2]) { $expect = $true }
			}
			',' { $expect = $false }
		}
	}
	# Comma, not enumeration: an empty set emits nothing and the caller gets $null
	# rather than an empty collection. See the note in CLAUDE.md.
	return ,$found
}

# True when a declared range is a single version rather than a range. npm resolves
# everything else only against a registry: ^6.0.0, ~6.0, >=6, 6.x, 6.2, *, latest,
# workspace:*, npm:x@6.0.0 and a git URL all fail here, and correctly so.
# 1.2.3-beta.1+build passes.
#
# The prerelease and build parts need their own leading - or +, or the pattern accepts
# 1.2.3.4 as a version. That is not a version at all, and treating it as an exact pin
# skips the family check that would otherwise look at it. They are two separate optional
# groups, because one combined group rejects 1.2.3-beta.1+build, which is a single
# version and has to pass.
function Test-ExactVersion {
	param([string]$Range)
	return ($Range -match '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$')
}

function Get-TopLevelNameVersion {
	param([string]$File)
	$body = Get-Content -LiteralPath $File -Raw -ErrorAction SilentlyContinue
	if (-not $body) { return $null }
	try {
		$obj = $body | ConvertFrom-Json -ErrorAction Stop
		if ($null -ne $obj -and $obj.name -and $obj.version) { return "$($obj.name):$($obj.version)" }
		return $null
	} catch {
		return Get-TopLevelNameVersionByWalk $body
	}
}

# Structural JSON walk, not a line scan and not ConvertFrom-Json.
#
# A line scan mis-associates versions in a minified lockfile: "node_modules/keyv"
# and the root package's "version" land on the same line, so the wrong version is
# reported — silently, which is the worst failure mode for a scanner.
#
# ConvertFrom-Json is unusable here for a different reason: every lockfileVersion
# 2 and 3 file carries a "" key for the root package, and ConvertFrom-Json rejects
# the whole document over it unless -AsHashtable is available, which Windows
# PowerShell 5.1 does not have.
#
# Tracking the key that introduced each object gives identical results for pretty
# and minified input, and covers lockfileVersion 1 (nested "dependencies") as well
# as 2 and 3 ("packages" keyed by node_modules path).
function Get-PackageLockEntries {
	param([string]$File)
	$out = New-Object System.Collections.ArrayList
	$body = Get-Content -LiteralPath $File -Raw -ErrorAction SilentlyContinue
	if (-not $body) { return $out }

	$depth = 0
	$inStr = $false
	$esc = $false
	$buf = New-Object System.Text.StringBuilder
	$pend = ''
	$expectValue = $false
	$curKey = @{}
	$objKey = @{}

	foreach ($ch in $body.ToCharArray()) {
		$c = [string]$ch
		if ($inStr) {
			if ($esc) { $esc = $false; $null = $buf.Append($c); continue }
			if ($c -eq '\') { $esc = $true; continue }
			if ($c -eq '"') {
				$inStr = $false
				$tok = $buf.ToString()
				if ($expectValue) {
					if ($curKey[$depth] -eq 'version') {
						$key = [string]$objKey[$depth]
						$parent = [string]$objKey[($depth - 1)]
						if ($key -match 'node_modules/') {
							$name = $key
							while ($name.Contains('node_modules/')) { $name = $name.Substring($name.IndexOf('node_modules/') + 13) }
							if ($name) { $null = $out.Add("${name}:${tok}") }
						} elseif ($parent -eq 'dependencies' -and $key -and -not $key.Contains('/')) {
							$null = $out.Add("${key}:${tok}")
						}
					}
					$expectValue = $false
				} else {
					$pend = $tok
				}
				continue
			}
			$null = $buf.Append($c)
			continue
		}
		switch ($c) {
			'"' { $inStr = $true; $null = $buf.Clear() }
			':' { $curKey[$depth] = $pend; $expectValue = $true }
			'{' { $depth++; $objKey[$depth] = $curKey[($depth - 1)]; $expectValue = $false }
			'[' { $depth++; $objKey[$depth] = $curKey[($depth - 1)]; $expectValue = $false }
			'}' { $curKey.Remove($depth); $objKey.Remove($depth); $depth--; $expectValue = $false }
			']' { $curKey.Remove($depth); $objKey.Remove($depth); $depth--; $expectValue = $false }
			',' { $expectValue = $false }
		}
	}
	return $out
}

function Get-PnpmLockEntries {
	param([string]$File)
	$out = New-Object System.Collections.ArrayList
	foreach ($line in (Get-Content -LiteralPath $File -ErrorAction SilentlyContinue)) {
		if ($line -notmatch ':\s*$') { continue }
		$key = $line.Trim()
		$key = $key -replace ':\s*$', ''
		$key = $key.Trim("'", '"')
		$key = $key -replace '^/', ''
		$key = $key -replace '\(.*$', ''
		if ($key -notmatch '^(@[^/]+/)?[a-zA-Z0-9._-]') { continue }

		$atIdx = $key.LastIndexOf('@')
		if ($atIdx -gt 0) {
			$name = $key.Substring(0, $atIdx)
			$ver = $key.Substring($atIdx + 1)
			if ($ver -match '^[0-9]') { $null = $out.Add("$name`:$ver"); continue }
		}
		# v5 layout: name/version
		if ($key -match '^(.*)/([0-9][^/]*)$') { $null = $out.Add("$($Matches[1]):$($Matches[2])") }
	}
	return $out
}

function Get-YarnLockEntries {
	param([string]$File)
	$out = New-Object System.Collections.ArrayList
	$pkg = $null
	foreach ($line in (Get-Content -LiteralPath $File -ErrorAction SilentlyContinue)) {
		if ($line -match '^[^\s#].*:\s*$') {
			$hdr = ($line -replace ':\s*$', '') -replace '"', ''
			$spec = ($hdr -split ',')[0].Trim()
			$atIdx = $spec.LastIndexOf('@')
			$pkg = if ($atIdx -gt 0) { $spec.Substring(0, $atIdx) } else { $spec }
			continue
		}
		if ($line -match '^\s+version[ :]+"?([0-9][^"\s]*)"?\s*$' -and $pkg) {
			$null = $out.Add("$pkg`:$($Matches[1])")
			$pkg = $null
		}
	}
	return $out
}

function Get-BunLockEntries {
	param([string]$File)
	$out = New-Object System.Collections.ArrayList
	$bytes = [System.IO.File]::ReadAllBytes($File)
	$text = [System.Text.Encoding]::ASCII.GetString($bytes)
	foreach ($m in [regex]::Matches($text, '(@[a-zA-Z0-9._-]+/)?[a-zA-Z0-9._-]+@[0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9.+-]*')) {
		$spec = $m.Value
		$atIdx = $spec.LastIndexOf('@')
		if ($atIdx -gt 0) { $null = $out.Add("$($spec.Substring(0, $atIdx)):$($spec.Substring($atIdx + 1))") }
	}
	return $out
}

function Get-GoModEntries {
	param([string]$File)
	$out = New-Object System.Collections.ArrayList
	$inBlock = $false
	foreach ($line in (Get-Content -LiteralPath $File -ErrorAction SilentlyContinue)) {
		$t = $line.Trim()
		if ($t -match '^require\s*\($') { $inBlock = $true; continue }
		if ($inBlock -and $t -eq ')') { $inBlock = $false; continue }
		if ($t -match '^//') { continue }
		if ($t -match '^require\s+(\S+)\s+(\S+)') { $null = $out.Add("$($Matches[1]):$($Matches[2])"); continue }
		if ($inBlock -and $t -match '^(\S+)\s+(\S+)') { $null = $out.Add("$($Matches[1]):$($Matches[2])") }
	}
	$sum = "$File.sum" -replace 'go\.mod\.sum$', 'go.sum'
	if (Test-Path -LiteralPath $sum) {
		foreach ($line in (Get-Content -LiteralPath $sum -ErrorAction SilentlyContinue)) {
			$parts = $line -split '\s+'
			if ($parts.Count -ge 2 -and $parts[1] -notmatch '/go\.mod$') { $null = $out.Add("$($parts[0]):$($parts[1])") }
		}
	}
	return $out
}

function Test-Packages {
	Write-Note 'matching dependency versions against the compromised list'
	$script:ChecksRun++

	# Freshness of the list is part of the result, not a footnote.
	if ($PackageListSource -eq 'packages.txt (seed only)') {
		Add-Finding 'INFO' 'ioc-freshness' (Get-NormalisedPath $PackageListFile) `
			"only the seed package list is in use ($($IocPackages.Count) entries, publicly confirmed versions only) — run 'radar.ps1 -Update' to merge the community feeds; behavioural checks are unaffected"
	} elseif ($null -ne $script:FeedsOk -and $script:FeedsOk -eq 0) {
		Add-Finding 'MEDIUM' 'ioc-freshness' (Get-NormalisedPath $MetaFile) `
			'the last -Update reached no feed, so the merged list is seed-only — fix connectivity and re-run before trusting a clean version result'
	} elseif ($null -ne $PackageListAgeDays -and $PackageListAgeDays -gt $MaxIocAgeDays) {
		Add-Finding 'MEDIUM' 'ioc-freshness' (Get-NormalisedPath $MetaFile) `
			"the merged package list was fetched $PackageListAgeDays days ago, over the $MaxIocAgeDays-day threshold — the campaign republishes continuously, so re-run 'radar.ps1 -Update' before trusting a clean version result"
	}

	# name:version -> list of files it came from
	$provenance = @{}
	function Register([string]$Entry, [string]$File) {
		if (-not $Entry) { return }
		if (-not $provenance.ContainsKey($Entry)) { $provenance[$Entry] = New-Object System.Collections.Generic.HashSet[string] }
		$null = $provenance[$Entry].Add($File)
	}

	$goHits = @{}
	$declared = New-Object System.Collections.ArrayList
	foreach ($f in $script:ArtefactFiles) {
		$name = ($f -split '/')[-1]
		switch ($name) {
			'package.json' {
				$e = Get-TopLevelNameVersion $f
				if ($e) { Register $e $f }
				# Declared dependencies, but only where nothing authoritative sits beside
				# them. A lockfile or an installed tree says what is really there; a
				# manifest only says what an install would fetch, so reading it where
				# better evidence exists would report the same package twice at two
				# severities.
				$dir = Split-Path -Parent $f
				$authoritative = $false
				foreach ($sib in @('package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml',
						'yarn.lock', 'bun.lock', 'bun.lockb', 'node_modules')) {
					if (Test-Path -LiteralPath (Join-Path $dir $sib)) { $authoritative = $true; break }
				}
				if (-not $authoritative) {
					foreach ($d in (Get-DeclaredDependencies $f)) {
						$null = $declared.Add([PSCustomObject]@{ Entry = $d; File = $f })
					}
				}
			}
			'package-lock.json' { foreach ($e in (Get-PackageLockEntries $f)) { Register $e $f } }
			'npm-shrinkwrap.json' { foreach ($e in (Get-PackageLockEntries $f)) { Register $e $f } }
			'pnpm-lock.yaml' { foreach ($e in (Get-PnpmLockEntries $f)) { Register $e $f } }
			'yarn.lock' { foreach ($e in (Get-YarnLockEntries $f)) { Register $e $f } }
			'bun.lock' { foreach ($e in (Get-BunLockEntries $f)) { Register $e $f } }
			'bun.lockb' { foreach ($e in (Get-BunLockEntries $f)) { Register $e $f } }
			'go.mod' {
				foreach ($e in (Get-GoModEntries $f)) {
					if ($IocGoModules.Contains($e)) {
						$k = "$f|$e"
						if (-not $goHits.ContainsKey($k)) {
							$goHits[$k] = $true
							$parts = $e -split ':', 2
							Add-Finding 'HIGH' 'compromised-version' $f "compromised Go module $($parts[0])@$($parts[1])"
						}
					}
				}
			}
		}
	}

	$exactHits = New-Object System.Collections.Generic.HashSet[string]
	foreach ($entry in $provenance.Keys) {
		if (-not $IocPackages.Contains($entry)) { continue }
		$null = $exactHits.Add($entry)
		$parts = $entry -split ':', 2
		$files = (($provenance[$entry] | Sort-Object | Select-Object -First 5) -join ' ')
		Add-Finding 'HIGH' 'compromised-version' $files `
			"$($parts[0])@$($parts[1]) is a known compromised release — remove it and the lockfile entry, do not just rebuild"
	}

	foreach ($fam in $IocFamilies) {
		foreach ($entry in $provenance.Keys) {
			if ($exactHits.Contains($entry)) { continue }
			$pkgName = ($entry -split ':', 2)[0]
			$isMatch = $false
			if ($fam.Pattern.EndsWith('/')) {
				if ($pkgName.StartsWith($fam.Pattern)) { $isMatch = $true }
			} elseif ($pkgName -eq $fam.Pattern) {
				$isMatch = $true
			}
			if ($isMatch) {
				$parts = $entry -split ':', 2
				Add-Finding $fam.Severity 'affected-family' "$($parts[0])@$($parts[1])" $fam.Label
			}
		}
	}

	# Declared, not resolved. A project with no lockfile and no installed tree still
	# states what an install would fetch, and the version checks used to say nothing at
	# all about it — a manifest pinning "keyv": "6.0.0" scanned clean, which is the
	# worst answer a scanner can give. Graded below what a lockfile earns, because a
	# declaration is intent rather than evidence:
	#
	#   exact pin, on the compromised list   MEDIUM, compromised-version
	#   any range, in an affected family     INFO,   affected-family
	#
	# INFO for ranges is deliberate. ^6.0.0 cannot be resolved without a registry, so
	# the finding is a prompt to check rather than a claim, and it stays below the
	# documented -FailOn MEDIUM gate: nobody's pipeline should turn red over a caret.
	$installedNames = New-Object System.Collections.Generic.HashSet[string]
	foreach ($entry in $provenance.Keys) { $null = $installedNames.Add(($entry -split ':', 2)[0]) }

	foreach ($d in $declared) {
		$dparts = $d.Entry -split "`t", 2
		if ($dparts.Count -ne 2) { continue }
		$depName = $dparts[0]
		$depRange = $dparts[1]
		# Anything authoritative wins. In a monorepo the root lockfile resolves a
		# workspace package's dependencies even though no lockfile sits beside it.
		if ($installedNames.Contains($depName)) { continue }

		if (Test-ExactVersion $depRange) {
			if ($IocPackages.Contains("${depName}:${depRange}")) {
				Add-Finding 'MEDIUM' 'compromised-version' (Get-NormalisedPath $d.File) `
					"$depName@$depRange is a known compromised release, pinned exactly in this manifest — there is no lockfile or node_modules here, so it is declared rather than installed; remove the pin, and treat any machine that has run an install in this project as affected"
			}
			continue
		}

		foreach ($fam in $IocFamilies) {
			$isFamMatch = $false
			if ($fam.Pattern.EndsWith('/')) {
				if ($depName.StartsWith($fam.Pattern)) { $isFamMatch = $true }
			} elseif ($depName -eq $fam.Pattern) {
				$isFamMatch = $true
			}
			if ($isFamMatch) {
				Add-Finding 'INFO' 'affected-family' (Get-NormalisedPath $d.File) `
					"$depName is declared as ""$depRange"" and belongs to an affected family — a range cannot be resolved to a version without a lockfile, so run 'radar.ps1 -Verify $depName@VERSION' against whatever an install produces, or commit the lockfile"
			}
		}
	}
}

# ---------------------------------------------------------------------------
# Check 8 — git artefacts
# ---------------------------------------------------------------------------

function Test-Git {
	if ($NoGit) { Add-Skipped 'git-artefacts (-NoGit)'; return }
	if (-not (Get-Command git -ErrorAction SilentlyContinue)) { Add-Skipped 'git-artefacts (git not found)'; return }
	Write-Note 'checking git branches, remotes and recent commits'
	$script:ChecksRun++

	foreach ($root in $Path) {
		# Both forms. A git worktree or a submodule has .git as a *file* holding a
		# "gitdir:" pointer, so matching only directories skipped those repositories
		# silently — including every worktree, which is a common review workflow.
		$gitDirs = Get-ChildItem -LiteralPath $root -Recurse -Force -Filter '.git' -Depth 4 -ErrorAction SilentlyContinue
		foreach ($g in $gitDirs) {
			$repo = Split-Path -Parent $g.FullName
			$normRepo = Get-NormalisedPath $repo

			# git can be present and still refuse: dubious ownership over a bind
			# mount, a corrupt or partial .git, restrictive permissions. Without
			# this probe the loops below simply yield nothing and the check still
			# counts as run, so a repository nobody could read looks clean.
			$probe = & git -C $repo rev-parse --git-dir 2>&1
			if ($LASTEXITCODE -ne 0) {
				$reason = ($probe | Select-Object -First 1)
				if ($reason.Length -gt 160) { $reason = $reason.Substring(0, 160) }
				Add-Finding 'MEDIUM' 'git-artefact' $normRepo `
					"git refused to read this repository, so the branch and commit checks did not run here — $reason"
				continue
			}

			$refs = & git -C $repo for-each-ref --format='%(refname:short)' 2>$null
			foreach ($b in $refs) {
				if ($b -like '*dependabot/github_actions/format/setup-formatter*') {
					Add-Finding 'HIGH' 'git-artefact' $normRepo "branch '$b' matches the 2026-08 worm branch name"
				} elseif ($b -match 'shai[-_]?hulud|sha1[-_]?hulud') {
					Add-Finding 'CRITICAL' 'git-artefact' $normRepo "branch '$b' is a Shai-Hulud exfiltration branch"
				}
			}

			$log = & git -C $repo log --all --since=$GitSince --pretty=tformat:'%H%x09%ae%x09%s' 2>$null
			foreach ($line in ($log | Select-Object -First 5000)) {
				$parts = $line -split "`t"
				if ($parts.Count -lt 3) { continue }
				if ($parts[1] -eq 'claude@users.noreply.github.com' -and $parts[2] -eq 'chore: update config') {
					Add-Finding 'HIGH' 'git-artefact' $normRepo `
						"commit $($parts[0].Substring(0, 7)) authored as claude@users.noreply.github.com with subject 'chore: update config' — worm IDE-persistence commit"
				}
			}

		}
	}
}

# ---------------------------------------------------------------------------
# Check 9 — package manager caches
# ---------------------------------------------------------------------------

function Test-Caches {
	if ($NoCache) { Add-Skipped 'package-cache (-NoCache)'; return }
	Write-Note 'checking package manager caches for compromised tarballs'
	$script:ChecksRun++

	# Exact-name set, not a 5,600-alternative regex.
	# Two pattern sets, because the two things being searched are not the same.
	#
	# An npm cache index holds the full registry URL, so match the URL path and the
	# scope survives: /@uipath/cli/-/cli-1.0.1.tgz. Matching the bare basename
	# instead reported `cli-1.0.1.tgz` on a clean machine, because stripping the
	# scope makes @uipath/cli:1.0.1 indistinguishable from any other cli@1.0.1.
	#
	# A content-addressed store keeps only the basename, so scope cannot be
	# recovered there and those findings say so rather than implying certainty.
	$urlToName = @{}
	$fragments = New-Object System.Collections.Generic.HashSet[string]
	foreach ($entry in $IocPackages) {
		$parts = $entry -split ':', 2
		if ($parts.Count -ne 2) { continue }
		$base = $parts[0] -replace '^@[^/]+/', ''
		$null = $fragments.Add("$base-$($parts[1]).tgz")
		$urlToName["/$($parts[0])/-/$base-$($parts[1]).tgz"] = "$($parts[0])@$($parts[1])"
	}
	if ($fragments.Count -eq 0) { return }

	$userHome = if ($env:HOME) { $env:HOME } else { $env:USERPROFILE }
	$reported = 0

	# Content matters in exactly one place: npm's index-v5, whose small metadata
	# files carry the tarball URL. npm's content-v2 holds the tarball bodies —
	# 1.4 GB against index-v5's 9 MB on a normal machine, with nothing matchable
	# inside, since a tarball's internal paths are all "package/...".
	$npmIndexes = @(
		(Join-Path $userHome '.npm/_cacache/index-v5'),
		(Join-Path $userHome '.cache/npm/_cacache/index-v5')
	)
	if ($env:LOCALAPPDATA) { $npmIndexes += (Join-Path $env:LOCALAPPDATA 'npm-cache\_cacache\index-v5') }
	# HULUD_NPM_CACHE overrides the search, so this check is reachable from a
	# fixture. Hardcoded paths made it the one check no test could exercise.
	if ($env:HULUD_NPM_CACHE) { $npmIndexes = @((Join-Path $env:HULUD_NPM_CACHE 'index-v5')) + $npmIndexes }
	foreach ($d in $npmIndexes) {
		if (-not (Test-Path -LiteralPath $d)) { continue }
		Get-ChildItem -LiteralPath $d -Recurse -Force -File -ErrorAction SilentlyContinue | ForEach-Object {
			if ($reported -ge 20) { return }
			$c = Get-Content -LiteralPath $_.FullName -Raw -ErrorAction SilentlyContinue
			if (-not $c) { return }
			# Name the tarball. A cache index file is named after a content hash, so
			# reporting only its path leaves the reader with nothing to act on — they
			# cannot tell which package, which version, or whether to care.
			$matched = New-Object System.Collections.ArrayList
			foreach ($url in $urlToName.Keys) {
				if ($c.Contains($url)) {
					if ($matched.Count -lt 3) { $null = $matched.Add($urlToName[$url]) }
				}
			}
			if ($matched.Count -gt 0) {
				Add-Finding 'MEDIUM' 'package-cache' (Get-NormalisedPath $_.FullName) `
					"npm cache index references $($matched -join ', ') — that version was downloaded on this machine at some point; run -Verify $($matched[0]) to confirm it is still flagged"
				$reported++
			}
		}
	}

	# Every other store names its files after the package, so match on the name and
	# never read the contents.
	$stores = @(
		(Join-Path $userHome '.local/share/pnpm/store'),
		(Join-Path $userHome '.pnpm-store'),
		(Join-Path $userHome '.cache/yarn'),
		(Join-Path $userHome 'Library/Caches/Yarn'),
		(Join-Path $userHome '.bun/install/cache')
	)
	if ($env:LOCALAPPDATA) {
		$stores += (Join-Path $env:LOCALAPPDATA 'Yarn\Cache')
		$stores += (Join-Path $env:LOCALAPPDATA 'pnpm\store')
	}
	foreach ($d in $stores) {
		if (-not (Test-Path -LiteralPath $d)) { continue }
		Get-ChildItem -LiteralPath $d -Recurse -Force -File -Filter '*.tgz' -ErrorAction SilentlyContinue | ForEach-Object {
			if ($fragments.Contains($_.Name)) {
				Add-Finding 'MEDIUM' 'package-cache' (Get-NormalisedPath $_.FullName) `
					"cached tarball $($_.Name) matches a compromised release by filename — a content-addressed store does not record the scope, so confirm the package with -Verify before acting"
			}
		}
	}
}

# ---------------------------------------------------------------------------
# Check 10 — host and runtime posture
# ---------------------------------------------------------------------------

function Test-HostPosture {
	Write-Note 'running host and runtime checks'
	$script:ChecksRun++

	$userHome = if ($env:HOME) { $env:HOME } else { $env:USERPROFILE }
	$temp = if ($env:TEMP) { $env:TEMP } else { '/tmp' }

	# 10a. Run lock.
	foreach ($p in @((Join-Path $temp 'tmp.dpkg_14527.lock'), '/tmp/tmp.dpkg_14527.lock')) {
		if (Test-Path -LiteralPath $p) {
			Add-Finding 'CRITICAL' 'host-runlock' (Get-NormalisedPath $p) 'run lock dropped by the 2026-08 payload — this host executed the malware'
		}
	}
	foreach ($d in @($temp, '/tmp')) {
		if (-not (Test-Path -LiteralPath $d)) { continue }
		Get-ChildItem -LiteralPath $d -Filter 'tmp.dpkg_*.lock' -Force -ErrorAction SilentlyContinue | ForEach-Object {
			if ($_.Name -ne 'tmp.dpkg_14527.lock') {
				Add-Finding 'HIGH' 'host-runlock' (Get-NormalisedPath $_.FullName) 'lock file matching the payload naming pattern tmp.dpkg_*.lock'
			}
		}
	}

	# 10b. Live processes.
	#
	# Match an interpreter executing the payload, not the payload's name appearing
	# anywhere in a command line. A bare name match reports every process that
	# merely mentions the file — including a search tool looking for it.
	$procRegex = '(^|[/\\])(node|nodejs|bun)([0-9.]*)?(\.exe)?["'']?\s+[^\s]*(math_init\.js|Math_Symbol\.js|bun_environment\.js|setup\.mjs|setup_bun\.js)|(^|[/\\])(math_init|Math_Symbol|bun_environment)\.js(\s|$)'
	$procToolExclude = '(^|[/\\])(grep|ugrep|rg|ag|ack|find|findstr|Select-String|awk|sed|ps|radar\.sh|radar\.ps1|pwsh|powershell)(\s|$|\.exe)'
	try {
		if ($IsWindows -or $env:OS -eq 'Windows_NT') {
			Get-CimInstance Win32_Process -ErrorAction Stop |
				Where-Object { $_.CommandLine -and $_.CommandLine -match $procRegex -and $_.CommandLine -notmatch $procToolExclude } | ForEach-Object {
				Add-Finding 'CRITICAL' 'host-process' "pid $($_.ProcessId)" "running process executes a worm payload: $($_.CommandLine.Substring(0, [Math]::Min(200, $_.CommandLine.Length)))"
			}
		} else {
			# Same seam as radar.sh: an overridable process-list command, so the
			# suites can inject a known list instead of asserting against whatever
			# happens to be running.
			$psCmd = if ($env:HULUD_PS_COMMAND) { $env:HULUD_PS_COMMAND } else { 'ps' }
			$ps = & $psCmd ax 2>$null
			foreach ($line in $ps) {
				if ($line -match $procRegex -and $line -notmatch $procToolExclude) {
					Add-Finding 'CRITICAL' 'host-process' 'process' "running process executes a worm payload: $($line.Substring(0, [Math]::Min(200, $line.Length)))"
				}
			}
		}
	} catch {
		Add-Skipped 'host-process (process list unavailable)'
	}

	# 10c. Payload outside a project tree.
	$dropDirs = @($temp, '/tmp', '/var/tmp', $userHome, '/usr/local/lib/node_modules', '/usr/lib/node_modules')
	if ($env:APPDATA) { $dropDirs += (Join-Path $env:APPDATA 'npm\node_modules') }
	if ($env:ProgramFiles) { $dropDirs += (Join-Path $env:ProgramFiles 'nodejs\node_modules') }
	foreach ($d in $dropDirs) {
		if (-not (Test-Path -LiteralPath $d)) { continue }
		Get-ChildItem -LiteralPath $d -Recurse -Force -File -Depth 4 -ErrorAction SilentlyContinue |
			Where-Object { $_.Name -in @('math_init.js', 'Math_Symbol.js', 'bun_environment.js') } | ForEach-Object {
				if (Test-PathIgnored $_.FullName) { return }
				Add-Finding 'CRITICAL' 'host-payload' (Get-NormalisedPath $_.FullName) 'worm payload present outside a project tree'
			}
	}

	# 10d. Bun binary in a temp directory.
	#
	# Match the binary, not the name: 'bun*' also matches bun.lock and bun.lockb,
	# which any project checkout under /tmp will have. The release binary is tens
	# of megabytes, so require both an exact binary name and a plausible size.
	$bunNames = @('bun', 'bun.exe')
	foreach ($d in @($temp, '/tmp', '/var/tmp')) {
		if (-not (Test-Path -LiteralPath $d)) { continue }
		Get-ChildItem -LiteralPath $d -Recurse -Force -File -Depth 4 -Filter 'bun*' -ErrorAction SilentlyContinue |
			Where-Object {
				$_.Length -gt 10240000 -and
				($bunNames -contains $_.Name -or $_.Name -match '^bun-(linux|darwin|windows)-')
			} |
			Select-Object -First 20 | ForEach-Object {
				Add-Finding 'HIGH' 'host-payload' (Get-NormalisedPath $_.FullName) 'Bun binary in a temp directory — the dropper downloads Bun v1.3.13 to run the payload'
			}
	}

	# 10e. Scheduled execution and autostart.
	if ($IsWindows -or $env:OS -eq 'Windows_NT') {
		try {
			Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
				$actions = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' '
				if ($actions -match $WormArtefactRegex) {
					Add-Finding 'CRITICAL' 'host-persistence' "ScheduledTask\$($_.TaskPath)$($_.TaskName)" "scheduled task runs a worm artefact: $actions"
				}
			}
		} catch { Add-Skipped 'host-persistence (Get-ScheduledTask unavailable)' }

		foreach ($key in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run')) {
			if (-not (Test-Path $key)) { continue }
			$props = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
			if ($null -eq $props) { continue }
			foreach ($p in $props.PSObject.Properties) {
				if ($p.Name -like 'PS*') { continue }
				if ("$($p.Value)" -match $WormArtefactRegex) {
					Add-Finding 'CRITICAL' 'host-persistence' "$key\$($p.Name)" "autostart entry runs a worm artefact: $($p.Value)"
				}
			}
		}
	} else {
		$unitDirs = @('/etc/cron.d', '/etc/cron.daily', '/etc/systemd/system', '/lib/systemd/system',
			(Join-Path $userHome '.config/systemd/user'), (Join-Path $userHome 'Library/LaunchAgents'),
			'/Library/LaunchAgents', '/Library/LaunchDaemons')
		foreach ($d in $unitDirs) {
			if (-not (Test-Path -LiteralPath $d)) { continue }
			Get-ChildItem -LiteralPath $d -Recurse -Force -File -ErrorAction SilentlyContinue |
				Select-Object -First 2000 | ForEach-Object {
					$c = Get-Content -LiteralPath $_.FullName -Raw -ErrorAction SilentlyContinue
					if ($c -and $c -match $WormArtefactRegex -and -not (Test-PathIgnored $_.FullName)) {
						Add-Finding 'CRITICAL' 'host-persistence' (Get-NormalisedPath $_.FullName) 'scheduled task or service unit references a worm artefact'
					}
				}
		}
	}

	# 10f. User-level IDE config, which is where the worm survives a repo reset.
	$userIdeFiles = @()
	if ($env:APPDATA) { $userIdeFiles += (Join-Path $env:APPDATA 'Code\User\tasks.json'), (Join-Path $env:APPDATA 'Code\User\settings.json') }
	$userIdeFiles += (Join-Path $userHome '.claude/settings.json'), (Join-Path $userHome 'Library/Application Support/Code/User/tasks.json'),
		(Join-Path $userHome '.config/Code/User/tasks.json')
	foreach ($f in $userIdeFiles) {
		if (-not (Test-Path -LiteralPath $f)) { continue }
		$c = Get-Content -LiteralPath $f -Raw -ErrorAction SilentlyContinue
		if ($c -and $c -match $WormArtefactRegex) {
			Add-Finding 'CRITICAL' 'host-persistence' (Get-NormalisedPath $f) 'user-level IDE or agent config references worm artefacts — survives a repository reset'
		}
	}

	# 10g. Live connections to the network IoCs.
	try {
		if ($IsWindows -or $env:OS -eq 'Windows_NT') {
			$conns = (Get-NetTCPConnection -ErrorAction Stop | ForEach-Object { $_.RemoteAddress }) -join "`n"
		} else {
			$conns = (& sh -c 'ss -tun 2>/dev/null || netstat -an 2>/dev/null') -join "`n"
		}
		foreach ($n in $IocNetwork) {
			if ($n.Type -ne 'ip') { continue }
			if ($conns -like "*$($n.Indicator)*") {
				Add-Finding $n.Severity 'host-network' $n.Indicator "$($n.Label) — live connection observed"
			}
		}
	} catch {
		Add-Skipped 'host-network (connection table unavailable)'
	}

	# Workspace-trust posture. The IDE route only fires once a workspace is
	# trusted, so the trust configuration decides whether a pulled-in hook runs
	# silently or prompts. VS Code defaults are safe: automatic tasks never run in
	# an untrusted workspace, and task.allowAutomaticTasks defaults to "off",
	# which prompts once per workspace.
	$vscodeSettings = @()
	if ($env:APPDATA) { $vscodeSettings += (Join-Path $env:APPDATA 'Code\User\settings.json') }
	$vscodeSettings += (Join-Path $userHome 'Library/Application Support/Code/User/settings.json')
	$vscodeSettings += (Join-Path $userHome 'Library/Application Support/Code - Insiders/User/settings.json')
	$vscodeSettings += (Join-Path $userHome '.config/Code/User/settings.json')
	foreach ($vsc in $vscodeSettings) {
		if (-not (Test-Path -LiteralPath $vsc)) { continue }
		$c = Get-Content -LiteralPath $vsc -Raw -ErrorAction SilentlyContinue
		if (-not $c) { continue }
		if ($c -match '"security\.workspace\.trust\.enabled"\s*:\s*false') {
			Add-Finding 'HIGH' 'trust-posture' (Get-NormalisedPath $vsc) 'workspace trust is disabled — a folderOpen task from any cloned repository runs with no prompt'
		}
		if ($c -match '"task\.allowAutomaticTasks"\s*:\s*"on"') {
			Add-Finding 'HIGH' 'trust-posture' (Get-NormalisedPath $vsc) 'task.allowAutomaticTasks is "on" — folderOpen tasks run without the per-workspace prompt in any trusted workspace'
		}
	}

	# Claude Code records per-project trust in ~/.claude.json. An already-trusted
	# project runs a newly pulled .claude/settings.json hook without asking.
	$claudeCfg = Join-Path $userHome '.claude.json'
	if (Test-Path -LiteralPath $claudeCfg) {
		$c = Get-Content -LiteralPath $claudeCfg -Raw -ErrorAction SilentlyContinue
		if ($c) {
			$trusted = ([regex]::Matches($c, '"hasTrustDialogAccepted"\s*:\s*true')).Count
			if ($trusted -gt 0) {
				Add-Finding 'INFO' 'trust-posture' (Get-NormalisedPath $claudeCfg) "$trusted project(s) already have Claude Code trust accepted — a .claude/settings.json hook arriving via git pull in one of them runs without a prompt"
			}
		}
	}

	# 10h. Credential exposure: the rotation list if a hit is confirmed.
	$exposed = New-Object System.Collections.ArrayList
	$credFiles = @('.npmrc', '.aws/credentials', '.aws/config', '.config/gh/hosts.yml', '.kube/config',
		'.vault-token', '.docker/config.json', '.ssh/id_rsa', '.ssh/id_ed25519')
	foreach ($rel in $credFiles) {
		if (Test-Path -LiteralPath (Join-Path $userHome $rel)) { $null = $exposed.Add($rel) }
	}
	if ($env:APPDATA -and (Test-Path -LiteralPath (Join-Path $env:APPDATA 'npm\.npmrc'))) { $null = $exposed.Add('AppData\Roaming\npm\.npmrc') }
	foreach ($v in @('NPM_TOKEN', 'GITHUB_TOKEN', 'GH_TOKEN', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY',
			'AWS_SESSION_TOKEN', 'VAULT_TOKEN', 'KUBECONFIG', 'STRIPE_SECRET_KEY', 'SLACK_TOKEN',
			'ACTIONS_ID_TOKEN_REQUEST_TOKEN')) {
		if ([Environment]::GetEnvironmentVariable($v)) { $null = $exposed.Add("`$env:$v") }
	}
	if ($exposed.Count -gt 0) {
		Add-Finding 'INFO' 'credential-exposure' ([Environment]::MachineName) `
			"readable by any preinstall script on this host, rotate these if a hit is confirmed: $($exposed -join ', ')"
	}

	# 10i. Context.
	if ((Test-Path -LiteralPath '/.dockerenv') -or ($env:KUBERNETES_SERVICE_HOST)) {
		Add-Finding 'INFO' 'context' 'container' 'running inside a container — a hit here means the image or the build is compromised'
	}
	if ($env:CI -or $env:GITHUB_ACTIONS -or $env:TF_BUILD -or $env:GITLAB_CI) {
		Add-Finding 'INFO' 'context' 'ci' 'running in CI — a hit here means the pipeline credentials are exposed'
	}
}

# ---------------------------------------------------------------------------
# Check 11 — the age of this copy of the scanner
#
# The campaign republishes continuously and the checks change with each wave, so a
# scanner one wave behind reports clean and is worse than no scanner: it produces a
# clean result someone believes. The tool deliberately does not update itself — a
# scanner that rewrites its own executable code is the behaviour checks 1 and 4
# report, and reaching the network on every run would break both the "network only
# on -Update and -Verify" property and any -FailOn gate. So it says so instead.
#
# No network, no filesystem dates: the age comes from released_epoch in the IoC
# manifest, which makes this work air-gapped and identically in every install
# method. Runs in every mode, including -HostOnly.
# ---------------------------------------------------------------------------

function Test-EngineAge {
	# An IoC set from before this key existed, or a hand-edited one, must not abort
	# the run — the whole check is advisory.
	if ($null -eq $ReleaseEpoch) { return }
	$script:ChecksRun++

	$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
	if ($now -le $ReleaseEpoch) { return }

	$days = [int](($now - $ReleaseEpoch) / 86400)
	if ($days -le $MaxEngineAgeDays) { return }

	# INFO first, MEDIUM at three times the threshold. MEDIUM is deliberate but
	# delayed: -FailOn MEDIUM is a documented CI gate, and unlike ioc-freshness this
	# cannot be cleared by -Update — only by fetching a new release — so a pinned
	# pipeline gets three months of visible warning before it goes red.
	$sev = if ($days -gt ($MaxEngineAgeDays * 3)) { 'MEDIUM' } else { 'INFO' }
	$released = [DateTimeOffset]::FromUnixTimeSeconds($ReleaseEpoch).ToString('yyyy-MM-dd')

	Add-Finding $sev 'engine-age' (Get-NormalisedPath (Join-Path $SelfDir 'radar.ps1')) `
		"this copy is $RadarVersion, released $released, $days days ago — the worm republishes continuously and the checks change with it, so a clean result from an old engine proves little; fetch the current release (see 'Get it and run it' in README.md)"
}

# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

function Get-UniqueFindings {
	$script:Findings |
		Sort-Object severity, check, location, detail -Unique |
		Sort-Object @{ Expression = { Get-SeverityRank $_.severity }; Descending = $true }, check, location
}

function Write-TextReport {
	param($Items, $Counts)
	Write-Output ''
	Write-Output "Shai-Hulud Radar $RadarVersion  —  scanned: $($Path -join ', ')"
	$skipTxt = if ($script:Skipped.Count -gt 0) { "  |  skipped: $($script:Skipped -join ', ')" } else { '' }
	Write-Output "IoC set: $IocSetVersion  |  checks run: $($script:ChecksRun)$skipTxt"
	$ageTxt = if ($null -ne $PackageListAgeDays) { ", fetched $($PackageListAgeDays)d ago" } else { '' }
	Write-Output "packages: $($IocPackages.Count) entries from $PackageListSource$ageTxt"
	Write-Output ''

	if (-not $Quiet) {
		foreach ($item in $Items) {
			$tag = switch ($item.severity) { 'CRITICAL' { '[CRIT]' } 'HIGH' { '[HIGH]' } 'MEDIUM' { '[MED ]' } default { '[INFO]' } }
			$colour = switch ($item.severity) { 'CRITICAL' { 'Red' } 'HIGH' { 'Red' } 'MEDIUM' { 'Yellow' } default { 'Cyan' } }
			Write-Output "$tag $($item.check) $($item.location)"
			Write-Output "        $($item.detail)"
		}
		if ($Items.Count -gt 0) { Write-Output '' }
	}

	Write-Output "Summary: $($Counts.critical) critical, $($Counts.high) high, $($Counts.medium) medium, $($Counts.info) info"
	if ($Counts.critical -gt 0) {
		Write-Output 'COMPROMISE INDICATED. Treat every credential reachable from this host as stolen.'
		Write-Output 'Next: revoke npm and GitHub tokens, rotate cloud and Vault credentials, then read REMEDIATION in the README.'
	} elseif ($Counts.high -gt 0) {
		Write-Output 'High-risk findings present. Confirm each one before you rebuild anything.'
	} elseif ($Counts.medium -gt 0) {
		Write-Output 'Medium-risk findings present. Review them; most need a version or provenance check.'
	} else {
		Write-Output 'No Shai-Hulud indicators found. A clean result is not proof of safety — keep the IoC set current.'
	}
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

if (-not $HostOnly) {
	foreach ($t in $Path) {
		if (-not (Test-Path -LiteralPath $t)) {
			Write-Error "no such path: $t"
			exit 2
		}
		Write-Note "discovering files under $t"
		Invoke-Discovery (Resolve-Path -LiteralPath $t).Path
	}

	# Directories holding a .hulud-radar-ignore marker are dropped. Security
	# tooling, IoC databases and attack fixtures all contain the strings this
	# scanner hunts; the marker stops them producing a wall of false alerts.
	$ignoreDirs = New-Object System.Collections.ArrayList
	foreach ($t in $Path) {
		Get-ChildItem -LiteralPath (Resolve-Path -LiteralPath $t).Path -Recurse -Force -File -Filter '.hulud-radar-ignore' -ErrorAction SilentlyContinue |
			ForEach-Object { $null = $ignoreDirs.Add((Get-NormalisedPath (Split-Path -Parent $_.FullName)) + '/') }
	}
	if ($ignoreDirs.Count -gt 0) {
		$keep = { param($f) foreach ($d in $ignoreDirs) { if ($f.StartsWith($d)) { return $false } } return $true }
		$script:ArtefactFiles = [System.Collections.ArrayList]@($script:ArtefactFiles | Where-Object { & $keep $_ })
		$script:SourceFiles = [System.Collections.ArrayList]@($script:SourceFiles | Where-Object { & $keep $_ })
		Write-Note "honoured $($ignoreDirs.Count) .hulud-radar-ignore marker(s)"
	}

	Start-Phase 'artefact-files';  Test-ArtefactFiles
	Start-Phase 'hashes';          Test-Hashes
	Start-Phase 'install-hooks';   Test-InstallHooks
	Start-Phase 'ide-persistence'; Test-IdePersistence
	Start-Phase 'app-bundles';     Test-AppBundles
	Start-Phase 'workflows';       Test-Workflows
	Start-Phase 'signatures';      Test-Strings
	Start-Phase 'packages';        Test-Packages
	Start-Phase 'git';             Test-Git
	Stop-Phase
}

if ($HostChecks -or $HostOnly) {
	if ($HostOnly) { Start-Phase 'app-bundles'; Test-AppBundles }
	# A package cache is host state, so it belongs to both -Host and -HostOnly.
	Start-Phase 'package-caches'; Test-Caches
	Start-Phase 'host-posture'; Test-HostPosture
	Stop-Phase
}

# Unconditional: an old engine is an old engine in every mode, and -HostOnly is
# exactly the run a developer does on a laptop carrying a checkout from last year.
Start-Phase 'engine-age'; Test-EngineAge
Stop-Phase

$items = @(Get-UniqueFindings)
$counts = [PSCustomObject]@{
	critical = @($items | Where-Object { $_.severity -eq 'CRITICAL' }).Count
	high     = @($items | Where-Object { $_.severity -eq 'HIGH' }).Count
	medium   = @($items | Where-Object { $_.severity -eq 'MEDIUM' }).Count
	info     = @($items | Where-Object { $_.severity -eq 'INFO' }).Count
}

if ($Json) {
	[PSCustomObject]@{
		tool     = 'shai-hulud-radar'
		version  = $RadarVersion
		ioc_set  = $IocSetVersion
		host     = [Environment]::MachineName
		targets  = @($Path)
		counts   = $counts
		findings = $items
	} | ConvertTo-Json -Depth 6
} elseif ($Sarif) {
	$results = @()
	foreach ($i in $items) {
		$level = switch ($i.severity) { 'CRITICAL' { 'error' } 'HIGH' { 'error' } 'MEDIUM' { 'warning' } default { 'note' } }
		$results += [PSCustomObject]@{
			ruleId    = $i.check
			level     = $level
			message   = [PSCustomObject]@{ text = "$($i.severity): $($i.detail)" }
			locations = @([PSCustomObject]@{ physicalLocation = [PSCustomObject]@{ artifactLocation = [PSCustomObject]@{ uri = $i.location } } })
		}
	}
	[PSCustomObject]@{
		version = '2.1.0'
		'$schema' = 'https://json.schemastore.org/sarif-2.1.0.json'
		runs = @([PSCustomObject]@{
			tool = [PSCustomObject]@{ driver = [PSCustomObject]@{ name = 'shai-hulud-radar'; version = $RadarVersion } }
			results = $results
		})
	} | ConvertTo-Json -Depth 8
} else {
	Write-TextReport -Items $items -Counts $counts
}

if ($FailOn -eq 'NEVER') { exit 0 }
$threshold = Get-SeverityRank $FailOn
$worst = 0
foreach ($i in $items) {
	$r = Get-SeverityRank $i.severity
	if ($r -gt $worst) { $worst = $r }
}
if ($worst -ge $threshold) { exit 1 }
exit 0
