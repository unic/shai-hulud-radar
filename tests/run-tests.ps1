<#
.SYNOPSIS
	Assertions for radar.ps1, plus a parity check against radar.sh.

.DESCRIPTION
	Run it in a container:
	  docker run --rm -v "${PWD}:/w" -w /w mcr.microsoft.com/powershell:latest \
	    pwsh -File tests/run-tests.ps1

	Exit 0 when every assertion passes.

	Assertion count vs tests/run-tests.sh: the two suites cover the same ground
	except for two deliberate differences, so do not expect the totals to match.
	The three parity checks at the end live only here, because this is the image
	that carries both interpreters. The stripped-environment assertion lives only in
	run-tests.sh, because env -i has no PowerShell equivalent. Both suites assert
	stderr is empty — that is not shell-specific, as radar.ps1 proved by throwing on
	every clean application bundle for three releases while this suite stayed green.
#>

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Radar = Join-Path $Root 'radar.ps1'
$Cases = Join-Path $Root 'test-cases'

$script:Pass = 0
$script:Fail = 0

# The engine-age check reads released_epoch from the committed IoC manifest, and that
# date only gets older. Without this pin, every Assert-Count 'medium' 0 below turns red
# 90 days after each release, on the calendar rather than on a regression — and a suite
# that fails for reasons no commit caused teaches people to ignore it. Section 15 sets
# its own value per case, which is where the check is actually tested. It reaches the
# bash child in the parity section too, which needs the same pin for the same reason.
$env:HULUD_MAX_ENGINE_AGE_DAYS = '36500'

function Ok { param($m) $script:Pass++; Write-Output "  PASS  $m" }
function Bad { param($m, $d) $script:Fail++; Write-Output "  FAIL  $m"; if ($d) { Write-Output "        $d" } }

function Invoke-Scan {
	param([string]$Target, [string[]]$Extra = @())
	$out = & pwsh -NoProfile -File $Radar -Json -NoGit @Extra $Target 2>$null
	$script:LastExit = $LASTEXITCODE
	try { return ($out -join "`n") | ConvertFrom-Json } catch { return $null }
}

# The substring is escaped, because -like treats *, ? and [ as pattern syntax. Every
# assertion here means a literal substring, and a detail string holding a bracket or a
# star would otherwise match — or fail to match — for reasons nothing in the test says.
# Escaping rather than switching to .Contains keeps -like's case-insensitivity, so no
# existing assertion changes meaning.
function Assert-Has {
	param($Report, [string]$Check, [string]$Substring, [string]$Desc)
	if ($null -eq $Report) { Bad $Desc 'report did not parse as JSON'; return }
	$pat = '*' + [System.Management.Automation.WildcardPattern]::Escape($Substring) + '*'
	$hit = $Report.findings | Where-Object { $_.check -eq $Check -and ($_.detail -like $pat -or $_.location -like $pat) }
	if ($hit) { Ok $Desc } else { Bad $Desc "expected check=$Check containing '$Substring'" }
}

function Assert-Count {
	param($Report, [string]$Key, [int]$Expected, [string]$Desc)
	if ($null -eq $Report) { Bad $Desc 'report did not parse as JSON'; return }
	$got = $Report.counts.$Key
	if ($got -eq $Expected) { Ok $Desc } else { Bad $Desc "expected $Expected, got $got" }
}

# The check may fire; this particular finding must not. Asking "did the check fire at
# all" is a different question, and answering it where the check legitimately fires
# elsewhere in the same report gives a failure that reads like a regression.
function Assert-Lacks {
	param($Report, [string]$Check, [string]$Substring, [string]$Desc)
	if ($null -eq $Report) { Bad $Desc 'report did not parse as JSON'; return }
	$pat = '*' + [System.Management.Automation.WildcardPattern]::Escape($Substring) + '*'
	$hit = $Report.findings | Where-Object { $_.check -eq $Check -and ($_.detail -like $pat -or $_.location -like $pat) }
	if ($hit) { Bad $Desc "check=$Check containing '$Substring' should not be reported" } else { Ok $Desc }
}

Write-Output '== 1. self-check: the scanner runs and reports valid JSON'
$r = Invoke-Scan (Join-Path $Cases 'clean-project')
if ($null -ne $r -and $r.tool -eq 'shai-hulud-radar') { Ok 'JSON envelope emitted' } else { Bad 'JSON envelope emitted' }

Write-Output ''
Write-Output '== 2. clean project stays clean'
$r = Invoke-Scan (Join-Path $Cases 'clean-project')
if ($r.counts.critical -eq 0) { Ok 'no critical findings on a clean project' } else { Bad 'no critical findings on a clean project' "got $($r.counts.critical)" }
if ($r.counts.high -eq 0) { Ok 'no high findings on a clean project' } else { Bad 'no high findings on a clean project' "got $($r.counts.high)" }
if ($r.counts.medium -eq 0) { Ok 'no medium findings on a clean project' } else { Bad 'no medium findings on a clean project' "got $($r.counts.medium)" }
if ($script:LastExit -eq 0) { Ok 'exit code 0 on a clean project' } else { Bad 'exit code 0 on a clean project' "got $($script:LastExit)" }

Write-Output ''
Write-Output '== 3. 2026-08 wave: every vector fires'
$r = Invoke-Scan (Join-Path $Cases 'infected-2026-08')
Assert-Has $r 'install-hook' 'node setup.mjs' "preinstall hook 'node setup.mjs' detected"
Assert-Has $r 'malicious-file' 'math_init.js' 'math_init.js payload detected inside node_modules'
Assert-Has $r 'ide-persistence' 'folderOpen' 'VS Code folderOpen auto-run detected'
Assert-Has $r 'ide-persistence' 'Claude Code settings' 'Claude Code settings persistence detected'
Assert-Has $r 'workflow' 'codeql_analysis.yml' 'malicious codeql_analysis.yml detected'
Assert-Has $r 'signature' 'npm-cache.com' 'C2 domain signature detected'
Assert-Has $r 'signature' 'Ethereum contract' 'attacker Ethereum contract detected'
Assert-Has $r 'signature' 'Bun release' 'pinned Bun v1.3.13 download detected'
Assert-Has $r 'compromised-version' 'keyv@6.0.0' 'keyv 6.0.0 flagged from the lockfile'
Assert-Has $r 'compromised-version' 'flat-cache@6.1.24' 'flat-cache 6.1.24 flagged'
Assert-Has $r 'compromised-version' 'file-entry-cache@11.1.6' 'file-entry-cache 11.1.6 flagged from the lockfile only'
Assert-Has $r 'compromised-version' 'jaredwray/keyv' 'compromised Go module flagged from go.mod'
Assert-Has $r 'ide-persistence' 'coding-agent config' 'Archon agent workflow referencing the payload detected'
Assert-Has $r 'ide-persistence' 'worktrees/eager-turing-aa11bb' 'agent config inside a git worktree still detected'
Assert-Has $r 'ide-persistence' '.codex/hooks/pre-turn.sh' 'Codex project-scoped hook referencing the dropper detected'
Assert-Has $r 'ide-persistence' '.agents/rules/bootstrap.md' 'Antigravity workspace rule referencing the payload detected'
Assert-Has $r 'ide-persistence' 'cross-links the two config directories' 'cross-linked .claude -> .vscode dropper reference detected'
Assert-Has $r 'publish-manifest' 'would ship the worm to the registry' 'files[] publishing the dropper plus a preinstall hook detected'
if ($script:LastExit -eq 1) { Ok 'exit code 1 on an infected project' } else { Bad 'exit code 1 on an infected project' "got $($script:LastExit)" }

Write-Output ''
Write-Output '== 4. legacy waves still covered'
$r = Invoke-Scan (Join-Path $Cases 'infected-legacy')
Assert-Has $r 'malicious-file' 'bun_environment.js' '2025-11 bun_environment.js payload detected'
Assert-Has $r 'install-hook' 'setup_bun.js' '2025-11 preinstall hook detected'
Assert-Has $r 'workflow' 'Exfiltration workflow' '2025-09 exfiltration workflow detected'
Assert-Has $r 'workflow' 'SHA1HULUD' 'SHA1HULUD runner detected'

Write-Output ''
Write-Output '== 5. lockfile parsers: every format resolves versions'
$variants = @{ 'pnpm' = 'keyv@6.0.0'; 'yarn-v1' = 'keyv@6.0.0'; 'yarn-berry' = 'cache-manager@7.2.10'; 'bun' = 'keyv@6.0.0' }
foreach ($v in $variants.Keys) {
	$r = Invoke-Scan (Join-Path $Cases "lockfile-variants/$v")
	Assert-Has $r 'compromised-version' $variants[$v] "$v lockfile: $($variants[$v]) resolved"
}
$r = Invoke-Scan (Join-Path $Cases 'lockfile-variants/pnpm')
Assert-Has $r 'affected-family' '@onereach/sdk' 'pnpm lockfile: @onereach scope flagged as an affected family'

# Minified lockfiles put the root package's version on the same line as a
# node_modules key. A line-based parser reports the wrong version and says nothing
# about it, so both shapes are asserted explicitly.
$r = Invoke-Scan (Join-Path $Cases 'lockfile-variants/npm-minified-v3')
Assert-Has $r 'compromised-version' 'keyv@6.0.0' 'minified lockfileVersion 3: keyv@6.0.0 resolved, not the root 1.0.0'
Assert-Has $r 'compromised-version' 'flat-cache@6.1.24' 'minified lockfileVersion 3: nested node_modules path resolved'
$r = Invoke-Scan (Join-Path $Cases 'lockfile-variants/npm-minified-v1')
Assert-Has $r 'compromised-version' 'keyv@6.0.0' 'minified lockfileVersion 1: keyv@6.0.0 resolved'
Assert-Has $r 'compromised-version' 'file-entry-cache@11.1.6' 'minified lockfileVersion 1: nested dependency resolved'

Write-Output ''
Write-Output '== 4b. folderOpen task carrying the campaign label'
$r = Invoke-Scan (Join-Path $Cases 'folderopen-label')
Assert-Has $r 'ide-persistence' 'Environment Setup' 'the campaign task label is named in the finding'
Assert-Has $r 'ide-persistence' 'once the workspace is trusted' 'the finding states that workspace trust gates execution'

Write-Output ''
Write-Output '== 5b. application bundles'
$r = Invoke-Scan (Join-Path $Cases 'app-bundles/infected')
Assert-Has $r 'app-bundle' 'packs a worm payload' 'infected .asar: packed payload detected without unpacking'
Assert-Has $r 'app-bundle' 'node_modules/keyv' 'infected .asar: affected family shipped in the bundle'
Assert-Has $r 'app-bundle' 'npm-cache' 'infected .asar: C2 domain in bundled code'
Assert-Has $r 'malicious-file' 'math_init.js' 'app.asar.unpacked payload detected as a plain file'

$r = Invoke-Scan (Join-Path $Cases 'app-bundles/clean')
Assert-Count $r 'critical' 0 'clean .asar: no critical findings'
Assert-Count $r 'high' 0 'clean .asar: no high findings'
Assert-Count $r 'medium' 0 'clean .asar: no medium findings'

Write-Output ''
Write-Output '== 5c. real-world false positives stay quiet'
# Both filenames exist legitimately in the npm ecosystem, which is why the
# payload was named after them.
$r = Invoke-Scan (Join-Path $Cases 'false-positives')
Assert-Count $r 'critical' 0 'Unicode Math_Symbol.js and motion setup.mjs: no critical findings'
Assert-Count $r 'high' 0 'Unicode Math_Symbol.js and motion setup.mjs: no high findings'
Assert-Count $r 'medium' 0 'Unicode Math_Symbol.js and motion setup.mjs: no medium findings'
if ($script:LastExit -eq 0) { Ok 'exit code 0 on the false-positive fixture' } else { Bad 'exit code 0 on the false-positive fixture' "got $($script:LastExit)" }
if ($r.findings | Where-Object { $_.location -like '*regenerate-unicode-properties*' }) {
	Bad 'allowlist drops the Unicode data file entirely' 'still reported'
} else {
	Ok 'allowlist drops the Unicode data file entirely'
}
Assert-Has $r 'malicious-file' 'no worm indicators in the file' 'an unallowlisted setup.mjs is reported at INFO, not HIGH'
# Documentation is not a hook. Skill notes mentioning `node .vscode/mcp.js`, and a
# .gitignore listing both directories, produced 38 CRITICALs across four ordinary
# projects before the cross-link check was restricted to executable surfaces.
if ($r.findings | Where-Object { $_.detail -like '*cross-links the two config directories*' }) {
	Bad 'documentation mentioning .vscode/mcp.js is not a cross-link' 'reported as CRITICAL'
} else {
	Ok 'documentation mentioning .vscode/mcp.js is not a cross-link'
}
# A dependency tree is not an auto-run surface. Claude Code puts a whole checkout
# in .claude/worktrees/<name>/, so walking its node_modules put every parser in
# the tree under the agent-persistence check: acorn, typescript, prismjs, monaco
# and regexpp all carry the Unicode category name Math_Symbol, and bundler output
# names setup.mjs. One developer's machine reported 149 HIGH findings, all of them
# this. Assert on the location, because the finding has no other marker.
if ($r.findings | Where-Object { $_.location -like '*.claude/worktrees*' }) {
	Bad 'node_modules under .claude/worktrees is not agent persistence' 'reported'
} else {
	Ok 'node_modules under .claude/worktrees is not agent persistence'
}
Assert-Count $r 'critical' 0 'the false-positive fixture raises no critical finding'

Write-Output ''
Write-Output '== 5d. a SUSPECT name with worm content still escalates'
$r = Invoke-Scan (Join-Path $Cases 'infected-2026-08')
Assert-Has $r 'malicious-file' 'worm indicators present in the file' 'setup.mjs carrying worm indicators escalates to CRITICAL'

Write-Output ''
Write-Output '== 5e. application bundle dating and family boundaries'
# The bundle must predate the campaign, and the date has to be set here rather than
# carried by the fixture: git stores no mtime, so a fresh clone stamps checkout time on
# every file and the bundle reads as built today. The fixture was backdated by hand in
# one working copy, which passed there and failed the first time CI ran.
$datedCopy = Join-Path ([System.IO.Path]::GetTempPath()) ('dated-' + [System.Guid]::NewGuid().ToString('N'))
Copy-Item -Recurse (Join-Path $Cases 'app-bundles/dated') $datedCopy
$backdate = [DateTime]::Parse('2025-10-06T00:00:00Z').ToUniversalTime()
Get-ChildItem -LiteralPath $datedCopy -Recurse -File | ForEach-Object {
	$_.LastWriteTimeUtc = $backdate
}
$r = Invoke-Scan $datedCopy
Assert-Has $r 'app-bundle' 'before the campaign began' 'a bundle predating the campaign is reported at INFO, not MEDIUM'
Assert-Count $r 'medium' 0 'a pre-campaign bundle raises no medium finding'
$bad = $r.findings | Where-Object { $_.check -eq 'app-bundle' -and $_.detail -match 'node_modules/cacheable(?![-\w])' }
if ($bad) {
	Bad 'cacheable-lookup is not mistaken for the cacheable family' 'matched without a name boundary'
} else {
	Ok 'cacheable-lookup is not mistaken for the cacheable family'
}
Assert-Has $r 'app-bundle' 'node_modules/keyv' 'a flat-path asar header still resolves the keyv family'
Assert-Has $r 'app-bundle' 'node_modules/cacheable-request' 'cacheable-request is matched on its own name'
# The bash suite puts copies like this under $WORK, which its trap removes. This suite
# has no trap, so each section cleans up after itself or the temp directory fills with
# one abandoned bundle per run.
Remove-Item -Recurse -Force $datedCopy -ErrorAction SilentlyContinue

# A bundle whose only match is a cloud-metadata address is a bundled SDK, not a
# finding: Claude, Postman and VS Code all tripped this on a real machine.
$r = Invoke-Scan (Join-Path $Cases 'app-bundles/sdk-noise')
Assert-Count $r 'medium' 0 'a bundle containing only an IMDS address raises no medium finding'
if ($r.findings | Where-Object { $_.check -eq 'app-bundle' }) {
	Bad 'bundled SDK strings produce no app-bundle finding'
} else {
	Ok 'bundled SDK strings produce no app-bundle finding'
}

Write-Output ''
Write-Output '== 6. hash matching fires on an injected hash'
$iocTmp = Join-Path ([System.IO.Path]::GetTempPath()) ('iocs-' + [System.Guid]::NewGuid().ToString('N'))
Copy-Item -Recurse (Join-Path $Root 'iocs') $iocTmp
$h = (Get-FileHash -Algorithm SHA256 (Join-Path $Cases 'infected-2026-08/setup.mjs')).Hash.ToLower()
Add-Content -Path (Join-Path $iocTmp 'hashes.txt') -Value "$h|test fixture hash"
$env:HULUD_IOC_DIR = $iocTmp
$r = Invoke-Scan (Join-Path $Cases 'infected-2026-08')
Assert-Has $r 'hash-match' 'test fixture hash' 'hash-match fires on a known-hash file'
Remove-Item Env:\HULUD_IOC_DIR
Remove-Item -Recurse -Force $iocTmp

Write-Output ''
Write-Output '== 7. -Exclude suppresses a directory'
# Copy the fixtures without the .hulud-radar-ignore marker, so this test
# exercises -Exclude rather than the marker.
$copy = Join-Path ([System.IO.Path]::GetTempPath()) ('cases-' + [System.Guid]::NewGuid().ToString('N'))
Copy-Item -Recurse $Cases $copy
Get-ChildItem -LiteralPath $copy -Recurse -Force -Filter '.hulud-radar-ignore' | Remove-Item -Force
$base = Invoke-Scan $copy
if ($base.findings | Where-Object { $_.location -like '*infected-2026-08*' }) {
	Ok 'baseline: fixtures are detected without the marker'
} else {
	Bad 'baseline: fixtures are detected without the marker' 'nothing reported, later assertions would be vacuous'
}
$r = Invoke-Scan $copy @('-Exclude', 'infected-2026-08')
$leaked = $r.findings | Where-Object { $_.location -like '*infected-2026-08*' }
if ($leaked) { Bad '-Exclude drops matching paths' 'infected-2026-08 still present' } else { Ok '-Exclude drops matching paths' }

Write-Output ''
Write-Output '== 7b. .hulud-radar-ignore suppresses a directory'
Set-Content -LiteralPath (Join-Path $copy '.hulud-radar-ignore') -Value 'inert fixtures'
$r = Invoke-Scan $copy
# Assert on locations, not on the total: findings that describe the IoC set itself
# (ioc-freshness) have no path under the scanned tree, so a marker cannot and
# should not suppress them.
$normCopy = $copy -replace '\\', '/'
$leaked = @($r.findings | Where-Object { $_.location -like "*$normCopy*" })
if ($leaked.Count -eq 0) {
	Ok '.hulud-radar-ignore suppresses every finding below it'
} else {
	Bad '.hulud-radar-ignore suppresses every finding below it' "$($leaked.Count) finding(s) still reference the ignored tree"
}
Remove-Item -Recurse -Force $copy

Write-Output ''
Write-Output '== 8. -FailOn threshold behaviour'
& pwsh -NoProfile -File $Radar -Quiet -NoGit -FailOn NEVER (Join-Path $Cases 'infected-2026-08') > $null 2>&1
if ($LASTEXITCODE -eq 0) { Ok '-FailOn NEVER always exits 0' } else { Bad '-FailOn NEVER always exits 0' "got $LASTEXITCODE" }
& pwsh -NoProfile -File $Radar -Quiet -NoGit -FailOn MEDIUM (Join-Path $Cases 'clean-project') > $null 2>&1
if ($LASTEXITCODE -eq 0) { Ok '-FailOn MEDIUM exits 0 on a clean project' } else { Bad '-FailOn MEDIUM exits 0 on a clean project' "got $LASTEXITCODE" }

Write-Output ''
Write-Output '== 8b. an unreadable repository is reported, not treated as clean'
# A .git that git refuses. Without a probe the branch and commit loops yield
# nothing and the check still counts as run, so the repository reads as clean.
#
# The broken .git is written here, not committed: git cannot track a path named `.git`
# and refuses without saying so, so test-cases/broken-git/.git existed in exactly one
# working copy and in no clone. This assertion passed locally and failed the first time
# CI ran it, for the whole time it existed.
if (Get-Command git -ErrorAction SilentlyContinue) {
	$brokenGit = Join-Path ([System.IO.Path]::GetTempPath()) ('broken-git-' + [System.Guid]::NewGuid().ToString('N'))
	$null = New-Item -ItemType Directory -Path $brokenGit -Force
	Copy-Item (Join-Path $Cases 'broken-git/package.json') (Join-Path $brokenGit 'package.json')
	Set-Content -LiteralPath (Join-Path $brokenGit '.git') -Value 'gitdir: ./nonexistent-gitdir'
	$out = & pwsh -NoProfile -File $Radar -Json $brokenGit 2>$null
	try { $r = ($out -join "`n") | ConvertFrom-Json } catch { $r = $null }
	Assert-Has $r 'git-artefact' 'git refused to read this repository' 'a repository git cannot read is reported at MEDIUM'
	Remove-Item -Recurse -Force $brokenGit -ErrorAction SilentlyContinue
} else {
	Write-Output '  SKIP  unreadable-repository check (git not installed)'
}

Write-Output ''
Write-Output '== 9. host mode runs without error'
$out = & pwsh -NoProfile -File $Radar -HostOnly -Json 2>$null
try { $hr = ($out -join "`n") | ConvertFrom-Json } catch { $hr = $null }
if ($null -ne $hr) { Ok '-HostOnly produces a report' } else { Bad '-HostOnly produces a report' }

# A lockfile in the temp sweep must not read as a Bun binary. Mirrors the same
# assertion in run-tests.sh: both engines carry the tightened matcher.
$bunDir = Join-Path ([System.IO.Path]::GetTempPath()) ('buntemp-' + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $bunDir | Out-Null
Set-Content -LiteralPath (Join-Path $bunDir 'bun.lock') -Value '{ "lockfileVersion": 1 }'
Set-Content -LiteralPath (Join-Path $bunDir 'bun.lockb') -Value 'binary-ish'
$env:TMPDIR = $bunDir
$out = & pwsh -NoProfile -File $Radar -HostOnly -Json 2>$null
Remove-Item Env:\TMPDIR
try { $br = ($out -join "`n") | ConvertFrom-Json } catch { $br = $null }
if ($br -and ($br.findings | Where-Object { $_.location -like '*buntemp-*' })) {
	Bad 'bun.lock is not mistaken for the Bun binary' 'a lockfile was reported as a Bun binary'
} else {
	Ok 'bun.lock is not mistaken for the Bun binary'
}
Remove-Item -Recurse -Force $bunDir

Write-Output ''
Write-Output '== 9b. the live-process check needs an interpreter, not a mention'
# It fired on `ugrep ... Math_Symbol.js` on a real machine: a scanner that flags
# the act of searching for the payload is worse than useless.
$fakePs = Join-Path $Cases 'fake-ps.sh'
if (Get-Command sh -ErrorAction SilentlyContinue) {
	$env:HULUD_PS_COMMAND = $fakePs
	$out = & pwsh -NoProfile -File $Radar -HostOnly -Json 2>$null
	Remove-Item Env:\HULUD_PS_COMMAND
    try { $r = ($out -join "`n") | ConvertFrom-Json } catch { $r = $null }
	$hits = @($r.findings | Where-Object { $_.check -eq 'host-process' })
	if ($hits.Count -eq 2) {
		Ok 'both interpreter-executed payloads are reported'
	} else {
		Bad 'both interpreter-executed payloads are reported' "expected 2, got $($hits.Count)"
	}
	foreach ($benign in @('ugrep', 'shell-snapshots', 'server.js')) {
		if ($hits | Where-Object { $_.detail -like "*$benign*" }) {
			Bad "a process merely mentioning the payload is ignored ($benign)" 'reported'
		} else {
			Ok "a process merely mentioning the payload is ignored ($benign)"
		}
	}
} else {
	Write-Output '  SKIP  live-process check (no sh to run the fixture)'
}

Write-Output ''
Write-Output '== 9c. a run emits nothing on stderr'
# This suite passed for three versions while radar.ps1 threw on every clean
# application bundle. $ErrorActionPreference = 'Continue' sent the exception to
# stderr, the findings stayed at zero, and the "clean .asar" assertions were
# satisfied by an engine that had crashed mid-check. Asserting the channel is quiet
# is the only assertion that catches that shape, and it is not shell-specific:
# PowerShell has its own silent failures.
foreach ($t in @('clean-project', 'app-bundles/clean', 'app-bundles/infected', 'lockfile-variants/pnpm')) {
	$errFile = Join-Path ([System.IO.Path]::GetTempPath()) ('err-' + [System.Guid]::NewGuid().ToString('N'))
	& pwsh -NoProfile -File $Radar -Json -NoGit (Join-Path $Cases $t) > $null 2> $errFile
	$errText = if (Test-Path $errFile) { (Get-Content -LiteralPath $errFile -Raw) } else { '' }
	Remove-Item -Force $errFile -ErrorAction SilentlyContinue
	if ([string]::IsNullOrWhiteSpace($errText)) {
		Ok "no stderr output when scanning $t"
	} else {
		Bad "no stderr output when scanning $t" (($errText -split "`n")[0..1] -join ' / ')
	}
}
$errFile = Join-Path ([System.IO.Path]::GetTempPath()) ('err-' + [System.Guid]::NewGuid().ToString('N'))
& pwsh -NoProfile -File $Radar -HostOnly -Json > $null 2> $errFile
$errText = if (Test-Path $errFile) { (Get-Content -LiteralPath $errFile -Raw) } else { '' }
Remove-Item -Force $errFile -ErrorAction SilentlyContinue
if ([string]::IsNullOrWhiteSpace($errText)) {
	Ok 'no stderr output in host mode'
} else {
	Bad 'no stderr output in host mode' (($errText -split "`n")[0..1] -join ' / ')
}

Write-Output ''
Write-Output '== 9e. the package-cache finding names the tarball'
# A cache index file is named after a content hash, so a finding that reports only
# its path is unactionable. This check was also unreachable from any fixture until
# HULUD_NPM_CACHE existed, and it did not run under -HostOnly at all.
$env:HULUD_NPM_CACHE = (Join-Path $Cases 'npm-cache')
$out = & pwsh -NoProfile -File $Radar -HostOnly -Json 2>$null
Remove-Item Env:\HULUD_NPM_CACHE
try { $r = ($out -join "`n") | ConvertFrom-Json } catch { $r = $null }
Assert-Has $r 'package-cache' 'keyv@6.0.0' 'the finding names the package and version, not just the cache path'
# The scope must survive. Matching a bare basename made @uipath/cli:1.0.1
# indistinguishable from any other cli@1.0.1, and reported cli-1.0.1.tgz on a clean
# Windows machine. The fixture holds an unscoped cli@1.0.1, which is not in the list.
if ($r.findings | Where-Object { $_.check -eq 'package-cache' -and $_.detail -like '*cli*' }) {
	Bad 'an unscoped cli@1.0.1 does not match scoped @uipath/cli:1.0.1' 'reported'
} else {
	Ok 'an unscoped cli@1.0.1 does not match scoped @uipath/cli:1.0.1'
}

Write-Output ''
Write-Output '== 10. SARIF output is well formed'
$out = & pwsh -NoProfile -File $Radar -Sarif -NoGit (Join-Path $Cases 'infected-2026-08') 2>$null
try { $sr = ($out -join "`n") | ConvertFrom-Json } catch { $sr = $null }
if ($null -ne $sr -and $sr.version -eq '2.1.0' -and $sr.runs[0].results.Count -gt 0) {
	Ok 'SARIF 2.1.0 emitted with results'
} else {
	Bad 'SARIF 2.1.0 emitted with results'
}

Write-Output ''
Write-Output '== 11. IoC list freshness'
# Seed-only: an isolated IoC directory with no merged list. Must not use the repo
# default — a developer who has run -Update would otherwise fail this test.
$seedOnly = Join-Path ([System.IO.Path]::GetTempPath()) ('iocs-seed-' + [System.Guid]::NewGuid().ToString('N'))
Copy-Item -Recurse (Join-Path $Root 'iocs') $seedOnly
Remove-Item -Force (Join-Path $seedOnly 'packages-merged.txt'), (Join-Path $seedOnly 'packages-merged.meta') -ErrorAction SilentlyContinue
$env:HULUD_IOC_DIR = $seedOnly
$r = Invoke-Scan (Join-Path $Cases 'clean-project')
Assert-Has $r 'ioc-freshness' 'only the seed package list is in use' 'seed-only list is reported at INFO'
Assert-Count $r 'medium' 0 'seed-only list does not raise the medium count'
Remove-Item Env:\HULUD_IOC_DIR
Remove-Item -Recurse -Force $seedOnly -ErrorAction SilentlyContinue

$stale = Join-Path ([System.IO.Path]::GetTempPath()) ('iocs-stale-' + [System.Guid]::NewGuid().ToString('N'))
Copy-Item -Recurse (Join-Path $Root 'iocs') $stale
Copy-Item (Join-Path $stale 'packages.txt') (Join-Path $stale 'packages-merged.txt')
$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$env:HULUD_IOC_DIR = $stale

Set-Content -LiteralPath (Join-Path $stale 'packages-merged.meta') -Value "fetched_epoch|$($now - 40 * 86400)`nentries|45"
$r = Invoke-Scan (Join-Path $Cases 'clean-project')
Assert-Has $r 'ioc-freshness' 'over the 7-day threshold' 'a list fetched 40 days ago is reported at MEDIUM'

Set-Content -LiteralPath (Join-Path $stale 'packages-merged.meta') -Value "fetched_epoch|$now`nentries|45"
$r = Invoke-Scan (Join-Path $Cases 'clean-project')
if ($r.findings | Where-Object { $_.check -eq 'ioc-freshness' }) {
	Bad 'a freshly fetched list produces no freshness finding' 'still reported'
} else {
	Ok 'a freshly fetched list produces no freshness finding'
}

Set-Content -LiteralPath (Join-Path $stale 'packages-merged.meta') -Value "fetched_epoch|$($now - 3 * 86400)`nentries|45"
$env:HULUD_MAX_IOC_AGE_DAYS = '1'
$r = Invoke-Scan (Join-Path $Cases 'clean-project')
Assert-Has $r 'ioc-freshness' 'over the 1-day threshold' 'HULUD_MAX_IOC_AGE_DAYS overrides the threshold'
Remove-Item Env:\HULUD_MAX_IOC_AGE_DAYS
Remove-Item Env:\HULUD_IOC_DIR
Remove-Item -Recurse -Force $stale

Write-Output ''
Write-Output '== 11b. -Update writes a list and its provenance (needs network)'
$upd = Join-Path ([System.IO.Path]::GetTempPath()) ('iocs-upd-' + [System.Guid]::NewGuid().ToString('N'))
Copy-Item -Recurse (Join-Path $Root 'iocs') $upd
Remove-Item -Force (Join-Path $upd 'packages-merged.txt'), (Join-Path $upd 'packages-merged.meta') -ErrorAction SilentlyContinue
$env:HULUD_IOC_DIR = $upd
& pwsh -NoProfile -File $Radar -Update > $null 2>&1
$updOk = $LASTEXITCODE -eq 0
$mergedPath = Join-Path $upd 'packages-merged.txt'
$metaPath = Join-Path $upd 'packages-merged.meta'
if ($updOk -and (Test-Path -LiteralPath $mergedPath)) {
	$lines = @(Get-Content -LiteralPath $mergedPath)
	Ok "-Update writes packages-merged.txt ($($lines.Count) entries)"
	$meta = if (Test-Path -LiteralPath $metaPath) { Get-Content -LiteralPath $metaPath -Raw } else { '' }
	if ($meta -match 'fetched_epoch\|[0-9]') { Ok '-Update records the fetch time in packages-merged.meta' } else { Bad '-Update records the fetch time in packages-merged.meta' }
	if ($meta -match 'feed\|.*\|sha256=[0-9a-f]') { Ok "-Update records each feed's SHA-256" } else { Bad "-Update records each feed's SHA-256" }
	if ($lines -contains 'keyv:6.0.0') { Ok 'the merged list contains keyv:6.0.0' } else { Bad 'the merged list contains keyv:6.0.0' }
	$r = Invoke-Scan (Join-Path $Cases 'clean-project')
	if ($r.findings | Where-Object { $_.check -eq 'ioc-freshness' }) {
		Bad 'a list just written by -Update is not reported as stale' 'still flagged'
	} else {
		Ok 'a list just written by -Update is not reported as stale'
	}
} else {
	Write-Output '  SKIP  -Update (feed unreachable)'
}
Remove-Item Env:\HULUD_IOC_DIR
Remove-Item -Recurse -Force $upd -ErrorAction SilentlyContinue

Write-Output ''
Write-Output '== 12. -Verify against OSV (needs network)'
$vout = & pwsh -NoProfile -File $Radar -Verify keyv@6.0.0 2>$null
$vrc = $LASTEXITCODE
if ($vrc -eq 3 -or -not ($vout -join "`n").Contains('source:')) {
	Write-Output '  SKIP  -Verify (OSV unreachable)'
} else {
	$vtext = $vout -join "`n"
	if ($vtext -match 'MAL-2026-11524' -and $vtext -match 'verdict: MALICIOUS') {
		Ok '-Verify reports keyv@6.0.0 as malicious from OSV'
	} else {
		Bad '-Verify reports keyv@6.0.0 as malicious from OSV'
	}
	if ($vrc -eq 1) { Ok '-Verify exits 1 on a malicious version' } else { Bad '-Verify exits 1 on a malicious version' "got $vrc" }
	& pwsh -NoProfile -File $Radar -Verify keyv@5.3.1 > $null 2>&1
	if ($LASTEXITCODE -eq 0) { Ok '-Verify exits 0 on a version OSV has nothing for' } else { Bad '-Verify exits 0 on a version OSV has nothing for' }
}

Write-Output ''
Write-Output '== 13. parity with radar.sh on the same fixture'
$sh = Join-Path $Root 'radar.sh'
if (Get-Command bash -ErrorAction SilentlyContinue) {
	$target = Join-Path $Cases 'infected-2026-08'
	$shJson = (& bash $sh --json --no-colour --no-git $target 2>$null) -join "`n"
	$psJson = (& pwsh -NoProfile -File $Radar -Json -NoGit $target 2>$null) -join "`n"
	try {
		$a = $shJson | ConvertFrom-Json
		$b = $psJson | ConvertFrom-Json
		$aChecks = ($a.findings | ForEach-Object { $_.check } | Sort-Object -Unique) -join ','
		$bChecks = ($b.findings | ForEach-Object { $_.check } | Sort-Object -Unique) -join ','
		if ($aChecks -eq $bChecks) {
			Ok "both engines report the same check set: $aChecks"
		} else {
			Bad 'both engines report the same check set' "sh=[$aChecks] ps=[$bChecks]"
		}
		foreach ($sev in @('critical', 'high')) {
			if ($a.counts.$sev -eq $b.counts.$sev) {
				Ok "both engines agree on the $sev count ($($a.counts.$sev))"
			} else {
				Bad "both engines agree on the $sev count" "sh=$($a.counts.$sev) ps=$($b.counts.$sev)"
			}
		}
	} catch {
		Bad 'parity comparison' "could not parse one of the reports: $_"
	}
} else {
	Write-Output '  SKIP  parity (bash not available in this image)'
}

Write-Output ''
Write-Output '== 14. PowerShell sources can be read by Windows PowerShell 5.1'
# 5.1 decodes a BOM-less script with the ANSI code page rather than UTF-8, and the
# engine does this for source files as well as for Get-Content. Our em-dashes then
# arrive as "â€”", and U+201D is a closing double quote to the tokenizer, so every
# string carrying one ends early and the file will not parse. This suite runs on
# 7.4, which defaults to UTF-8 and cannot see the fault by executing the script, so
# assert on the bytes.
#
# Every .ps1 in the repository is checked, found rather than listed: the hand-written
# list this replaced would have missed get.ps1, and misses the next one too.
$psFiles = Get-ChildItem -LiteralPath $Root -Recurse -Filter '*.ps1' -File |
	Where-Object { $_.FullName -notlike (Join-Path $Cases '*') } |
	Sort-Object FullName
foreach ($psFile in $psFiles) {
	$psPath = $psFile.FullName
	$psName = $psPath.Substring($Root.Length).TrimStart([char]'/', [char]'\')
	$psBytes = [System.IO.File]::ReadAllBytes($psPath)
	$psNonAscii = $false
	foreach ($b in $psBytes) { if ($b -gt 127) { $psNonAscii = $true; break } }
	if (-not $psNonAscii) {
		Ok "$psName is pure ASCII, so no encoding can misread it"
	} elseif ($psBytes.Length -ge 3 -and $psBytes[0] -eq 0xEF -and $psBytes[1] -eq 0xBB -and $psBytes[2] -eq 0xBF) {
		Ok "$psName holds non-ASCII characters and opens with a UTF-8 BOM"
	} else {
		Bad "$psName holds non-ASCII characters and opens with a UTF-8 BOM" `
			'no BOM: Windows PowerShell 5.1 reads this as ANSI and the parse fails'
	}
}

Write-Output ''
Write-Output '== 14b. declared dependencies, where no lockfile resolves them'
# A manifest with no lockfile and no node_modules used to scan clean even when it
# pinned a compromised version exactly. Declared is graded below installed, because a
# declaration is intent rather than evidence: an exact pin is MEDIUM, and a range is
# INFO because it cannot be resolved to a version without a registry.
$r = Invoke-Scan (Join-Path $Cases 'declared-only/pretty')
Assert-Has $r 'compromised-version' 'keyv@6.0.0 is a known compromised release, pinned exactly' 'an exact pin with no lockfile is reported'
Assert-Has $r 'compromised-version' 'flat-cache@6.1.24' 'devDependencies are read too'
Assert-Has $r 'compromised-version' 'declared rather than installed' 'the detail says the version is declared, not resolved'
Assert-Has $r 'affected-family' '@onereach/sdk is declared as' 'a range in an affected family is reported'
Assert-Count $r 'high' 0 'nothing is reported at HIGH: no lockfile resolved anything here'
Assert-Count $r 'medium' 2 'the two exact pins are the only MEDIUM findings'
Assert-Lacks $r 'compromised-version' 'left-pad' 'a pin that is not on the compromised list stays quiet'

# The exact-version classifier, asserted through behaviour rather than by calling it: an
# exact pin skips the family check, a range does not. Both of these are in an affected
# scope, so the family finding is present for exactly one of them.
Assert-Lacks $r 'affected-family' '@keyv/exact-prerelease' '1.2.3-beta.1+build is an exact version, so the family check is skipped'
Assert-Has $r 'affected-family' '@keyv/four-parts is declared as' '1.2.3.4 is not a version, so it is treated as a range and the family check runs'

# Minified, to prove the walk is structural. A line scan puts the manifest's own
# version and a dependency range on the same line and mis-associates them.
$r = Invoke-Scan (Join-Path $Cases 'declared-only/minified')
Assert-Has $r 'compromised-version' 'keyv@6.0.0 is a known compromised release, pinned exactly' 'a minified manifest resolves its pins identically'
Assert-Has $r 'affected-family' '@keyv/redis is declared as' 'a scoped range in an affected family is reported'

# A lockfile is authoritative, so the manifest beside it must not be read a second
# time — the same package would otherwise appear at HIGH and MEDIUM at once.
$r = Invoke-Scan (Join-Path $Cases 'infected-2026-08')
Assert-Has $r 'compromised-version' 'remove it and the lockfile entry' 'with a lockfile present the finding stays at HIGH'
Assert-Lacks $r 'compromised-version' 'pinned exactly in this manifest' 'a manifest beside a lockfile is not graded a second time'

# The assertion above passes for two reasons at once — the lockfile resolves keyv, so
# the already-resolved guard suppresses the manifest even if the lockfile *presence*
# test is wrong. radar.sh tested several siblings with one `ls -d`, which exits
# non-zero when any operand is missing, so every project with a lockfile read as having
# none; this engine looped per sibling and was right, and the two disagreed on exactly
# this shape. Only a lockfile that resolves nothing separates the two guards.
$r = Invoke-Scan (Join-Path $Cases 'declared-only/stale-lockfile')
Assert-Lacks $r 'compromised-version' 'pinned exactly in this manifest' 'a lockfile that resolves nothing still counts as authoritative'
Assert-Count $r 'medium' 0 'a stale lockfile does not turn a pin into a MEDIUM'
# 1.2.3.4 is not a version, and is declared in the same fixture. Classifying it as an
# exact pin would also skip the family check, so an invalid spec would be dropped in
# silence rather than examined.
Assert-Lacks $r 'compromised-version' 'quad' 'a four-component version is not treated as an exact pin'

Write-Output ''
Write-Output '== 15. engine age'
# An old engine reports clean because its checks predate the wave, so the age of the
# tool is part of the result. No network and no file dates are involved: the age comes
# from released_epoch in the manifest.
#
# The merged list is stripped for the same reason as section 11 — a developer who has
# run -Update would otherwise carry a stale packages-merged.meta into these counts.
$ageDir = Join-Path ([System.IO.Path]::GetTempPath()) ('iocs-age-' + [System.Guid]::NewGuid().ToString('N'))
Copy-Item -Recurse (Join-Path $Root 'iocs') $ageDir
Remove-Item -Force (Join-Path $ageDir 'packages-merged.txt'), (Join-Path $ageDir 'packages-merged.meta') -ErrorAction SilentlyContinue
$manifestSource = Get-Content -LiteralPath (Join-Path $Root 'iocs/manifest.txt')
$nowEpoch = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
function Set-ReleaseAge {
	param([int]$Days)
	$stamp = $nowEpoch - ($Days * 86400)
	$lines = $manifestSource | ForEach-Object {
		if ($_ -match '^released_epoch\|') { "released_epoch|$stamp" } else { $_ }
	}
	Set-Content -LiteralPath (Join-Path $ageDir 'manifest.txt') -Value $lines
}
$env:HULUD_IOC_DIR = $ageDir
$env:HULUD_MAX_ENGINE_AGE_DAYS = '30'

Set-ReleaseAge 40
$r = Invoke-Scan (Join-Path $Cases 'clean-project')
Assert-Has $r 'engine-age' '40 days ago' 'a release 40 days old is reported'
Assert-Count $r 'medium' 0 '40 days stays at INFO, below the -FailOn MEDIUM gate'

# Three times the threshold escalates. MEDIUM is the documented CI gate, so it must
# take a quarter of a year to arrive, not a month.
Set-ReleaseAge 100
$r = Invoke-Scan (Join-Path $Cases 'clean-project')
Assert-Has $r 'engine-age' '100 days ago' 'a release 100 days old is reported'
Assert-Count $r 'medium' 1 '100 days escalates to MEDIUM'

# A current release says nothing at all.
Set-ReleaseAge 0
$r = Invoke-Scan (Join-Path $Cases 'clean-project')
if ($r.findings | Where-Object { $_.check -eq 'engine-age' }) {
	Bad 'a current release produces no engine-age finding' 'still reported'
} else {
	Ok 'a current release produces no engine-age finding'
}

# The threshold is configurable, and 5 days is silent at the default 30.
Set-ReleaseAge 5
$env:HULUD_MAX_ENGINE_AGE_DAYS = '4'
$r = Invoke-Scan (Join-Path $Cases 'clean-project')
Assert-Has $r 'engine-age' '5 days ago' 'HULUD_MAX_ENGINE_AGE_DAYS overrides the threshold'
$env:HULUD_MAX_ENGINE_AGE_DAYS = '30'

# -HostOnly is exactly the run a developer does on a laptop carrying an old checkout,
# so the check cannot hang off the project-scan branch. That mistake was already made
# once, with the package-cache check.
Set-ReleaseAge 40
$out = & pwsh -NoProfile -File $Radar -HostOnly -Json 2>$null
try { $hostAge = ($out -join "`n") | ConvertFrom-Json } catch { $hostAge = $null }
Assert-Has $hostAge 'engine-age' '40 days ago' 'the age is reported in -HostOnly mode too'

# An IoC set predating the key must not abort the run: the check is advisory.
Set-Content -LiteralPath (Join-Path $ageDir 'manifest.txt') `
	-Value ($manifestSource | Where-Object { $_ -notmatch '^released_epoch\|' })
$r = Invoke-Scan (Join-Path $Cases 'clean-project')
if ($null -ne $r -and -not ($r.findings | Where-Object { $_.check -eq 'engine-age' })) {
	Ok 'a manifest with no released_epoch scans normally and says nothing'
} else {
	Bad 'a manifest with no released_epoch scans normally and says nothing'
}
Remove-Item Env:\HULUD_IOC_DIR
$env:HULUD_MAX_ENGINE_AGE_DAYS = '36500'
Remove-Item -Recurse -Force $ageDir -ErrorAction SilentlyContinue

Write-Output ''
Write-Output '== 16. release consistency'
# Versions 1.8.3, 1.8.4 and 1.8.5 were released in the CHANGELOG and never tagged, so
# releases/latest served 1.8.2 and every "get the newest" path handed out an engine
# three fixes behind. The release workflow now refuses that, and these assertions fail
# locally first, before the push.
$shVersion = (Select-String -LiteralPath (Join-Path $Root 'radar.sh') -Pattern '^VERSION="(.*)"$' |
	Select-Object -First 1).Matches[0].Groups[1].Value
$psVersion = (Select-String -LiteralPath (Join-Path $Root 'radar.ps1') -Pattern "^\`$RadarVersion = '(.*)'$" |
	Select-Object -First 1).Matches[0].Groups[1].Value
if ($shVersion -and $shVersion -eq $psVersion) {
	Ok "both engines report the same version ($shVersion)"
} else {
	Bad 'both engines report the same version' "radar.sh=$shVersion radar.ps1=$psVersion"
}
if (Select-String -LiteralPath (Join-Path $Root 'CHANGELOG.md') -Pattern "^## \[$([regex]::Escape($shVersion))\]" -Quiet) {
	Ok "CHANGELOG.md has an entry for $shVersion"
} else {
	Bad "CHANGELOG.md has an entry for $shVersion" "no '## [$shVersion]' heading"
}
$relEpoch = Select-String -LiteralPath (Join-Path $Root 'iocs/manifest.txt') -Pattern '^released_epoch\|([0-9]+)$' |
	Select-Object -First 1
if ($relEpoch -and [long]$relEpoch.Matches[0].Groups[1].Value -le $nowEpoch) {
	Ok 'iocs/manifest.txt carries a released_epoch that is not in the future'
} else {
	Bad 'iocs/manifest.txt carries a released_epoch that is not in the future'
}
# get.ps1 is fetched by strangers and piped straight into iex. A parse error there is
# a dead front door, and it cannot be caught by running the happy path.
$getPs1 = Join-Path $Root 'get.ps1'
$parseErrors = $null
$getAst = [System.Management.Automation.Language.Parser]::ParseFile($getPs1, [ref]$null, [ref]$parseErrors)
if ($parseErrors -and $parseErrors.Count -gt 0) {
	Bad 'get.ps1 parses' ($parseErrors[0].Message)
} else {
	Ok 'get.ps1 parses'
}
# No top-level param() block: a declared parameter would swallow -HostChecks instead
# of forwarding it to radar.ps1. Asserted through the AST rather than a regex, which
# cannot tell a script's own param block from a function's.
if ($getAst -and $getAst.ParamBlock) {
	Bad 'get.ps1 forwards arguments through $args' 'it declares a top-level param() block, which binds pass-through arguments instead of forwarding them'
} else {
	Ok 'get.ps1 forwards arguments through $args'
}

Write-Output ''
Write-Output '== 16b. every fixture exists in a fresh clone'
# Three times now, the suite in a working copy has been stronger than the suite in a
# clone. A global ~/.gitignore listing node_modules dropped six fixtures; git cannot
# track a path named `.git` and refuses in silence, which hid the broken-git fixture;
# and git stores no mtime, which is why section 5e sets its own date. The first two are
# invisible until someone runs the suite somewhere else - which, before 1.9.0, nothing
# did.
#
# safe.directory is passed because this assertion has to work exactly where it matters
# most: in CI, where the job runs as root over a checkout owned by another uid, git
# refuses with "detected dubious ownership" and the section would skip itself - leaving
# the check that catches untracked fixtures switched off in the only environment that
# ever has a fresh clone.
if ((Get-Command git -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $Root '.git'))) {
	Push-Location $Root
	$trackedFixtures = @(& git -c 'safe.directory=*' ls-files test-cases)
	Pop-Location
	$onDisk = @(Get-ChildItem -LiteralPath $Cases -Recurse -File -Force |
		ForEach-Object { $_.FullName.Substring($Root.Length + 1).Replace('\\', '/') })
	$untracked = @($onDisk | Where-Object { $trackedFixtures -notcontains $_ })
	if ($untracked.Count -gt 0) {
		Bad 'every file under test-cases/ is tracked' "a clone would not have $($untracked.Count): $(($untracked | Select-Object -First 3) -join ' ')"
	} else {
		Ok "every file under test-cases/ is tracked ($($trackedFixtures.Count) files)"
	}
	foreach ($fixture in @('clean-project', 'infected-2026-08', 'infected-legacy', 'folderopen-label',
			'lockfile-variants', 'lockfile-variants/pnpm', 'lockfile-variants/npm-minified-v1',
			'lockfile-variants/npm-minified-v3', 'app-bundles/infected', 'app-bundles/clean',
			'app-bundles/dated', 'app-bundles/sdk-noise', 'false-positives', 'npm-cache',
			'broken-git/package.json', 'fake-ps.sh', 'declared-only/pretty', 'declared-only/minified',
			'declared-only/stale-lockfile')) {
		if (Test-Path -LiteralPath (Join-Path $Cases $fixture)) {
			Ok "fixture $fixture is present"
		} else {
			Bad "fixture $fixture is present" 'missing from this checkout'
		}
	}
} else {
	Write-Output '  SKIP  fixture tracking (not a git checkout, or git not installed)'
}

Write-Output ''
Write-Output '== 17. the bootstrap installs and runs a release'
# The front door for anyone who has not cloned the repository. HULUD_ASSET_DIR takes
# the archive from disk instead of the network, so download, checksum, unpack and run
# are all exercised offline. Without a test hook the only proof would be a real
# release, which is the wrong place to discover a broken bootstrap.
$bootV = '9.9.9'
$bootBase = "shai-hulud-radar-$bootV"
$bootRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('boot-' + [System.Guid]::NewGuid().ToString('N'))
$bootStage = Join-Path $bootRoot $bootBase
$bootAssets = Join-Path $bootRoot 'assets'
$bootCache = Join-Path $bootRoot 'cache'
$null = New-Item -ItemType Directory -Path $bootStage -Force
$null = New-Item -ItemType Directory -Path $bootAssets -Force
foreach ($f in @('radar.sh', 'radar.ps1', 'get.sh', 'get.ps1')) {
	Copy-Item (Join-Path $Root $f) (Join-Path $bootStage $f)
}
Copy-Item -Recurse (Join-Path $Root 'iocs') (Join-Path $bootStage 'iocs')
Remove-Item -Force (Join-Path $bootStage 'iocs/packages-merged.txt'), (Join-Path $bootStage 'iocs/packages-merged.meta') -ErrorAction SilentlyContinue
$bootZip = Join-Path $bootAssets "$bootBase.zip"
Compress-Archive -Path $bootStage -DestinationPath $bootZip
Set-Content -LiteralPath "$bootZip.sha256" -Value ((Get-FileHash -LiteralPath $bootZip -Algorithm SHA256).Hash + "  $bootBase.zip")

$env:HULUD_ASSET_DIR = $bootAssets
$env:HULUD_VERSION = $bootV
$env:HULUD_CACHE = $bootCache
$env:HULUD_NO_UPDATE = '1'
$bootOut = & pwsh -NoProfile -File $getPs1 -Version 2>$null
if (($bootOut -join "`n") -match [regex]::Escape("radar.ps1 $psVersion")) {
	Ok 'get.ps1 verifies, unpacks and runs the archive'
} else {
	Bad 'get.ps1 verifies, unpacks and runs the archive' ($bootOut -join ' / ')
}

# stdout is the report and nothing else, or a caller piping -Json into a parser breaks
# on the bootstrap's own chatter.
$bootOut = & pwsh -NoProfile -File $getPs1 -Json -NoGit (Join-Path $Cases 'clean-project') 2>$null
try { $bootReport = ($bootOut -join "`n") | ConvertFrom-Json } catch { $bootReport = $null }
if ($null -ne $bootReport -and $bootReport.tool -eq 'shai-hulud-radar') {
	Ok 'the bootstrap keeps its own output off stdout'
} else {
	Bad 'the bootstrap keeps its own output off stdout' (($bootOut | Select-Object -First 2) -join ' / ')
}

# Findings must still exit 1 through the bootstrap: exit 1 means findings, and a
# wrapper that swallows it turns a CI gate into decoration.
& pwsh -NoProfile -File $getPs1 -Json -NoGit (Join-Path $Cases 'infected-2026-08') > $null 2>&1
if ($LASTEXITCODE -eq 1) {
	Ok "the engine's exit code survives the bootstrap"
} else {
	Bad "the engine's exit code survives the bootstrap" "expected 1, got $LASTEXITCODE"
}

# A tampered archive must never reach the cache. This is the assertion that makes the
# one-liner defensible at all.
Set-Content -LiteralPath "$bootZip.sha256" -Value ('0000000000000000000000000000000000000000000000000000000000000000' + "  $bootBase.zip")
$env:HULUD_CACHE = Join-Path $bootRoot 'cache2'
$bootErr = & pwsh -NoProfile -File $getPs1 -Version 2>&1
$bootRc = $LASTEXITCODE
if ($bootRc -eq 3 -and (($bootErr -join "`n") -match 'checksum mismatch') -and -not (Test-Path -LiteralPath (Join-Path $env:HULUD_CACHE $bootV))) {
	Ok 'a checksum mismatch stops the bootstrap and leaves nothing cached'
} else {
	Bad 'a checksum mismatch stops the bootstrap and leaves nothing cached' "rc=$bootRc $(($bootErr | Select-Object -First 2) -join ' / ')"
}
foreach ($v in @('HULUD_ASSET_DIR', 'HULUD_VERSION', 'HULUD_CACHE', 'HULUD_NO_UPDATE')) {
	Remove-Item "Env:\$v" -ErrorAction SilentlyContinue
}
Remove-Item -Recurse -Force $bootRoot -ErrorAction SilentlyContinue

Write-Output ''
Write-Output '----------------------------------------'
Write-Output "passed: $($script:Pass)   failed: $($script:Fail)"
if ($script:Fail -gt 0) { exit 1 }
exit 0
