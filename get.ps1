# get.ps1 -- run the current release of Shai-Hulud Radar without cloning anything.
#
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/unic/shai-hulud-radar/main/get.ps1))) -HostChecks C:\Sites
#
# Every argument goes to radar.ps1 untouched, so anything in the README works here:
# -Json, -HostOnly, -FailOn MEDIUM, -Exclude, a list of paths.
#
# Why this exists. radar.ps1 reads its IoC set from the directory it lives in, so it
# cannot be piped into a shell -- a piped script has no directory. And people who
# clone once keep running that clone: three of the four releases before this one
# were never even tagged, so "I have it already" and "I have the current one" are
# different claims. This resolves the newest release, verifies it, caches it and
# runs it.
#
# What it trusts: GitHub, and the unic organisation. The script itself is fetched
# from an unpinned branch, which is the one thing you cannot verify from the URL --
# so every release publishes the SHA-256 of this file in its notes. To check before
# running: save the URL to a file, read it, compare, then run the file.
#
# Rules this file follows, each for a reason:
#   - Windows PowerShell 5.1 is a target. No -AsHashtable, no tar, no ternary
#     operator, and TLS 1.2 has to be asked for.
#   - Deliberately pure ASCII. A .ps1 carrying non-ASCII bytes needs a UTF-8 BOM or
#     5.1 decodes it with the ANSI code page and the parse fails; text fetched over
#     HTTP has no BOM to carry. Both test suites assert this file stays ASCII.
#   - No param() block. A declared parameter would swallow -HostChecks instead of
#     forwarding it, so pass-through arguments arrive in $args.
#   - Every message goes to stderr. stdout belongs to the report.
#   - radar.ps1 runs in a child process, so its exit code arrives without an exit
#     that would close an interactive console.
#
# Environment:
#   HULUD_VERSION        Install this version instead of the newest release
#   HULUD_CACHE          Cache directory. Default %LOCALAPPDATA%\shai-hulud-radar
#   HULUD_NO_UPDATE=1    Skip the compromised-package-list refresh
#   HULUD_SKIP_VERIFY=1  Proceed when the checksum cannot be checked. Last resort
#   HULUD_ASSET_DIR      Take the archive from this directory instead of the
#                        network. The test hook: it exercises verify, unpack and
#                        run offline
#
# Exit codes are radar.ps1's: 0 clean, 1 findings, 2 usage, 3 runtime error.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Repo = 'unic/shai-hulud-radar'
$ApiLatest = "https://api.github.com/repos/$Repo/releases/latest"
$Download = "https://github.com/$Repo/releases/download"

# 5.1 on Windows Server 2016 and older Windows 10 still negotiates TLS 1.0 by
# default, which GitHub refuses, so every fetch fails with a closed connection and
# no useful message. Ask for 1.2 before the first request.
try {
	[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
	# A locked-down host may forbid this. The fetch will say so if it matters.
}

function Write-Note {
	param([string]$Message)
	[Console]::Error.WriteLine("get.ps1: $Message")
}

function Stop-WithError {
	param([string]$Message)
	[Console]::Error.WriteLine("get.ps1: ERROR: $Message")
	exit 3
}

function Get-CacheRoot {
	if ($env:HULUD_CACHE) { return $env:HULUD_CACHE }
	if ($env:LOCALAPPDATA) { return (Join-Path $env:LOCALAPPDATA 'shai-hulud-radar') }
	$home = if ($env:HOME) { $env:HOME } else { $env:USERPROFILE }
	return (Join-Path (Join-Path $home '.cache') 'shai-hulud-radar')
}

# The interpreter running this script, reused for the child processes. Taken from
# the running process rather than assumed, because it may be powershell.exe or pwsh
# and only one of them is on PATH.
function Get-HostExecutable {
	try {
		$p = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
		if ($p) { return $p }
	} catch {
		# Some hardened hosts deny MainModule. Fall through to PATH.
	}
	foreach ($name in @('pwsh', 'powershell')) {
		$c = Get-Command $name -ErrorAction SilentlyContinue
		if ($c) { return $c.Source }
	}
	Stop-WithError 'cannot find the PowerShell executable to run radar.ps1 with'
}

function Resolve-LatestVersion {
	if ($env:HULUD_VERSION) { return ($env:HULUD_VERSION -replace '^v', '') }
	try {
		$r = Invoke-RestMethod -Uri $ApiLatest -UseBasicParsing -TimeoutSec 30
		if ($r.tag_name) { return ($r.tag_name -replace '^v', '') }
	} catch {
		# Rate limited, offline, or behind a proxy that rewrites the response. The
		# caller falls back to the cache and says so.
	}
	return $null
}

# The most recently used cached version, if any. Most recently used rather than
# highest, because comparing version strings correctly is more code than this is
# worth and the newest install is the one that was resolved most recently.
function Get-NewestCached {
	$root = Get-CacheRoot
	if (-not (Test-Path -LiteralPath $root)) { return $null }
	$dirs = Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue |
		Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'radar.ps1') } |
		Sort-Object LastWriteTime -Descending
	if ($dirs) { return $dirs[0].Name }
	return $null
}

function Install-Release {
	param([string]$Version, [string]$Destination)

	$root = Get-CacheRoot
	$base = "shai-hulud-radar-$Version"
	$archive = "$base.zip"
	if (-not (Test-Path -LiteralPath $root)) {
		$null = New-Item -ItemType Directory -Path $root -Force
	}
	$tmp = Join-Path $root (".tmp." + [System.Diagnostics.Process]::GetCurrentProcess().Id)
	if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force }
	$null = New-Item -ItemType Directory -Path $tmp -Force

	$zip = Join-Path $tmp $archive
	$sumFile = Join-Path $tmp "$archive.sha256"

	try {
		if ($env:HULUD_ASSET_DIR) {
			Write-Note "taking $archive from $($env:HULUD_ASSET_DIR)"
			Copy-Item -LiteralPath (Join-Path $env:HULUD_ASSET_DIR $archive) -Destination $zip
			$localSum = Join-Path $env:HULUD_ASSET_DIR "$archive.sha256"
			if (Test-Path -LiteralPath $localSum) { Copy-Item -LiteralPath $localSum -Destination $sumFile }
		} else {
			# The zip rather than the tar.gz: 5.1 Expand-Archive cannot read a
			# gzipped tar, and tar.exe only exists on Windows 10 1803 and later.
			Write-Note "downloading $archive"
			try {
				Invoke-WebRequest -Uri "$Download/v$Version/$archive" -OutFile $zip -UseBasicParsing -TimeoutSec 300
			} catch {
				Stop-WithError "cannot download $Download/v$Version/$archive -- releases before 1.9.0 publish no archive, so pin a newer HULUD_VERSION or clone the repository"
			}
			try {
				Invoke-WebRequest -Uri "$Download/v$Version/$archive.sha256" -OutFile $sumFile -UseBasicParsing -TimeoutSec 60
			} catch {
				Stop-WithError "no checksum published for v$Version -- refusing to unpack an archive that cannot be verified"
			}
		}

		# Verify before unpacking, not after. An archive that fails here is never
		# written into the cache, so the next run retries cleanly rather than
		# running whatever arrived.
		if (Test-Path -LiteralPath $sumFile) {
			$expected = ((Get-Content -LiteralPath $sumFile -Raw).Trim() -split '\s+')[0]
			$got = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
			if ($got -ne $expected.ToUpperInvariant() -and $got -ne $expected) {
				Stop-WithError "checksum mismatch for ${archive}: expected $expected, got $got"
			}
			Write-Note 'checksum verified'
		} elseif ($env:HULUD_SKIP_VERIFY -eq '1') {
			Write-Note 'no checksum file -- proceeding unverified because HULUD_SKIP_VERIFY=1'
		} else {
			Stop-WithError "no checksum file beside $archive -- refusing to unpack an archive that cannot be verified"
		}

		# Read the entry list before extracting, and refuse anything outside the one
		# directory the archive is supposed to contain.
		#
		# The checksum does not make this unnecessary. It proves the archive is the
		# one published beside that .sha256 -- corruption and interference in transit
		# -- and nothing more, because whoever could replace the archive could
		# replace the sum with it. Expand-Archive is understood to reject traversal
		# itself, but "understood to" is not an assertion, and get.sh checks the same
		# thing for the tarball.
		Add-Type -AssemblyName System.IO.Compression.FileSystem
		$zipFile = [System.IO.Compression.ZipFile]::OpenRead($zip)
		try {
			foreach ($entry in $zipFile.Entries) {
				$name = $entry.FullName -replace '\\', '/'
				if ($name -notlike "$base/*" -or $name -like '*../*') {
					Stop-WithError "$archive holds a member outside $base/ -- refusing to extract it: $name"
				}
			}
		} finally {
			$zipFile.Dispose()
		}

		Expand-Archive -LiteralPath $zip -DestinationPath $tmp -Force
		$unpacked = Join-Path $tmp $base
		if (-not (Test-Path -LiteralPath (Join-Path $unpacked 'radar.ps1'))) {
			Stop-WithError "$archive does not contain $base\radar.ps1 -- the archive layout changed"
		}

		# Rename into place, so an interrupted download can never leave a half-tree
		# that the next run mistakes for a cache hit. A concurrent run that got
		# there first wins; both trees are the same verified archive.
		#
		# The move is guarded rather than only preceded by a Test-Path: another run
		# can create the destination between the two, and with
		# ErrorActionPreference = 'Stop' that throws and kills a bootstrap whose
		# work had in fact succeeded. get.sh tolerates the same race; this now
		# matches it.
		if (Test-Path -LiteralPath $Destination) {
			Write-Note 'another run installed this version first, using it'
		} else {
			try {
				Move-Item -LiteralPath $unpacked -Destination $Destination
			} catch {
				if (Test-Path -LiteralPath $Destination) {
					Write-Note 'another run installed this version first, using it'
				} else {
					Stop-WithError "cannot move the unpacked release into ${Destination}: $($_.Exception.Message)"
				}
			}
		}
	} finally {
		if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
	}
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

$exe = Get-HostExecutable
$version = Resolve-LatestVersion

if (-not $version) {
	# Offline, or rate limited. Running the newest cached copy beats refusing to
	# scan, and the engine's own engine-age finding reports how old it is.
	$version = Get-NewestCached
	if ($version) {
		Write-Note "cannot reach GitHub to resolve the newest release -- running the cached $version instead"
	} else {
		# Two very different causes, and blaming the network for the other one sends
		# people to check their proxy when the repository simply has no release yet.
		# That was the state on the day this script was written.
		Stop-WithError 'cannot resolve a release to install, and nothing is cached. Either GitHub is unreachable from here, or the repository has no published release yet -- check https://github.com/unic/shai-hulud-radar/releases and clone it if that page is empty. Pin a known version with HULUD_VERSION, or point HULUD_CACHE at a populated cache'
	}
}

if ($version -notmatch '^[0-9A-Za-z._-]+$') {
	Stop-WithError "refusing version '$version': only letters, digits, dot, underscore and hyphen are allowed"
}

$dest = Join-Path (Get-CacheRoot) $version
$radar = Join-Path $dest 'radar.ps1'
if (Test-Path -LiteralPath $radar) {
	Write-Note "using the cached $version"
} else {
	Install-Release -Version $version -Destination $dest
}

# The seed list in the archive covers 42 confirmed versions out of roughly 1,381,
# so a scan without -Update misses almost every version match. The engine reports a
# seed-only list as a finding, but a one-liner should not need a second line to be
# correct.
$meta = Join-Path (Join-Path $dest 'iocs') 'packages-merged.meta'
if ($env:HULUD_NO_UPDATE -ne '1') {
	$stale = $true
	if (Test-Path -LiteralPath $meta) {
		$stale = ((Get-Date) - (Get-Item -LiteralPath $meta).LastWriteTime).TotalDays -gt 6
	}
	if ($stale) {
		Write-Note 'refreshing the compromised package list'
		# Both streams go to stderr, because -Update writes progress on stdout and
		# stdout belongs to the report.
		& $exe -NoProfile -File $radar -Update 2>&1 | ForEach-Object { [Console]::Error.WriteLine($_) }
		if ($LASTEXITCODE -ne 0) {
			Write-Note 'the refresh reached no feed -- the scan will use the seed list and will say so in its report'
		}
	}
}

Write-Note "running radar.ps1 $version from $dest"
& $exe -NoProfile -File $radar @args
exit $LASTEXITCODE
