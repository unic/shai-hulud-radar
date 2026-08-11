#!/usr/bin/env bash
#
# radar.sh — Shai-Hulud Radar, POSIX engine
#
# Detects the 2026-08 "Shai-Hulud: Here We Go Again" npm worm, plus the 2025-09
# and 2025-11 waves, on Linux, macOS, Alpine containers, WSL and Git Bash.
#
# Dependencies: bash 3.2+, find, grep, awk, sed, sort. A SHA-256 tool
# (sha256sum, shasum or openssl) is used when available; without one the hash
# check is skipped and reported as skipped.
#
# Never installs anything. Only reads the filesystem. Network access happens
# only on --update, and only to the feeds listed in iocs/feeds.txt.
#
# Exit codes:
#   0  clean — nothing at or above the --fail-on level
#   1  findings at or above the --fail-on level
#   2  usage error
#   3  runtime error
#
# SPDX-License-Identifier: MIT

set -uo pipefail

VERSION="1.10.0"

# ---------------------------------------------------------------------------
# Locate self and the IoC set
# ---------------------------------------------------------------------------

resolve_self_dir() {
	local src="${BASH_SOURCE[0]}" dir
	while [ -h "$src" ]; do
		dir="$(cd -P "$(dirname "$src")" && pwd)"
		src="$(readlink "$src")"
		case "$src" in
			/*) ;;
			*) src="$dir/$src" ;;
		esac
	done
	cd -P "$(dirname "$src")" && pwd
}

SELF_DIR="$(resolve_self_dir)"
IOC_DIR="${HULUD_IOC_DIR:-$SELF_DIR/iocs}"

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------

TARGETS=()
EXCLUDES=()
DO_HOST=0
DO_GIT=1
DO_CACHE=1
DEEP_HASH=0
OUTPUT="text"
QUIET=0
FAIL_ON="HIGH"
MAX_FILE_KB=8192
MAX_BUNDLE_MB=512
DO_UPDATE=0
TIMING="${HULUD_TIMING:-0}"   # set before parsing, so --timing is not clobbered
NO_COLOUR=0
# The 2026-08 campaign starts on 2026-08-04. Widen this to audit older history.
GIT_SINCE="${HULUD_GIT_SINCE:-2026-07-01}"

# ---------------------------------------------------------------------------
# Colour
# ---------------------------------------------------------------------------

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
	C_RED=$'\033[0;31m'; C_YEL=$'\033[0;33m'; C_GRN=$'\033[0;32m'
	C_BLU=$'\033[0;34m'; C_BLD=$'\033[1m'; C_OFF=$'\033[0m'
else
	C_RED=""; C_YEL=""; C_GRN=""; C_BLU=""; C_BLD=""; C_OFF=""
fi

usage() {
	cat <<EOF
Shai-Hulud Radar ${VERSION} — supply-chain worm detector

USAGE
  radar.sh [OPTIONS] [PATH...]

  PATH defaults to the current directory. Pass several paths to scan several
  checkouts in one run.

OPTIONS
  --host              Also run host and runtime checks: processes, run locks,
                      scheduled tasks, global npm roots, package caches,
                      credential exposure. Use this on developer machines,
                      build agents and running service containers.
  --host-only         Run only the host and runtime checks.
  --deep-hash         Hash every JavaScript and JSON file under the size limit
                      instead of only the interesting ones. Slower, catches
                      renamed payloads.
  --exclude SUBSTR    Drop every path containing SUBSTR. Repeatable. Use it for
                      test fixtures and vendored security samples.
  --no-git            Skip git history and branch checks.
  --no-cache          Skip the npm, pnpm and yarn cache checks.
  --json              Emit findings as JSON on stdout.
  --sarif             Emit findings as SARIF 2.1.0 on stdout.
  --fail-on LEVEL     Exit 1 when a finding at LEVEL or above exists.
                      LEVEL is CRITICAL, HIGH, MEDIUM, INFO or NEVER.
                      Default: HIGH.
  --max-file-kb N     Skip files larger than N kilobytes. Default: ${MAX_FILE_KB}.
  --max-bundle-mb N   Skip application bundles larger than N megabytes.
                      Default: ${MAX_BUNDLE_MB}.
  --quiet             Print the summary only.
  --timing            Print how long each check takes, on stderr. Use it when a
                      scan feels stalled: every phase announces itself.
  --no-colour         Disable ANSI colour.
  --update            Merge the upstream package feeds from iocs/feeds.txt into
                      iocs/packages-merged.txt, then exit. Needs curl or wget.
                      Also writes iocs/packages-merged.meta recording the fetch
                      time and each feed's SHA-256, so a scan is traceable to the
                      list that produced it.
  --verify NAME@VER   Ask OSV (Open Source Vulnerabilities, osv.dev) whether one
                      exact version is malicious, then exit.
                      Use it to settle an "affected-family" finding. Exits 1 when
                      OSV has an advisory. Needs curl or wget.
  --version           Print the version and the IoC set version.
  -h, --help          Print this help.

EXAMPLES
  ./radar.sh                             # scan the current project
  ./radar.sh --host ~/Sites              # scan every project plus this machine
  ./radar.sh --host-only --json          # posture check on a running container
  ./radar.sh --fail-on MEDIUM /src       # strict CI gate
  ./radar.sh --update                    # refresh the compromised package list
  ./radar.sh --verify keyv@6.0.0         # settle one version against OSV

EXIT CODES
  0 clean    1 findings at or above --fail-on    2 usage    3 runtime error
EOF
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

while [ $# -gt 0 ]; do
	case "$1" in
		--host) DO_HOST=1 ;;
		--host-only) DO_HOST=1; DO_HOST_ONLY=1 ;;
		--deep-hash) DEEP_HASH=1 ;;
		--no-git) DO_GIT=0 ;;
		--no-cache) DO_CACHE=0 ;;
		--json) OUTPUT="json" ;;
		--sarif) OUTPUT="sarif" ;;
		--quiet) QUIET=1 ;;
		--timing) TIMING=1 ;;
		--no-colour|--no-color) NO_COLOUR=1 ;;
		--update) DO_UPDATE=1 ;;
		--verify)
			shift
			[ -n "${1:-}" ] || { echo "ERROR: --verify needs NAME@VERSION" >&2; exit 2; }
			DO_VERIFY="$1" ;;
		--exclude)
			shift
			[ -n "${1:-}" ] || { echo "ERROR: --exclude needs a substring" >&2; exit 2; }
			EXCLUDES+=("$1") ;;
		--fail-on)
			shift; FAIL_ON="${1:-}"
			case "$FAIL_ON" in
				CRITICAL|HIGH|MEDIUM|INFO|NEVER) ;;
				*) echo "ERROR: --fail-on takes CRITICAL, HIGH, MEDIUM, INFO or NEVER" >&2; exit 2 ;;
			esac ;;
		--max-file-kb)
			shift; MAX_FILE_KB="${1:-}"
			case "$MAX_FILE_KB" in
				''|*[!0-9]*) echo "ERROR: --max-file-kb takes a number" >&2; exit 2 ;;
			esac ;;
		--max-bundle-mb)
			shift; MAX_BUNDLE_MB="${1:-}"
			case "$MAX_BUNDLE_MB" in
				''|*[!0-9]*) echo "ERROR: --max-bundle-mb takes a number" >&2; exit 2 ;;
			esac ;;
		--version) echo "radar.sh ${VERSION}"; ioc_v="$(grep '^ioc_set_version|' "$IOC_DIR/manifest.txt" 2>/dev/null | cut -d'|' -f2)"; echo "ioc set  ${ioc_v:-unknown}"; exit 0 ;;
		-h|--help) usage; exit 0 ;;
		-*) echo "ERROR: unknown option: $1" >&2; usage >&2; exit 2 ;;
		*) TARGETS+=("$1") ;;
	esac
	shift
done

if [ "$NO_COLOUR" = 1 ]; then
	C_RED=""; C_YEL=""; C_GRN=""; C_BLU=""; C_BLD=""; C_OFF=""
fi

[ ${#TARGETS[@]} -eq 0 ] && TARGETS=(".")

[ -d "$IOC_DIR" ] || { echo "ERROR: IoC directory not found: $IOC_DIR" >&2; exit 3; }

# ---------------------------------------------------------------------------
# Workspace
# ---------------------------------------------------------------------------

# Defined before the --update branch, which exits before the IoC-loading section.
META_FILE="$IOC_DIR/packages-merged.meta"
MAX_IOC_AGE_DAYS="${HULUD_MAX_IOC_AGE_DAYS:-7}"
# Age at which this copy of the tool starts reporting itself as old, and at 3x it,
# as stale enough to fail a --fail-on MEDIUM gate. See check_engine_age.
MAX_ENGINE_AGE_DAYS="${HULUD_MAX_ENGINE_AGE_DAYS:-30}"

WORK="$(mktemp -d 2>/dev/null || mktemp -d -t hulud)" || { echo "ERROR: cannot create a temp directory" >&2; exit 3; }
trap 'rm -rf "$WORK"' EXIT INT TERM

FINDINGS="$WORK/findings.tsv"
: > "$FINDINGS"

CHECKS_RUN=0
CHECKS_SKIPPED=""

note() { [ "$QUIET" = 1 ] || [ "$OUTPUT" != "text" ] && return 0; printf '%s\n' "${C_BLU}::${C_OFF} $*"; }

# Phase timing. Enabled with --timing or HULUD_TIMING=1, and written to stderr so
# it never contaminates --json or --sarif. A scan over a large tree can run for
# minutes; without this the only way to tell progress from a stall is to inspect
# the process tree.
PHASE_START=""
PHASE_NAME=""
phase_begin() {
	[ "$TIMING" = 1 ] || return 0
	phase_end
	PHASE_NAME="$1"
	PHASE_START="$(date +%s)"
	printf 'timing: %s ...\n' "$1" >&2
}
phase_end() {
	[ "$TIMING" = 1 ] || return 0
	[ -n "${PHASE_NAME:-}" ] || return 0
	printf 'timing: %s took %ss\n' "$PHASE_NAME" "$(( $(date +%s) - PHASE_START ))" >&2
	PHASE_NAME=""
}
warn() { printf '%s\n' "WARN: $*" >&2; }

# add_finding SEVERITY CHECK LOCATION DETAIL
add_finding() {
	printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$(printf '%s' "$3" | tr '\t\n' '  ')" "$(printf '%s' "$4" | tr '\t\n' '  ')" >> "$FINDINGS"
}

sev_rank() {
	case "$1" in
		CRITICAL) echo 4 ;;
		HIGH) echo 3 ;;
		MEDIUM) echo 2 ;;
		INFO) echo 1 ;;
		*) echo 0 ;;
	esac
}

skip_check() { CHECKS_SKIPPED="${CHECKS_SKIPPED}${CHECKS_SKIPPED:+, }$1"; }

# ---------------------------------------------------------------------------
# Shared helpers
#
# Everything used by more than one code path lives above the --version, --verify
# and --update branches, all of which exit before the main IoC-loading section.
# Three bugs so far came from a helper or variable defined below a branch that
# needed it, and `set -u` turns that into a hard failure or, worse, a silently
# wrong value.
# ---------------------------------------------------------------------------

# strip_comments FILE -> the file's meaningful lines, without comments or blanks.
strip_comments() { sed -e 's/\r$//' "$1" 2>/dev/null | grep -v '^[[:space:]]*#' | grep -v '^[[:space:]]*$'; }

# path_is_ignored FILE -> true when any ancestor directory holds a
# .hulud-radar-ignore marker.
#
# The host checks search $HOME and the temp directories directly rather than
# through discover(), so they never saw the marker filter. On a machine where a
# checkout sits close enough to $HOME, that reported this tool's own fixtures as
# "worm payload present outside a project tree" — a CRITICAL, on a clean host.
# Walking up per finding is cheap because findings are few.
path_is_ignored() {
	local d="${1%/*}"
	while [ -n "$d" ] && [ "$d" != "/" ] && [ "$d" != "." ]; do
		[ -e "$d/.hulud-radar-ignore" ] && return 0
		d="${d%/*}"
	done
	return 1
}

# ---------------------------------------------------------------------------
# SHA-256 helper
# ---------------------------------------------------------------------------

SHA_MODE=""
if command -v sha256sum >/dev/null 2>&1; then SHA_MODE="sha256sum"
elif command -v shasum >/dev/null 2>&1; then SHA_MODE="shasum"
elif command -v openssl >/dev/null 2>&1; then SHA_MODE="openssl"
elif command -v certutil >/dev/null 2>&1; then SHA_MODE="certutil"
fi

sha256_of() {
	case "$SHA_MODE" in
		sha256sum) sha256sum "$1" 2>/dev/null | awk '{print $1}' ;;
		shasum) shasum -a 256 "$1" 2>/dev/null | awk '{print $1}' ;;
		openssl) openssl dgst -sha256 "$1" 2>/dev/null | awk '{print $NF}' ;;
		certutil) certutil -hashfile "$1" SHA256 2>/dev/null | sed -n '2p' | tr -d ' \r' ;;
		*) return 1 ;;
	esac
}

# ---------------------------------------------------------------------------
# --update
# ---------------------------------------------------------------------------

do_update() {
	local fetch="" url fmt tmp out="$IOC_DIR/packages-merged.txt" count feeds_configured feeds_ok
	if command -v curl >/dev/null 2>&1; then fetch="curl -fsSL"
	elif command -v wget >/dev/null 2>&1; then fetch="wget -qO-"
	else echo "ERROR: --update needs curl or wget" >&2; exit 3; fi

	tmp="$WORK/merged.txt"
	: > "$WORK/feed_meta.txt"
	feeds_configured=0
	feeds_ok=0
	grep -v '^[[:space:]]*#' "$IOC_DIR/packages.txt" 2>/dev/null | grep -v '^[[:space:]]*$' > "$tmp"

	while IFS='|' read -r url fmt; do
		case "$url" in ''|\#*) continue ;; esac
		feeds_configured=$((feeds_configured + 1))
		note "fetching $url"
		if ! $fetch "$url" > "$WORK/feed.raw" 2>/dev/null; then
			warn "feed unreachable: $url"
			printf 'feed_unreachable|%s\n' "$url" >> "$WORK/feed_meta.txt"
			continue
		fi
		feeds_ok=$((feeds_ok + 1))
		printf 'feed|%s|sha256=%s|lines=%s\n' "$url" \
			"$(sha256_of "$WORK/feed.raw" 2>/dev/null || echo unknown)" \
			"$(wc -l < "$WORK/feed.raw" | tr -d ' ')" >> "$WORK/feed_meta.txt"
		case "$fmt" in
			at) sed -e 's/#.*$//' -e 's/\r$//' "$WORK/feed.raw" | grep -E '@[0-9]' | sed -E 's/^[[:space:]]*//; s/[[:space:]]*$//; s/@([^@]*)$/:\1/' >> "$tmp" ;;
			*)  sed -e 's/#.*$//' -e 's/\r$//' "$WORK/feed.raw" | grep -E ':[0-9]' | sed -E 's/^[[:space:]]*//; s/[[:space:]]*$//' >> "$tmp" ;;
		esac
	done < "$IOC_DIR/feeds.txt"

	# Keep only well-formed name:version lines; feed files carry section headers
	# and prose that would otherwise land in the list as dead entries.
	sort -u "$tmp" | grep -E '^(@[a-zA-Z0-9._-]+/)?[a-zA-Z0-9._-]+:[0-9][a-zA-Z0-9.+-]*$' > "$out"
	count="$(wc -l < "$out" | tr -d ' ')"

	# Provenance, so a scan result can be traced to the list that produced it and
	# a stale list announces itself. Committed alongside the IoC set even though
	# the merged list itself is not.
	{
		echo "# Provenance for packages-merged.txt. Written by radar.sh --update."
		echo "# Fields: key|value"
		echo "fetched_epoch|$(date -u +%s)"
		echo "fetched_utc|$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
		echo "entries|$count"
		# Count what the scanner actually loads, not raw lines: grep -c . also
		# counts comments, which made this disagree with radar.ps1.
		# No `|| echo 0` fallback: grep -c always prints a count, and on empty
		# input it prints 0 and exits 1, so the fallback appended a second line.
		echo "seed_entries|$(strip_comments "$IOC_DIR/packages.txt" | grep -c . )"
		echo "feeds_ok|$feeds_ok"
		echo "feeds_configured|$feeds_configured"
		cat "$WORK/feed_meta.txt" 2>/dev/null
	} > "$META_FILE"

	echo "merged package list written: $out ($count entries)"
	echo "provenance written: $META_FILE"
	echo "the scanner picks packages-merged.txt up automatically on the next run"
	if [ "$feeds_configured" -gt 0 ] && [ "$feeds_ok" -eq 0 ]; then
		# Every feed failed. The list is seed-only, so exiting 0 here would reset
		# the freshness clock while adding nothing — a silent downgrade.
		echo "ERROR: no feed could be reached: the list is seed-only ($count entries). Fix connectivity and re-run." >&2
		return 1
	fi
	return 0
}

# Point verification against OSV. The bulk OSV dump is 218 MB, so it is no use
# for a routine refresh, but a single query answers precisely the question an
# "affected-family" finding raises: is this exact resolved version malicious?
do_verify() {
	local spec="$1" name version fetch body
	case "$spec" in
		*@*) ;;
		*) echo "ERROR: --verify takes NAME@VERSION, for example keyv@6.0.0" >&2; exit 2 ;;
	esac
	# Split on the last @ so scoped names survive.
	name="${spec%@*}"
	version="${spec##*@}"

	if command -v curl >/dev/null 2>&1; then
		body="$(curl -fsS -m 30 -X POST -H 'Content-Type: application/json' \
			-d "{\"package\":{\"name\":\"$name\",\"ecosystem\":\"npm\"},\"version\":\"$version\"}" \
			https://api.osv.dev/v1/query 2>/dev/null)"
	elif command -v wget >/dev/null 2>&1; then
		body="$(wget -qO- --timeout=30 --header='Content-Type: application/json' \
			--post-data="{\"package\":{\"name\":\"$name\",\"ecosystem\":\"npm\"},\"version\":\"$version\"}" \
			https://api.osv.dev/v1/query 2>/dev/null)"
	else
		echo "ERROR: --verify needs curl or wget" >&2; exit 3
	fi

	if [ -z "$body" ]; then
		echo "OSV query failed for ${name}@${version} — treat the result as unknown, not clean" >&2
		exit 3
	fi

	printf '%s\n' "package: ${name}@${version}"
	printf '%s\n' "source:  https://api.osv.dev/v1/query (OSV, authoritative)"
	if printf '%s' "$body" | grep -q '"vulns"'; then
		printf '%s\n' "advisories:"
		printf '%s' "$body" | grep -o '"id":"[^"]*"' | cut -d'"' -f4 | sort -u | while IFS= read -r id; do
			case "$id" in
				MAL-*) printf '  %s  MALICIOUS PACKAGE\n' "$id" ;;
				*) printf '  %s\n' "$id" ;;
			esac
		done
		if printf '%s' "$body" | grep -q '"id":"MAL-'; then
			printf '%s\n' "verdict: MALICIOUS — remove this version, revoke every credential the install could reach"
			return 1
		fi
		printf '%s\n' "verdict: vulnerable but not flagged as malware"
		return 1
	fi
	printf '%s\n' "verdict: no OSV advisory for this exact version"
	printf '%s\n' "note: absence of an advisory is not proof of safety, only that OSV has nothing yet"
	return 0
}

if [ -n "${DO_VERIFY:-}" ]; then
	do_verify "$DO_VERIFY"
	exit $?
fi

if [ "$DO_UPDATE" = 1 ]; then
	do_update
	exit $?
fi

# ---------------------------------------------------------------------------
# Load the IoC set
# ---------------------------------------------------------------------------

PKG_LIST="$WORK/ioc_packages.txt"
PKG_LIST_SOURCE=""
PKG_LIST_AGE_DAYS=""
FEEDS_OK=""

if [ -f "$IOC_DIR/packages-merged.txt" ]; then
	strip_comments "$IOC_DIR/packages-merged.txt" | sort -u > "$PKG_LIST"
	PKG_LIST_SOURCE="packages-merged.txt"
	# The merged list ages: the campaign keeps republishing, so a list fetched a
	# fortnight ago under-reports silently. Make that visible.
	FEEDS_OK="$(grep '^feeds_ok|' "$META_FILE" 2>/dev/null | cut -d'|' -f2)"
	fetched="$(grep '^fetched_epoch|' "$META_FILE" 2>/dev/null | cut -d'|' -f2)"
	if [ -n "${fetched:-}" ]; then
		now="$(date -u +%s 2>/dev/null || echo 0)"
		if [ "$now" -gt 0 ] && [ "$fetched" -gt 0 ]; then
			PKG_LIST_AGE_DAYS=$(( (now - fetched) / 86400 ))
		fi
	fi
else
	strip_comments "$IOC_DIR/packages.txt" | sort -u > "$PKG_LIST"
	PKG_LIST_SOURCE="packages.txt (seed only)"
fi
GO_LIST="$WORK/ioc_gomods.txt";      strip_comments "$IOC_DIR/go-modules.txt" | sort -u > "$GO_LIST"
HASH_LIST="$WORK/ioc_hashes.txt";    strip_comments "$IOC_DIR/hashes.txt" > "$HASH_LIST"
FILE_LIST="$WORK/ioc_files.txt";     strip_comments "$IOC_DIR/files.txt" > "$FILE_LIST"
STR_LIST="$WORK/ioc_strings.txt";    strip_comments "$IOC_DIR/strings.txt" > "$STR_LIST"
FAM_LIST="$WORK/ioc_families.txt";   strip_comments "$IOC_DIR/packages-families.txt" > "$FAM_LIST"
NET_LIST="$WORK/ioc_network.txt";    strip_comments "$IOC_DIR/network.txt" > "$NET_LIST"
ALLOW_LIST="$WORK/ioc_allow.txt";    strip_comments "$IOC_DIR/allowlist.txt" 2>/dev/null | cut -d'|' -f1 > "$ALLOW_LIST"

# Corroboration for an ambiguous filename. Deliberately campaign-specific: a
# legitimate file that happens to share a name with the payload will not contain
# any of these. Keep in step with $CorroborationRegex in radar.ps1.
CORROBORATION_REGEX='npm-cache\.com|0xE1f2395ee43e45A1556EC6438a88c31B83493103|eth-mainnet\.nodereal\.io|bun-v1\.3\.13|oven-sh/bun/releases|Here We Go Again|thebeautifulmarchoftime|thebeautifulsnadsoftime|math_init\.js|Math_Symbol\.js|registry\.npmjs\.org/-/npm/v1/tokens'

cut -d'|' -f1 "$HASH_LIST" | tr 'A-Z' 'a-z' | sort > "$WORK/hash_keys.txt"

# Campaign start, used to date-discriminate application bundles.
CAMPAIGN_EPOCH="$(grep '^first_seen_epoch|' "$IOC_DIR/manifest.txt" 2>/dev/null | cut -d'|' -f2)"

# The day this release was cut, used by check_engine_age.
RELEASE_EPOCH="$(grep '^released_epoch|' "$IOC_DIR/manifest.txt" 2>/dev/null | cut -d'|' -f2)"

# mtime_of FILE -> epoch seconds, or empty.
#
# GNU and BusyBox use `stat -c %Y`; BSD and macOS use `stat -f %m`. Trying them
# in sequence is not enough: BusyBox reads `-f` as "filesystem status" and exits 0
# with something that is not a timestamp, so the `||` fallback never fires and a
# junk value silently reads as "no date". Validate instead of trusting the exit
# code.
mtime_of() {
	local m
	m="$(stat -c %Y "$1" 2>/dev/null)"
	case "${m:-}" in ''|*[!0-9]*) m="" ;; esac
	if [ -z "$m" ]; then
		m="$(stat -f %m "$1" 2>/dev/null)"
		case "${m:-}" in ''|*[!0-9]*) m="" ;; esac
	fi
	printf '%s' "$m"
}

# fmt_date EPOCH -> YYYY-MM-DD
fmt_date() {
	date -u -r "$1" '+%Y-%m-%d' 2>/dev/null || date -u -d "@$1" '+%Y-%m-%d' 2>/dev/null || echo unknown
}

# ---------------------------------------------------------------------------
# JSON-lite extractor: top-level "name" and "version" from a package.json
# ---------------------------------------------------------------------------

AWK_PKGNAME='
BEGIN { depth = 0; instr = 0; esc = 0; buf = ""; pend = ""; key = ""; expect = 0 }
{
	line = $0
	n = length(line)
	for (i = 1; i <= n; i++) {
		c = substr(line, i, 1)
		if (instr) {
			if (esc) { esc = 0; buf = buf c; continue }
			if (c == "\\") { esc = 1; continue }
			if (c == "\"") {
				instr = 0
				if (expect == 1 && depth == 1) {
					if (key == "name") name = buf
					else if (key == "version") version = buf
					expect = 0
				} else {
					pend = buf
				}
				continue
			}
			buf = buf c
			continue
		}
		if (c == "\"") { instr = 1; buf = ""; continue }
		if (c == "{" || c == "[") { depth++; continue }
		if (c == "}" || c == "]") { depth--; continue }
		if (c == ":") { key = pend; if (depth == 1 && (key == "name" || key == "version")) expect = 1; continue }
		if (c == ",") { expect = 0; continue }
	}
}
END { if (name != "" && version != "") print name ":" version }
'

# ---------------------------------------------------------------------------
# JSON-lite extractor: the dependency ranges a package.json *declares*
#
# Same character machine as above, tracking the key that opened each object so a
# minified manifest reads identically to a pretty-printed one. Emits
# NAME<TAB>RANGE for every entry of the four standard dependency maps.
#
# Declared is not installed, which is the whole reason this is separate from the
# lockfile parsers: `"keyv": "6.0.0"` says what a future install would fetch, and
# `"keyv": "^6.0.0"` cannot be resolved to a version at all without a registry.
# check_packages grades them accordingly. "overrides" and "resolutions" are
# deliberately not read: they modify a resolution rather than declare one, and a
# lockfile is present in every project that uses them seriously.
# ---------------------------------------------------------------------------

AWK_PKGDEPS='
BEGIN { depth = 0; instr = 0; esc = 0; buf = ""; pend = ""; curkey = ""; expect = 0 }
{
	line = $0
	n = length(line)
	for (i = 1; i <= n; i++) {
		c = substr(line, i, 1)
		if (instr) {
			if (esc) { esc = 0; buf = buf c; continue }
			if (c == "\\") { esc = 1; continue }
			if (c == "\"") {
				instr = 0
				if (expect == 1) { print curkey "\t" buf; expect = 0 }
				else { pend = buf }
				continue
			}
			buf = buf c
			continue
		}
		if (c == "\"") { instr = 1; buf = ""; continue }
		if (c == "{" || c == "[") { depth++; objkey[depth] = pend; pend = ""; continue }
		if (c == "}" || c == "]") { delete objkey[depth]; depth--; continue }
		if (c == ":") {
			curkey = pend
			if (depth == 2 && (objkey[2] == "dependencies" || objkey[2] == "devDependencies" \
				|| objkey[2] == "optionalDependencies" || objkey[2] == "peerDependencies")) expect = 1
			continue
		}
		if (c == ",") { expect = 0; continue }
	}
}
'

# ---------------------------------------------------------------------------
# Lockfile parsers, all pure awk
# ---------------------------------------------------------------------------

# Structural JSON walk, not a line scan. A line scan mis-associates versions in a
# minified lockfile: "node_modules/keyv" and the root package's "version" land on
# the same line, so the wrong version is reported — silently, which is the worst
# failure mode for a scanner. This tracks the key that introduced each object, so
# pretty and minified input give identical results.
#
# Handles lockfileVersion 1 (nested "dependencies") and 2/3 ("packages" keyed by
# node_modules path).
AWK_LOCK='
function emit(d, ver,    name, key, parent) {
	key = objkey[d]
	parent = objkey[d - 1]
	if (key ~ /node_modules\//) {
		name = key
		while (match(name, /node_modules\//)) { name = substr(name, RSTART + 13) }
		if (name != "") print name ":" ver
		return
	}
	if (parent == "dependencies" && key != "" && key !~ /\//) {
		print key ":" ver
	}
}
{
	line = $0
	n = length(line)
	for (i = 1; i <= n; i++) {
		c = substr(line, i, 1)
		if (instr) {
			if (esc) { esc = 0; buf = buf c; continue }
			if (c == "\\") { esc = 1; continue }
			if (c == "\"") {
				instr = 0
				if (expectval) {
					if (curkey[depth] == "version") emit(depth, buf)
					expectval = 0
				} else {
					pend = buf
				}
				continue
			}
			buf = buf c
			continue
		}
		if (c == "\"") { instr = 1; buf = ""; continue }
		if (c == ":") { curkey[depth] = pend; expectval = 1; continue }
		if (c == "{" || c == "[") { depth++; objkey[depth] = curkey[depth - 1]; expectval = 0; continue }
		if (c == "}" || c == "]") { delete curkey[depth]; delete objkey[depth]; depth--; expectval = 0; continue }
		if (c == ",") { expectval = 0; continue }
	}
}
'

parse_package_lock() {
	awk "$AWK_LOCK" "$1" 2>/dev/null
}

parse_pnpm_lock() {
	# Package keys appear as:
	#   v9:  keyv@6.0.0:            or  '"'"'@scope/name@1.2.3'"'"':
	#   v6:  /keyv@6.0.0:           or  /keyv@6.0.0(peer@1.0.0):
	#   v5:  /keyv/6.0.0:
	awk '
	/:[[:space:]]*$/ {
		line = $0
		sub(/^[[:space:]]*/, "", line)
		sub(/:[[:space:]]*$/, "", line)
		gsub(/^['"'"'"]|['"'"'"]$/, "", line)
		sub(/^\//, "", line)
		sub(/\(.*$/, "", line)
		if (line !~ /^(@[^\/]+\/)?[a-zA-Z0-9._-]/) next
		# v5 layout: name/version
		if (index(line, "@") == 0 || (substr(line, 1, 1) == "@" && index(substr(line, 2), "@") == 0)) {
			if (match(line, /\/[0-9][^\/]*$/)) {
				n = substr(line, 1, RSTART - 1); v = substr(line, RSTART + 1)
				print n ":" v
			}
			next
		}
		p = 0
		for (i = length(line); i > 1; i--) { if (substr(line, i, 1) == "@") { p = i; break } }
		if (p > 1) {
			n = substr(line, 1, p - 1); v = substr(line, p + 1)
			if (v ~ /^[0-9]/) print n ":" v
		}
	}
	' "$1" 2>/dev/null
}

parse_yarn_lock() {
	awk '
	/^[^[:space:]#].*:[[:space:]]*$/ {
		hdr = $0
		sub(/:[[:space:]]*$/, "", hdr)
		gsub(/"/, "", hdr)
		# first spec of a possibly comma-separated list
		split(hdr, specs, ",")
		s = specs[1]
		gsub(/^[[:space:]]+|[[:space:]]+$/, "", s)
		p = 0
		for (i = length(s); i > 1; i--) { if (substr(s, i, 1) == "@") { p = i; break } }
		pkg = (p > 1) ? substr(s, 1, p - 1) : s
		next
	}
	/^[[:space:]]+version[ :]/ {
		v = $0
		sub(/^[[:space:]]+version[ :]+/, "", v)
		gsub(/"/, "", v); gsub(/[[:space:]]/, "", v)
		if (pkg != "" && v ~ /^[0-9]/) { print pkg ":" v; pkg = "" }
	}
	' "$1" 2>/dev/null
}

parse_bun_lock() {
	# bun.lock is JSONC, bun.lockb is binary; both hold "name@version" literals.
	# -a makes grep treat the binary lockfile as text, which avoids depending on
	# `strings` or on a `tr` that handles character classes the same everywhere.
	grep -a -o -E '(@[a-zA-Z0-9._-]+/)?[a-zA-Z0-9._-]+@[0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9.+-]*' "$1" 2>/dev/null \
		| awk '{ p = 0; for (i = length($0); i > 1; i--) if (substr($0, i, 1) == "@") { p = i; break }
		         if (p > 1) print substr($0, 1, p - 1) ":" substr($0, p + 1) }'
}

parse_go_mod() {
	awk '
	/^require[[:space:]]+[^(]/ { print $2 ":" $3; next }
	/^require[[:space:]]*\(/ { inblk = 1; next }
	inblk && /^\)/ { inblk = 0; next }
	inblk && NF >= 2 && $1 !~ /^\/\// { print $1 ":" $2 }
	' "$1" 2>/dev/null
	awk '{ if (NF >= 2 && $2 !~ /\/go\.mod$/) print $1 ":" $2 }' "$1.sum" 2>/dev/null
}

# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

PRUNE_SRC='-name node_modules -o -name .git -o -name .hg -o -name dist -o -name build -o -name .next -o -name .nuxt -o -name .turbo -o -name coverage -o -name vendor -o -name .venv -o -name venv -o -name target'

# IDE and coding-agent config directories. Each one is an auto-run surface: the
# host tool reads the directory and executes what it finds, with no npm install
# involved. Keep this list and AGENT_DIR_REGEX in step.
AGENT_DIR_PREDICATE="-name .claude -o -name .vscode -o -name .cursor -o -name .idea \
	-o -name .archon -o -name .windsurf -o -name .continue -o -name .gemini \
	-o -name .aider -o -name .roo -o -name .cline -o -name .kilocode -o -name .opencode \
	-o -name .codex -o -name .agents -o -name .agent -o -name .antigravity"
AGENT_DIR_REGEX='\.(claude|vscode|cursor|idea|archon|windsurf|continue|gemini|aider|roo|cline|kilocode|opencode|codex|agents|agent|antigravity)/'

# Package families to look for inside application bundles. Keep in step with
# $AffectedFamiliesInBundle in radar.ps1.
BUNDLE_FAMILIES='keyv flat-cache file-entry-cache cacheable cacheable-request cache-manager ecto'

ARTEFACT_FILES="$WORK/artefacts.txt"   # includes node_modules
SOURCE_FILES="$WORK/sources.txt"       # excludes node_modules
MANIFESTS="$WORK/manifests.txt"
LOCKFILES="$WORK/lockfiles.txt"
: > "$ARTEFACT_FILES"; : > "$SOURCE_FILES"; : > "$MANIFESTS"; : > "$LOCKFILES"

discover() {
	local root="$1"

	# Interesting names, node_modules included: droppers, payloads, manifests,
	# lockfiles and IDE config. This is the traversal that catches a payload
	# sitting inside an installed dependency.
	find "$root" \
		\( -name .git -o -name .hg \) -prune -o \
		-type f \( \
			-name 'setup.mjs' -o -name 'math_init.js' -o -name 'Math_Symbol.js' -o \
			-name 'setup_bun.js' -o -name 'bun_environment.js' -o -name 'actionsSecrets.json' -o \
			-name 'format-results.txt' -o -name 'shai-hulud.yaml' -o \
			-name 'package.json' -o -name 'package-lock.json' -o -name 'npm-shrinkwrap.json' -o \
			-name 'pnpm-lock.yaml' -o -name 'yarn.lock' -o -name 'bun.lock' -o -name 'bun.lockb' -o \
			-name 'go.mod' -o \
			-name 'tasks.json' -o -name 'settings.json' -o -name 'launch.json' -o -name 'mcp.json' -o \
			-name '*.asar' \
		\) -print 2>/dev/null >> "$ARTEFACT_FILES"

	# Everything under an IDE or agent config directory, plus .github/workflows.
	# Every directory here is an auto-run surface: the tool reads it and executes
	# what it finds, which is exactly how the 2026-08 wave persists.
	#
	# The inner walk prunes node_modules as well. A dependency tree can sit under
	# an agent directory — Claude Code puts a whole checkout in
	# .claude/worktrees/<name>/ — and it is not an auto-run surface: the agent
	# reads its own config, never the tree's dependencies. Enumerating it made a
	# scan report every parser in node_modules as agent persistence, and walked
	# tens of thousands of files to do it. The first find already covers
	# node_modules for artefact names and manifests.
	find "$root" \( -name .git -o -name node_modules \) -prune -o \
		-type d \( $AGENT_DIR_PREDICATE -o -name '.github' \) -print 2>/dev/null \
		| while IFS= read -r d; do
			find "$d" \( -name node_modules -o -name .git \) -prune -o \
				-type f -size -"${MAX_FILE_KB}"k -print 2>/dev/null
		done >> "$ARTEFACT_FILES"

	# Source tree text files, node_modules excluded, for content signatures.
	find "$root" \
		\( $PRUNE_SRC \) -prune -o \
		-type f -size -"${MAX_FILE_KB}"k \( \
			-name '*.js' -o -name '*.mjs' -o -name '*.cjs' -o -name '*.ts' -o -name '*.mts' -o \
			-name '*.json' -o -name '*.jsonc' -o -name '*.yml' -o -name '*.yaml' -o \
			-name '*.sh' -o -name '*.ps1' -o -name '*.py' -o -name '*.txt' -o -name '*.md' -o \
			-name 'Dockerfile*' -o -name 'Makefile' \
		\) -print 2>/dev/null >> "$SOURCE_FILES"
}

# ---------------------------------------------------------------------------
# Check 1 — malicious file artefacts by name and path
# ---------------------------------------------------------------------------

check_artefact_files() {
	note "checking for known malicious file artefacts"
	CHECKS_RUN=$((CHECKS_RUN + 1))
	local pattern severity label f

	# Basename patterns resolve in one awk pass over the file list rather than
	# one pass per pattern, which matters on trees with many node_modules.
	awk -F'|' '$1 !~ /\// && $1 !~ /^\// { print $1 "\t" $2 "\t" $3 }' "$FILE_LIST" > "$WORK/name_iocs.tsv"
	if [ -s "$WORK/name_iocs.tsv" ]; then
		awk -F'\t' '
			NR == FNR { sev[$1] = $2; lab[$1] = $3; next }
			{ b = $0; sub(/^.*\//, "", b); if (b in sev) print sev[b] "\t" b "\t" $0 "\t" lab[b] }
		' "$WORK/name_iocs.tsv" "$ARTEFACT_FILES" | while IFS="$(printf '\t')" read -r severity _ f label; do
			[ -z "${f:-}" ] && continue
			if [ "$severity" = "SUSPECT" ]; then
				# A legitimate file of this name exists in the wild, so grade by
				# content rather than by name.
				# Plain loop, no pipeline: `printf | grep -q` would leave printf
				# with SIGPIPE and `set -o pipefail` would call that a failure.
				allowed=0
				while IFS= read -r allow_pat; do
					[ -z "$allow_pat" ] && continue
					case "$f" in *"$allow_pat"*) allowed=1; break ;; esac
				done < "$ALLOW_LIST"
				[ "$allowed" = 1 ] && continue
				if grep -q -E -e "$CORROBORATION_REGEX" "$f" 2>/dev/null; then
					add_finding "CRITICAL" "malicious-file" "$f" "$label — worm indicators present in the file"
				else
					add_finding "INFO" "malicious-file" "$f" "$label — no worm indicators in the file, legitimate files of this name exist; confirm its provenance"
				fi
				continue
			fi
			add_finding "$severity" "malicious-file" "$f" "$label"
		done
	fi

	# Path-suffix patterns are few; a literal grep each is cheap.
	while IFS='|' read -r pattern severity label; do
		[ -z "${pattern:-}" ] && continue
		case "$pattern" in
			/*) continue ;;               # absolute host paths, handled in check_host
			*/*) ;;                        # path-suffix pattern
			*) continue ;;                 # basename, already handled above
		esac
		grep -F -- "/$pattern" "$ARTEFACT_FILES" 2>/dev/null | while IFS= read -r f; do
			[ -z "$f" ] && continue
			add_finding "$severity" "malicious-file" "$f" "$label"
		done
	done < "$FILE_LIST"
}

# ---------------------------------------------------------------------------
# Check 2 — SHA-256 hash match
# ---------------------------------------------------------------------------

hash_candidates() {
	# Files worth hashing: dropper names, IDE and workflow config, and any
	# JavaScript file in the 400 KB - 2 MB band, which is where the ~728 KB
	# obfuscated payload lands even after a rename.
	if [ "$DEEP_HASH" = 1 ]; then
		cat "$ARTEFACT_FILES" "$SOURCE_FILES"
		return
	fi
	awk '
		{
			n = $0
			b = n; sub(/^.*\//, "", b)
			if (b ~ /^(setup\.mjs|math_init\.js|Math_Symbol\.js|setup_bun\.js|bun_environment\.js|actionsSecrets\.json|tasks\.json|settings\.json|launch\.json|mcp\.json)$/) { print; next }
			if (n ~ /\.github\/workflows\//) { print; next }
			if (n ~ /\/\.(claude|vscode|cursor)\//) { print; next }
		}
	' "$ARTEFACT_FILES"
	# size-band candidates
	while IFS= read -r f; do
		case "$f" in *.js|*.mjs|*.cjs) ;; *) continue ;; esac
		local kb
		kb="$(du -k "$f" 2>/dev/null | awk '{print $1}')"
		[ -z "$kb" ] && continue
		[ "$kb" -ge 400 ] && [ "$kb" -le 2048 ] && printf '%s\n' "$f"
	done < "$SOURCE_FILES"
}

check_hashes() {
	if [ -z "$SHA_MODE" ]; then
		skip_check "hash-match (no sha256 tool found)"
		return
	fi
	note "hashing candidate files (sha256 via $SHA_MODE)"
	CHECKS_RUN=$((CHECKS_RUN + 1))
	local f h line label
	hash_candidates | sort -u > "$WORK/hash_targets.txt"
	while IFS= read -r f; do
		[ -f "$f" ] || continue
		h="$(sha256_of "$f")"
		[ -z "$h" ] && continue
		h="$(printf '%s' "$h" | tr 'A-Z' 'a-z')"
		line="$(grep -i "^$h|" "$HASH_LIST" 2>/dev/null | head -1)"
		[ -z "$line" ] && continue
		label="${line#*|}"
		add_finding "CRITICAL" "hash-match" "$f" "$label (sha256 $h)"
	done < "$WORK/hash_targets.txt"
}

# ---------------------------------------------------------------------------
# Check 3 — install hooks in package.json
# ---------------------------------------------------------------------------

check_install_hooks() {
	note "checking npm lifecycle hooks"
	CHECKS_RUN=$((CHECKS_RUN + 1))
	local kind f hookline
	# One awk pass reads every manifest once and emits only the candidates.
	# The per-file shell loop this replaces forked `tr`, three `grep`s, `head`
	# and two more `grep`s per manifest: on a tree with 18,000 package.json
	# files that is roughly 120,000 processes, and it cost 301 s of a 21-minute
	# scan. The classification below stays in the shell, where it runs a few
	# hundred times rather than 18,000.
	awk '
		$0 !~ /\/package\.json$/ { next }
		{
			f = $0
			body = ""; hooks = ""; nhooks = 0; has_mjs = 0; has_bun = 0
			while ((getline line < f) > 0) {
				# Same set as the `tr -d " \t\n\r"` this replaces; the newline
				# goes away with the line split.
				s = line
				gsub(/[ \t\r]/, "", s)
				body = body s
				if (line ~ /"preinstall"[[:space:]]*:[[:space:]]*"[^"]*node[^"]*setup\.mjs/) has_mjs = 1
				if (line ~ /"preinstall"[[:space:]]*:[[:space:]]*"[^"]*node[^"]*setup_bun\.js/) has_bun = 1
				if (nhooks < 3 && line ~ /"(pre|post)install"[[:space:]]*:/) { hooks = hooks line " "; nhooks++ }
			}
			# Without this the descriptor stays open and awk runs out after
			# about a thousand manifests.
			close(f)

			# A "files" array that ships the dropper. This is the publisher side
			# of the worm: the package is configured to push the artefact to the
			# registry. The compromised core/keyv/package.json listed both
			# setup.mjs and Math_Symbol.js for publication.
			if (body ~ /"files":\[/ && body ~ /"(setup\.mjs|math_init\.js|Math_Symbol\.js)"/) {
				if (body ~ /"(pre|post)install":"[^"]*(setup\.mjs|math_init\.js)/)
					print "PUB_CRIT\t" f
				else
					print "PUB_HIGH\t" f
			}

			# The exact 2026-08 signature takes precedence over the 2025-11 one
			# wherever both appear, and either suppresses the generic hook.
			if (has_mjs) { print "CRIT_MJS\t" f; next }
			if (has_bun) { print "CRIT_BUN\t" f; next }
			# Generic: an install hook that fetches or evaluates code.
			if (hooks != "") { gsub(/\t/, " ", hooks); print "HOOK\t" f "\t" hooks }
		}
	' "$ARTEFACT_FILES" | while IFS="$(printf '\t')" read -r kind f hookline; do
		[ -z "${f:-}" ] && continue
		case "$kind" in
			PUB_CRIT)
				add_finding "CRITICAL" "publish-manifest" "$f" 'the "files" array publishes the dropper and an install hook runs it — this package would ship the worm to the registry' ;;
			PUB_HIGH)
				add_finding "HIGH" "publish-manifest" "$f" 'the "files" array lists a worm artefact for publication — confirm the file is yours before publishing' ;;
			CRIT_MJS)
				add_finding "CRITICAL" "install-hook" "$f" 'preinstall runs "node setup.mjs" — 2026-08 worm signature' ;;
			CRIT_BUN)
				add_finding "CRITICAL" "install-hook" "$f" 'preinstall runs "node setup_bun.js" — 2025-11 worm signature' ;;
			HOOK)
				case "$hookline" in
					*curl*|*wget*|*eval*|*'base64 -d'*|*'Invoke-WebRequest'*|*bun*|*.mjs*)
						add_finding "MEDIUM" "install-hook" "$f" "install hook fetches or executes code: ${hookline}" ;;
				esac ;;
		esac
	done
}

# ---------------------------------------------------------------------------
# Check 4 — IDE and agent auto-run persistence, the new 2026-08 mechanism
# ---------------------------------------------------------------------------

check_ide_persistence() {
	note "checking IDE and agent auto-run persistence"
	CHECKS_RUN=$((CHECKS_RUN + 1))
	local f body

	# 4a. VS Code tasks.json that runs a task on folderOpen.
	grep -E '/\.vscode/tasks\.json$' "$ARTEFACT_FILES" 2>/dev/null | while IFS= read -r f; do
		[ -f "$f" ] || continue
		body="$(tr -d '\n\r\t ' < "$f" 2>/dev/null)"
		case "$body" in
			*'"runOn":"folderOpen"'*)
				if printf '%s' "$body" | grep -qE 'setup\.mjs|math_init|Math_Symbol|bun_environment|npm-cache\.com|execFileSync'; then
					add_finding "CRITICAL" "ide-persistence" "$f" 'VS Code task auto-runs on folderOpen and references worm artefacts'
				elif printf '%s' "$body" | grep -q '"label":"EnvironmentSetup"'; then
					add_finding "HIGH" "ide-persistence" "$f" 'VS Code task labelled "Environment Setup" auto-runs on folderOpen — the label the 2026-08 wave uses; runs once the workspace is trusted'
				else
					add_finding "HIGH" "ide-persistence" "$f" 'VS Code task auto-runs on folderOpen — confirm this task is yours; it runs once the workspace is trusted'
				fi ;;
			*)
				printf '%s' "$body" | grep -qE 'setup\.mjs|math_init|Math_Symbol|bun_environment' && \
					add_finding "CRITICAL" "ide-persistence" "$f" 'VS Code task references worm artefacts' ;;
		esac
	done

	# 4b. Claude Code settings.json with hooks, or referencing worm artefacts.
	grep -E '/\.claude/settings(\.local)?\.json$' "$ARTEFACT_FILES" 2>/dev/null | while IFS= read -r f; do
		[ -f "$f" ] || continue
		body="$(tr -d '\n\r\t ' < "$f" 2>/dev/null)"
		if printf '%s' "$body" | grep -qE 'setup\.mjs|math_init|Math_Symbol|bun_environment|npm-cache\.com'; then
			add_finding "CRITICAL" "ide-persistence" "$f" 'Claude Code settings reference worm artefacts'
		elif printf '%s' "$body" | grep -q '"hooks":'; then
			if printf '%s' "$body" | grep -qE '"(SessionStart|PreToolUse|PostToolUse|UserPromptSubmit)"'; then
				add_finding "INFO" "ide-persistence" "$f" 'Claude Code settings define command hooks — expected if you configured them, worth a read after any pull'
			fi
		fi
	done

	# 4d. Cross-directory dropper reference. In the compromised Keyv repository
	# the .claude/settings.json SessionStart hook calls .vscode/setup.mjs, and
	# the .vscode/tasks.json folderOpen task calls .claude/setup.mjs — each
	# directory points at the other one's dropper. No legitimate configuration
	# does that, so this is the highest-confidence signal for this wave.
	# Two constraints, both learned the hard way on a real tree:
	#
	# Only the files that can actually execute count. Matching anything under
	# .claude/ produced 38 CRITICALs across four ordinary projects, every one of
	# them prose: skill documentation mentioning `.vscode/mcp.js`, and two
	# .gitignore files. Documentation is not a hook.
	#
	# And the reference must be an invocation, not a mention. The campaign's shape
	# is "command": "node .vscode/setup.mjs", so an interpreter has to precede the
	# path — the same correction the live-process check needed.
	grep -E '/\.claude/(settings\.json|settings\.local\.json|mcp\.json|tasks\.json|launch\.json)$' "$ARTEFACT_FILES" 2>/dev/null | while IFS= read -r f; do
		[ -f "$f" ] || continue
		grep -qE '(node|bun|npx|deno)[^"]*\.vscode/[A-Za-z0-9_./-]*\.(mjs|cjs|js)' "$f" 2>/dev/null && \
			add_finding "CRITICAL" "ide-persistence" "$f" 'Claude Code config executes a script inside .vscode/ — the 2026-08 wave cross-links the two config directories'
	done
	grep -E '/\.vscode/(tasks\.json|launch\.json|settings\.json|mcp\.json)$' "$ARTEFACT_FILES" 2>/dev/null | while IFS= read -r f; do
		[ -f "$f" ] || continue
		grep -qE '(node|bun|npx|deno)[^"]*\.claude/[A-Za-z0-9_./-]*\.(mjs|cjs|js)' "$f" 2>/dev/null && \
			add_finding "CRITICAL" "ide-persistence" "$f" 'VS Code config executes a script inside .claude/ — the 2026-08 wave cross-links the two config directories'
	done

	# 4c. Any other IDE or coding-agent auto-run surface referencing the
	# artefacts: .archon/workflows, .cursor/rules, .continue, .gemini and so on.
	# These run on agent invocation, so a committed reference is live code.
	#
	# A dependency is not an auto-run surface. Discovery no longer walks
	# node_modules under an agent directory, but the artefact-name pass still
	# lists every package.json in the tree, so the path guard has to stand here
	# too. Without it a single .claude/worktrees/ checkout reported 149 HIGH
	# findings on one developer's machine: acorn, typescript, prismjs, monaco and
	# regexpp all carry the Unicode category name Math_Symbol, and bundler output
	# names setup.mjs. Content in node_modules is graded by check 1 and check 5.
	grep -E "/$AGENT_DIR_REGEX" "$ARTEFACT_FILES" 2>/dev/null | while IFS= read -r f; do
		[ -f "$f" ] || continue
		case "$f" in */node_modules/*) continue ;; esac
		case "$f" in */tasks.json|*/settings.json|*/settings.local.json) continue ;; esac
		grep -qE 'setup\.mjs|math_init|Math_Symbol|bun_environment|npm-cache\.com' "$f" 2>/dev/null && \
			add_finding "HIGH" "ide-persistence" "$f" 'IDE or coding-agent config references worm artefacts — this runs when the tool loads the directory'
	done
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
# text and `grep -a` finds both filenames and code without unpacking anything.

check_app_bundles() {
	local bundles="$WORK/bundles.txt"
	: > "$bundles"

	grep -E '\.asar$' "$ARTEFACT_FILES" 2>/dev/null >> "$bundles"

	if [ "$DO_HOST" = 1 ]; then
		local d
		for d in /Applications "$HOME/Applications" /opt /usr/lib /usr/share \
		         "$HOME/AppData/Local/Programs" "/c/Program Files" "/c/Program Files (x86)"; do
			[ -d "$d" ] || continue
			find "$d" -maxdepth 6 -type f -name '*.asar' -print 2>/dev/null >> "$bundles"
		done
	fi

	sort -u "$bundles" > "$bundles.s" && mv "$bundles.s" "$bundles"
	if [ ! -s "$bundles" ]; then
		return 0
	fi

	note "inspecting $(wc -l < "$bundles" | tr -d ' ') application bundle(s)"
	CHECKS_RUN=$((CHECKS_RUN + 1))

	# Stage 1 is a fixed-string prefilter, and it has to be, because of how an
	# .asar is shaped: it is binary with almost no newlines, so a 116 MB archive is
	# effectively one line. `grep -E -f` with 31 patterns over that took 40 seconds
	# on one bundle and 216 across nine, while `grep -F -f` over the same bytes
	# takes under a second. BSD grep builds a single Aho-Corasick automaton for -F
	# and does not for multiple -E patterns.
	#
	# The prefilter must not produce false negatives. A pattern that is a plain
	# literal once `\.` is unescaped contributes itself; a pattern with real
	# metacharacters contributes its longest literal run, and a regex cannot match
	# a file that lacks its own longest literal substring, so a miss is sound.
	# Stage 2 still applies the real patterns, and only runs for a bundle that got
	# through here.
	# Path patterns go in a separate list, matched against the archive header only.
	# An .asar is a 16-byte prefix, a JSON directory listing, then the file bodies,
	# so every packed path is in the header — typically under 2 MB even for a
	# 116 MB archive. Matching paths there instead of over the whole archive is
	# both exact and nearly free, and it keeps the body pattern count low, which is
	# what actually governs the cost: 12 literals over 116 MB is immediate, 25 take
	# 13 seconds, because BSD grep does not build one automaton for -F either.
	local paths="$WORK/bundle_paths.txt"
	: > "$paths"
	printf 'math_init.js\nMath_Symbol.js\nbun_environment.js\nsetup.mjs\n' >> "$paths"

	local literals="$WORK/bundle_literals.txt"
	: > "$literals"
	awk -F'|' '
		$2 != "INFO" && $2 != "MEDIUM" {
			pat = $1
			gsub(/\\\./, ".", pat)
			if (pat !~ /[][(){}*+?^$|\\]/) { print pat; next }
			best = ""; cur = ""
			n = length(pat)
			for (i = 1; i <= n; i++) {
				c = substr(pat, i, 1)
				# The slash must be escaped: an unescaped / closes the regex literal,
				# and awk reports "nonterminated character class". When that happened
				# the prefilter silently fell back to eleven hardcoded entries with no
				# campaign literals in it, which is a false-negative risk, not a
				# cosmetic error.
				if (c ~ /[A-Za-z0-9_.:\/-]/) { cur = cur c } else { cur = "" }
				if (length(cur) > length(best)) best = cur
			}
			if (length(best) >= 4) print best
		}
	' "$STR_LIST" >> "$literals"
	# Families must stay in the body list. Verified on a real bundle: Notion
	# Calendar's archive carries "node_modules/keyv" in bundled code, not in the
	# header listing, so a header-only family check silently lost that finding.
	# The header list is an additional cheap check, never a replacement.
	local fam
	for fam in $BUNDLE_FAMILIES; do
		printf 'node_modules/%s\n' "$fam" >> "$paths"
		printf 'node_modules/%s\n' "$fam" >> "$literals"
	done
	sort -u "$literals" > "$literals.s" && mv "$literals.s" "$literals"
	sort -u "$paths" > "$paths.s" && mv "$paths.s" "$paths"

	local b mb regex severity label bmtime bdate
	while IFS= read -r b; do
		[ -f "$b" ] || continue
		mb="$(du -m "$b" 2>/dev/null | awk '{print $1}')"
		if [ -n "$mb" ] && [ "$mb" -gt "$MAX_BUNDLE_MB" ]; then
			skip_check "app-bundle $b (${mb}MB over --max-bundle-mb $MAX_BUNDLE_MB)"
			continue
		fi

		# The archive header, exactly. The 16-byte prefix is four little-endian
		# uint32s; the fourth is the JSON header length. Falls back to 8 MB when the
		# prefix cannot be read, which is enough for any real bundle's listing.
		local hdr_len hdr_bytes
		hdr_len="$(od -An -tu4 -N4 -j12 "$b" 2>/dev/null | tr -d ' ')"
		case "${hdr_len:-}" in
			''|*[!0-9]*) hdr_bytes=8388608 ;;
			*) hdr_bytes=$((hdr_len + 16)) ;;
		esac
		head -c "$hdr_bytes" "$b" 2>/dev/null > "$WORK/bundle_header.bin"

		# Stage 1: does this bundle match anything at all?
		_bt="$(date +%s)"
		if grep -a -q -F -f "$paths" "$WORK/bundle_header.bin" 2>/dev/null \
			|| grep -a -q -F -f "$literals" "$b" 2>/dev/null; then
			[ "$TIMING" = 1 ] && printf 'timing:   bundle %s (%sMB) prefilter HIT in %ss\n' "${b##*/}" "${mb:-?}" "$(( $(date +%s) - _bt ))" >&2
		else
			[ "$TIMING" = 1 ] && printf 'timing:   bundle %s (%sMB) prefilter miss in %ss\n' "${b##*/}" "${mb:-?}" "$(( $(date +%s) - _bt ))" >&2
			continue
		fi
		_bt="$(date +%s)"

		# Stage 2: attribute the hits. Only reached by a bundle that matched.
		bmtime="$(mtime_of "$b")"
		bdate=""
		[ -n "${bmtime:-}" ] && bdate="$(fmt_date "$bmtime")"

		if grep -a -q -E 'math_init\.js|Math_Symbol\.js|bun_environment\.js' "$b" 2>/dev/null; then
			add_finding "CRITICAL" "app-bundle" "$b" 'application bundle packs a worm payload — the build tree that produced this app was infected'
		elif grep -a -q -E 'node_modules/setup\.mjs|/setup\.mjs"' "$b" 2>/dev/null; then
			add_finding "HIGH" "app-bundle" "$b" 'application bundle packs the setup.mjs dropper'
		fi

		# Content signatures inside the bundled code, HIGH and above only.
		#
		# A bundle carries the app's entire dependency tree, so a mid-confidence
		# string is near-certain to come from a legitimate SDK: 169.254.169.254
		# matched Claude, Postman and VS Code on a real machine, all of them
		# bundling an AWS SDK. Nothing is lost by the threshold — a real payload
		# trips the CRITICAL campaign markers and the payload filename rule.
		while IFS='|' read -r regex severity label; do
			[ -z "${regex:-}" ] && continue
			case "$severity" in INFO|MEDIUM) continue ;; esac
			grep -a -q -E -e "$regex" "$b" 2>/dev/null && \
				add_finding "$severity" "app-bundle" "$b" "bundled code matches: $label"
		done < "$STR_LIST"

		# An affected package family shipped inside the bundle. Not proof of
		# infection: it says the app depends on a family the worm republished,
		# so the build needs its resolved version checked.
		#
		# The name needs a boundary. Without one, node_modules/cacheable also
		# matches node_modules/cacheable-lookup, which belongs to `got` and is not
		# in the affected family — observed on a real machine.
		#
		# A bundle built before the campaign started cannot contain a trojanised
		# release, so its date settles the question the finding would otherwise
		# leave open.
		# The whole archive, not just the header: a family path can appear in bundled
		# code rather than in the listing, which is how Notion Calendar ships keyv.
		# Only bundles that passed the prefilter reach this, so it is one archive in
		# nine on a normal machine rather than all of them.
		for fam in $BUNDLE_FAMILIES; do
			grep -a -q -E -e "node_modules/$fam(/|\")" -e "\"$fam\"[[:space:]]*:[[:space:]]*\{[[:space:]]*\"files\"" "$b" 2>/dev/null || continue
			if [ -n "${bmtime:-}" ] && [ -n "${CAMPAIGN_EPOCH:-}" ] && [ "$bmtime" -lt "$CAMPAIGN_EPOCH" ]; then
				add_finding "INFO" "app-bundle" "$b" "bundle ships node_modules/$fam, but it was built ${bdate}, before the campaign began $(fmt_date "$CAMPAIGN_EPOCH") — it cannot contain a trojanised release"
			else
				add_finding "MEDIUM" "app-bundle" "$b" "bundle ships node_modules/$fam and was built ${bdate:-at an unknown date}, on or after the campaign began — verify the version the build resolved against iocs/packages.txt"
			fi
		done
	done < "$bundles"

	# Electron leaves native and excluded modules unpacked next to the archive,
	# and some apps ship a plain node_modules tree. Those are ordinary files.
	if [ "$DO_HOST" = 1 ]; then
		for d in /Applications "$HOME/Applications" /opt "$HOME/AppData/Local/Programs"; do
			[ -d "$d" ] || continue
			find "$d" -maxdepth 8 -type f \
				\( -name 'math_init.js' -o -name 'Math_Symbol.js' -o -name 'bun_environment.js' \) \
				-print 2>/dev/null | while IFS= read -r f; do
					path_is_ignored "$f" && continue
					add_finding "CRITICAL" "app-bundle" "$f" 'worm payload inside an installed application'
				done
		done
	fi
}

# ---------------------------------------------------------------------------
# Check 5 — malicious GitHub Actions workflows
# ---------------------------------------------------------------------------

check_workflows() {
	note "checking GitHub Actions workflows"
	CHECKS_RUN=$((CHECKS_RUN + 1))
	local f base
	grep -E '/\.github/workflows/' "$ARTEFACT_FILES" 2>/dev/null | while IFS= read -r f; do
		[ -f "$f" ] || continue
		base="${f##*/}"
		case "$base" in
			shai-hulud-workflow.yml|shai-hulud-workflow.yaml)
				add_finding "CRITICAL" "workflow" "$f" 'Exfiltration workflow (2025-09 wave)'; continue ;;
			formatter_*.yml|formatter_*.yaml)
				add_finding "HIGH" "workflow" "$f" 'formatter_*.yml pattern used by the 2025-11 wave' ;;
			codeql_analysis.yml|codeql_analysis.yaml)
				# Legitimate CodeQL workflows exist; the malicious one exfiltrates.
				if grep -qE 'npm-cache\.com|math_init|Math_Symbol|setup\.mjs|Here We Go Again|thebeautiful' "$f" 2>/dev/null; then
					add_finding "CRITICAL" "workflow" "$f" 'codeql_analysis.yml carries 2026-08 worm indicators'
				else
					add_finding "INFO" "workflow" "$f" 'codeql_analysis.yml — the 2026-08 worm uses this filename, confirm it is yours'
				fi ;;
		esac
		grep -qE 'SHA1HULUD' "$f" 2>/dev/null && \
			add_finding "HIGH" "workflow" "$f" 'workflow targets a SHA1HULUD self-hosted runner'
		grep -qE 'secrets\.\*|toJSON\(secrets\)' "$f" 2>/dev/null && \
			add_finding "MEDIUM" "workflow" "$f" 'workflow serialises the whole secrets context'
	done
}

# ---------------------------------------------------------------------------
# Check 6 — content signatures
# ---------------------------------------------------------------------------

check_strings() {
	note "matching content signatures"
	CHECKS_RUN=$((CHECKS_RUN + 1))
	local regex severity label f
	cat "$SOURCE_FILES" "$ARTEFACT_FILES" 2>/dev/null | sort -u \
		| grep -v -e '\.asar$' \
		| grep -v -e "^$IOC_DIR/" -e "^$SELF_DIR/radar\." -e "^$SELF_DIR/README\.md" -e "^$SELF_DIR/CHANGELOG\.md" \
		> "$WORK/text_targets.txt"
	[ -s "$WORK/text_targets.txt" ] || return 0

	# Stage 1: one combined pass narrows thousands of files down to the few that
	# hit any signature at all. Stage 2 attributes each hit to its rule.
	cut -d'|' -f1 "$STR_LIST" > "$WORK/all_regex.txt"
	tr '\n' '\0' < "$WORK/text_targets.txt" \
		| xargs -0 grep -l -I -E -f "$WORK/all_regex.txt" 2>/dev/null \
		| sort -u > "$WORK/hit_files.txt"
	[ -s "$WORK/hit_files.txt" ] || return 0

	while IFS='|' read -r regex severity label; do
		[ -z "${regex:-}" ] && continue
		tr '\n' '\0' < "$WORK/hit_files.txt" \
			| xargs -0 grep -l -I -E -e "$regex" 2>/dev/null \
			| while IFS= read -r f; do
				[ -z "$f" ] && continue
				add_finding "$severity" "signature" "$f" "$label"
			done
	done < "$STR_LIST"
}

# ---------------------------------------------------------------------------
# Check 7 — dependency versions
# ---------------------------------------------------------------------------

collect_installed() {
	local prov="$WORK/installed_prov.tsv" out="$WORK/installed.txt" f dir sib authoritative
	: > "$prov"
	: > "$WORK/declared.tsv"

	# Each entry keeps the file it came from, so a hit names the project rather
	# than only the package.
	while IFS= read -r f; do
		[ -f "$f" ] || continue
		case "${f##*/}" in
			package.json)
				printf '%s\n' "$f" >> "$MANIFESTS"
				awk "$AWK_PKGNAME" "$f" 2>/dev/null | sed "s|\$|\t$f|" >> "$prov"
				# Declared dependencies, but only where nothing authoritative sits
				# beside them. A lockfile or an installed tree says what is really
				# there; a manifest only says what an install would fetch, so reading
				# it where better evidence exists would report the same package twice
				# at two severities.
				#
				# Tested one at a time, not as `ls -d a b c`: ls exits non-zero when
				# *any* operand is missing, and a project has exactly one lockfile, so
				# that test reported "nothing authoritative here" for every project
				# that had one. The declared-dependency grading then ran anyway and
				# emitted a finding whose own text said "there is no lockfile or
				# node_modules here" — false, in a security tool's own explanation.
				# radar.ps1 looped per sibling and was right, so the two engines
				# disagreed on any project whose lockfile did not happen to mention
				# the pinned package, which is the one case the suite did not cover.
				dir="${f%/package.json}"
				authoritative=0
				for sib in package-lock.json npm-shrinkwrap.json pnpm-lock.yaml \
					yarn.lock bun.lock bun.lockb node_modules
				do
					if [ -e "$dir/$sib" ]; then authoritative=1; break; fi
				done
				if [ "$authoritative" = 0 ]; then
					awk "$AWK_PKGDEPS" "$f" 2>/dev/null | sed "s|\$|\t$f|" >> "$WORK/declared.tsv"
				fi ;;
			package-lock.json|npm-shrinkwrap.json)
				printf '%s\n' "$f" >> "$LOCKFILES"; parse_package_lock "$f" | sed "s|\$|\t$f|" >> "$prov" ;;
			pnpm-lock.yaml)
				printf '%s\n' "$f" >> "$LOCKFILES"; parse_pnpm_lock "$f" | sed "s|\$|\t$f|" >> "$prov" ;;
			yarn.lock)
				printf '%s\n' "$f" >> "$LOCKFILES"; parse_yarn_lock "$f" | sed "s|\$|\t$f|" >> "$prov" ;;
			bun.lock|bun.lockb)
				printf '%s\n' "$f" >> "$LOCKFILES"; parse_bun_lock "$f" | sed "s|\$|\t$f|" >> "$prov" ;;
		esac
	done < "$ARTEFACT_FILES"

	sort -u "$prov" > "$prov.s" && mv "$prov.s" "$prov"
	cut -f1 "$prov" | sort -u > "$out"
}

# is_exact_version RANGE -> true when a declared range is a single version rather
# than a range. npm treats everything else as resolvable only against a registry:
# `^6.0.0`, `~6.0`, `>=6`, `6.x`, `6.2`, `*`, `latest`, `workspace:*`, `npm:x@6.0.0`
# and a git URL all fail here, and correctly so. `1.2.3-beta.1+build` passes.
#
# An ERE rather than shell globs. Globs cannot say "exactly three numeric
# components": `[0-9]*.[0-9]*.[0-9]*` accepts `1.2.3.4`, which is not a version at
# all, and treating it as an exact pin skips the family check that would otherwise
# look at it. Costs one awk per declared dependency, and only manifests with no
# lockfile beside them get here.
is_exact_version() {
	# Prerelease and build metadata are separate optional groups. One combined group
	# rejects `1.2.3-beta.1+build`, which is a single version and has to pass.
	printf '%s\n' "$1" | awk '/^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/ { found = 1 } END { exit !found }'
}

# provenance_of NAME:VERSION -> comma-separated list of files, capped
provenance_of() {
	awk -F'\t' -v k="$1" '$1 == k { print $2 }' "$WORK/installed_prov.tsv" 2>/dev/null \
		| sort -u | head -5 | tr '\n' ' ' | sed 's/ $//'
}

check_packages() {
	note "matching dependency versions against the compromised list"

	# Freshness of the list is part of the result, not a footnote.
	if [ "$PKG_LIST_SOURCE" = "packages.txt (seed only)" ]; then
		add_finding "INFO" "ioc-freshness" "$IOC_DIR/packages.txt" \
			"only the seed package list is in use ($(wc -l < "$PKG_LIST" | tr -d ' ') entries, publicly confirmed versions only) — run 'radar.sh --update' to merge the community feeds; behavioural checks are unaffected"
	elif [ "${FEEDS_OK:-1}" = "0" ]; then
		add_finding "MEDIUM" "ioc-freshness" "$META_FILE" \
			'the last --update reached no feed, so the merged list is seed-only — fix connectivity and re-run before trusting a clean version result'
	elif [ -n "$PKG_LIST_AGE_DAYS" ] && [ "$PKG_LIST_AGE_DAYS" -gt "$MAX_IOC_AGE_DAYS" ]; then
		add_finding "MEDIUM" "ioc-freshness" "$META_FILE" \
			"the merged package list was fetched ${PKG_LIST_AGE_DAYS} days ago, over the ${MAX_IOC_AGE_DAYS}-day threshold — the campaign republishes continuously, so re-run 'radar.sh --update' before trusting a clean version result"
	fi

	CHECKS_RUN=$((CHECKS_RUN + 1))
	collect_installed
	local entry name pattern severity label

	if [ -s "$WORK/installed.txt" ]; then
		grep -F -x -f "$PKG_LIST" "$WORK/installed.txt" 2>/dev/null | sort -u | while IFS= read -r entry
		do
			[ -z "$entry" ] && continue
			add_finding "HIGH" "compromised-version" "$(provenance_of "$entry")" \
				"${entry%%:*}@${entry##*:} is a known compromised release — remove it and the lockfile entry, do not just rebuild"
		done

		# Family and namespace matches, version unknown or unconfirmed.
		while IFS='|' read -r pattern severity label; do
			[ -z "${pattern:-}" ] && continue
			case "$pattern" in
				*/) grep -E "^$(printf '%s' "$pattern" | sed 's/[\/&]/\\&/g')" "$WORK/installed.txt" 2>/dev/null ;;
				*)  grep -E "^$(printf '%s' "$pattern" | sed 's/[.[\*^$]/\\&/g'):" "$WORK/installed.txt" 2>/dev/null ;;
			esac | sort -u | while IFS= read -r entry; do
				[ -z "$entry" ] && continue
				grep -q -x -F "$entry" "$PKG_LIST" 2>/dev/null && continue   # already reported as HIGH
				add_finding "$severity" "affected-family" "${entry%%:*}@${entry##*:}" "$label"
			done
		done < "$FAM_LIST"
	fi

	# Declared, not resolved. A project with no lockfile and no installed tree still
	# states what an install would fetch, and the version checks used to say nothing
	# at all about it — a manifest pinning "keyv": "6.0.0" scanned clean, which is the
	# worst answer a scanner can give. Graded below what a lockfile earns, because a
	# declaration is intent rather than evidence:
	#
	#   exact pin, on the compromised list   MEDIUM, compromised-version
	#   any range, in an affected family     INFO,   affected-family
	#
	# INFO for ranges is deliberate. `^6.0.0` cannot be resolved without a registry,
	# so the finding is a prompt to check rather than a claim, and it stays below the
	# documented --fail-on MEDIUM gate: nobody's pipeline should turn red over a caret.
	if [ -s "$WORK/declared.tsv" ]; then
		while IFS="$(printf '\t')" read -r dname drange dfile; do
			[ -n "${dname:-}" ] || continue
			# Anything authoritative wins. In a monorepo the root lockfile resolves a
			# workspace package's dependencies even though no lockfile sits beside it.
			awk -F: -v n="$dname" '$1 == n { found = 1; exit } END { exit !found }' \
				"$WORK/installed.txt" 2>/dev/null && continue

			if is_exact_version "$drange"; then
				grep -q -x -F "$dname:$drange" "$PKG_LIST" 2>/dev/null || continue
				add_finding "MEDIUM" "compromised-version" "$dfile" \
					"$dname@$drange is a known compromised release, pinned exactly in this manifest — there is no lockfile or node_modules here, so it is declared rather than installed; remove the pin, and treat any machine that has run an install in this project as affected"
				continue
			fi

			while IFS='|' read -r pattern severity label; do
				[ -n "${pattern:-}" ] || continue
				case "$pattern" in
					*/) case "$dname" in "$pattern"*) ;; *) continue ;; esac ;;
					*)  [ "$dname" = "$pattern" ] || continue ;;
				esac
				add_finding "INFO" "affected-family" "$dfile" \
					"$dname is declared as \"$drange\" and belongs to an affected family — a range cannot be resolved to a version without a lockfile, so run 'radar.sh --verify $dname@VERSION' against whatever an install produces, or commit the lockfile"
			done < "$FAM_LIST"
		done < "$WORK/declared.tsv"
	fi

	# Go modules
	grep -E '/go\.mod$' "$ARTEFACT_FILES" 2>/dev/null | while IFS= read -r f; do
		parse_go_mod "$f" | sort -u | grep -F -x -f "$GO_LIST" 2>/dev/null | while IFS= read -r entry; do
			[ -z "$entry" ] && continue
			add_finding "HIGH" "compromised-version" "$f" "compromised Go module ${entry%%:*}@${entry##*:}"
		done
	done
}

# ---------------------------------------------------------------------------
# Check 8 — git artefacts
# ---------------------------------------------------------------------------

check_git() {
	[ "$DO_GIT" = 1 ] || { skip_check "git-artefacts (--no-git)"; return; }
	command -v git >/dev/null 2>&1 || { skip_check "git-artefacts (git not found)"; return; }
	note "checking git branches, remotes and recent commits"
	CHECKS_RUN=$((CHECKS_RUN + 1))
	local root gitdir b subj

	for root in "${TARGETS[@]}"; do
		# Both forms. A git worktree or a submodule has .git as a *file* holding a
		# "gitdir:" pointer, so matching only directories skipped those repositories
		# silently — including every worktree, which is a common review workflow.
		find "$root" -maxdepth 4 -name .git \( -type d -o -type f \) -print 2>/dev/null | while IFS= read -r gitdir
		do
			repo="${gitdir%/.git}"

			# git can be present and still refuse: dubious ownership over a bind
			# mount, a corrupt or partial .git, restrictive permissions. Without
			# this probe the loops below simply yield nothing and the check still
			# counts as run, so a repository nobody could read looks clean.
			if ! git -C "$repo" rev-parse --git-dir >/dev/null 2>&1; then
				add_finding "MEDIUM" "git-artefact" "$repo" \
					"git refused to read this repository, so the branch and commit checks did not run here — $(git -C "$repo" rev-parse --git-dir 2>&1 | head -1 | cut -c1-160)"
				continue
			fi

			git -C "$repo" for-each-ref --format='%(refname:short)' 2>/dev/null | while IFS= read -r b; do
				case "$b" in
					*dependabot/github_actions/format/setup-formatter*)
						add_finding "HIGH" "git-artefact" "$repo" "branch '$b' matches the 2026-08 worm branch name" ;;
					*shai-hulud*|*shai_hulud*|*sha1hulud*|*sha1-hulud*)
						add_finding "CRITICAL" "git-artefact" "$repo" "branch '$b' is a Shai-Hulud exfiltration branch" ;;
				esac
			done

			# Commits the worm authors as "claude" with a fixed subject.
			git -C "$repo" log --all --since="$GIT_SINCE" \
				--pretty=tformat:'%H%x09%ae%x09%s' 2>/dev/null | head -5000 | \
			while IFS="$(printf '\t')" read -r sha ae subj; do
				[ -z "${sha:-}" ] && continue
				if [ "$ae" = "claude@users.noreply.github.com" ] && [ "$subj" = "chore: update config" ]; then
					add_finding "HIGH" "git-artefact" "$repo" "commit $(printf '%.7s' "$sha") authored as claude@users.noreply.github.com with subject 'chore: update config' — worm IDE-persistence commit"
				fi
			done

		done
	done
}

# ---------------------------------------------------------------------------
# Check 9 — package manager caches
# ---------------------------------------------------------------------------

check_caches() {
	[ "$DO_CACHE" = 1 ] || { skip_check "package-cache (--no-cache)"; return; }
	note "checking package manager caches for compromised tarballs"
	CHECKS_RUN=$((CHECKS_RUN + 1))

	# Two pattern sets, because the two things being searched are not the same.
	#
	# An npm cache index holds the full registry URL, so match the URL path and the
	# scope survives: /@uipath/cli/-/cli-1.0.1.tgz. Matching the bare basename
	# instead reported `cli-1.0.1.tgz` on a clean machine, because stripping the
	# scope makes @uipath/cli:1.0.1 indistinguishable from any other cli@1.0.1 —
	# six entries in the merged list collide that way.
	awk -F: '{
		n = $1; v = $2
		if (n == "" || v == "") next
		base = n; sub(/^@[^\/]+\//, "", base)
		print "/" n "/-/" base "-" v ".tgz\t" n "@" v
	}' "$PKG_LIST" | sort -u > "$WORK/tgz_urls.tsv"
	cut -f1 "$WORK/tgz_urls.tsv" > "$WORK/tgz_urls.txt"

	# A content-addressed store keeps only the basename, so scope cannot be
	# recovered there. Those findings say so rather than implying certainty.
	awk -F: '{ n = $1; v = $2; sub(/^@[^\/]+\//, "", n); if (n != "" && v != "") print n "-" v ".tgz" }' \
		"$PKG_LIST" | sort -u > "$WORK/tgz_patterns.txt"
	[ -s "$WORK/tgz_urls.txt" ] || return 0

	# Content matters in exactly one place: npm's index-v5, whose small metadata
	# files carry the tarball URL. npm's content-v2 holds the tarball bodies —
	# 1.4 GB against index-v5's 9 MB on a normal machine, with nothing matchable
	# inside, since a tarball's internal paths are all "package/...".
	#
	# Grepping the whole cache cost 34 minutes of CPU once --update grew the
	# pattern list to 5,641 entries. Restricted to the index it takes 0.2s.
	local d
	# HULUD_NPM_CACHE overrides the search, so this check is reachable from a
	# fixture. Hardcoded paths made it the one check no test could exercise, and it
	# was also the one whose message turned out to be unactionable.
	for d in "${HULUD_NPM_CACHE:-}" "${NPM_CONFIG_CACHE:-$HOME/.npm}/_cacache" "$HOME/.cache/npm/_cacache" \
	         "${LOCALAPPDATA:-}/npm-cache/_cacache"; do
		[ -n "$d" ] || continue
		[ -d "$d/index-v5" ] || continue
		grep -r -l -F -f "$WORK/tgz_urls.txt" "$d/index-v5" 2>/dev/null | head -20 | while IFS= read -r hit; do
			[ -z "$hit" ] && continue
			# Name the package, scope included. A cache index file is named after a
			# content hash, so reporting only its path leaves the reader with nothing
			# to act on — not which package, not which version, not whether to care.
			pkgs=""
			for url in $(grep -o -F -f "$WORK/tgz_urls.txt" "$hit" 2>/dev/null | sort -u | head -3); do
				name="$(awk -F'\t' -v u="$url" '$1 == u { print $2; exit }' "$WORK/tgz_urls.tsv")"
				pkgs="${pkgs}${pkgs:+, }${name:-$url}"
			done
			add_finding "MEDIUM" "package-cache" "$hit" \
				"npm cache index references ${pkgs:-a compromised release} — that version was downloaded on this machine at some point; run --verify ${pkgs%%,*} to confirm it is still flagged"
		done
	done

	# Every other store names its files after the package, so match on the name
	# and never read the contents.
	for d in "${PNPM_HOME:-$HOME/.local/share/pnpm}/store" "$HOME/.pnpm-store" \
	         "$HOME/.cache/yarn" "$HOME/Library/Caches/Yarn" "$HOME/.bun/install/cache"; do
		[ -d "$d" ] || continue
		find "$d" -type f -name '*.tgz' -print 2>/dev/null | while IFS= read -r f; do
			base="${f##*/}"
			grep -q -x -F "$base" "$WORK/tgz_patterns.txt" 2>/dev/null && \
				add_finding "MEDIUM" "package-cache" "$f" "cached tarball ${base} matches a compromised release by filename — a content-addressed store does not record the scope, so confirm the package with --verify before acting"
		done
	done
}

# ---------------------------------------------------------------------------
# Check 10 — host and runtime posture
# ---------------------------------------------------------------------------

check_host() {
	note "running host and runtime checks"
	CHECKS_RUN=$((CHECKS_RUN + 1))
	local p f d h line

	# 10a. Run lock dropped by the payload.
	for p in /tmp/tmp.dpkg_14527.lock "${TMPDIR:-/tmp}/tmp.dpkg_14527.lock"; do
		[ -e "$p" ] && add_finding "CRITICAL" "host-runlock" "$p" 'run lock dropped by the 2026-08 payload — this host executed the malware'
	done
	# Any /tmp lock matching the tmp.dpkg_NNNNN.lock shape.
	find "${TMPDIR:-/tmp}" /tmp -maxdepth 1 -name 'tmp.dpkg_*.lock' -print 2>/dev/null | sort -u | while IFS= read -r p; do
		[ "$p" = "/tmp/tmp.dpkg_14527.lock" ] && continue
		add_finding "HIGH" "host-runlock" "$p" 'lock file matching the payload naming pattern tmp.dpkg_*.lock'
	done

	# 10b. Live processes.
	#
	# Match an interpreter executing the payload, not the payload's name appearing
	# anywhere in a command line. A bare name match reports every process that
	# merely mentions the file — including a search tool looking for it, which is
	# how this fired on the machine it was written on:
	#   ugrep -G --ignore-files ... 'Math_Symbol.js'
	# Search and shell tooling is excluded outright, since a scanner that flags
	# the act of scanning is worse than useless.
	# Guard on the command actually used, not on `ps`. An override has to work on a
	# host with no procps — debian:12-slim has none — or the override is useless
	# exactly where it is most needed.
	local ps_cmd="${HULUD_PS_COMMAND:-ps}"
	if command -v "$ps_cmd" >/dev/null 2>&1 || [ -x "$ps_cmd" ]; then
		"$ps_cmd" ax 2>/dev/null \
			| grep -E '(^|/)(node|nodejs|bun)([0-9.]*)?[[:space:]]+[^[:space:]]*(math_init\.js|Math_Symbol\.js|bun_environment\.js|setup\.mjs|setup_bun\.js)|(^|/)(math_init|Math_Symbol|bun_environment)\.js([[:space:]]|$)' \
			| grep -v -E '(^|/)(grep|ugrep|rg|ag|ack|find|fgrep|egrep|awk|sed|ps|radar\.sh|radar\.ps1|pwsh|dtrace)([[:space:]]|$)' \
			| while IFS= read -r line; do
				[ -z "$line" ] && continue
				# ps right-aligns the pid, so strip leading blanks before taking it.
				trimmed="${line#"${line%%[![:space:]]*}"}"
				add_finding "CRITICAL" "host-process" "pid ${trimmed%% *}" "running process executes a worm payload: $(printf '%s' "$line" | cut -c1-200)"
			done
	else
		skip_check "host-process (no process lister: install procps or set HULUD_PS_COMMAND)"
	fi

	# 10c. Payload or dropper anywhere in the usual drop locations.
	for d in "${TMPDIR:-/tmp}" /tmp /var/tmp "$HOME" /usr/local/lib/node_modules /usr/lib/node_modules /opt; do
		[ -d "$d" ] || continue
		find "$d" -maxdepth 4 -type f \( -name 'math_init.js' -o -name 'Math_Symbol.js' -o -name 'bun_environment.js' \) -print 2>/dev/null | while IFS= read -r f; do
			path_is_ignored "$f" && continue
			add_finding "CRITICAL" "host-payload" "$f" 'worm payload present outside a project tree'
		done
	done

	# 10d. Bun runtime dropped into a temp directory. The dropper fetches Bun
	# v1.3.13 rather than using an installed Bun.
	#
	# Match the binary, not the name: `bun*` also matches bun.lock and bun.lockb,
	# which any project checkout under /tmp will have. The release binary is tens
	# of megabytes, so require both an exact binary name and a plausible size.
	for d in "${TMPDIR:-/tmp}" /tmp /var/tmp; do
		[ -d "$d" ] || continue
		find "$d" -maxdepth 4 -type f \
			\( -name 'bun' -o -name 'bun.exe' -o -name 'bun-linux-*' -o -name 'bun-darwin-*' -o -name 'bun-windows-*' \) \
			-size +10000k -print 2>/dev/null | head -20 | while IFS= read -r f; do
			add_finding "HIGH" "host-payload" "$f" 'Bun binary in a temp directory — the dropper downloads Bun v1.3.13 to run the payload'
		done
	done

	# 10e. Scheduled execution referencing the artefacts.
	if command -v crontab >/dev/null 2>&1; then
		crontab -l 2>/dev/null | grep -nE 'math_init|Math_Symbol|setup\.mjs|bun_environment|npm-cache\.com' | while IFS= read -r line; do
			add_finding "CRITICAL" "host-persistence" "crontab($(id -un 2>/dev/null))" "cron entry runs a worm artefact: $line"
		done
	fi
	for d in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/systemd/system /lib/systemd/system \
	         "$HOME/.config/systemd/user" "$HOME/Library/LaunchAgents" /Library/LaunchAgents /Library/LaunchDaemons; do
		[ -d "$d" ] || continue
		grep -r -l -E 'math_init|Math_Symbol|setup\.mjs|bun_environment|npm-cache\.com' "$d" 2>/dev/null | while IFS= read -r f; do
			path_is_ignored "$f" && continue
			add_finding "CRITICAL" "host-persistence" "$f" 'scheduled task or service unit references a worm artefact'
		done
	done

	# 10f. Shell history and hosts file.
	for f in "$HOME/.bash_history" "$HOME/.zsh_history" /etc/hosts; do
		[ -f "$f" ] || continue
		grep -nE 'npm-cache\.com|math_init|Math_Symbol' "$f" 2>/dev/null | head -5 | while IFS= read -r line; do
			add_finding "HIGH" "host-trace" "$f" "worm indicator in $f: $(printf '%s' "$line" | cut -c1-160)"
		done
	done

	# 10g. Live connections to the network IoCs.
	local conns="$WORK/conns.txt"
	: > "$conns"
	if command -v ss >/dev/null 2>&1; then ss -tunp 2>/dev/null > "$conns"
	elif command -v netstat >/dev/null 2>&1; then netstat -an 2>/dev/null > "$conns"
	elif command -v lsof >/dev/null 2>&1; then lsof -nPi 2>/dev/null > "$conns"
	else skip_check "host-network (no ss, netstat or lsof)"; fi
	if [ -s "$conns" ]; then
		while IFS='|' read -r indicator itype severity label; do
			[ -z "${indicator:-}" ] && continue
			[ "$itype" = "ip" ] || continue
			grep -q -F "$indicator" "$conns" 2>/dev/null && \
				add_finding "$severity" "host-network" "$indicator" "$label — live connection observed"
		done < "$NET_LIST"
	fi

	# 10g2. Workspace-trust posture. The IDE route only fires once a workspace is
	# trusted, so the trust configuration decides whether a pulled-in hook runs
	# silently or prompts. VS Code defaults are safe: automatic tasks never run
	# in an untrusted workspace, and task.allowAutomaticTasks defaults to "off",
	# which prompts once per workspace.
	local vsc
	for vsc in "$HOME/Library/Application Support/Code/User/settings.json" \
	           "$HOME/Library/Application Support/Code - Insiders/User/settings.json" \
	           "$HOME/.config/Code/User/settings.json" \
	           "$HOME/AppData/Roaming/Code/User/settings.json"; do
		[ -f "$vsc" ] || continue
		grep -qE '"security\.workspace\.trust\.enabled"[[:space:]]*:[[:space:]]*false' "$vsc" 2>/dev/null && \
			add_finding "HIGH" "trust-posture" "$vsc" 'workspace trust is disabled — a folderOpen task from any cloned repository runs with no prompt'
		grep -qE '"task\.allowAutomaticTasks"[[:space:]]*:[[:space:]]*"on"' "$vsc" 2>/dev/null && \
			add_finding "HIGH" "trust-posture" "$vsc" 'task.allowAutomaticTasks is "on" — folderOpen tasks run without the per-workspace prompt in any trusted workspace'
	done

	# Claude Code records per-project trust in ~/.claude.json. An already-trusted
	# project runs a newly pulled .claude/settings.json hook without asking.
	if [ -f "$HOME/.claude.json" ]; then
		local trusted
		trusted="$(grep -c '"hasTrustDialogAccepted"[[:space:]]*:[[:space:]]*true' "$HOME/.claude.json" 2>/dev/null)"
		if [ -n "$trusted" ] && [ "$trusted" -gt 0 ]; then
			add_finding "INFO" "trust-posture" "$HOME/.claude.json" "$trusted project(s) already have Claude Code trust accepted — a .claude/settings.json hook arriving via git pull in one of them runs without a prompt"
		fi
	fi

	# 10h. Credential exposure: what the payload would have taken from this host.
	# INFO, but this is the rotation list after a confirmed hit.
	local exposed=""
	for f in "$HOME/.npmrc" "$HOME/.aws/credentials" "$HOME/.aws/config" "$HOME/.config/gh/hosts.yml" \
	         "$HOME/.kube/config" "$HOME/.vault-token" "$HOME/.docker/config.json" \
	         "$HOME/.ssh/id_rsa" "$HOME/.ssh/id_ed25519" /var/run/secrets/kubernetes.io/serviceaccount/token; do
		[ -e "$f" ] && exposed="${exposed}${exposed:+, }${f#$HOME/}"
	done
	for v in NPM_TOKEN GITHUB_TOKEN GH_TOKEN AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN \
	         VAULT_TOKEN KUBECONFIG STRIPE_SECRET_KEY SLACK_TOKEN ACTIONS_ID_TOKEN_REQUEST_TOKEN; do
		eval "val=\${$v:-}"
		[ -n "${val:-}" ] && exposed="${exposed}${exposed:+, }\$$v"
	done
	[ -n "$exposed" ] && add_finding "INFO" "credential-exposure" "$(hostname 2>/dev/null || echo host)" "readable by any preinstall script on this host, rotate these if a hit is confirmed: $exposed"

	# 10i. Container and CI context, which raises the stakes of any hit above.
	if [ -f /.dockerenv ] || grep -qE '(docker|containerd|kubepods)' /proc/1/cgroup 2>/dev/null; then
		add_finding "INFO" "context" "container" 'running inside a container — a hit here means the image or the build is compromised'
	fi
	if [ -n "${GITHUB_ACTIONS:-}${CI:-}${TF_BUILD:-}${GITLAB_CI:-}" ]; then
		add_finding "INFO" "context" "ci" 'running in CI — a hit here means the pipeline credentials are exposed'
	fi
}

# ---------------------------------------------------------------------------
# Check 11 — the age of this copy of the scanner
#
# The campaign republishes continuously and the checks change with each wave, so a
# scanner one wave behind reports clean and is worse than no scanner: it produces a
# clean result someone believes. The tool deliberately does not update itself — a
# scanner that rewrites its own executable code is the behaviour checks 1 and 4
# report, and reaching the network on every run would break both the "network only
# on --update and --verify" property and any --fail-on gate. So it says so instead.
#
# No network, no filesystem dates: the age comes from released_epoch in the IoC
# manifest, which makes this work air-gapped and identically in every install
# method. Runs in every mode, including --host-only.
# ---------------------------------------------------------------------------

check_engine_age() {
	local now days sev
	# An IoC set from before this key existed, or a hand-edited one, must not abort
	# the run — the whole check is advisory.
	case "${RELEASE_EPOCH:-}" in ''|*[!0-9]*) return 0 ;; esac
	CHECKS_RUN=$((CHECKS_RUN + 1))

	now="$(date -u +%s 2>/dev/null || echo 0)"
	case "$now" in ''|*[!0-9]*|0) return 0 ;; esac
	[ "$now" -gt "$RELEASE_EPOCH" ] || return 0

	days=$(( (now - RELEASE_EPOCH) / 86400 ))
	[ "$days" -gt "$MAX_ENGINE_AGE_DAYS" ] || return 0

	# INFO first, MEDIUM at three times the threshold. MEDIUM is deliberate but
	# delayed: --fail-on MEDIUM is a documented CI gate, and unlike ioc-freshness
	# this cannot be cleared by --update — only by fetching a new release — so a
	# pinned pipeline gets three months of visible warning before it goes red.
	sev="INFO"
	[ "$days" -gt $(( MAX_ENGINE_AGE_DAYS * 3 )) ] && sev="MEDIUM"

	add_finding "$sev" "engine-age" "$SELF_DIR/radar.sh" \
		"this copy is $VERSION, released $(fmt_date "$RELEASE_EPOCH"), ${days} days ago — the worm republishes continuously and the checks change with it, so a clean result from an old engine proves little; fetch the current release (see 'Get it and run it' in README.md)"
}

# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

json_escape() {
	printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/ /g' -e 's/\r//g'
}

report_text() {
	local total crit high med info sev check loc det icon colour
	sort -u "$FINDINGS" -o "$FINDINGS" 2>/dev/null || { sort -u "$FINDINGS" > "$FINDINGS.s"; mv "$FINDINGS.s" "$FINDINGS"; }
	total="$(wc -l < "$FINDINGS" | tr -d ' ')"
	crit="$(awk -F'\t' '$1=="CRITICAL"' "$FINDINGS" | wc -l | tr -d ' ')"
	high="$(awk -F'\t' '$1=="HIGH"' "$FINDINGS" | wc -l | tr -d ' ')"
	med="$(awk -F'\t' '$1=="MEDIUM"' "$FINDINGS" | wc -l | tr -d ' ')"
	info="$(awk -F'\t' '$1=="INFO"' "$FINDINGS" | wc -l | tr -d ' ')"

	echo
	printf '%s\n' "${C_BLD}Shai-Hulud Radar ${VERSION}${C_OFF}  —  scanned: ${TARGETS[*]}"
	printf '%s\n' "IoC set: $(grep '^ioc_set_version|' "$IOC_DIR/manifest.txt" 2>/dev/null | cut -d'|' -f2)  |  checks run: ${CHECKS_RUN}${CHECKS_SKIPPED:+  |  skipped: $CHECKS_SKIPPED}"
	printf '%s\n' "packages: $(wc -l < "$PKG_LIST" | tr -d ' ') entries from ${PKG_LIST_SOURCE}${PKG_LIST_AGE_DAYS:+, fetched ${PKG_LIST_AGE_DAYS}d ago}"
	echo

	if [ "$QUIET" = 0 ] && [ "$total" -gt 0 ]; then
		for sev in CRITICAL HIGH MEDIUM INFO; do
			case "$sev" in
				CRITICAL) colour="$C_RED"; icon="[CRIT]" ;;
				HIGH) colour="$C_RED"; icon="[HIGH]" ;;
				MEDIUM) colour="$C_YEL"; icon="[MED ]" ;;
				*) colour="$C_BLU"; icon="[INFO]" ;;
			esac
			awk -F'\t' -v s="$sev" '$1==s' "$FINDINGS" | while IFS="$(printf '\t')" read -r _ check loc det; do
				printf '%s %s %s\n' "${colour}${icon}${C_OFF}" "${C_BLD}${check}${C_OFF}" "$loc"
				printf '        %s\n' "$det"
			done
		done
		echo
	fi

	printf '%s\n' "${C_BLD}Summary${C_OFF}: ${crit} critical, ${high} high, ${med} medium, ${info} info"
	if [ "$crit" -gt 0 ]; then
		printf '%s\n' "${C_RED}${C_BLD}COMPROMISE INDICATED.${C_OFF} Treat every credential reachable from this host as stolen."
		printf '%s\n' "Next: revoke npm and GitHub tokens, rotate cloud and Vault credentials, then read REMEDIATION in the README."
	elif [ "$high" -gt 0 ]; then
		printf '%s\n' "${C_RED}High-risk findings present.${C_OFF} Confirm each one before you rebuild anything."
	elif [ "$med" -gt 0 ]; then
		printf '%s\n' "${C_YEL}Medium-risk findings present.${C_OFF} Review them; most need a version or provenance check."
	else
		printf '%s\n' "${C_GRN}No Shai-Hulud indicators found.${C_OFF} A clean result is not proof of safety — keep the IoC set current."
	fi
}

report_json() {
	local first=1 sev check loc det
	sort -u "$FINDINGS" -o "$FINDINGS" 2>/dev/null || { sort -u "$FINDINGS" > "$FINDINGS.s"; mv "$FINDINGS.s" "$FINDINGS"; }
	printf '{\n'
	printf '  "tool": "shai-hulud-radar",\n  "version": "%s",\n' "$VERSION"
	printf '  "ioc_set": "%s",\n' "$(grep '^ioc_set_version|' "$IOC_DIR/manifest.txt" 2>/dev/null | cut -d'|' -f2)"
	printf '  "host": "%s",\n' "$(json_escape "$(hostname 2>/dev/null || echo unknown)")"
	printf '  "targets": ['
	local t
	for t in "${TARGETS[@]}"; do
		[ "$first" = 1 ] || printf ', '
		printf '"%s"' "$(json_escape "$t")"; first=0
	done
	printf '],\n'
	printf '  "counts": { "critical": %s, "high": %s, "medium": %s, "info": %s },\n' \
		"$(awk -F'\t' '$1=="CRITICAL"' "$FINDINGS" | wc -l | tr -d ' ')" \
		"$(awk -F'\t' '$1=="HIGH"' "$FINDINGS" | wc -l | tr -d ' ')" \
		"$(awk -F'\t' '$1=="MEDIUM"' "$FINDINGS" | wc -l | tr -d ' ')" \
		"$(awk -F'\t' '$1=="INFO"' "$FINDINGS" | wc -l | tr -d ' ')"
	printf '  "findings": [\n'
	first=1
	while IFS="$(printf '\t')" read -r sev check loc det; do
		[ -z "${sev:-}" ] && continue
		[ "$first" = 1 ] || printf ',\n'
		printf '    { "severity": "%s", "check": "%s", "location": "%s", "detail": "%s" }' \
			"$sev" "$(json_escape "$check")" "$(json_escape "$loc")" "$(json_escape "$det")"
		first=0
	done < "$FINDINGS"
	[ "$first" = 0 ] && printf '\n'
	printf '  ]\n}\n'
}

report_sarif() {
	local first=1 sev check loc det level
	sort -u "$FINDINGS" -o "$FINDINGS" 2>/dev/null || { sort -u "$FINDINGS" > "$FINDINGS.s"; mv "$FINDINGS.s" "$FINDINGS"; }
	printf '{ "version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [ {\n'
	printf '  "tool": { "driver": { "name": "shai-hulud-radar", "version": "%s", "informationUri": "https://github.com/unic/shai-hulud-radar" } },\n' "$VERSION"
	printf '  "results": [\n'
	while IFS="$(printf '\t')" read -r sev check loc det; do
		[ -z "${sev:-}" ] && continue
		case "$sev" in CRITICAL|HIGH) level="error" ;; MEDIUM) level="warning" ;; *) level="note" ;; esac
		[ "$first" = 1 ] || printf ',\n'
		printf '    { "ruleId": "%s", "level": "%s", "message": { "text": "%s: %s" }, "locations": [ { "physicalLocation": { "artifactLocation": { "uri": "%s" } } } ] }' \
			"$(json_escape "$check")" "$level" "$sev" "$(json_escape "$det")" "$(json_escape "$loc")"
		first=0
	done < "$FINDINGS"
	[ "$first" = 0 ] && printf '\n'
	printf '  ]\n} ] }\n'
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

if [ "${DO_HOST_ONLY:-0}" != 1 ]; then
	for t in "${TARGETS[@]}"; do
		if [ ! -d "$t" ] && [ ! -f "$t" ]; then
			echo "ERROR: no such path: $t" >&2
			exit 2
		fi
		note "discovering files under $t"
		discover "$t"
	done
	sort -u "$ARTEFACT_FILES" > "$ARTEFACT_FILES.s" && mv "$ARTEFACT_FILES.s" "$ARTEFACT_FILES"
	sort -u "$SOURCE_FILES" > "$SOURCE_FILES.s" && mv "$SOURCE_FILES.s" "$SOURCE_FILES"

	# Directories holding a .hulud-radar-ignore marker are dropped. Security
	# tooling, IoC databases and attack fixtures all contain the strings this
	# scanner hunts; the marker stops them producing a wall of false alerts.
	: > "$WORK/ignore_dirs.txt"
	for t in "${TARGETS[@]}"; do
		find "$t" -name '.hulud-radar-ignore' -print 2>/dev/null | sed 's|/\.hulud-radar-ignore$||' >> "$WORK/ignore_dirs.txt"
	done
	if [ -s "$WORK/ignore_dirs.txt" ]; then
		for lst in "$ARTEFACT_FILES" "$SOURCE_FILES"; do
			awk 'NR == FNR { d[++n] = $0; next }
			     { for (i = 1; i <= n; i++) if (index($0, d[i] "/") == 1) next; print }' \
				"$WORK/ignore_dirs.txt" "$lst" > "$lst.i" && mv "$lst.i" "$lst"
		done
		note "honoured $(wc -l < "$WORK/ignore_dirs.txt" | tr -d ' ') .hulud-radar-ignore marker(s)"
	fi

	if [ ${#EXCLUDES[@]} -gt 0 ]; then
		for ex in "${EXCLUDES[@]}"; do
			grep -v -F -- "$ex" "$ARTEFACT_FILES" > "$ARTEFACT_FILES.f" || true; mv "$ARTEFACT_FILES.f" "$ARTEFACT_FILES"
			grep -v -F -- "$ex" "$SOURCE_FILES" > "$SOURCE_FILES.f" || true; mv "$SOURCE_FILES.f" "$SOURCE_FILES"
		done
	fi

	phase_begin "artefact-files";   check_artefact_files
	phase_begin "hashes";           check_hashes
	phase_begin "install-hooks";    check_install_hooks
	phase_begin "ide-persistence";  check_ide_persistence
	phase_begin "app-bundles";      check_app_bundles
	phase_begin "workflows";        check_workflows
	phase_begin "signatures";       check_strings
	phase_begin "packages";         check_packages
	phase_begin "git";              check_git
	phase_end
fi

if [ "${DO_HOST_ONLY:-0}" = 1 ]; then
	# Installed applications are part of host posture, not of a project scan.
	phase_begin "app-bundles"; check_app_bundles
fi

# A package cache is host state, so it belongs to both --host and --host-only. It
# used to hang off the project-scan branch, which meant --host-only silently
# skipped it — the check nothing could test was also the check that did not run.
if [ "$DO_HOST" = 1 ]; then phase_begin "package-caches"; check_caches; fi

if [ "$DO_HOST" = 1 ]; then phase_begin "host-posture"; check_host; fi

# Unconditional: an old engine is an old engine in every mode, and --host-only is
# exactly the run a developer does on a laptop carrying a checkout from last year.
phase_begin "engine-age"; check_engine_age
phase_end

case "$OUTPUT" in
	json) report_json ;;
	sarif) report_sarif ;;
	*) report_text ;;
esac

# Exit code
[ "$FAIL_ON" = "NEVER" ] && exit 0
threshold="$(sev_rank "$FAIL_ON")"
worst=0
while IFS="$(printf '\t')" read -r sev _; do
	r="$(sev_rank "${sev:-}")"
	[ "$r" -gt "$worst" ] && worst="$r"
done < "$FINDINGS"
[ "$worst" -ge "$threshold" ] && exit 1
exit 0
