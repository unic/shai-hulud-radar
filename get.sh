#!/bin/sh
#
# get.sh — run the current release of Shai-Hulud Radar without cloning anything.
#
#   curl -fsSL https://raw.githubusercontent.com/unic/shai-hulud-radar/main/get.sh | sh -s -- --host ~/Sites
#
# Every argument after `--` goes to radar.sh untouched, so anything in the README
# works here: --json, --host-only, --fail-on MEDIUM, --exclude, a list of paths.
#
# Why this exists. radar.sh reads its IoC set from the directory it lives in, so it
# cannot be piped into a shell — a piped script has no directory. And people who
# clone once keep running that clone: three of the four releases before this one
# were never even tagged, so "I have it already" and "I have the current one" are
# different claims. This resolves the newest release, verifies it, caches it and
# execs it.
#
# What it trusts: GitHub, and the unic organisation. The script itself is fetched
# from an unpinned branch, which is the one thing you cannot verify from the URL —
# so every release publishes the SHA-256 of this file in its notes. To check before
# running: curl -O the URL, read it, compare, then `sh get.sh`.
#
# Rules this file follows, each for a reason:
#   - POSIX sh only. It has to run under dash, BusyBox ash and macOS /bin/sh.
#   - Never reads stdin and never prompts. Under `curl | sh`, stdin is the pipe.
#   - Every message goes to stderr. stdout belongs to the report, so
#     `curl … | sh -s -- --json | jq .` works.
#   - exec, so radar.sh's exit code survives. Exit 1 means findings, not failure.
#
# Environment:
#   HULUD_VERSION      Install this version instead of the newest release
#   HULUD_CACHE        Cache directory. Default $XDG_CACHE_HOME/shai-hulud-radar
#   HULUD_NO_UPDATE=1  Skip the compromised-package-list refresh
#   HULUD_SKIP_VERIFY=1  Proceed when no SHA-256 tool exists. Last resort
#   HULUD_ASSET_DIR    Take the archive from this directory instead of the network.
#                      The test hook: it exercises verify, unpack and exec offline
#
# Exit codes are radar.sh's: 0 clean, 1 findings, 2 usage, 3 runtime error.

set -eu

REPO='unic/shai-hulud-radar'
API_LATEST="https://api.github.com/repos/$REPO/releases/latest"
WEB_LATEST="https://github.com/$REPO/releases/latest"
DOWNLOAD="https://github.com/$REPO/releases/download"

CACHE_ROOT="${HULUD_CACHE:-${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}/shai-hulud-radar}"

note() { printf 'get.sh: %s\n' "$*" >&2; }
die()  { printf 'get.sh: ERROR: %s\n' "$*" >&2; exit 3; }

# ---------------------------------------------------------------------------
# Fetching
# ---------------------------------------------------------------------------

FETCH=''
if command -v curl >/dev/null 2>&1; then FETCH='curl'
elif command -v wget >/dev/null 2>&1; then FETCH='wget'
fi

# fetch_file URL PATH
fetch_file() {
	case "$FETCH" in
		curl) curl -fsSL -m 300 -o "$2" "$1" ;;
		wget) wget -q -T 300 -O "$2" "$1" ;;
		*) return 1 ;;
	esac
}

# fetch_text URL -> stdout
fetch_text() {
	case "$FETCH" in
		curl) curl -fsSL -m 30 "$1" ;;
		wget) wget -q -T 30 -O- "$1" ;;
		*) return 1 ;;
	esac
}

# sha256_of FILE -> lowercase hex, or exit 1 when no tool exists. Same three
# candidates radar.sh probes, in the same order.
sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; return 0; fi
	if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1; return 0; fi
	if command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 "$1" | sed 's/.*[= ]//'; return 0; fi
	return 1
}

# ---------------------------------------------------------------------------
# Which version
# ---------------------------------------------------------------------------

# resolve_version -> the newest release's version, without the leading v.
resolve_version() {
	_v=''
	if [ -n "${HULUD_VERSION:-}" ]; then
		printf '%s' "${HULUD_VERSION#v}"
		return 0
	fi
	[ -n "$FETCH" ] || return 1

	_v="$(fetch_text "$API_LATEST" 2>/dev/null \
		| sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)" || _v=''
	if [ -n "$_v" ]; then
		printf '%s' "${_v#v}"
		return 0
	fi

	# The API is rate-limited to 60 requests an hour per address, and a corporate
	# NAT can exhaust that between colleagues. The web endpoint redirects to the
	# tag, needs no API budget, and costs one HEAD request.
	if [ "$FETCH" = 'curl' ]; then
		_v="$(curl -fsSLI -m 30 -o /dev/null -w '%{url_effective}' "$WEB_LATEST" 2>/dev/null \
			| sed -n 's|.*/releases/tag/||p')" || _v=''
		if [ -n "$_v" ]; then
			printf '%s' "${_v#v}"
			return 0
		fi
	fi
	return 1
}

# newest_cached -> the most recently used cached version, if any. Most recently
# used rather than highest: `sort -V` is absent from BSD sort, and `ls -t` is not.
newest_cached() {
	[ -d "$CACHE_ROOT" ] || return 1
	_d="$(ls -1td "$CACHE_ROOT"/*/ 2>/dev/null | head -1)" || return 1
	[ -n "$_d" ] || return 1
	_d="${_d%/}"
	[ -f "$_d/radar.sh" ] || return 1
	printf '%s' "${_d##*/}"
}

# ---------------------------------------------------------------------------
# Installing
# ---------------------------------------------------------------------------

TMPDIR_SELF=''
cleanup() { [ -n "$TMPDIR_SELF" ] && rm -rf "$TMPDIR_SELF"; TMPDIR_SELF=''; }
trap cleanup EXIT INT TERM

# install_release VERSION DEST
install_release() {
	_ver="$1"
	_dest="$2"
	_base="shai-hulud-radar-$_ver"
	_arch="$_base.tar.gz"

	mkdir -p "$CACHE_ROOT" || die "cannot create the cache directory $CACHE_ROOT"
	TMPDIR_SELF="$CACHE_ROOT/.tmp.$$"
	rm -rf "$TMPDIR_SELF"
	mkdir -p "$TMPDIR_SELF" || die "cannot create $TMPDIR_SELF"

	if [ -n "${HULUD_ASSET_DIR:-}" ]; then
		note "taking $_arch from $HULUD_ASSET_DIR"
		cp "$HULUD_ASSET_DIR/$_arch" "$TMPDIR_SELF/$_arch" \
			|| die "$HULUD_ASSET_DIR/$_arch not found"
		cp "$HULUD_ASSET_DIR/$_arch.sha256" "$TMPDIR_SELF/$_arch.sha256" 2>/dev/null || true
	else
		[ -n "$FETCH" ] || die 'this needs curl or wget'
		note "downloading $_arch"
		fetch_file "$DOWNLOAD/v$_ver/$_arch" "$TMPDIR_SELF/$_arch" \
			|| die "cannot download $DOWNLOAD/v$_ver/$_arch — releases before 1.9.0 publish no archive, so pin a newer HULUD_VERSION or clone the repository"
		fetch_file "$DOWNLOAD/v$_ver/$_arch.sha256" "$TMPDIR_SELF/$_arch.sha256" \
			|| die "no checksum published for v$_ver — refusing to unpack an archive that cannot be verified"
	fi

	# Verify before unpacking, not after. An archive that fails here is never
	# written into the cache, so the next run retries cleanly rather than execing
	# whatever arrived.
	if [ -f "$TMPDIR_SELF/$_arch.sha256" ]; then
		_expect="$(cut -d' ' -f1 < "$TMPDIR_SELF/$_arch.sha256")"
		if _got="$(sha256_of "$TMPDIR_SELF/$_arch")"; then
			[ "$_got" = "$_expect" ] || die "checksum mismatch for $_arch: expected $_expect, got $_got"
			note 'checksum verified'
		elif [ "${HULUD_SKIP_VERIFY:-0}" = '1' ]; then
			note 'no sha256sum, shasum or openssl on this host — proceeding unverified because HULUD_SKIP_VERIFY=1'
		else
			die 'no sha256sum, shasum or openssl on this host, so the archive cannot be verified — install one, or set HULUD_SKIP_VERIFY=1 to accept that risk'
		fi
	elif [ "${HULUD_SKIP_VERIFY:-0}" = '1' ]; then
		note 'no checksum file — proceeding unverified because HULUD_SKIP_VERIFY=1'
	else
		die "no checksum file beside $_arch — refusing to unpack an archive that cannot be verified"
	fi

	command -v tar >/dev/null 2>&1 || die 'this needs tar'

	# Read the member list before extracting, and refuse anything outside the one
	# directory the archive is supposed to contain.
	#
	# The checksum does not make this unnecessary. It proves the archive is the one
	# published beside that .sha256 — corruption and interference in transit — and
	# nothing more, because whoever could replace the archive could replace the sum
	# with it. So an absolute path or a ../ member would be written wherever it
	# pointed, during extraction, before a single line here has looked at the
	# result. Reading a 100 KB member list first costs nothing.
	tar -tzf "$TMPDIR_SELF/$_arch" > "$TMPDIR_SELF/members.txt" 2>/dev/null \
		|| die "cannot read the member list of $_arch"
	awk -v p="$_base/" 'index($0, p) != 1 || index($0, "../") > 0' \
		"$TMPDIR_SELF/members.txt" > "$TMPDIR_SELF/bad-members.txt" 2>/dev/null || true
	if [ -s "$TMPDIR_SELF/bad-members.txt" ]; then
		die "$_arch holds a member outside $_base/ — refusing to extract it: $(head -1 "$TMPDIR_SELF/bad-members.txt" | cut -c1-120)"
	fi

	tar -xzf "$TMPDIR_SELF/$_arch" -C "$TMPDIR_SELF" || die "cannot unpack $_arch"
	[ -f "$TMPDIR_SELF/$_base/radar.sh" ] \
		|| die "$_arch does not contain $_base/radar.sh — the archive layout changed"

	# Rename into place, so an interrupted download can never leave a half-tree
	# that the next run mistakes for a cache hit. A concurrent run that got there
	# first wins; both trees are the same verified archive.
	if [ -d "$_dest" ]; then
		note 'another run installed this version first, using it'
	else
		mv "$TMPDIR_SELF/$_base" "$_dest" || {
			[ -d "$_dest" ] || die "cannot move the unpacked release into $_dest"
		}
	fi
	cleanup
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

command -v bash >/dev/null 2>&1 \
	|| die 'radar.sh is a bash script and this host has no bash — install bash, or use the container image: docker run --rm -v "$PWD:/scan:ro" ghcr.io/unic/shai-hulud-radar /scan'

if VERSION="$(resolve_version)"; then
	:
else
	VERSION=''
fi

if [ -z "$VERSION" ]; then
	# Offline, or rate-limited. Running the newest cached copy beats refusing to
	# scan, and the engine's own engine-age finding reports how old it is.
	if VERSION="$(newest_cached)"; then
		note "cannot reach GitHub to resolve the newest release — running the cached $VERSION instead"
	else
		# Two very different causes, and blaming the network for the other one sends
		# people to check their proxy when the repository simply has no release yet.
		# That was the state on the day this script was written.
		die 'cannot resolve a release to install, and nothing is cached. Either GitHub is unreachable from here, or the repository has no published release yet — check https://github.com/unic/shai-hulud-radar/releases and clone it if that page is empty. Pin a known version with HULUD_VERSION, or point HULUD_CACHE at a populated cache'
	fi
fi

case "$VERSION" in
	''|*[!0-9A-Za-z._-]*) die "refusing version '$VERSION': only letters, digits, dot, underscore and hyphen are allowed" ;;
esac

DEST="$CACHE_ROOT/$VERSION"
if [ -f "$DEST/radar.sh" ]; then
	note "using the cached $VERSION"
else
	install_release "$VERSION" "$DEST"
fi

# The seed list in the archive covers 42 confirmed versions out of roughly 1,381,
# so a scan without --update misses almost every version match. The engine reports
# a seed-only list as a finding, but a one-liner should not need a second line to
# be correct.
META="$DEST/iocs/packages-merged.meta"
if [ "${HULUD_NO_UPDATE:-0}" != '1' ] && [ -n "$FETCH" ]; then
	if [ ! -f "$META" ] || [ -n "$(find "$META" -mtime +6 2>/dev/null)" ]; then
		note 'refreshing the compromised package list'
		# Redirected, because --update writes progress on stdout and stdout belongs
		# to the report.
		bash "$DEST/radar.sh" --update >&2 \
			|| note 'the refresh reached no feed — the scan will use the seed list and will say so in its report'
	fi
fi

note "running radar.sh $VERSION from $DEST"
exec bash "$DEST/radar.sh" "$@"
