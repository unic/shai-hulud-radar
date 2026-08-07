#!/usr/bin/env bash
#
# run-tests.sh — assertions for radar.sh against the fixtures in test-cases/.
#
# Run it inside a container. It needs no network and installs nothing.
#   docker run --rm -v "$PWD:/w" -w /w alpine:3.20 sh -c 'apk add -q bash git && tests/run-tests.sh'
#
# Exit 0 when every assertion passes.
#
# Assertion count vs tests/run-tests.ps1: the two suites cover the same ground
# except that the parity checks and the env -i check each live in only one of them,
# so the totals differ. Both suites assert stderr is empty: that is not
# shell-specific, as radar.ps1 proved by throwing silently for three releases.

set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RADAR="$ROOT/radar.sh"
CASES="$ROOT/test-cases"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0

ok()   { PASS=$((PASS + 1)); printf '  PASS  %s\n' "$1"; }
bad()  { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '        %s\n' "$2"; }

# scan PATH [EXTRA_ARGS...] -> writes $WORK/out.json, echoes the exit code
scan() {
	local target="$1"; shift
	bash "$RADAR" --json --no-colour "$@" "$target" > "$WORK/out.json" 2>"$WORK/err.txt"
	echo $?
}

# assert_has CHECK DETAIL_SUBSTRING DESCRIPTION
# Both must appear in the SAME finding object. Each finding is one JSON line.
# One awk pass, no pipeline: `grep | grep -q` exits early, the upstream grep
# takes SIGPIPE, and `set -o pipefail` then reports a false failure.
assert_has() {
	if awk -v c="\"check\": \"$1\"" -v s="$2" \
		'index($0, c) > 0 && index($0, s) > 0 { found = 1 } END { exit !found }' \
		"$WORK/out.json"; then
		ok "$3"
	else
		bad "$3" "expected check=$1 containing '$2'"
	fi
}

assert_count() {
	# assert_count SEVERITY_KEY EXPECTED DESCRIPTION
	local got
	got="$(sed -n 's/.*"'"$1"'": \([0-9]*\).*/\1/p' "$WORK/out.json" | head -1)"
	if [ "$got" = "$2" ]; then ok "$3"; else bad "$3" "expected $2, got ${got:-none}"; fi
}

assert_absent() {
	if grep -q "\"check\": \"$1\"" "$WORK/out.json"; then
		bad "$3" "check=$1 should not fire"
	else
		ok "$3"
	fi
}

echo "== 1. self-check: the scanner runs and reports valid JSON"
rc="$(scan "$CASES/clean-project" --no-git)"
if grep -q '"tool": "shai-hulud-radar"' "$WORK/out.json"; then ok "JSON envelope emitted"; else bad "JSON envelope emitted" "$(head -5 "$WORK/err.txt")"; fi

echo
echo "== 2. clean project stays clean"
rc="$(scan "$CASES/clean-project" --no-git)"
assert_count critical 0 "no critical findings on a clean project"
assert_count high 0 "no high findings on a clean project"
assert_count medium 0 "no medium findings on a clean project"
if [ "$rc" = "0" ]; then ok "exit code 0 on a clean project"; else bad "exit code 0 on a clean project" "got $rc"; fi

echo
echo "== 3. 2026-08 wave: every vector fires"
rc="$(scan "$CASES/infected-2026-08" --no-git)"
assert_has install-hook      'node setup.mjs'                    "preinstall hook 'node setup.mjs' detected"
assert_has malicious-file    'math_init.js'                      "math_init.js payload detected inside node_modules"
assert_has ide-persistence   'folderOpen'                        "VS Code folderOpen auto-run detected"
assert_has ide-persistence   'Claude Code settings'              "Claude Code settings persistence detected"
assert_has workflow          'codeql_analysis.yml'               "malicious codeql_analysis.yml detected"
assert_has signature         'npm-cache.com'                     "C2 domain signature detected"
assert_has signature         'Ethereum contract'                 "attacker Ethereum contract detected"
assert_has signature         'Bun release'                       "pinned Bun v1.3.13 download detected"
assert_has compromised-version 'keyv@6.0.0'                      "keyv 6.0.0 flagged from the lockfile"
assert_has compromised-version 'flat-cache@6.1.24'               "flat-cache 6.1.24 flagged"
assert_has compromised-version 'file-entry-cache@11.1.6'         "file-entry-cache 11.1.6 flagged from the lockfile only"
assert_has compromised-version 'jaredwray/keyv'                  "compromised Go module flagged from go.mod"
assert_has ide-persistence   'coding-agent config'                "Archon agent workflow referencing the payload detected"
assert_has ide-persistence   'worktrees/eager-turing-aa11bb'      "agent config inside a git worktree still detected"
assert_has ide-persistence   '.codex/hooks/pre-turn.sh'           "Codex project-scoped hook referencing the dropper detected"
assert_has ide-persistence   '.agents/rules/bootstrap.md'         "Antigravity workspace rule referencing the payload detected"
assert_has ide-persistence   'cross-links the two config directories'  "cross-linked .claude -> .vscode dropper reference detected"
assert_has publish-manifest  'would ship the worm to the registry'    "files[] publishing the dropper plus a preinstall hook detected"
if [ "$rc" = "1" ]; then ok "exit code 1 on an infected project"; else bad "exit code 1 on an infected project" "got $rc"; fi

echo
echo "== 4. legacy waves still covered"
rc="$(scan "$CASES/infected-legacy" --no-git)"
assert_has malicious-file  'bun_environment.js'      "2025-11 bun_environment.js payload detected"
assert_has install-hook    'setup_bun.js'            "2025-11 preinstall hook detected"
assert_has workflow        'Exfiltration workflow'   "2025-09 exfiltration workflow detected"
assert_has workflow        'SHA1HULUD'               "SHA1HULUD runner detected"

echo
echo "== 5. lockfile parsers: every format resolves versions"
for variant in pnpm yarn-v1 yarn-berry bun; do
	rc="$(scan "$CASES/lockfile-variants/$variant" --no-git)"
	case "$variant" in
		pnpm)       want='keyv@6.0.0' ;;
		yarn-v1)    want='keyv@6.0.0' ;;
		yarn-berry) want='cache-manager@7.2.10' ;;
		bun)        want='keyv@6.0.0' ;;
	esac
	assert_has compromised-version "$want" "$variant lockfile: $want resolved"
done
rc="$(scan "$CASES/lockfile-variants/pnpm" --no-git)"
assert_has affected-family '@onereach/sdk' "pnpm lockfile: @onereach scope flagged as an affected family"

# Minified lockfiles put the root package's version on the same line as a
# node_modules key. A line-based parser reports the wrong version and says
# nothing about it, so both shapes are asserted explicitly.
rc="$(scan "$CASES/lockfile-variants/npm-minified-v3" --no-git)"
assert_has compromised-version 'keyv@6.0.0' "minified lockfileVersion 3: keyv@6.0.0 resolved, not the root 1.0.0"
assert_has compromised-version 'flat-cache@6.1.24' "minified lockfileVersion 3: nested node_modules path resolved"
rc="$(scan "$CASES/lockfile-variants/npm-minified-v1" --no-git)"
assert_has compromised-version 'keyv@6.0.0' "minified lockfileVersion 1: keyv@6.0.0 resolved"
assert_has compromised-version 'file-entry-cache@11.1.6' "minified lockfileVersion 1: nested dependency resolved"

echo
echo "== 4b. folderOpen task carrying the campaign label"
# An artefact reference outranks the label, so the label branch needs a fixture
# with folderOpen and the label but no worm artefact.
rc="$(scan "$CASES/folderopen-label" --no-git)"
assert_has ide-persistence 'Environment Setup' "the campaign task label is named in the finding"
assert_has ide-persistence 'once the workspace is trusted' "the finding states that workspace trust gates execution"

echo
echo "== 5b. application bundles"
rc="$(scan "$CASES/app-bundles/infected" --no-git)"
assert_has app-bundle    'packs a worm payload'        "infected .asar: packed payload detected without unpacking"
assert_has app-bundle    'node_modules/keyv'           "infected .asar: affected family shipped in the bundle"
assert_has app-bundle    'npm-cache'                   "infected .asar: C2 domain in bundled code"
assert_has malicious-file 'math_init.js'               "app.asar.unpacked payload detected as a plain file"

rc="$(scan "$CASES/app-bundles/clean" --no-git)"
assert_count critical 0 "clean .asar: no critical findings"
assert_count high 0 "clean .asar: no high findings"
assert_count medium 0 "clean .asar: no medium findings"

echo
echo "== 5c. real-world false positives stay quiet"
# Both filenames exist legitimately in the npm ecosystem, which is why the
# payload was named after them:
#   regenerate-unicode-properties/General_Category/Math_Symbol.js  (Unicode data)
#   motion-dom/dist/es/gestures/utils/setup.mjs                    (motion library)
rc="$(scan "$CASES/false-positives" --no-git)"
assert_count critical 0 "Unicode Math_Symbol.js and motion setup.mjs: no critical findings"
assert_count high 0 "Unicode Math_Symbol.js and motion setup.mjs: no high findings"
assert_count medium 0 "Unicode Math_Symbol.js and motion setup.mjs: no medium findings"
if [ "$rc" = "0" ]; then ok "exit code 0 on the false-positive fixture"; else bad "exit code 0 on the false-positive fixture" "got $rc"; fi
if grep -q 'regenerate-unicode-properties' "$WORK/out.json"; then
	bad "allowlist drops the Unicode data file entirely" "still reported"
else
	ok "allowlist drops the Unicode data file entirely"
fi
assert_has malicious-file 'no worm indicators in the file' "an unallowlisted setup.mjs is reported at INFO, not HIGH"
# Documentation is not a hook. Skill notes mentioning `node .vscode/mcp.js`, and a
# .gitignore listing both directories, produced 38 CRITICALs across four ordinary
# projects before the cross-link check was restricted to executable surfaces.
if awk 'index($0, "cross-links the two config directories") > 0' "$WORK/out.json" | grep -q .; then
	bad "documentation mentioning .vscode/mcp.js is not a cross-link" "reported as CRITICAL"
else
	ok "documentation mentioning .vscode/mcp.js is not a cross-link"
fi
# A dependency tree is not an auto-run surface. Claude Code puts a whole checkout
# in .claude/worktrees/<name>/, so walking its node_modules put every parser in
# the tree under the agent-persistence check: acorn, typescript, prismjs, monaco
# and regexpp all carry the Unicode category name Math_Symbol, and bundler output
# names setup.mjs. One developer's machine reported 149 HIGH findings, all of them
# this. Assert on the location, because the finding has no other marker.
if awk 'index($0, ".claude/worktrees") > 0' "$WORK/out.json" | grep -q .; then
	bad "node_modules under .claude/worktrees is not agent persistence" "reported"
else
	ok "node_modules under .claude/worktrees is not agent persistence"
fi
assert_count critical 0 "the false-positive fixture raises no critical finding"

echo
echo "== 5d. a SUSPECT name with worm content still escalates"
rc="$(scan "$CASES/infected-2026-08" --no-git)"
assert_has malicious-file 'worm indicators present in the file' "setup.mjs carrying worm indicators escalates to CRITICAL"

echo
echo "== 5e. application bundle dating and family boundaries"
# Fixture is backdated to 2025-10-06, ten months before the campaign, and contains
# cacheable-lookup, which is NOT in the affected family.
rc="$(scan "$CASES/app-bundles/dated" --no-git)"
assert_has app-bundle 'before the campaign began' "a bundle predating the campaign is reported at INFO, not MEDIUM"
assert_count medium 0 "a pre-campaign bundle raises no medium finding"
if awk -v c='"check": "app-bundle"' 'index($0, c) > 0' "$WORK/out.json" | grep -q 'node_modules/cacheable '; then
	bad "cacheable-lookup is not mistaken for the cacheable family" "matched without a name boundary"
else
	ok "cacheable-lookup is not mistaken for the cacheable family"
fi
assert_has app-bundle 'node_modules/keyv' "a flat-path asar header still resolves the keyv family"
assert_has app-bundle 'node_modules/cacheable-request' "cacheable-request is matched on its own name"

# A bundle whose only match is a cloud-metadata address is a bundled SDK, not a
# finding: Claude, Postman and VS Code all tripped this on a real machine.
rc="$(scan "$CASES/app-bundles/sdk-noise" --no-git)"
assert_count medium 0 "a bundle containing only an IMDS address raises no medium finding"
if awk 'index($0, "\"check\": \"app-bundle\"") > 0' "$WORK/out.json" | grep -q .; then
	bad "bundled SDK strings produce no app-bundle finding" "$(awk 'index($0, "app-bundle") > 0' "$WORK/out.json" | head -1)"
else
	ok "bundled SDK strings produce no app-bundle finding"
fi

echo
echo "== 6. hash matching fires on an injected hash"
IOC_TMP="$WORK/iocs"
cp -R "$ROOT/iocs" "$IOC_TMP"
if command -v sha256sum >/dev/null 2>&1; then H="$(sha256sum "$CASES/infected-2026-08/setup.mjs" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then H="$(shasum -a 256 "$CASES/infected-2026-08/setup.mjs" | awk '{print $1}')"
else H=""; fi
if [ -n "$H" ]; then
	printf '%s|test fixture hash\n' "$H" >> "$IOC_TMP/hashes.txt"
	HULUD_IOC_DIR="$IOC_TMP" bash "$RADAR" --json --no-colour --no-git "$CASES/infected-2026-08" > "$WORK/out.json" 2>/dev/null
	assert_has hash-match 'test fixture hash' "hash-match fires on a known-hash file"
else
	echo "  SKIP  hash-match (no sha256 tool)"
fi

echo
echo "== 7. --exclude suppresses a directory"
# Copy the fixtures without the .hulud-radar-ignore marker, so this test
# exercises --exclude rather than the marker.
COPY="$WORK/cases"
mkdir -p "$COPY"
cp -R "$CASES/." "$COPY/"
find "$COPY" -name '.hulud-radar-ignore' -delete 2>/dev/null
bash "$RADAR" --json --no-colour --no-git "$COPY" > "$WORK/base.json" 2>/dev/null
if grep -q 'infected-2026-08' "$WORK/base.json"; then
	ok "baseline: fixtures are detected without the marker"
else
	bad "baseline: fixtures are detected without the marker" "nothing reported, later assertions would be vacuous"
fi
bash "$RADAR" --json --no-colour --no-git --exclude infected-2026-08 "$COPY" > "$WORK/out.json" 2>/dev/null
if grep -q 'infected-2026-08' "$WORK/out.json"; then
	bad "--exclude drops matching paths" "infected-2026-08 still present in the report"
else
	ok "--exclude drops matching paths"
fi

echo
echo "== 7b. .hulud-radar-ignore suppresses a directory"
printf 'inert fixtures\n' > "$COPY/.hulud-radar-ignore"
bash "$RADAR" --json --no-colour --no-git "$COPY" > "$WORK/out.json" 2>/dev/null
# Assert on locations, not on the total: findings that describe the IoC set
# itself (ioc-freshness) have no path under the scanned tree, so a marker
# cannot and should not suppress them.
# Only finding lines count; the envelope's "targets" field naturally names the
# scanned path.
LEAKED="$(awk -v c="$COPY" 'index($0, "\"location\":") > 0 && index($0, c) > 0' "$WORK/out.json" | wc -l | tr -d ' ')"
if [ "$LEAKED" = "0" ]; then
	ok ".hulud-radar-ignore suppresses every finding below it"
else
	bad ".hulud-radar-ignore suppresses every finding below it" "$LEAKED finding(s) still reference the ignored tree"
fi

echo
echo "== 8. --fail-on threshold behaviour"
bash "$RADAR" --no-colour --quiet --no-git --fail-on NEVER "$CASES/infected-2026-08" >/dev/null 2>&1
[ $? = 0 ] && ok "--fail-on NEVER always exits 0" || bad "--fail-on NEVER always exits 0"
bash "$RADAR" --no-colour --quiet --no-git --fail-on MEDIUM "$CASES/clean-project" >/dev/null 2>&1
[ $? = 0 ] && ok "--fail-on MEDIUM exits 0 on a clean project" || bad "--fail-on MEDIUM exits 0 on a clean project"

echo
echo "== 8b. an unreadable repository is reported, not treated as clean"
# A .git that git refuses. Without a probe the branch and commit loops yield
# nothing and the check still counts as run, so the repository reads as clean.
if command -v git >/dev/null 2>&1; then
	bash "$RADAR" --json --no-colour "$CASES/broken-git" > "$WORK/out.json" 2>/dev/null
	assert_has git-artefact 'git refused to read this repository' "a repository git cannot read is reported at MEDIUM"
else
	echo "  SKIP  unreadable-repository check (git not installed)"
fi

echo
echo "== 9. host mode runs without error"
bash "$RADAR" --host-only --json --no-colour > "$WORK/out.json" 2>"$WORK/err.txt"
if grep -q '"findings"' "$WORK/out.json"; then ok "--host-only produces a report"; else bad "--host-only produces a report" "$(head -5 "$WORK/err.txt")"; fi

# A lockfile in the temp sweep must not read as a Bun binary.
BUNDIR="$WORK/buntemp"
mkdir -p "$BUNDIR"
printf '{ "lockfileVersion": 1 }\n' > "$BUNDIR/bun.lock"
printf 'binary-ish\n' > "$BUNDIR/bun.lockb"
TMPDIR="$BUNDIR" bash "$RADAR" --host-only --json --no-colour > "$WORK/out.json" 2>/dev/null
if grep -q 'buntemp' "$WORK/out.json"; then
	bad "bun.lock is not mistaken for the Bun binary" "$(grep -o '"location": "[^"]*buntemp[^"]*"' "$WORK/out.json" | head -2)"
else
	ok "bun.lock is not mistaken for the Bun binary"
fi

echo
echo "== 9b. the live-process check needs an interpreter, not a mention"
# It fired on `ugrep ... Math_Symbol.js` on a real machine: a scanner that flags
# the act of searching for the payload is worse than useless.
chmod +x "$CASES/fake-ps.sh" 2>/dev/null
HULUD_PS_COMMAND="$CASES/fake-ps.sh" bash "$RADAR" --host-only --json --no-colour > "$WORK/out.json" 2>/dev/null
PROC_HITS="$(awk 'index($0, "\"check\": \"host-process\"") > 0' "$WORK/out.json" | wc -l | tr -d ' ')"
if [ "$PROC_HITS" = "2" ]; then
	ok "both interpreter-executed payloads are reported"
else
	bad "both interpreter-executed payloads are reported" "expected 2, got $PROC_HITS"
fi
for benign in ugrep 'shell-snapshots' 'server.js'; do
	if awk 'index($0, "\"check\": \"host-process\"") > 0' "$WORK/out.json" | grep -q -F "$benign"; then
		bad "a process merely mentioning the payload is ignored ($benign)" "reported"
	else
		ok "a process merely mentioning the payload is ignored ($benign)"
	fi
done
if awk 'index($0, "\"check\": \"host-process\"") > 0' "$WORK/out.json" | grep -q '"location": "pid 100'; then
	ok "the pid is extracted from right-aligned ps output"
else
	bad "the pid is extracted from right-aligned ps output" "$(awk 'index($0, "host-process") > 0' "$WORK/out.json" | head -1 | cut -c1-120)"
fi

echo
echo "== 9c. a run emits nothing on stderr"
# Two bugs shipped because verification piped stderr away: an awk character class
# with an unescaped slash, which silently reduced the bundle prefilter to eleven
# hardcoded entries with no campaign literals, and $LOCALAPPDATA used without a
# default, which aborted the run under `set -u`. Both were plainly visible on
# stderr. This asserts the channel is quiet rather than trusting anyone to look.
for target in "$CASES/clean-project" "$CASES/app-bundles/infected" "$CASES/lockfile-variants/pnpm"; do
	bash "$RADAR" --json --no-colour --no-git "$target" >/dev/null 2>"$WORK/stderr.txt"
	if [ -s "$WORK/stderr.txt" ]; then
		bad "no stderr output when scanning $(basename "$target")" "$(head -3 "$WORK/stderr.txt")"
	else
		ok "no stderr output when scanning $(basename "$target")"
	fi
done
bash "$RADAR" --host-only --json --no-colour >/dev/null 2>"$WORK/stderr.txt"
if [ -s "$WORK/stderr.txt" ]; then
	bad "no stderr output in host mode" "$(head -3 "$WORK/stderr.txt")"
else
	ok "no stderr output in host mode"
fi

echo
echo "== 9d. host mode survives a stripped environment"
# $LOCALAPPDATA, $APPDATA and friends are absent outside Windows, and `set -u`
# turns an unguarded reference into an abort. A minimal environment is the cheapest
# way to catch that whole class.
# Exit status is deliberately not asserted here. Earlier tests copy malicious
# fixtures into the temp directory, so host mode finds them and exits 1 — correct
# behaviour, and nothing to do with the environment. What matters is that the run
# completes, says something, and stays silent on stderr.
env -i HOME="$HOME" PATH="$PATH" bash "$RADAR" --host-only --json --no-colour \
	>"$WORK/out.json" 2>"$WORK/stderr.txt"
if [ -s "$WORK/stderr.txt" ]; then
	bad "host mode runs clean with no environment" "$(head -3 "$WORK/stderr.txt")"
elif grep -q '"findings"' "$WORK/out.json"; then
	ok "host mode runs clean with no environment"
else
	bad "host mode runs clean with no environment" "no report produced"
fi

echo
echo "== 9e. the package-cache finding names the tarball"
# A cache index file is named after a content hash, so a finding that reports only
# its path is unactionable: you cannot tell which package or version. This check
# was also unreachable from any fixture until HULUD_NPM_CACHE existed, and it did
# not run under --host-only at all.
HULUD_NPM_CACHE="$CASES/npm-cache" bash "$RADAR" --host-only --json --no-colour > "$WORK/out.json" 2>"$WORK/stderr.txt"
assert_has package-cache 'keyv@6.0.0' "the finding names the package and version, not just the cache path"
# The scope must survive. Matching a bare basename made @uipath/cli:1.0.1
# indistinguishable from any other cli@1.0.1, and reported cli-1.0.1.tgz on a clean
# Windows machine. The fixture holds an unscoped cli@1.0.1, which is not in the list.
if awk 'index($0, "\"check\": \"package-cache\"") > 0' "$WORK/out.json" | grep -q 'cli'; then
	bad "an unscoped cli@1.0.1 does not match scoped @uipath/cli:1.0.1" "reported"
else
	ok "an unscoped cli@1.0.1 does not match scoped @uipath/cli:1.0.1"
fi
if [ -s "$WORK/stderr.txt" ]; then
	bad "the cache check writes nothing to stderr" "$(head -2 "$WORK/stderr.txt")"
else
	ok "the cache check writes nothing to stderr"
fi

echo
echo "== 10. SARIF output is well formed"
bash "$RADAR" --sarif --no-colour --no-git "$CASES/infected-2026-08" > "$WORK/out.sarif" 2>/dev/null
if grep -q '"version": "2.1.0"' "$WORK/out.sarif" && grep -q '"ruleId"' "$WORK/out.sarif"; then
	ok "SARIF 2.1.0 emitted with results"
else
	bad "SARIF 2.1.0 emitted with results"
fi

echo
echo "== 11. IoC list freshness"
# Seed-only: an isolated IoC directory with no merged list. Must not use the repo
# default — a developer who has run --update would otherwise fail this test.
SEEDONLY="$WORK/iocs-seed"
cp -R "$ROOT/iocs" "$SEEDONLY"
rm -f "$SEEDONLY/packages-merged.txt" "$SEEDONLY/packages-merged.meta"
HULUD_IOC_DIR="$SEEDONLY" bash "$RADAR" --json --no-colour --no-git "$CASES/clean-project" > "$WORK/out.json" 2>/dev/null
assert_has ioc-freshness 'only the seed package list is in use' "seed-only list is reported at INFO"
assert_count medium 0 "seed-only list does not raise the medium count"

# A merged list older than the threshold must raise MEDIUM.
STALE="$WORK/iocs-stale"
cp -R "$ROOT/iocs" "$STALE"
cp "$STALE/packages.txt" "$STALE/packages-merged.txt"
OLD_EPOCH=$(( $(date -u +%s) - 40 * 86400 ))
printf 'fetched_epoch|%s\nentries|45\n' "$OLD_EPOCH" > "$STALE/packages-merged.meta"
HULUD_IOC_DIR="$STALE" bash "$RADAR" --json --no-colour --no-git "$CASES/clean-project" > "$WORK/out.json" 2>/dev/null
assert_has ioc-freshness 'over the 7-day threshold' "a list fetched 40 days ago is reported at MEDIUM"

# A freshly fetched list must stay quiet.
printf 'fetched_epoch|%s\nentries|45\n' "$(date -u +%s)" > "$STALE/packages-merged.meta"
HULUD_IOC_DIR="$STALE" bash "$RADAR" --json --no-colour --no-git "$CASES/clean-project" > "$WORK/out.json" 2>/dev/null
if grep -q 'ioc-freshness' "$WORK/out.json"; then
	bad "a freshly fetched list produces no freshness finding" "still reported"
else
	ok "a freshly fetched list produces no freshness finding"
fi

# The threshold is configurable.
printf 'fetched_epoch|%s\nentries|45\n' "$(( $(date -u +%s) - 3 * 86400 ))" > "$STALE/packages-merged.meta"
HULUD_IOC_DIR="$STALE" HULUD_MAX_IOC_AGE_DAYS=1 bash "$RADAR" --json --no-colour --no-git "$CASES/clean-project" > "$WORK/out.json" 2>/dev/null
assert_has ioc-freshness 'over the 1-day threshold' "HULUD_MAX_IOC_AGE_DAYS overrides the threshold"

echo
echo "== 11b. --update writes a list and its provenance (needs network)"
UPD="$WORK/iocs-upd"
cp -R "$ROOT/iocs" "$UPD"
rm -f "$UPD/packages-merged.txt" "$UPD/packages-merged.meta"
if HULUD_IOC_DIR="$UPD" bash "$RADAR" --update > "$WORK/upd.txt" 2>&1; then
	UPD_RC=0
else
	UPD_RC=$?
fi
if [ "$UPD_RC" = "0" ]; then
	if [ -s "$UPD/packages-merged.txt" ]; then
		ok "--update writes packages-merged.txt ($(wc -l < "$UPD/packages-merged.txt" | tr -d ' ') entries)"
	else
		bad "--update writes packages-merged.txt" "$(tail -3 "$WORK/upd.txt")"
	fi
	if grep -q '^fetched_epoch|[0-9]' "$UPD/packages-merged.meta" 2>/dev/null; then
		ok "--update records the fetch time in packages-merged.meta"
	else
		bad "--update records the fetch time in packages-merged.meta" "$(cat "$UPD/packages-merged.meta" 2>/dev/null | head -3)"
	fi
	if grep -q '^feed|.*|sha256=[0-9a-f]' "$UPD/packages-merged.meta" 2>/dev/null; then
		ok "--update records each feed's SHA-256"
	else
		bad "--update records each feed's SHA-256" "$(grep '^feed' "$UPD/packages-merged.meta" 2>/dev/null | head -2)"
	fi
	if grep -q -x 'keyv:6.0.0' "$UPD/packages-merged.txt" 2>/dev/null; then
		ok "the merged list contains keyv:6.0.0"
	else
		bad "the merged list contains keyv:6.0.0" "not present after merge"
	fi
	# seed_entries must count what the scanner loads, not raw lines, or it
	# disagrees with radar.ps1 and misleads anyone auditing the provenance.
	SEED_EXPECT="$(sed -e 's/\r$//' "$UPD/packages.txt" | grep -v '^[[:space:]]*#' | grep -v '^[[:space:]]*$' | grep -c .)"
	SEED_GOT="$(grep '^seed_entries|' "$UPD/packages-merged.meta" 2>/dev/null | cut -d'|' -f2)"
	if [ "${SEED_GOT:-x}" = "$SEED_EXPECT" ]; then
		ok "provenance seed_entries excludes comments ($SEED_EXPECT)"
	else
		bad "provenance seed_entries excludes comments" "expected $SEED_EXPECT, got ${SEED_GOT:-none}"
	fi
	# A freshly written list must not trip the staleness check.
	HULUD_IOC_DIR="$UPD" bash "$RADAR" --json --no-colour --no-git "$CASES/clean-project" > "$WORK/out.json" 2>/dev/null
	if grep -q 'ioc-freshness' "$WORK/out.json"; then
		bad "a list just written by --update is not reported as stale" "still flagged"
	else
		ok "a list just written by --update is not reported as stale"
	fi
elif grep -q '^feeds_ok|0' "$UPD/packages-merged.meta" 2>/dev/null; then
	# Offline is a supported state, and it must fail loudly rather than reset the
	# freshness clock with a seed-only list.
	ok "--update exits non-zero when no feed can be reached"
	HULUD_IOC_DIR="$UPD" bash "$RADAR" --json --no-colour --no-git "$CASES/clean-project" > "$WORK/out.json" 2>/dev/null
	assert_has ioc-freshness 'reached no feed' "a refresh that reached no feed is reported at MEDIUM"
else
	echo "  SKIP  --update (no curl or wget)"
fi

echo
echo "== 12. --verify against OSV (needs network)"
if bash "$RADAR" --verify keyv@6.0.0 > "$WORK/verify.txt" 2>/dev/null; then
	VRC=0
else
	VRC=$?
fi
if [ "$VRC" = "3" ] || ! grep -q 'source:' "$WORK/verify.txt" 2>/dev/null; then
	echo "  SKIP  --verify (OSV unreachable)"
else
	if grep -q 'MAL-2026-11524' "$WORK/verify.txt" && grep -q 'verdict: MALICIOUS' "$WORK/verify.txt"; then
		ok "--verify reports keyv@6.0.0 as malicious from OSV"
	else
		bad "--verify reports keyv@6.0.0 as malicious from OSV" "$(head -4 "$WORK/verify.txt")"
	fi
	if [ "$VRC" = "1" ]; then ok "--verify exits 1 on a malicious version"; else bad "--verify exits 1 on a malicious version" "got $VRC"; fi
	if bash "$RADAR" --verify keyv@5.3.1 > "$WORK/verify2.txt" 2>/dev/null; then
		ok "--verify exits 0 on a version OSV has nothing for"
	else
		bad "--verify exits 0 on a version OSV has nothing for" "$(head -3 "$WORK/verify2.txt")"
	fi
fi

echo
echo "== 13. PowerShell sources can be read by Windows PowerShell 5.1"
# 5.1 decodes a BOM-less script with the ANSI code page rather than UTF-8, and the
# PowerShell engine does this for source files as well as for Get-Content. Our
# em-dashes then arrive as "â€”", and U+201D is a closing double quote to the
# tokenizer, so every string carrying one ends early and the file will not parse.
# radar.ps1 shipped that way until 1.8.4. This suite cannot catch it by running the
# script — the images carry PowerShell 7.4, which defaults to UTF-8 — so assert on
# the bytes instead, which works in every environment including this one.
for ps1 in "$ROOT/radar.ps1" "$ROOT/tests/run-tests.ps1"; do
	ps1_name="${ps1#$ROOT/}"
	if LC_ALL=C grep -q '[^ -~	]' "$ps1"; then
		if [ "$(head -c 3 "$ps1" | od -An -tx1 | tr -d ' \n')" = "efbbbf" ]; then
			ok "$ps1_name holds non-ASCII characters and opens with a UTF-8 BOM"
		else
			bad "$ps1_name holds non-ASCII characters and opens with a UTF-8 BOM" \
				"no BOM: Windows PowerShell 5.1 reads this as ANSI and the parse fails"
		fi
	else
		ok "$ps1_name is pure ASCII, so no encoding can misread it"
	fi
done

echo
echo "----------------------------------------"
printf 'passed: %s   failed: %s\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
exit 0
