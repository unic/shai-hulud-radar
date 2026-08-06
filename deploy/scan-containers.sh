#!/usr/bin/env bash
#
# scan-containers.sh — scan running containers for Shai-Hulud artefacts.
#
# Deployed services are the case the project scanners miss: the code that runs
# in production was installed at build time, so the infected tree lives inside
# an image, not in your checkout.
#
# This script copies the application directories out of each running container
# and scans the copy. It never executes anything inside the container, so it
# works on distroless and scratch images that have no shell.
#
# USAGE
#   ./deploy/scan-containers.sh [OPTIONS] [CONTAINER...]
#
#   With no CONTAINER given, every running container is scanned.
#
# OPTIONS
#   --engine BIN     Container CLI to use. Default: docker, then podman, then nerdctl.
#   --full           Export the whole container filesystem instead of the app
#                    directories. Slower and disk-heavy, but misses nothing.
#   --dirs "a b c"   Directories to copy out. Default: the container WorkingDir
#                    plus /app /usr/src/app /srv /opt/app /home/node/app.
#   --json           Emit one JSON report per container.
#   --keep           Keep the extracted copies for inspection.
#   -h, --help       Print this help.
#
# EXIT CODES
#   0 every container clean, 1 findings in at least one container, 2 usage, 3 error

set -uo pipefail

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
RADAR="$SELF_DIR/../radar.sh"

ENGINE=""
FULL=0
JSON=0
KEEP=0
DIRS_OVERRIDE=""
CONTAINERS=()

while [ $# -gt 0 ]; do
	case "$1" in
		--engine) shift; ENGINE="${1:-}" ;;
		--full) FULL=1 ;;
		--json) JSON=1 ;;
		--keep) KEEP=1 ;;
		--dirs) shift; DIRS_OVERRIDE="${1:-}" ;;
		-h|--help) sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
		-*) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
		*) CONTAINERS+=("$1") ;;
	esac
	shift
done

[ -f "$RADAR" ] || { echo "ERROR: radar.sh not found next to this script" >&2; exit 3; }

if [ -z "$ENGINE" ]; then
	for e in docker podman nerdctl; do
		command -v "$e" >/dev/null 2>&1 && { ENGINE="$e"; break; }
	done
fi
[ -n "$ENGINE" ] || { echo "ERROR: no container CLI found (docker, podman or nerdctl)" >&2; exit 3; }

if [ ${#CONTAINERS[@]} -eq 0 ]; then
	while IFS= read -r id; do
		[ -n "$id" ] && CONTAINERS+=("$id")
	done < <("$ENGINE" ps -q 2>/dev/null)
fi

if [ ${#CONTAINERS[@]} -eq 0 ]; then
	echo "no running containers found"
	exit 0
fi

WORK="$(mktemp -d)" || exit 3
if [ "$KEEP" = 0 ]; then
	trap 'rm -rf "$WORK"' EXIT INT TERM
else
	echo "extracted copies stay in $WORK"
fi

ANY_HIT=0

for c in "${CONTAINERS[@]}"; do
	name="$("$ENGINE" inspect --format '{{.Name}}' "$c" 2>/dev/null | sed 's|^/||')"
	[ -z "$name" ] && name="$c"
	image="$("$ENGINE" inspect --format '{{.Config.Image}}' "$c" 2>/dev/null)"
	dest="$WORK/$(printf '%s' "$name" | tr -c 'A-Za-z0-9._-' '_')"
	mkdir -p "$dest"

	if [ "$JSON" = 0 ]; then
		printf '\n===== container %s (%s) =====\n' "$name" "${image:-unknown image}"
	fi

	if [ "$FULL" = 1 ]; then
		# Whole filesystem. Works on any image, needs disk.
		if ! "$ENGINE" export "$c" 2>/dev/null | tar -x -C "$dest" 2>/dev/null; then
			echo "WARN: could not export $name" >&2
			continue
		fi
	else
		workdir="$("$ENGINE" inspect --format '{{.Config.WorkingDir}}' "$c" 2>/dev/null)"
		if [ -n "$DIRS_OVERRIDE" ]; then
			# shellcheck disable=SC2086
			set -- $DIRS_OVERRIDE
		else
			set -- /app /usr/src/app /srv /opt/app /home/node/app /var/www
			[ -n "$workdir" ] && [ "$workdir" != "/" ] && set -- "$workdir" "$@"
		fi
		copied=0
		for d in "$@"; do
			# docker cp fails cleanly when the path is absent.
			if "$ENGINE" cp "$c:$d" "$dest/" 2>/dev/null; then
				copied=1
			fi
		done
		if [ "$copied" = 0 ]; then
			echo "WARN: no application directory found in $name; retry with --full" >&2
			continue
		fi
	fi

	if [ "$JSON" = 1 ]; then
		bash "$RADAR" --json --no-git --no-cache "$dest"
	else
		bash "$RADAR" --no-colour --no-git --no-cache "$dest"
	fi
	rc=$?
	[ "$rc" = 1 ] && ANY_HIT=1
done

if [ "$ANY_HIT" = 1 ]; then
	[ "$JSON" = 0 ] && echo "findings present in at least one container"
	exit 1
fi
[ "$JSON" = 0 ] && echo "no findings across ${#CONTAINERS[@]} container(s)"
exit 0
