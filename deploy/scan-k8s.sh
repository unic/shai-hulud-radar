#!/usr/bin/env bash
#
# scan-k8s.sh — scan running Kubernetes pods for Shai-Hulud artefacts.
#
# Copies the application directory out of each container with `kubectl cp` and
# scans the copy locally. Nothing executes inside the cluster.
#
# `kubectl cp` needs `tar` in the target container. For distroless images use
# --ephemeral, which attaches a debug container that carries its own tar.
#
# USAGE
#   ./deploy/scan-k8s.sh [OPTIONS]
#
# OPTIONS
#   -n, --namespace NS   Namespace to scan. Repeatable. Default: current context.
#   -A, --all-namespaces Scan every namespace you can read.
#   -l, --selector SEL   Label selector passed to kubectl.
#   --dir PATH           Directory to copy out. Default: /app.
#   --ephemeral          Use `kubectl debug` for images without tar.
#   --json               Emit one JSON report per container.
#   -h, --help           Print this help.
#
# EXIT CODES
#   0 clean, 1 findings in at least one pod, 2 usage, 3 error

set -uo pipefail

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
RADAR="$SELF_DIR/../radar.sh"

NAMESPACES=()
ALL_NS=0
SELECTOR=""
APP_DIR="/app"
EPHEMERAL=0
JSON=0

while [ $# -gt 0 ]; do
	case "$1" in
		-n|--namespace) shift; NAMESPACES+=("${1:-}") ;;
		-A|--all-namespaces) ALL_NS=1 ;;
		-l|--selector) shift; SELECTOR="${1:-}" ;;
		--dir) shift; APP_DIR="${1:-/app}" ;;
		--ephemeral) EPHEMERAL=1 ;;
		--json) JSON=1 ;;
		-h|--help) sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
		*) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
	esac
	shift
done

command -v kubectl >/dev/null 2>&1 || { echo "ERROR: kubectl not found" >&2; exit 3; }
[ -f "$RADAR" ] || { echo "ERROR: radar.sh not found next to this script" >&2; exit 3; }

WORK="$(mktemp -d)" || exit 3
trap 'rm -rf "$WORK"' EXIT INT TERM

ns_args=()
if [ "$ALL_NS" = 1 ]; then
	ns_args=(--all-namespaces)
elif [ ${#NAMESPACES[@]} -gt 0 ]; then
	ns_args=(-n "${NAMESPACES[0]}")
fi

sel_args=()
[ -n "$SELECTOR" ] && sel_args=(-l "$SELECTOR")

ANY_HIT=0
COUNT=0

# One line per container: namespace<TAB>pod<TAB>container
kubectl get pods "${ns_args[@]}" "${sel_args[@]}" \
	-o 'go-template={{range .items}}{{$ns := .metadata.namespace}}{{$pod := .metadata.name}}{{range .spec.containers}}{{$ns}}{{"\t"}}{{$pod}}{{"\t"}}{{.name}}{{"\n"}}{{end}}{{end}}' \
	2>/dev/null > "$WORK/targets.tsv"

if [ ! -s "$WORK/targets.tsv" ]; then
	echo "no pods matched"
	exit 0
fi

while IFS="$(printf '\t')" read -r ns pod container; do
	[ -z "${pod:-}" ] && continue
	COUNT=$((COUNT + 1))
	dest="$WORK/${ns}_${pod}_${container}"
	mkdir -p "$dest"

	[ "$JSON" = 0 ] && printf '\n===== %s/%s [%s] =====\n' "$ns" "$pod" "$container"

	if [ "$EPHEMERAL" = 1 ]; then
		# Debug container carries tar; it streams the app dir to stdout.
		if ! kubectl debug -n "$ns" "$pod" --quiet --image=busybox:1.36 --target="$container" \
			-- tar cf - "$APP_DIR" 2>/dev/null | tar xf - -C "$dest" 2>/dev/null; then
			echo "WARN: could not read $APP_DIR from $ns/$pod [$container]" >&2
			continue
		fi
	else
		if ! kubectl cp -n "$ns" -c "$container" "$pod:$APP_DIR" "$dest" 2>/dev/null; then
			echo "WARN: kubectl cp failed for $ns/$pod [$container]; retry with --ephemeral" >&2
			continue
		fi
	fi

	if [ "$JSON" = 1 ]; then
		bash "$RADAR" --json --no-git --no-cache "$dest"
	else
		bash "$RADAR" --no-colour --no-git --no-cache "$dest"
	fi
	[ $? = 1 ] && ANY_HIT=1
done < "$WORK/targets.tsv"

if [ "$ANY_HIT" = 1 ]; then
	[ "$JSON" = 0 ] && echo "findings present in at least one pod"
	exit 1
fi
[ "$JSON" = 0 ] && echo "no findings across $COUNT container(s)"
exit 0
