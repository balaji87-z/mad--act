#!/bin/sh
# Prints the licence of every library the program is built from. Their
# licences ask that a copy goes with the program wherever it is handed on:
# in the downloads of a release, and in the container.
#
#   scripts/third-party-licenses.sh > THIRD-PARTY-LICENSES.txt
set -eu

cd "$(dirname "$0")/.."

go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/mad-act |
	sort -u |
	while read -r path ver dir; do
		found=
		for f in "$dir"/LICENSE* "$dir"/NOTICE*; do
			[ -f "$f" ] || continue
			found=yes
			printf '%s %s (%s)\n\n' "$path" "$ver" "$(basename "$f")"
			cat "$f"
			printf '\n\n'
		done
		if [ -z "$found" ]; then
			echo "no licence file found for $path $ver" >&2
			exit 1
		fi
	done
