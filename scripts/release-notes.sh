#!/bin/sh
# Prints the section of CHANGELOG.md for one version, which becomes the text
# of its release.
#
#   scripts/release-notes.sh 0.1.0
set -eu

version=${1:?usage: scripts/release-notes.sh version}
cd "$(dirname "$0")/.."

notes=$(awk -v v="$version" '/^## / { on = ($2 == v); next } on' CHANGELOG.md)
if [ -z "$notes" ]; then
	echo "CHANGELOG.md has no section \"## $version\"" >&2
	exit 1
fi
printf '%s\n' "$notes"
