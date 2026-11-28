#!/bin/sh
# Builds the downloads of a release into dist/: one archive for each system,
# and checksums.txt, which lists the SHA-256 of each archive.
#
#   scripts/build-release.sh 0.1.0
set -eu

version=${1:?usage: scripts/build-release.sh version}
cd "$(dirname "$0")/.."

rm -rf dist
mkdir dist

# The program contains code from the libraries it uses, and their licences
# ask that a copy of each goes with it.
third=dist/THIRD-PARTY-LICENSES.txt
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
	done >"$third"
[ -s "$third" ]

for target in darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
	os=${target%/*}
	arch=${target#*/}
	name=mad-act_${os}_${arch}
	program=mad-act
	if [ "$os" = windows ]; then
		program=mad-act.exe
	fi

	mkdir "dist/$name"
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
		-ldflags "-s -w -X main.version=$version" \
		-o "dist/$name/$program" ./cmd/mad-act
	cp LICENSE NOTICE "$third" "dist/$name/"

	if [ "$os" = windows ]; then
		(cd dist && zip -q -r "$name.zip" "$name")
	else
		tar -czf "dist/$name.tar.gz" -C dist "$name"
	fi
	rm -r "dist/$name"
done
rm "$third"

cd dist
if command -v sha256sum >/dev/null; then
	sha256sum mad-act_* >checksums.txt
else
	shasum -a 256 mad-act_* >checksums.txt
fi
