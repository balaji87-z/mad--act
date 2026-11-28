#!/bin/sh
# Writes the lockfiles of the planted projects again, with the real npm, Yarn
# and pnpm, from the made-up package store in planted/tarballs. Run it from
# the top of the repository after changing a package.json under
# planted/projects or a package under planted/packages:
#
#   sh planted/relock.sh
#
# It needs node, npm and python3, and fetches Yarn 1 and pnpm 9 from the npm
# registry into a temporary folder. Nothing else is fetched from outside: the
# made-up packages are served from this computer.
set -eu

port=${PLANTED_PORT:-4873}
work=$(mktemp -d)
trap 'kill "$server" 2>/dev/null || true; rm -rf "$work"' EXIT

npm install --silent --prefix "$work/tools" yarn@1.22.22 pnpm@9.15.9 --registry=https://registry.npmjs.org/
yarn="$work/tools/node_modules/.bin/yarn"
pnpm="$work/tools/node_modules/.bin/pnpm"

# The store as it is before, during and after the planted attack.
for phase in before during after; do
	mkdir -p "$work/store/$phase"
	go run ./planted/plant registry "$work/store/$phase" "http://127.0.0.1:$port/$phase" "$phase"
done
(cd "$work/store" && exec python3 -m http.server "$port" --bind 127.0.0.1 >/dev/null 2>&1) &
server=$!
sleep 1
if ! kill -0 "$server" 2>/dev/null; then
	echo "could not serve the package store on port $port: is something else using it?" >&2
	exit 1
fi

# A project is its "base" folder, with "attack" and then "fix" laid over it.
for project in planted/projects/*/; do
	name=$(basename "$project")
	state="$work/projects/$name"
	mkdir -p "$state"
	for step in base:before attack:during fix:after; do
		overlay=${step%%:*}
		phase=${step##*:}
		[ -d "$project$overlay" ] || continue
		cp -R "$project$overlay/." "$state/"
		for lock in package-lock.json yarn.lock pnpm-lock.yaml; do
			[ -f "$project$overlay/$lock" ] || continue
			rm -rf "$state/node_modules" "$state/$lock"
			sed "s|__REGISTRY__|http://127.0.0.1:$port/$phase|" "$project$overlay/../base/.npmrc" >"$state/.npmrc"
			case $lock in
			package-lock.json) (cd "$state" && npm install --silent --ignore-scripts --package-lock-only) ;;
			yarn.lock) (cd "$state" && "$yarn" install --silent --ignore-scripts >/dev/null) ;;
			pnpm-lock.yaml) (cd "$state" && "$pnpm" install --silent --ignore-scripts --lockfile-only) ;;
			esac
			sed "s|http://127.0.0.1:$port/$phase|__REGISTRY__|g" "$state/$lock" >"$project$overlay/$lock"
			cp "$project$overlay/../base/.npmrc" "$state/.npmrc"
			echo "wrote $project$overlay/$lock"
		done
	done
done
