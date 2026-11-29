#!/bin/sh
# Starts the container of the public checker the way Render would, with the
# port and the options render.yaml gives it, held to a tenth of a processor
# and 512 MB of memory, behind a proxy that names the visitor in a header,
# and asks it for its pages.
#
#   docker build -t mad-act-checker .
#   scripts/try-container.sh mad-act-checker
#
# No check made here reaches GitHub: the checker is pointed at an address
# where nothing answers, so every check ends as "could not be read".
set -eu

image=${1:?usage: scripts/try-container.sh image}
port=${2:-18321}
site=http://127.0.0.1:$port
blueprint=$(dirname "$0")/../render.yaml

fail() {
	echo "try-container: $*" >&2
	exit 1
}

# setting NAME: the value render.yaml gives the service for NAME.
setting() {
	awk -v name="$1" '
		$1 == "-" && $2 == "key:" { found = ($3 == name); next }
		found && $1 == "value:" {
			sub(/^[ \t]*value:[ \t]*/, "")
			if ($0 ~ /^".*"$/ || $0 ~ /^'\''.*'\''$/) $0 = substr($0, 2, length($0) - 2)
			print
			exit
		}
	' "$blueprint"
}

listen=$(setting PORT)
flags=$(setting MAD_ACT_SERVE_FLAGS)
header=$(printf '%s\n' "$flags" | sed -n 's/.*--visitor-header[ =]\([A-Za-z0-9-]*\).*/\1/p')
case $listen in
'' | *[!0-9]*) fail "render.yaml gives no port in PORT (got \"$listen\")" ;;
esac
# Render stands between the visitors and the checker. Without the header
# every visitor would count as Render, and all would share one limit.
[ -n "$header" ] || fail "render.yaml names no header with the visitor's address in MAD_ACT_SERVE_FLAGS (got \"$flags\")"

name=
blank=
logs=$(mktemp)
finish() {
	status=$?
	for made in $name $blank; do
		if [ "$status" != 0 ]; then
			echo "--- what the container wrote" >&2
			docker logs "$made" >&2 || true
		fi
		docker rm -f "$made" >/dev/null 2>&1 || true
	done
	rm -f "$logs"
}
trap finish EXIT

name=$(docker run -d --memory 512m --cpus 0.1 --read-only --tmpfs /tmp \
	-e PORT="$listen" -p "127.0.0.1:$port:$listen" \
	-e MAD_ACT_SERVE_FLAGS="$flags --api-url http://127.0.0.1:9" \
	"$image")

# ask ADDRESS-OF-VISITOR PROJECT: the status the form answers with. The
# request looks as it does behind Render: the visitor's address alone in
# the header render.yaml names, and in X-Forwarded-For a list that starts
# with it and ends with addresses of Render's own.
ask() {
	curl -s -o /dev/null -w '%{http_code}' -H "$header: $1" -H "X-Forwarded-For: $1, 172.71.195.123, 10.226.90.65" \
		--data-urlencode "project=$2" "$site/check"
}

# first_page CONTAINER: waits for the first page and prints it. It gives up
# after a minute, or at once when the container has ended.
first_page() {
	tries=0
	until curl -sf "$site/"; do
		tries=$((tries + 1))
		[ "$tries" -lt 60 ] || return 1
		[ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ] || return 1
		sleep 1
	done
}

page=$(first_page "$name") || fail "the checker did not start, or the first page did not come within a minute on port $listen, the port render.yaml gives"
case $page in
*"One visitor may start 5 checks an hour."*) ;;
*) fail "the first page does not give the limit for one visitor" ;;
esac

# The address the checker prints is one that opens: the container listens
# on every address it has, and none of them is :: or 0.0.0.0.
at=$(docker logs "$name" 2>&1 | sed -n 's/^The checker is at \(http:[^ ]*\) .*/\1/p')
[ "$at" = "http://127.0.0.1:$listen/" ] || fail "the checker says it is at \"$at\", which is no address to open"
docker exec "$name" wget -q -O /dev/null "$at" || fail "the address the checker prints, $at, does not open inside the container"

[ "$(docker exec "$name" id -u)" = 10001 ] || fail "the checker runs as $(docker exec "$name" id -un)"
docker exec "$name" git --version >/dev/null || fail "git does not run in the container"
# The first process has to be one that clears away what git leaves behind.
[ "$(docker exec "$name" cat /proc/1/comm)" = tini ] || fail "the checker was not started by tini"
docker exec "$name" test -s /usr/share/licenses/mad-act/THIRD-PARTY-LICENSES.txt || fail "the licences of the libraries are missing"

[ "$(ask 203.0.113.7 'not a project')" = 400 ] || fail "a name that is no project was not refused"
for n in 1 2 3 4 5; do
	[ "$(ask 203.0.113.7 "acme/p$n")" = 303 ] || fail "check $n of one visitor was not started"
done
[ "$(ask 203.0.113.7 acme/p6)" = 429 ] || fail "the sixth check of one visitor was not refused"
[ "$(ask 203.0.113.8 acme/q1)" = 303 ] || fail "a second visitor was refused: the visitors are not told apart by the header $header"

# Stopped the way a host stops it, the checker ends by itself and leaves
# the counts in its log.
docker stop -t 20 "$name" >/dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' "$name")" = 0 ] || fail "the checker did not end by itself when it was stopped"
docker logs "$name" >"$logs" 2>&1
grep -q "Visitors are told apart by the address in the header $header\." "$logs" || fail "the log does not say that visitors are told apart by the header $header"
if grep -q "a request came without an address in the header" "$logs"; then
	fail "the checker did not find the visitor's address in the header $header"
fi
grep -q "6 checks since the start" "$logs" || fail "the log does not end with the counts"
grep -q "turned away once at the limit for one visitor" "$logs" || fail "the log does not count the visitor who was turned away"
if grep -q "203\.0\.113\." "$logs"; then
	fail "the log holds the address of a visitor"
fi
docker rm -f "$name" >/dev/null
name=

# A host that gives a blank port gets the port the container names, and
# not one chosen at random that nobody is told.
blank=$(docker run -d -e PORT= -p "127.0.0.1:$port:8321" "$image")
first_page "$blank" >/dev/null || fail "with a blank PORT the checker does not listen on 8321"

echo "The container answers on port $listen as render.yaml starts it, holds one visitor to five checks an hour, and stops cleanly."
