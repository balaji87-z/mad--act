#!/bin/sh
# Starts the container of the public checker the way a small host would,
# with a tenth of a processor and 512 MB of memory behind a proxy that
# names the visitor in a header, and asks it for its pages.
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

name=$(docker run -d --memory 512m --cpus 0.1 --read-only --tmpfs /tmp \
	-e PORT=10000 -p "127.0.0.1:$port:10000" \
	-e MAD_ACT_SERVE_FLAGS="--visitor-header CF-Connecting-IP --api-url http://127.0.0.1:9" \
	"$image")
logs=$(mktemp)
finish() {
	status=$?
	if [ "$status" != 0 ]; then
		echo "--- what the container wrote" >&2
		docker logs "$name" >&2 || true
	fi
	docker rm -f "$name" >/dev/null 2>&1 || true
	rm -f "$logs"
}
trap finish EXIT

fail() {
	echo "try-container: $*" >&2
	exit 1
}

# status ADDRESS-OF-VISITOR PROJECT: the status the form answers with.
ask() {
	curl -s -o /dev/null -w '%{http_code}' -H "CF-Connecting-IP: $1" --data-urlencode "project=$2" "$site/check"
}

tries=0
until page=$(curl -sf "$site/"); do
	tries=$((tries + 1))
	[ "$tries" -lt 60 ] || fail "the first page did not come within a minute"
	sleep 1
done
case $page in
*"One visitor may start 5 checks an hour."*) ;;
*) fail "the first page does not give the limit for one visitor" ;;
esac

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
[ "$(ask 203.0.113.8 acme/q1)" = 303 ] || fail "a second visitor was refused"

# Stopped the way a host stops it, the checker ends by itself and leaves
# the counts in its log.
docker stop -t 20 "$name" >/dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' "$name")" = 0 ] || fail "the checker did not end by itself when it was stopped"
docker logs "$name" >"$logs" 2>&1
grep -q "6 checks since the start" "$logs" || fail "the log does not end with the counts"
grep -q "turned away once at the limit for one visitor" "$logs" || fail "the log does not count the visitor who was turned away"
if grep -q "203\.0\.113\." "$logs"; then
	fail "the log holds the address of a visitor"
fi

echo "The container answers, holds one visitor to five checks an hour, and stops cleanly."
