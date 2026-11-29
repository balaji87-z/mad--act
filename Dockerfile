# The public checker as a container: the program, git, and nothing else.
# render.yaml hosts it on Render, and it runs wherever a container does:
#
#   docker build -t mad-act-checker .
#   docker run --rm -p 8321:8321 -e MAD_ACT_GITHUB_TOKEN mad-act-checker
#
# Both images are named by their content, which cannot be moved to other
# code the way a label such as 3.24 can.
FROM golang:1.27.4-alpine3.24@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# The version the pages show. A host that builds from a commit can give the
# commit here.
ARG VERSION=container
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/mad-act ./cmd/mad-act \
	&& scripts/third-party-licenses.sh > /out/THIRD-PARTY-LICENSES.txt

FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
# git fetches the projects. tini starts the checker and clears away the
# helpers git leaves behind when it ends, which nothing else here would. A
# copy is deleted as soon as it has been read, so git is told not to tidy
# it. The checker runs as a user that owns nothing but its own folder.
RUN apk add --no-cache git tini \
	&& git config --system gc.auto 0 \
	&& git config --system maintenance.auto false \
	&& adduser -D -u 10001 checker
COPY --from=build /out/mad-act /usr/local/bin/mad-act
COPY --from=build /out/THIRD-PARTY-LICENSES.txt /usr/share/licenses/mad-act/
COPY LICENSE NOTICE /usr/share/licenses/mad-act/
USER checker
WORKDIR /home/checker
# The host says which port to listen on in PORT; render.yaml does. A host
# that leaves PORT blank gets 8321 as well: without a port the checker would
# listen on one chosen at random, where no host looks for it.
ENV PORT=8321
EXPOSE 8321
# The limits are set for strangers and for a small machine: five checks an
# hour for one visitor, one check at a time, no project over 50 MB, and no
# check longer than five minutes. MAD_ACT_SERVE_FLAGS holds further options
# of "mad-act serve", and what it says wins: behind a proxy it must name the
# header with the visitor's address, or all visitors share the five checks.
ENTRYPOINT ["/sbin/tini", "--"]
CMD exec mad-act serve --addr "0.0.0.0:${PORT:-8321}" --cache /tmp/mad-act-checker \
	--per-visitor 5 --checks 1 --max-size 50 --timeout 5m ${MAD_ACT_SERVE_FLAGS}
