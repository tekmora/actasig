# syntax=docker/dockerfile:1.29@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.4-alpine3.23@sha256:f70850ef6ce341e8b6427f677049145d63c0b7ce002d4d7e3d464828b1b96dcd AS builder

ARG TARGETARCH
ARG TARGETOS

ENV CGO_ENABLED=0 \
    GOFLAGS=-mod=readonly \
    GOTOOLCHAIN=local

WORKDIR /src
COPY go.mod ./
COPY *.go ./

RUN --mount=type=cache,target=/root/.cache/go-build \
    GOARCH="$TARGETARCH" GOOS="$TARGETOS" \
    go build \
      -buildvcs=false \
      -ldflags='-s -w -buildid=' \
      -trimpath \
      -o /out/task-evidence-librarian \
      .

FROM docker.io/library/alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

# openssh-keygen must remain a root-owned regular file at this exact path: TEL
# deliberately refuses PATH lookup and symlinked verifier binaries. GNU
# coreutils supplies the chart's exact date/stat/install/sha256sum forms;
# BusyBox retains sh, and jq is the only handoff parser.
SHELL ["/bin/ash", "-eo", "pipefail", "-c"]
RUN apk add --no-cache \
      acl-libs=2.3.2-r1 \
      coreutils=9.11-r0 \
      coreutils-env=9.11-r0 \
      coreutils-fmt=9.11-r0 \
      coreutils-sha512sum=9.11-r0 \
      jq=1.8.1-r0 \
      libattr=2.5.2-r2 \
      oniguruma=6.9.10-r0 \
      openssh-keygen=10.3_p1-r0 \
      skalibs-libs=2.15.0.0-r0 \
      utmps-libs=0.1.3.3-r0 \
    && addgroup -S -g 65532 tel \
    && adduser -S -D -H -u 65532 -G tel -s /sbin/nologin tel \
    && test -x /bin/sh \
    && test -x /bin/date \
    && test -x /bin/stat \
    && test -x /usr/bin/install \
    && test -x /usr/bin/jq \
    && test -x /usr/bin/sha256sum \
    && test -f /usr/bin/ssh-keygen \
    && test ! -L /usr \
    && test ! -L /usr/bin \
    && test ! -L /usr/bin/ssh-keygen \
    && test "$(date --version | head -n 1)" = "date (GNU coreutils) 9.11" \
    && test "$(stat --version | head -n 1)" = "stat (GNU coreutils) 9.11" \
    && test "$(install --version | head -n 1)" = "install (GNU coreutils) 9.11" \
    && test "$(sha256sum --version | head -n 1)" = "sha256sum (GNU coreutils) 9.11" \
    && test "$(stat -c '%a:%u:%g' /usr/bin/ssh-keygen)" = "755:0:0" \
    && install -d -m 0755 -o 65532 -g 65532 /work \
    && rm -f /var/log/apk.log

COPY --from=builder --chmod=0555 /out/task-evidence-librarian /usr/local/bin/task-evidence-librarian

LABEL org.opencontainers.image.source="https://github.com/tekmora/actasig" \
      org.opencontainers.image.title="ActaSig Task Evidence Librarian" \
      org.opencontainers.image.description="Offline deterministic task-evidence compiler and bounded review signer"

ENV HOME=/tmp \
    LANG=C \
    LC_ALL=C \
    TZ=UTC

USER 65532:65532
WORKDIR /work

ENTRYPOINT ["/usr/local/bin/task-evidence-librarian"]
