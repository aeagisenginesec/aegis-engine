# Aegis container image — the same build the release workflow stamps into
# the platform binaries, packaged for CI use:
#
#   docker run --rm -v "$PWD:/src" ghcr.io/aeagisenginesec/aegis-engine:v2.1.1 scan /src
#
# Multi-stage: full Go toolchain only in the build stage; the runtime
# image is Alpine with just the static binary + CA certificates.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG BUILD_DATE=unknown
ARG COMMIT=unknown
# Version comes from the version const in the source tree (the release
# workflow guarantees it matches the tag); only the var stamps are set here.
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X aegis/internal/version.BuildDate=${BUILD_DATE} -X aegis/internal/version.Commit=${COMMIT}" \
      -o /out/aegis ./cmd/aegis

FROM alpine:3.25.0
# CA bundle copied from the build stage instead of apk add: no package
# install in the runtime image, so no unpinned apk packages and the
# musl surface stays at the base image level (Alpine 3.24 ships the
# fixed musl for CVE-2026-107891).
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
RUN addgroup -S -g 101 aegis && adduser -S -u 100 -G aegis aegis
COPY --from=build /out/aegis /usr/local/bin/aegis
USER 100:101
ENTRYPOINT ["aegis"]
CMD ["--help"]
