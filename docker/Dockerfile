# Stage 1: Build React UI
FROM node:25.2.1-alpine3.21@sha256:32509199057d74a987fdd88cde00fdfd48ef52469adbd6bd11969fc701477761 AS ui-builder

ARG APP_VERSION=dev
ARG SGW_TOKEN=""
# SGW_USER is used as the Basic-auth username when fetching dependencies via
# a self-hosted Shieldoo Gate — the username is interpreted as the project
# label. We label the Shieldoo Gate build as project "shieldoo-gate" so its
# own proxy traffic is visible as such in the admin UI.
ARG SGW_USER=shieldoo-gate
ENV VITE_APP_VERSION=${APP_VERSION}

WORKDIR /ui
COPY ui/package.json ui/package-lock.json ./
RUN if [ -n "$SGW_TOKEN" ]; then \
      npm config set registry https://npm.shieldoo-gate.cloudfield.cz/ && \
      npm config set //npm.shieldoo-gate.cloudfield.cz/:_auth "$(printf '%s:%s' "${SGW_USER}" "${SGW_TOKEN}" | base64 | tr -d '\n')"; \
    fi && \
    npm ci
COPY ui/ ./
RUN npm run build

# Stage 2: Build Go binary
# Go 1.27.0 ships the fixes for GO-2026-6218 (net/url), GO-2026-6091
# (html/template), GO-2026-6090 (crypto/tls), GO-2026-6089 (net/http),
# GO-2026-6088 (encoding/xml), GO-2026-5972 (encoding/asn1) and GO-2026-5026
# (net/http) — all fixed in go1.26.6, taken here via the 1.27.0 minor bump.
# Keep in lockstep with go.mod's `go` directive, the CI GO_VERSION in
# .github/workflows/{ci,codeql,release}.yml, and — easy to miss —
# tests/e2e-shell/Dockerfile.test-runner's own `FROM golang:...` stage AND
# its separate ARG GO_VERSION/GO_SHA256 tarball install, so all build paths
# embed the same patched stdlib. On both `FROM golang:<tag>@sha256:<digest>`
# lines the tag and the @sha256 digest must move together — Docker resolves
# such a reference by digest, so editing only the tag silently keeps building
# the old, unpatched image with a green build and no checksum failure. See
# ADR-010 for the authoritative seven-location list.
FROM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS go-builder

ARG SGW_TOKEN=""
# Same rationale as stage 1 — identify as project "shieldoo-gate" when
# pulling Go modules through a self-hosted proxy.
ARG SGW_USER=shieldoo-gate
ARG APP_VERSION=dev

# git is required for `go mod download` to fall back to direct VCS clones
# (GOPROXY=...,direct) when an upstream module proxy 404/410s — common during
# self-hosted GOPROXY hiccups.
RUN apk add --no-cache gcc musl-dev sqlite-dev git

WORKDIR /src
COPY go.mod go.sum ./
RUN if [ -n "$SGW_TOKEN" ]; then \
      export GOPROXY="https://${SGW_USER}:${SGW_TOKEN}@go.shieldoo-gate.cloudfield.cz,direct"; \
    fi && \
    go mod download

COPY . .
# Copy built UI assets into the source tree so they are embedded if needed
COPY --from=ui-builder /ui/dist ./ui/dist

RUN CGO_ENABLED=1 GOOS=linux go build \
    -ldflags "-X main.Version=${APP_VERSION}" \
    -o /shieldoo-gate ./cmd/shieldoo-gate

# Trivy binary — pinned to match shdg CLI's bundled Trivy (cmd/shdg/trivy.go's
# trivyVersion). KEEP IN LOCKSTEP: the two pins have no shared automation, so
# a Dependabot bump here alone silently drifts unless cmd/shdg/trivy.go moves
# too. CI's "Trivy version parity" step (.github/workflows/ci.yml) greps both
# and fails the build on mismatch — see docs/development/ci.md.
# Trivy < 0.66 cannot decode CycloneDX 1.6 SBOMs; shdg's `trivy fs --format
# cyclonedx` (no explicit spec version requested) emits CycloneDX 1.7 on both
# 0.72.0 and this 0.77.0 pin (verified directly against real output — Trivy
# picks the spec version, shdg does not request one), so the gate must run a
# Trivy that can decode at least 1.6+ or every push-from-CI scan will
# silently fall back to OSV-only and miss CVSS-derived severities.
FROM aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy

# Stage 3: Runtime image
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime

# The base tag is pinned by digest for reproducibility (ADR-014); `apk
# upgrade` deliberately widens the build-time surface beyond that pin (the
# whole installed base set, not just what `apk add` installs) to buy
# security currency — picking up fixed packages (e.g. libssl3/libcrypto3)
# published in alpine's *live* v3.24 repo between base-tag bumps — at the
# cost of byte-for-byte OS-layer reproducibility. Bounded by apk's package
# signature verification against the alpine keys baked into the pinned
# base. Mirrors scanner-bridge/Dockerfile's apt-get upgrade. See ADR-010.
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates sqlite-libs

COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

COPY --from=go-builder /shieldoo-gate /usr/local/bin/shieldoo-gate
COPY --from=ui-builder /ui/dist /var/www/shieldoo-gate/ui

# sgw must be uid 100 / gid 101, identical to scanner-bridge/Dockerfile: the
# two containers share /tmp (bridge-socket volume) and the gate writes 0600
# artifacts there for the bridge to read. busybox 1.37.0-r32 added a `klogd`
# account on 100/101, so an unpinned `adduser -S` silently drifted to 101/102.
RUN for u in $(awk -F: '$3==100{print $1}' /etc/passwd); do deluser "$u"; done \
 && for g in $(awk -F: '$3==101{print $1}' /etc/group); do delgroup "$g"; done \
 && addgroup -S -g 101 sgw && adduser -S -u 100 -G sgw sgw \
 && test "$(id -u sgw):$(id -g sgw)" = "100:101" \
 && mkdir -p /var/lib/shieldoo-gate /var/cache/shieldoo-gate /var/cache/trivy /var/log/shieldoo-gate \
 && chown sgw:sgw /var/lib/shieldoo-gate /var/cache/shieldoo-gate /var/cache/trivy /var/log/shieldoo-gate
USER sgw

EXPOSE 5000 4873 5001 5002 8080 8085 8086 8087

ENTRYPOINT ["/usr/local/bin/shieldoo-gate"]
CMD ["--config", "/etc/shieldoo-gate/config.yaml"]
