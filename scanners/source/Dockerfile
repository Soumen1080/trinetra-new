# Multi-stage build for scanner-source
FROM golang:alpine AS builder

WORKDIR /src
COPY scanners/cbom-go ./cbom-go
COPY scanners/source ./source

WORKDIR /src/source
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /bin/scanner-source ./cmd/main.go

# Only the upstream scanner and its symbol-resolution jars are needed.
FROM ghcr.io/cbomkit/cbomkit-action:v2.4.0@sha256:e8a8cfbfbfe47c9e277bd7ab689f645314b838325216b1bc110f83f9cadcb38d AS cbomkit

# Runtime stage with Python and Semgrep
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Includes the TSX grammar fix for bare ampersands in JSX text.
RUN pip install --no-cache-dir semgrep==1.189.0

RUN apt-get update && apt-get install -y --no-install-recommends openjdk-21-jre-headless \
    && rm -rf /var/lib/apt/lists/*

COPY --from=cbomkit /cbomkit-action/ /cbomkit-action/
ENV TRINETRA_CBOMKIT_JAR=/cbomkit-action/CBOMkit-action.jar \
    TRINETRA_CBOMKIT_VERSION=2.4.0

COPY --from=builder /bin/scanner-source /usr/local/bin/scanner-source
COPY rules /rules

RUN mkdir -p /scan-workdir /artifact-store

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/scanner-source"]
CMD ["-addr", ":8080", "-input-root", "/scan-workdir", "-artifact-store", "/artifact-store", "-rules", "/rules"]
