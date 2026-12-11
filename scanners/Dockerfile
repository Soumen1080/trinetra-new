FROM golang:1.27 AS builder
ARG SCANNER
WORKDIR /src/scanners
COPY scanners/ ./
RUN CGO_ENABLED=0 go build -o /scanner ./${SCANNER}/cmd

FROM anchore/syft:v1.20.0 AS syft
FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /scanner /usr/local/bin/scanner
ENTRYPOINT ["/usr/local/bin/scanner"]

FROM runtime AS container
COPY --from=syft /syft /usr/local/bin/syft
COPY knowledge/ /knowledge/
