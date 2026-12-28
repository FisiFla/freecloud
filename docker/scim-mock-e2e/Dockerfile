# golang 1.27.5-alpine
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder
WORKDIR /app
COPY main.go .
RUN CGO_ENABLED=0 go build -o scim-mock-e2e main.go

# alpine 3.20
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
# Run as a non-root user: the mock needs no privileges at all.
RUN addgroup -S mock && adduser -S -G mock mock
COPY --from=builder /app/scim-mock-e2e /usr/local/bin/scim-mock-e2e
USER mock
EXPOSE 8080
CMD ["scim-mock-e2e"]
