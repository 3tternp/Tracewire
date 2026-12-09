# Base images can be redirected to a mirror: --build-arg NODE_IMAGE=mirror.gcr.io/library/node:22-alpine
ARG NODE_IMAGE=node:22-alpine
ARG GO_IMAGE=golang:1.24-alpine
ARG RUN_IMAGE=alpine:3.20

# 1. Build the React UI into web/static
FROM ${NODE_IMAGE} AS ui
WORKDIR /src/web/app
COPY web/app/package.json web/app/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/app/ ./
RUN npm run build            # outDir is ../static

# 2. Build the Go binary with the fresh UI embedded
FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=ui /src/web/static ./web/static
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /tracewire ./cmd/tracewire

FROM ${RUN_IMAGE}
RUN adduser -D -u 10001 tracewire
# CA roots for HTTPS feed/API lookups, taken from the build stage (no network needed here)
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /tracewire /usr/local/bin/tracewire
COPY rules.d /etc/tracewire/rules.d
USER tracewire
WORKDIR /var/lib/tracewire
EXPOSE 8080 5514/udp 5514/tcp
ENTRYPOINT ["tracewire"]
CMD ["-addr", ":8080", "-syslog", ":5514", "-syslog-tcp", ":5514", "-rules", "/etc/tracewire/rules.d", "-intel", "/var/lib/tracewire/intel"]
