# 1. Build the React UI into web/static
FROM node:22-alpine AS ui
WORKDIR /src/web/app
COPY web/app/package.json web/app/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/app/ ./
RUN npm run build            # outDir is ../static

# 2. Build the Go binary with the fresh UI embedded
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=ui /src/web/static ./web/static
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /tracewire ./cmd/tracewire

FROM alpine:3.20
RUN adduser -D -u 10001 tracewire && apk add --no-cache ca-certificates
COPY --from=build /tracewire /usr/local/bin/tracewire
COPY rules.d /etc/tracewire/rules.d
USER tracewire
WORKDIR /var/lib/tracewire
EXPOSE 8080 5514/udp
ENTRYPOINT ["tracewire"]
CMD ["-addr", ":8080", "-rules", "/etc/tracewire/rules.d", "-intel", "/var/lib/tracewire/intel"]
