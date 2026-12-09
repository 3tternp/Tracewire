.PHONY: all ui test build run
all: ui build

# The built UI is committed (web/static) so `go build` works without Node.
ui:
	cd web/app && npm ci && npm run build

build:
	go build -o tracewire ./cmd/tracewire

test:
	go vet ./... && go test ./...
	cd web/app && npm test

run: build
	./tracewire -addr :8080
