VERSION ?= 0.7.0

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/fwctl ./cmd/fwctl

test:
	go vet ./...
	go test ./...

dist: test build
	tar czf fwos-$(VERSION).tar.gz bin/fwctl deploy examples README.md

# Installer ISO (Debian 13 mini.iso remaster). Runs in a debian:trixie
# container; pass MINI=path/to/mini.iso to skip the download.
iso: test build
	docker run --rm -v $(CURDIR):/src -w /src debian:trixie image/iso/build-iso.sh $(VERSION) $(MINI)

.PHONY: build test dist iso
