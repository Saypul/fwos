VERSION ?= 0.13.0

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o bin/fwctl ./cmd/fwctl

test:
	go vet ./...
	go test ./...

dist: test build
	tar czf fwos-$(VERSION).tar.gz bin/fwctl deploy examples README.md

# Installer ISOs, built in a debian:trixie container. iso: mini.iso
# remaster, needs internet during install (MINI=path/to/mini.iso skips the
# download). iso-offline: netinst + fwos packages on the disc
# (NETINST=path/to/netinst.iso skips the download).
iso: test build
	docker run --rm -v $(CURDIR):/src -w /src debian:trixie image/iso/build-iso.sh $(VERSION) online $(MINI)

iso-offline: test build
	docker run --rm -v $(CURDIR):/src -w /src debian:trixie image/iso/build-iso.sh $(VERSION) offline $(NETINST)

.PHONY: build test dist iso iso-offline
