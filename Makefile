include config.mk

LAPTOP ?= arch

export CGO_ENABLED = 0

SRC = $(shell find cmd internal -type f 2>/dev/null) go.mod go.sum config.mk

all: build

build: bin/$(APP)

# A real file target, so 'sudo make install' only copies and never builds as
# root.
bin/$(APP): $(SRC)
	@mkdir -p bin
	$(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $@ ./cmd/$(APP)

run:
	$(GO) run ./cmd/$(APP) $(ARGS)

test:
	$(GO) test -v ./...

# Fuzzes the parsers that read frames from the cable.
fuzz:
	$(GO) test ./internal/frame -run '^$$' -fuzz '^FuzzDecode$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/record -run '^$$' -fuzz '^FuzzHeaders$$' -fuzztime $(FUZZTIME)

# Real packets over veth pairs in a network namespace of its own. Needs no
# root, only unprivileged user namespaces.
itest:
	$(GO) test -c -tags itest -o bin/itest ./internal/itest
	unshare --user --map-root-user --net --mount bin/itest -test.v $(ITESTFLAGS)

# The whole tool between two virtual machines. Needs qemu-base and edk2-ovmf;
# images are cached in ~/.cache/crashcart/vm. LAPTOP is the laptop's system:
# arch, debian-13, ubuntu-24.04 or ubuntu-26.04. SCENARIOS picks tests, as in
# SCENARIOS=Share.
vm-test: build
	LAPTOP=$(LAPTOP) $(GO) test -tags vmtest -v -count=1 -timeout 30m -parallel 3 $(if $(SCENARIOS),-run "$(SCENARIOS)") ./test/vm

fmt:
	$(GO) fmt ./...

lint:
	$(GO) vet ./...
	$(GO) vet -tags itest,vmtest ./...
	$(GO) tool staticcheck ./...
	$(GO) tool staticcheck -tags itest,vmtest ./...

vuln:
	$(GO) tool govulncheck ./...

# The assets of a GitHub release.
release: build
	mkdir -p dist
	cp bin/$(APP) dist/$(APP)-linux-amd64
	cd dist && sha256sum $(APP)-linux-amd64 > SHA256SUMS

clean:
	rm -rf bin dist

install: bin/$(APP)
	install -Dm755 bin/$(APP) $(DESTDIR)$(PREFIX)/bin/$(APP)

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/$(APP)

.PHONY: all build run test fuzz itest vm-test fmt lint vuln release clean install uninstall
