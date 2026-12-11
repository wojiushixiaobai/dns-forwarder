BINARY := dns-forwarder
GO ?= go
VERSION ?= dev
COMMIT ?= $(shell git rev-parse --short=8 HEAD 2>/dev/null)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)

LINUX_ARCHES := amd64 arm64 loong64 riscv64 ppc64le s390x

.PHONY: build test vet run linux $(LINUX_ARCHES) clean install

build:
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) .

test:
	$(GO) vet ./...
	$(GO) test ./... -count=1 -v

vet:
	$(GO) vet ./...

run: build
	./$(BINARY) --config config.yaml --port 5353

linux: $(LINUX_ARCHES)

$(LINUX_ARCHES):
	GOOS=linux GOARCH=$@ CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY)-$@ .

clean:
	rm -f $(BINARY) $(addprefix $(BINARY)-,$(LINUX_ARCHES))

install: build
	install -Dm755 $(BINARY) /data/dns-forwarder/$(BINARY)
	install -Dm644 config.yaml /data/dns-forwarder/config.yaml
	cp -r forwards /data/dns-forwarder/
	install -Dm644 dns-forwarder.service /etc/systemd/system/dns-forwarder.service
	install -Dm644 dns-forwarder.logrotate /etc/logrotate.d/dns-forwarder
	@echo "installed to /data/dns-forwarder, unit dns-forwarder.service"
	@echo "run: systemctl daemon-reload && systemctl enable --now dns-forwarder"
