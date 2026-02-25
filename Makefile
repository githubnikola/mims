BINARY := bin/mims
GOCACHE := $(CURDIR)/.gocache

.PHONY: build run-daemon smoke

build:
	mkdir -p bin .gocache
	GOCACHE=$(GOCACHE) go build -o $(BINARY) ./cmd/mims

run-daemon: build
	$(BINARY) daemon

smoke: build
	bash scripts/smoke.sh
