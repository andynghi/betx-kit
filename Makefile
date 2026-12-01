.PHONY: test race bench lint cover verify

GOLANGCI_LINT ?= $(shell which golangci-lint 2>/dev/null || echo $(HOME)/go/bin/golangci-lint)

test:
	go test -v ./...

race:
	go test -race -count=1 ./...

bench:
	go test -bench=. -benchmem -run='^$$' ./...

cover:
	go test -race -coverprofile=coverage.out -covermode=atomic ./...
	go tool cover -func=coverage.out | tail -n 1

lint:
	$(GOLANGCI_LINT) run ./...

verify:
	go vet ./...
	$(MAKE) lint
	$(MAKE) cover
	$(MAKE) bench
