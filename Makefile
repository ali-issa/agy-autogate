.PHONY: all build-go sync-policy test test-go test-conformance validate-plugin clean

BINARY := bin/autogate

all: build-go test

sync-policy:
	cp policy.json go/default_policy.json
	rm -f plugin/policy.json
	cp policy.json plugin/scripts/autogate.json
	cp node/autogate.mjs plugin/scripts/autogate.mjs
	chmod 755 plugin/scripts/autogate.mjs

build-go: sync-policy
	mkdir -p bin
	cd go && go build -trimpath -ldflags="-s -w" -o ../$(BINARY) .

test-go: sync-policy
	cd go && go test -v -race ./...

test-conformance: build-go
	python3 tests/conformance.py

validate-plugin: sync-policy
	agy plugin validate --strict ./plugin

test: test-go test-conformance

release-matrix: sync-policy
	mkdir -p dist
	cd go && GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o ../dist/autogate-darwin-arm64 .
	cd go && GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ../dist/autogate-darwin-amd64 .
	cd go && GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ../dist/autogate-linux-amd64 .
	cd go && GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o ../dist/autogate-linux-arm64 .
	cd go && GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ../dist/autogate-windows-amd64.exe .

clean:
	rm -rf bin dist
