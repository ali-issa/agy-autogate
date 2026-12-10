.PHONY: all build-go sync-policy check check-sync check-format check-go check-node check-python test test-go test-conformance eval-live validate-plugin package-plugin release-matrix clean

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

check-sync:
	python3 scripts/package_plugin.py --check

check-format:
	@unformatted="$$(gofmt -l go/)"; \
	if [ -n "$$unformatted" ]; then \
		echo "Unformatted Go files:"; echo "$$unformatted"; exit 1; \
	fi

check-go:
	cd go && go vet ./...
	cd go && go test -v -race ./...

check-node:
	node --check node/autogate.mjs
	node --check plugin/scripts/autogate.mjs

check-python:
	python3 -m py_compile python/autogate.py tests/conformance.py scripts/package_plugin.py scripts/eval_live.py

test-go: sync-policy
	cd go && go test -v -race ./...

test-conformance: build-go
	python3 tests/conformance.py

eval-live:
	python3 scripts/eval_live.py

validate-plugin: sync-policy
	agy plugin validate --strict ./plugin

package-plugin: sync-policy
	python3 scripts/package_plugin.py

check: check-sync check-format check-go check-node check-python test-conformance

test: test-go test-conformance

release-matrix: sync-policy
	mkdir -p dist
	cd go && CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o ../dist/autogate-darwin-arm64 .
	cd go && CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ../dist/autogate-darwin-amd64 .
	cd go && CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ../dist/autogate-linux-amd64 .
	cd go && CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o ../dist/autogate-linux-arm64 .
	cd go && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ../dist/autogate-windows-amd64.exe .

clean:
	rm -rf bin dist
