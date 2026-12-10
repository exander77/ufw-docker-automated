VERSION ?= 0.12.0~dev.2
OUTPUT_DIR ?= dist

.PHONY: build test deb

build:
	mkdir -p "$(OUTPUT_DIR)"
	CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w -X main.version=$(VERSION)" -o "$(OUTPUT_DIR)/ufw-docker-automated" .

test:
	go test -mod=readonly ./...
	python3 -m unittest discover -s packaging/tests -v

deb:
	./scripts/build-deb.sh --version "$(VERSION)" --output "$(OUTPUT_DIR)"
