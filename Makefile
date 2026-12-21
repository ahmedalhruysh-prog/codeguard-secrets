.PHONY: build lint test docker
build:
	go build -trimpath -o bin/codeguard ./cmd/codeguard
lint:
	go vet ./...
	@files=$$(gofmt -l cmd detectors scan) && test -z "$$files" || { echo "تحقق من تنسيق شيفرة Go"; exit 1; }
test:
	go test -race ./...
docker:
	docker build -t codeguard:local .
	docker run --rm --read-only --network none codeguard:local version
