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

.PHONY: schema fuzz
schema: build
	python3 schema/validate.py bin/codeguard

FUZZTIME ?= 5s
fuzz:
	go test ./cmd/codeguard -run='^$$' -fuzz='^FuzzNoLeak$$' -fuzztime=$(FUZZTIME)
	go test ./scan -run='^$$' -fuzz='^FuzzSafePath$$' -fuzztime=$(FUZZTIME)
