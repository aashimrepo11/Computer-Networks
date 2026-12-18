.PHONY: run test build docker

run:
	go run ./cmd/netpulse

test:
	go vet ./... && go test -race ./...

build:
	CGO_ENABLED=0 go build -o bin/netpulse ./cmd/netpulse

docker:
	docker build -t netpulse .
	docker run --rm -p 8080:8080 netpulse
