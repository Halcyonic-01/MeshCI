GOBIN := $(shell go env GOPATH)/bin

.PHONY: build test proto tools clean

build:
	go build -o bin/meshci ./cmd/meshci

test:
	go test -race ./...

# Regenerate the gRPC stubs. Run after editing api/proto/runner.proto.
proto: tools
	PATH="$(PATH):$(GOBIN)" protoc \
		--proto_path=api/proto \
		--go_out=. --go_opt=module=github.com/kushagrasingh/meshci \
		--go-grpc_out=. --go-grpc_opt=module=github.com/kushagrasingh/meshci \
		api/proto/runner.proto

tools:
	go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
	go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest

clean:
	rm -rf bin
