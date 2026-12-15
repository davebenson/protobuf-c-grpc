#!/bin/sh
# Build the Go implementation of the stress test: ./stress-go (needs go and
# protoc; PROTOC names protoc if it is not on the PATH).
set -e
cd "$(dirname "$0")"
mkdir -p bin pb
go build -o bin/protoc-gen-go google.golang.org/protobuf/cmd/protoc-gen-go
go build -o bin/protoc-gen-go-grpc google.golang.org/grpc/cmd/protoc-gen-go-grpc
"${PROTOC:-protoc}" --plugin=protoc-gen-go=bin/protoc-gen-go \
	--plugin=protoc-gen-go-grpc=bin/protoc-gen-go-grpc -I.. \
	--go_out=pb --go_opt=paths=source_relative \
	--go_opt='Mstress.proto=stress-go/pb;pb' \
	--go-grpc_out=pb --go-grpc_opt=paths=source_relative \
	--go-grpc_opt='Mstress.proto=stress-go/pb;pb' ../stress.proto
go build -o "${1:-stress-go}" .
