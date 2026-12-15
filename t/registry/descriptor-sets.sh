#!/bin/sh
# Run test-descriptors with the descriptor sets that protoc wrote (see
# Makefile.am): from the build directory, as `make check` does.
exec ./t/test-descriptors t/registry/svc.desc t/registry/editions.desc t/registry/group.desc
