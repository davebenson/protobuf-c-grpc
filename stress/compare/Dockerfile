# The Linux build and measurement environment of compare.py. The sources are
# put in the build context by run-docker.sh.
FROM golang:1.27.1-trixie AS go
FROM rust:1.98-trixie AS rust
FROM node:22-trixie AS node
FROM maven:3-eclipse-temurin-21 AS maven
FROM eclipse-temurin:21-jre AS jre
FROM mcr.microsoft.com/dotnet/sdk:9.0 AS dotnet

FROM debian:trixie
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential ca-certificates cmake pkg-config python3 binutils \
    protobuf-compiler libprotobuf-dev libprotoc-dev \
    libgrpc++-dev protobuf-compiler-grpc liburing-dev \
    python3-venv libicu-dev
COPY --from=go /usr/local/go /usr/local/go
COPY --from=rust /usr/local/cargo /usr/local/cargo
COPY --from=rust /usr/local/rustup /usr/local/rustup
ENV PATH=/usr/local/go/bin:/usr/local/cargo/bin:$PATH \
    CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm
# Maven builds with the JDK; the programs run on (and are sized with) the JRE
COPY --from=maven /opt/java/openjdk /opt/jdk
COPY --from=maven /usr/share/maven /usr/share/maven
COPY --from=jre /opt/java/openjdk /opt/jre
COPY --from=dotnet /usr/share/dotnet /usr/share/dotnet
RUN ln -s /usr/share/maven/bin/mvn /usr/local/bin/mvn \
    && ln -s /usr/share/dotnet/dotnet /usr/local/bin/dotnet \
    && ln -s /opt/jre/bin/java /usr/local/bin/java
ENV JAVA_HOME=/opt/jdk JAVA_RUNTIME=/opt/jre \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1

# the libraries protobuf-c-grpc needs, as release builds
COPY src/nghttp2-v2 /src/nghttp2-v2
COPY src/protobuf-c /src/protobuf-c
RUN cmake -S /src/nghttp2-v2 -B /tmp/ng -DCMAKE_BUILD_TYPE=Release -DENABLE_LIB_ONLY=ON \
    && cmake --build /tmp/ng -j"$(nproc)" && cmake --install /tmp/ng
RUN cmake -S /src/protobuf-c/build-cmake -B /tmp/pc -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=ON -DBUILD_TESTS=OFF \
    && cmake --build /tmp/pc -j"$(nproc)" && cmake --install /tmp/pc && ldconfig \
    && rm -rf /tmp/ng /tmp/pc

COPY src/protobuf-c-grpc /src/protobuf-c-grpc
ENV PROTOC=/usr/bin/protoc PROTOC_GEN_C=/usr/local/bin/protoc-gen-c GRPCPP_PREFIX=/usr \
    LD_LIBRARY_PATH=/usr/local/lib
WORKDIR /src/protobuf-c-grpc
CMD ["stress/compare/compare.py", "--work", "/tmp/work", "--out", "/out/COMPARISONS.md"]
