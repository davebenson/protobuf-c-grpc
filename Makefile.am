ACLOCAL_AMFLAGS = -I m4

check_PROGRAMS =
check_LTLIBRARIES =
TESTS =
BUILT_SOURCES =
CLEANFILES =
# The generated code of this package's own .proto files: from the plugin of
# protobuf-c 1.5.3 (next to the headers), or, for an older protobuf-c, from
# protoc-gen-c 1.5.2 (legacy/, see legacy/README.md; the headers are the same).
if PBC_FEATURES
descriptor_pbc = protobuf-c-grpc/google/protobuf/descriptor.pb-c.c
reflection_pbc = protobuf-c-grpc/grpc-reflection.pb-c.c
sakey_pbc = gcp/service-account-key.pb-c.c
token_pbc = oauth/token-response.pb-c.c
else
descriptor_pbc = legacy/descriptor.pb-c.c
reflection_pbc = legacy/grpc-reflection.pb-c.c
sakey_pbc = legacy/service-account-key.pb-c.c
token_pbc = legacy/token-response.pb-c.c
endif
lib_LTLIBRARIES =
pkgconfig_DATA =
grpcinclude_HEADERS =
noinst_HEADERS = \
	json/protobuf-c-json-builder.h \
	json/protobuf-c-json-internal.h \
	json/protobuf-c-json-printer-internal.h \
	json/protobuf-c-text-parse-helpers.h \
	json/protobuf-c-text-pow10-table.h \
	json/protobuf-c-text-pow5-table.h
EXTRA_DIST_TOOLS = tools/gen-pow10-table.py tools/gen-pow5-table.py

AM_CPPFLAGS = -I$(top_srcdir) -I$(top_srcdir)/protobuf-c-grpc -I$(top_srcdir)/json -I$(top_builddir) \
	-DPROTOBUF_C_TEXT_OPTIMIZED_FLOAT_PRINTING=1 \
	$(PROTOBUF_C_CFLAGS) $(NGHTTP2V2_CFLAGS)
AM_CFLAGS = -Wall -Wextra
grpcincludedir = $(includedir)/protobuf-c-grpc

EXTRA_DIST = CMakeLists.txt $(EXTRA_DIST_TOOLS) \
	docs/AUTH.md docs/BENCHMARKS.md docs/COMPARISONS.md docs/GUIDES_FOR_C.md \
	stress/compare/README.md stress/compare/compare.py stress/compare/load.c stress/compare/stress-main.c \
	stress/compare/min-c/server.c stress/compare/min-c/client.c stress/compare/min-cpp/server.cc stress/compare/min-cpp/client.cc \
	stress/go/min-server/main.go stress/go/min-client/main.go stress/rust/src/bin/min-server.rs stress/rust/src/bin/min-client.rs \
	stress/compare/Dockerfile stress/compare/run-docker.sh \
	stress/python/stress.py stress/python/min_server.py stress/python/min_client.py stress/python/requirements.txt \
	stress/node/stress.js stress/node/min-server.js stress/node/min-client.js stress/node/package.json \
	stress/java/pom.xml stress/java/src/main/java/impl/StressMain.java stress/java/src/main/java/impl/MinServer.java stress/java/src/main/java/impl/MinClient.java \
	stress/dotnet/Stress/Stress.csproj stress/dotnet/Stress/Program.cs stress/dotnet/MinServer/MinServer.csproj stress/dotnet/MinServer/Program.cs \
	stress/dotnet/MinClient/MinClient.csproj stress/dotnet/MinClient/Program.cs \
	docs/METRICS.md docs/THREADS.md docs/TRANSPORTS.md docs/LOAD_BALANCING.md stress/README.md \
	libprotobuf-c-grpc.pc.in libprotobuf-c-grpc-uv.pc.in \
	libprotobuf-c-grpc-openssl.pc.in libprotobuf-c-grpc-zlib.pc.in libprotobuf-c-grpc-zstd.pc.in libprotobuf-c-grpc-lb.pc.in libprotobuf-c-grpc-protovalidate.pc.in libprotobuf-c-grpc-snappy.pc.in protobuf-c-grpc/protobuf-c-grpc-zstd.h protobuf-c-grpc/protobuf-c-grpc-snappy.h protobuf-c-grpc/protobuf-c-grpc-compress.h t/compress.c libprotobuf-c-grpc-uring.pc.in libprotobuf-c-grpc-password.pc.in libprotobuf-c-grpc-oauth.pc.in libprotobuf-c-grpc-http1.pc.in libprotobuf-c-grpc-gcp.pc.in gcp/service-account-key.proto t/gcp.c examples/gcp-service-account.c \
	t/registry/registry.c t/registry/parse.c t/registry/descriptors.c t/registry/reflection.c t/registry/descriptor-sets.sh \
	t/registry/registry.proto t/registry/registry-top.proto t/registry/registry-root.proto t/registry/parse-proto2.proto \
	t/registry/svc.proto t/registry/greet.proto t/registry/editions.proto t/registry/group.proto \
	t/manifest/manifest.c t/manifest/a.proto t/manifest/b.proto t/manifest/sub/c.proto \
	t/formats/json.proto t/formats/json-wkt.proto t/formats/json-proto2.proto t/formats/helpers.c t/formats/parse-helpers.c \
	t/formats/json.c t/formats/json-wkt.c t/formats/text.c t/formats/text-any.c t/formats/yaml.c \
	examples/grpcurl-clone/grpcurl-clone.c examples/grpcurl-clone/smoke-test.sh examples/grpcurl-clone/README.md \
	examples/etcd/etcd.proto examples/etcd/etcd-client.c examples/etcd/smoke-test.sh examples/etcd/README.md \
	third-party/llhttp/LICENSE-MIT \
	libprotobuf-c-grpc-dispatch.pc.in libprotobuf-c-grpc-gnutls.pc.in \
	libprotobuf-c-grpc-glib.pc.in \
	reflection/grpc-reflection.proto \
	t/reflection.c t/reflection/a1.proto t/reflection/a2.proto t/reflection/b1.proto \
	t/reflection/b2.proto t/reflection/main.proto \
	protobuf-c-grpc/protobuf-c-grpc-internal.h protobuf-c-grpc/protobuf-c-grpc-subchannel.h \
	protobuf-c-grpc/protobuf-c-grpc-idmap.h \
	t/unpack.proto t/unpack.c t/loopback.proto t/loopback.c t/endpoints.c t/client.c t/protocol.c \
	t/bulk.c t/poll.c t/retry-policy.c t/unprocessed.c t/retry.c t/dispatch.c t/loop-backend.h t/loop-backend-uv.c t/loop-backend-poll.c t/uring.c t/loop-backend-uring.c t/epoll.c t/loop-backend-epoll.c t/password.c t/oauth.c t/oauth-curl.c t/http1.c oauth/token-response.proto \
	t/loop-backend-dispatch.c t/loop-backend-dispatch-embed.c \
	t/threads.c t/threads-server.c t/idmap.c t/status.c t/status-calls.c t/sync.c t/syncclient.c t/flow-threads.c t/pipe.c t/file.c t/cancel.c t/keepalive.c t/lb.c t/syncsvc.c t/auth.c t/stats.c t/prometheus.c t/prometheus-labels.c t/otlp.c t/log.c t/trace.c t/validator.c docs/EVENTS.md libprotobuf-c-grpc-prometheus.pc.in docs/METRICS.md t/basic-auth.c t/mtls.c t/glib.c t/glib-iterate.h t/loop-backend-glib.c \
	t/test-assert.h t/stream-helpers.h t/service-helpers.h t/free-port.h t/tls-backend.h t/tls-backend-openssl.c t/tls-backend-gnutls.c t/tls-test-certs.h t/tls-interop.c \
	t/protovalidate/checker.proto t/protovalidate/grpc-test.c t/http1-server.c \
	examples/greeter.proto examples/libuv-server.c \
	examples/libuv-client.c examples/cloud-auth-client.c examples/smoke-test.sh examples/background-rpc.c \
	stress/stress.proto stress/driver.cc stress/common.c stress/common.h \
	stress/impl-c.c stress/impl-cpp.cc stress/smoke.sh \
	stress/rust/Cargo.toml stress/rust/Cargo.lock stress/rust/build.rs \
	stress/rust/src/main.rs stress/rust/.gitignore \
	stress/go/main.go stress/go/go.mod stress/go/go.sum stress/go/build.sh \
	stress/go/.gitignore \
	stress/addresses.tsv stress/bench.sh


# ---- core: no event loop or TLS dependencies ----
EXTRA_DIST += legacy/README.md legacy/descriptor.pb-c.c legacy/grpc-reflection.pb-c.c legacy/service-account-key.pb-c.c legacy/token-response.pb-c.c \
	protobuf-c-grpc/google/protobuf/descriptor.pb-c.c protobuf-c-grpc/grpc-reflection.pb-c.c gcp/service-account-key.pb-c.c oauth/token-response.pb-c.c
lib_LTLIBRARIES += libprotobuf-c-grpc.la
libprotobuf_c_grpc_la_SOURCES = \
	protobuf-c-grpc/protobuf-c-grpc.c \
	protobuf-c-grpc/protobuf-c-grpc-pump.c \
	protobuf-c-grpc/protobuf-c-grpc-server.c \
	protobuf-c-grpc/protobuf-c-grpc-client.c \
	protobuf-c-grpc/protobuf-c-grpc-retry.c \
	protobuf-c-grpc/protobuf-c-grpc-subchannel.c \
	protobuf-c-grpc/protobuf-c-grpc-sync.c \
	protobuf-c-grpc/protobuf-c-grpc-threadpool.c \
	poll/protobuf-c-grpc-poll.c \
	protobuf-c-grpc/protobuf-c-grpc-main.c \
	protobuf-c-grpc/protobuf-c-grpc-pipe.c \
	protobuf-c-grpc/protobuf-c-grpc-file.c \
	protobuf-c-grpc/protobuf-c-grpc-auth.c \
	protobuf-c-grpc/protobuf-c-grpc-stats.c \
	protobuf-c-grpc/protobuf-c-grpc-observers.c \
	protobuf-c-grpc/protobuf-c-grpc-validator.c \
	protobuf-c-grpc/protobuf-c-grpc-gateway.c \
	protobuf-c-grpc/protobuf-c-grpc-log.c \
	protobuf-c-grpc/protobuf-c-grpc-error.c \
	protobuf-c-grpc/protobuf-c-grpc-unix.c \
	protobuf-c-grpc/protobuf-c-grpc-streams.c \
	protobuf-c-grpc/protobuf-c-grpc-svc.c \
	protobuf-c-grpc/protobuf-c-grpc-copy.c \
	protobuf-c-grpc/protobuf-c-grpc-describe.c \
	protobuf-c-grpc/protobuf-c-message-unpack.c \
	$(descriptor_pbc) \
	json/protobuf-c-json-parser.c \
	registry/protobuf-c-registry-build.h \
	registry/protobuf-c-registry-internal.h \
	json/protobuf-c-text-parser.c \
	json/protobuf-c-text-printer.c \
	json/protobuf-c-yaml-printer.c \
	json/protobuf-c-json-printer.c \
	json/protobuf-c-json-printer-stream.c \
	json/protobuf-c-json-printer-fractured.c \
	json/protobuf-c-json-utf8.c \
	json/protobuf-c-text-parse-helpers.c \
	json/protobuf-c-text-print-helpers.c \
	json/protobuf-c-secure-buffer.c \
	protobuf-c-grpc/protobuf-c-grpc-idmap.c \
	protobuf-c-grpc/protobuf-c-grpc-reflection.c \
	protobuf-c-grpc/protobuf-c-grpc-load.c \
	$(reflection_pbc) \
	protobuf-c-grpc/grpc-reflection.svc.pb-c.c
libprotobuf_c_grpc_la_LIBADD = $(PROTOBUF_C_LIBS) $(NGHTTP2V2_LIBS)
if PBC_FEATURES
libprotobuf_c_grpc_la_SOURCES += \
	registry/protobuf-c-registry.c \
	registry/protobuf-c-registry-parse.c \
	registry/protobuf-c-registry-build.c \
	registry/protobuf-c-registry-descriptors.c \
	registry/protobuf-c-registry-reflection.c \
	protobuf-c-grpc/protobuf-c-grpc-status.c \
	protobuf-c-grpc/protobuf-c-grpc-orca.c \
	protobuf-c-grpc/google/rpc/error_details.pb-c.c \
	protobuf-c-grpc/google/protobuf/duration.pb-c.c \
	protobuf-c-grpc/xds/data/orca/v3/orca_load_report.pb-c.c \
	protobuf-c-grpc/xds/service/orca/v3/orca.pb-c.c \
	protobuf-c-grpc/xds/service/orca/v3/orca.svc.pb-c.c
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-registry.h protobuf-c-grpc/protobuf-c-registry-reflection.h \
	protobuf-c-grpc/protobuf-c-grpc-status.h protobuf-c-grpc/protobuf-c-grpc-orca.h
xds_data_includedir = $(includedir)/protobuf-c-grpc/xds/data/orca/v3
xds_data_include_HEADERS = protobuf-c-grpc/xds/data/orca/v3/orca_load_report.pb-c.h
xds_service_includedir = $(includedir)/protobuf-c-grpc/xds/service/orca/v3
xds_service_include_HEADERS = protobuf-c-grpc/xds/service/orca/v3/orca.pb-c.h protobuf-c-grpc/xds/service/orca/v3/orca.svc.pb-c.h
EXTRA_DIST += orca/xds/data/orca/v3/orca_load_report.proto orca/xds/service/orca/v3/orca.proto
google_rpc_includedir = $(includedir)/protobuf-c-grpc/google/rpc
google_rpc_include_HEADERS = protobuf-c-grpc/google/rpc/error_details.pb-c.h
google_protobuf_includedir = $(includedir)/protobuf-c-grpc/google/protobuf
google_protobuf_include_HEADERS = protobuf-c-grpc/google/protobuf/duration.pb-c.h
EXTRA_DIST += protobuf-c-grpc/google/rpc/error_details.proto protobuf-c-grpc/google/README.md
endif
libprotobuf_c_grpc_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += \
	protobuf-c-grpc/protobuf-c-grpc.h \
	protobuf-c-grpc/protobuf-c-grpc-common.h \
	protobuf-c-grpc/protobuf-c-grpc-server.h \
	protobuf-c-grpc/protobuf-c-grpc-invocation.h \
	protobuf-c-grpc/protobuf-c-grpc-client.h \
	protobuf-c-grpc/protobuf-c-grpc-client-call.h \
	protobuf-c-grpc/protobuf-c-grpc-retry.h \
	protobuf-c-grpc/protobuf-c-grpc-conn.h \
	protobuf-c-grpc/protobuf-c-grpc-synchronous.h \
	protobuf-c-grpc/protobuf-c-grpc-io.h \
	protobuf-c-grpc/protobuf-c-grpc-main.h \
	protobuf-c-grpc/protobuf-c-grpc-threadpool.h \
	protobuf-c-grpc/protobuf-c-grpc-pipe.h \
	protobuf-c-grpc/protobuf-c-grpc-file.h \
	protobuf-c-grpc/protobuf-c-grpc-auth.h \
	protobuf-c-grpc/protobuf-c-grpc-stats.h \
	protobuf-c-grpc/protobuf-c-grpc-events.h \
	protobuf-c-grpc/protobuf-c-grpc-log.h \
	protobuf-c-grpc/protobuf-c-grpc-validator.h \
	protobuf-c-grpc/protobuf-c-grpc-error.h \
	protobuf-c-grpc/protobuf-c-grpc-streams.h \
	protobuf-c-grpc/protobuf-c-grpc-svc.h \
	protobuf-c-grpc/protobuf-c-grpc-svc-descriptor.h \
	protobuf-c-grpc/protobuf-c-grpc-async-svc.h \
	protobuf-c-grpc/protobuf-c-grpc-sync-svc.h \
	protobuf-c-grpc/protobuf-c-grpc-describe.h \
	protobuf-c-grpc/protobuf-c-message-unpack.h \
	protobuf-c-grpc/protobuf-c-json.h \
	protobuf-c-grpc/protobuf-c-grpc-features.h \
	protobuf-c-grpc/protobuf-c-text.h \
	protobuf-c-grpc/protobuf-c-yaml.h \
	protobuf-c-grpc/protobuf-c-text-print-helpers.h \
	protobuf-c-grpc/protobuf-c-secure-buffer.h \
	protobuf-c-grpc/grpc-reflection.pb-c.h \
	protobuf-c-grpc/grpc-reflection.svc.pb-c.h
pkgconfig_DATA += libprotobuf-c-grpc.pc

# ---- libuv adapter ----
if WITH_UV
lib_LTLIBRARIES += libprotobuf-c-grpc-uv.la
libprotobuf_c_grpc_uv_la_SOURCES = uv/protobuf-c-grpc-uv.c
libprotobuf_c_grpc_uv_la_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS)
libprotobuf_c_grpc_uv_la_LIBADD = libprotobuf-c-grpc.la $(LIBUV_LIBS)
libprotobuf_c_grpc_uv_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-uv.h
pkgconfig_DATA += libprotobuf-c-grpc-uv.pc
endif

# ---- poll(2) adapter: part of the core, which runs the loop of sync clients ----
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-poll.h

# ---- ProtobufCDispatch (protobuf-c-rpc) adapter ----
if WITH_DISPATCH
lib_LTLIBRARIES += libprotobuf-c-grpc-dispatch.la
libprotobuf_c_grpc_dispatch_la_SOURCES = dispatch/protobuf-c-grpc-dispatch.c
libprotobuf_c_grpc_dispatch_la_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS)
libprotobuf_c_grpc_dispatch_la_LIBADD = libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS)
libprotobuf_c_grpc_dispatch_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-dispatch.h
pkgconfig_DATA += libprotobuf-c-grpc-dispatch.pc
endif
# An HTTP/1.1 client on the I/O and TLS plugins; llhttp (vendored) parses.
lib_LTLIBRARIES += libprotobuf-c-grpc-http1.la
libprotobuf_c_grpc_http1_la_SOURCES = http1/protobuf-c-grpc-http1.c \
	third-party/llhttp/llhttp.c third-party/llhttp/api.c third-party/llhttp/http.c \
	third-party/llhttp/llhttp.h
libprotobuf_c_grpc_http1_la_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/third-party/llhttp
libprotobuf_c_grpc_http1_la_CFLAGS = $(AM_CFLAGS) -w
libprotobuf_c_grpc_http1_la_LIBADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
libprotobuf_c_grpc_http1_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-http1.h
pkgconfig_DATA += libprotobuf-c-grpc-http1.pc
if WITH_OAUTH
lib_LTLIBRARIES += libprotobuf-c-grpc-oauth.la
libprotobuf_c_grpc_oauth_la_SOURCES = oauth/protobuf-c-grpc-oauth.c $(token_pbc) oauth/token-response.pb-c.h
libprotobuf_c_grpc_oauth_la_CPPFLAGS = $(AM_CPPFLAGS) $(OAUTH_CPPFLAGS)
libprotobuf_c_grpc_oauth_la_LIBADD = libprotobuf-c-grpc-http1.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS) $(OAUTH_LIBS) -lpthread
libprotobuf_c_grpc_oauth_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-oauth.h
pkgconfig_DATA += libprotobuf-c-grpc-oauth.pc
endif

if BUILD_GCP
lib_LTLIBRARIES += libprotobuf-c-grpc-gcp.la
libprotobuf_c_grpc_gcp_la_SOURCES = gcp/protobuf-c-grpc-gcp.c $(sakey_pbc) gcp/service-account-key.pb-c.h
libprotobuf_c_grpc_gcp_la_CPPFLAGS = $(AM_CPPFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/gcp
libprotobuf_c_grpc_gcp_la_LIBADD = libprotobuf-c-grpc-oauth.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS) $(OPENSSL_LIBS)
libprotobuf_c_grpc_gcp_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-gcp.h
pkgconfig_DATA += libprotobuf-c-grpc-gcp.pc

check_PROGRAMS += t/test-gcp
TESTS += t/test-gcp
t_test_gcp_SOURCES = t/gcp.c
t_test_gcp_CPPFLAGS = $(AM_CPPFLAGS) $(OPENSSL_CFLAGS)
t_test_gcp_LDADD = libprotobuf-c-grpc-gcp.la libprotobuf-c-grpc-oauth.la libprotobuf-c-grpc.la $(OPENSSL_LIBS) $(PROTOBUF_C_LIBS)
endif

if WITH_PASSWORD
lib_LTLIBRARIES += libprotobuf-c-grpc-password.la
libprotobuf_c_grpc_password_la_SOURCES = password/protobuf-c-grpc-password.c
libprotobuf_c_grpc_password_la_CPPFLAGS = $(AM_CPPFLAGS) $(PASSWORD_CPPFLAGS)
libprotobuf_c_grpc_password_la_LIBADD = libprotobuf-c-grpc.la $(PASSWORD_LIBS)
libprotobuf_c_grpc_password_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-password.h
pkgconfig_DATA += libprotobuf-c-grpc-password.pc
endif

# epoll is part of the core library, as the default I/O system on Linux
if WITH_EPOLL
libprotobuf_c_grpc_la_SOURCES += epoll/protobuf-c-grpc-epoll.c
libprotobuf_c_grpc_la_CPPFLAGS = $(AM_CPPFLAGS) -DPROTOBUF_C_GRPC_HAVE_EPOLL
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-epoll.h
endif

if WITH_URING
lib_LTLIBRARIES += libprotobuf-c-grpc-uring.la
libprotobuf_c_grpc_uring_la_SOURCES = uring/protobuf-c-grpc-uring.c
libprotobuf_c_grpc_uring_la_CPPFLAGS = $(AM_CPPFLAGS) $(LIBURING_CFLAGS)
libprotobuf_c_grpc_uring_la_LIBADD = libprotobuf-c-grpc.la $(LIBURING_LIBS)
libprotobuf_c_grpc_uring_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-uring.h
pkgconfig_DATA += libprotobuf-c-grpc-uring.pc
endif

if WITH_GLIB
lib_LTLIBRARIES += libprotobuf-c-grpc-glib.la
libprotobuf_c_grpc_glib_la_SOURCES = glib/protobuf-c-grpc-glib.c
libprotobuf_c_grpc_glib_la_CPPFLAGS = $(AM_CPPFLAGS) $(GLIB_CFLAGS)
libprotobuf_c_grpc_glib_la_LIBADD = libprotobuf-c-grpc.la $(GLIB_LIBS)
libprotobuf_c_grpc_glib_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-glib.h
pkgconfig_DATA += libprotobuf-c-grpc-glib.pc
endif


# ---- Prometheus metrics ----
lib_LTLIBRARIES += libprotobuf-c-grpc-prometheus.la
libprotobuf_c_grpc_prometheus_la_SOURCES = prometheus/protobuf-c-grpc-prometheus.c
libprotobuf_c_grpc_prometheus_la_LIBADD = libprotobuf-c-grpc.la
libprotobuf_c_grpc_prometheus_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-prometheus.h
pkgconfig_DATA += libprotobuf-c-grpc-prometheus.pc

# ---- OTLP metrics exporter (protobuf-c 1.5.3: the OTLP protos have proto3 `optional`) ----
if PBC_FEATURES
lib_LTLIBRARIES += libprotobuf-c-grpc-otlp.la
libprotobuf_c_grpc_otlp_la_SOURCES = otlp/protobuf-c-grpc-otlp.c \
	otlp/opentelemetry/proto/common/v1/common.pb-c.c \
	otlp/opentelemetry/proto/resource/v1/resource.pb-c.c \
	otlp/opentelemetry/proto/metrics/v1/metrics.pb-c.c \
	otlp/opentelemetry/proto/collector/metrics/v1/metrics_service.pb-c.c \
	otlp/opentelemetry/proto/collector/metrics/v1/metrics_service.svc.pb-c.c \
	otlp/opentelemetry/proto/common/v1/common.pb-c.h \
	otlp/opentelemetry/proto/resource/v1/resource.pb-c.h \
	otlp/opentelemetry/proto/metrics/v1/metrics.pb-c.h \
	otlp/opentelemetry/proto/collector/metrics/v1/metrics_service.pb-c.h \
	otlp/opentelemetry/proto/collector/metrics/v1/metrics_service.svc.pb-c.h
libprotobuf_c_grpc_otlp_la_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/otlp
libprotobuf_c_grpc_otlp_la_LIBADD = libprotobuf-c-grpc-prometheus.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
libprotobuf_c_grpc_otlp_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-otlp.h
pkgconfig_DATA += libprotobuf-c-grpc-otlp.pc
endif
EXTRA_DIST += libprotobuf-c-grpc-otlp.pc.in otlp/README.md \
	otlp/opentelemetry/proto/common/v1/common.proto \
	otlp/opentelemetry/proto/resource/v1/resource.proto \
	otlp/opentelemetry/proto/metrics/v1/metrics.proto \
	otlp/opentelemetry/proto/collector/metrics/v1/metrics_service.proto

# ---- zlib compression plugin ----
if WITH_ZLIB
lib_LTLIBRARIES += libprotobuf-c-grpc-zlib.la
libprotobuf_c_grpc_zlib_la_SOURCES = zlib/protobuf-c-grpc-zlib.c
libprotobuf_c_grpc_zlib_la_CPPFLAGS = $(AM_CPPFLAGS) $(ZLIB_CFLAGS)
libprotobuf_c_grpc_zlib_la_LIBADD = libprotobuf-c-grpc.la $(ZLIB_LIBS)
libprotobuf_c_grpc_zlib_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-zlib.h
pkgconfig_DATA += libprotobuf-c-grpc-zlib.pc
endif
if WITH_PROTOVALIDATE
lib_LTLIBRARIES += libprotobuf-c-grpc-protovalidate.la
libprotobuf_c_grpc_protovalidate_la_SOURCES = protovalidate/protobuf-c-grpc-protovalidate.c
libprotobuf_c_grpc_protovalidate_la_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOVALIDATE_CFLAGS)
libprotobuf_c_grpc_protovalidate_la_LIBADD = libprotobuf-c-grpc.la $(PROTOVALIDATE_LIBS)
libprotobuf_c_grpc_protovalidate_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-protovalidate.h
pkgconfig_DATA += libprotobuf-c-grpc-protovalidate.pc
endif
# the client-side load balancer (no dependencies of its own)
lib_LTLIBRARIES += libprotobuf-c-grpc-lb.la
libprotobuf_c_grpc_lb_la_SOURCES = lb/protobuf-c-grpc-lb.c lb/protobuf-c-grpc-lb-static.c lb/protobuf-c-grpc-lb-dns.c lb/protobuf-c-grpc-lb-wrr.c lb/protobuf-c-grpc-lb-least-request.c
libprotobuf_c_grpc_lb_la_CPPFLAGS = $(AM_CPPFLAGS)
libprotobuf_c_grpc_lb_la_LIBADD = libprotobuf-c-grpc.la
libprotobuf_c_grpc_lb_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-lb.h
pkgconfig_DATA += libprotobuf-c-grpc-lb.pc
# the gRPC health service (grpc.health.v1) as a table of names and statuses: see docs/HEALTH.md
# (protobuf-c 1.5.3 for now: its generated code is made by the plugin that goes with it)
if PBC_FEATURES
lib_LTLIBRARIES += libprotobuf-c-grpc-health.la
libprotobuf_c_grpc_health_la_SOURCES = health/protobuf-c-grpc-health.c \
	health/health.pb-c.c health/health.pb-c.h health/health.svc.pb-c.c health/health.svc.pb-c.h
libprotobuf_c_grpc_health_la_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/health
libprotobuf_c_grpc_health_la_LIBADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
libprotobuf_c_grpc_health_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-health.h
pkgconfig_DATA += libprotobuf-c-grpc-health.pc
endif
EXTRA_DIST += libprotobuf-c-grpc-health.pc.in health/health.proto t/health.c
# gRPC service config (JSON), read into balancer and retry settings: see docs/SERVICE_CONFIG.md
# (protobuf-c 1.5.3: its schema is built with the plugin that refers to ProtobufCFeatures)
if PBC_FEATURES
lib_LTLIBRARIES += libprotobuf-c-grpc-service-config.la
libprotobuf_c_grpc_service_config_la_SOURCES = service-config/protobuf-c-grpc-service-config.c \
	service-config/service_config.pb-c.c service-config/service_config.pb-c.h \
	protobuf-c-grpc/google/protobuf/struct.pb-c.c protobuf-c-grpc/google/protobuf/struct.pb-c.h \
	protobuf-c-grpc/google/protobuf/wrappers.pb-c.c protobuf-c-grpc/google/protobuf/wrappers.pb-c.h
libprotobuf_c_grpc_service_config_la_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/service-config
libprotobuf_c_grpc_service_config_la_LIBADD = libprotobuf-c-grpc-lb.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
libprotobuf_c_grpc_service_config_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-service-config.h
pkgconfig_DATA += libprotobuf-c-grpc-service-config.pc
endif
EXTRA_DIST += libprotobuf-c-grpc-service-config.pc.in service-config/service_config.proto t/service-config.c
if WITH_ZSTD
lib_LTLIBRARIES += libprotobuf-c-grpc-zstd.la
libprotobuf_c_grpc_zstd_la_SOURCES = zstd/protobuf-c-grpc-zstd.c
libprotobuf_c_grpc_zstd_la_CPPFLAGS = $(AM_CPPFLAGS) $(ZSTD_CFLAGS)
libprotobuf_c_grpc_zstd_la_LIBADD = libprotobuf-c-grpc.la $(ZSTD_LIBS)
libprotobuf_c_grpc_zstd_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-zstd.h
pkgconfig_DATA += libprotobuf-c-grpc-zstd.pc
endif
if WITH_SNAPPY
lib_LTLIBRARIES += libprotobuf-c-grpc-snappy.la
libprotobuf_c_grpc_snappy_la_SOURCES = snappy/protobuf-c-grpc-snappy.c
libprotobuf_c_grpc_snappy_la_LIBADD = libprotobuf-c-grpc.la $(SNAPPY_LIBS)
libprotobuf_c_grpc_snappy_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-snappy.h
pkgconfig_DATA += libprotobuf-c-grpc-snappy.pc
endif
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-compress.h

# ---- OpenSSL adapter ----
if WITH_OPENSSL
lib_LTLIBRARIES += libprotobuf-c-grpc-openssl.la
libprotobuf_c_grpc_openssl_la_SOURCES = openssl/protobuf-c-grpc-openssl.c
libprotobuf_c_grpc_openssl_la_CPPFLAGS = $(AM_CPPFLAGS) $(OPENSSL_CFLAGS)
libprotobuf_c_grpc_openssl_la_LIBADD = libprotobuf-c-grpc.la $(OPENSSL_LIBS)
libprotobuf_c_grpc_openssl_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-openssl.h
pkgconfig_DATA += libprotobuf-c-grpc-openssl.pc
endif

# ---- GnuTLS adapter ----
if WITH_GNUTLS
lib_LTLIBRARIES += libprotobuf-c-grpc-gnutls.la
libprotobuf_c_grpc_gnutls_la_SOURCES = gnutls/protobuf-c-grpc-gnutls.c
libprotobuf_c_grpc_gnutls_la_CPPFLAGS = $(AM_CPPFLAGS) $(GNUTLS_CFLAGS)
libprotobuf_c_grpc_gnutls_la_LIBADD = libprotobuf-c-grpc.la $(GNUTLS_LIBS)
libprotobuf_c_grpc_gnutls_la_LDFLAGS = -version-info 0:0:0 -no-undefined
grpcinclude_HEADERS += protobuf-c-grpc/protobuf-c-grpc-gnutls.h
pkgconfig_DATA += libprotobuf-c-grpc-gnutls.pc
endif

# ---- tests ----
if BUILD_TESTS
check_PROGRAMS += t/test-unpack
TESTS += t/test-unpack
t_test_unpack_SOURCES = t/unpack.c
nodist_t_test_unpack_SOURCES = t/unpack.pb-c.c t/unpack.pb-c.h
t_test_unpack_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir) -I$(builddir)/t
t_test_unpack_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t/unpack.pb-c.c t/unpack.pb-c.h: $(top_srcdir)/t/unpack.proto
	$(AM_V_GEN)$(MKDIR_P) t && $(PROTOC) --plugin=protoc-gen-c=$(PROTOC_GEN_C) -I$(top_srcdir)/t --c_out=$(top_builddir)/t $(top_srcdir)/t/unpack.proto
BUILT_SOURCES += t/unpack.pb-c.c t/unpack.pb-c.h
CLEANFILES += t/unpack.pb-c.c t/unpack.pb-c.h
# protobuf-c's own tests of its generated code and of unpacking (third-party/protobuf-c, copied unchanged), built so that
# every protobuf_c_message_unpack() in them, and in the code generated for them, is
# protobuf_c_message_unpack_with_options() with no options (t/unpack-shim.c). See third-party/protobuf-c/README.md.
UPSTREAM = $(top_srcdir)/third-party/protobuf-c
UPSTREAM_B = $(top_builddir)/third-party/protobuf-c
UPSTREAM_CPPFLAGS = $(AM_CPPFLAGS) -I$(UPSTREAM) -I$(UPSTREAM_B) -UNDEBUG -Dprotobuf_c_message_unpack=pbc_unpack_shim
check_LTLIBRARIES += libpbc-unpack-shim.la
libpbc_unpack_shim_la_SOURCES = t/unpack-shim.c
libpbc_unpack_shim_la_LIBADD = libprotobuf-c-grpc.la
UPSTREAM_PROTOC = $(PROTOC) --plugin=protoc-gen-c=$(PROTOC_GEN_C) -I$(UPSTREAM) -I$(PROTOBUF_C_INCLUDEDIR) --c_out=$(UPSTREAM_B)

check_PROGRAMS += third-party/protobuf-c/pbc-generated-code
TESTS += third-party/protobuf-c/pbc-generated-code
third_party_protobuf_c_pbc_generated_code_SOURCES = third-party/protobuf-c/t/generated-code/test-generated-code.c
nodist_third_party_protobuf_c_pbc_generated_code_SOURCES = third-party/protobuf-c/t/test.pb-c.c third-party/protobuf-c/t/test.pb-c.h
third_party_protobuf_c_pbc_generated_code_CPPFLAGS = $(UPSTREAM_CPPFLAGS)
third_party_protobuf_c_pbc_generated_code_LDADD = libpbc-unpack-shim.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += third-party/protobuf-c/pbc-generated-code-proto3
TESTS += third-party/protobuf-c/pbc-generated-code-proto3
third_party_protobuf_c_pbc_generated_code_proto3_SOURCES = third-party/protobuf-c/t/generated-code/test-generated-code.c
nodist_third_party_protobuf_c_pbc_generated_code_proto3_SOURCES = third-party/protobuf-c/t/test-proto3.pb-c.c third-party/protobuf-c/t/test-proto3.pb-c.h
third_party_protobuf_c_pbc_generated_code_proto3_CPPFLAGS = $(UPSTREAM_CPPFLAGS) -DPROTO3
third_party_protobuf_c_pbc_generated_code_proto3_LDADD = libpbc-unpack-shim.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += third-party/protobuf-c/pbc-generated-code2
TESTS += third-party/protobuf-c/pbc-generated-code2
third_party_protobuf_c_pbc_generated_code2_SOURCES = third-party/protobuf-c/t/generated-code2/test-generated-code2.c
nodist_third_party_protobuf_c_pbc_generated_code2_SOURCES = third-party/protobuf-c/t/test-full.pb-c.c third-party/protobuf-c/t/test-optimized.pb-c.c third-party/protobuf-c/t/test-full.pb-c.h third-party/protobuf-c/t/test-optimized.pb-c.h
third_party_protobuf_c_pbc_generated_code2_CPPFLAGS = $(UPSTREAM_CPPFLAGS)
third_party_protobuf_c_pbc_generated_code2_LDADD = libpbc-unpack-shim.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
# protobuf_c_grpc_message_copy(), on the same messages
check_PROGRAMS += t/test-copy
TESTS += t/test-copy
t_test_copy_SOURCES = t/copy.c
nodist_t_test_copy_SOURCES = third-party/protobuf-c/t/test-full.pb-c.c third-party/protobuf-c/t/test-full.pb-c.h
t_test_copy_CPPFLAGS = $(AM_CPPFLAGS) -I$(builddir)/third-party/protobuf-c
t_test_copy_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
EXTRA_DIST += t/copy.c
check_PROGRAMS += third-party/protobuf-c/pbc-issue375
TESTS += third-party/protobuf-c/pbc-issue375
third_party_protobuf_c_pbc_issue375_SOURCES = third-party/protobuf-c/t/issue375/issue375.c
nodist_third_party_protobuf_c_pbc_issue375_SOURCES = third-party/protobuf-c/t/issue375/issue375.pb-c.c third-party/protobuf-c/t/issue375/issue375.pb-c.h
third_party_protobuf_c_pbc_issue375_CPPFLAGS = $(UPSTREAM_CPPFLAGS)
third_party_protobuf_c_pbc_issue375_LDADD = libpbc-unpack-shim.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += third-party/protobuf-c/pbc-issue440
TESTS += third-party/protobuf-c/pbc-issue440
third_party_protobuf_c_pbc_issue440_SOURCES = third-party/protobuf-c/t/issue440/issue440.c
nodist_third_party_protobuf_c_pbc_issue440_SOURCES = third-party/protobuf-c/t/issue440/issue440.pb-c.c third-party/protobuf-c/t/issue440/issue440.pb-c.h
third_party_protobuf_c_pbc_issue440_CPPFLAGS = $(UPSTREAM_CPPFLAGS)
third_party_protobuf_c_pbc_issue440_LDADD = libpbc-unpack-shim.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += third-party/protobuf-c/pbc-issue804
TESTS += third-party/protobuf-c/pbc-issue804
third_party_protobuf_c_pbc_issue804_SOURCES = third-party/protobuf-c/t/issue804/issue804.c
nodist_third_party_protobuf_c_pbc_issue804_SOURCES = third-party/protobuf-c/t/issue804/issue804.pb-c.c third-party/protobuf-c/t/issue804/issue804.pb-c.h
third_party_protobuf_c_pbc_issue804_CPPFLAGS = $(UPSTREAM_CPPFLAGS)
third_party_protobuf_c_pbc_issue804_LDADD = libpbc-unpack-shim.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
third-party/protobuf-c/t/issue375/issue375.pb-c.c third-party/protobuf-c/t/issue375/issue375.pb-c.h: $(UPSTREAM)/t/issue375/issue375.proto
	$(AM_V_GEN)$(MKDIR_P) $(UPSTREAM_B) && $(UPSTREAM_PROTOC) $(UPSTREAM)/t/issue375/issue375.proto
third-party/protobuf-c/t/issue440/issue440.pb-c.c third-party/protobuf-c/t/issue440/issue440.pb-c.h: $(UPSTREAM)/t/issue440/issue440.proto
	$(AM_V_GEN)$(MKDIR_P) $(UPSTREAM_B) && $(UPSTREAM_PROTOC) $(UPSTREAM)/t/issue440/issue440.proto
third-party/protobuf-c/t/issue804/issue804.pb-c.c third-party/protobuf-c/t/issue804/issue804.pb-c.h: $(UPSTREAM)/t/issue804/issue804.proto
	$(AM_V_GEN)$(MKDIR_P) $(UPSTREAM_B) && $(UPSTREAM_PROTOC) $(UPSTREAM)/t/issue804/issue804.proto
third-party/protobuf-c/t/test.pb-c.c third-party/protobuf-c/t/test.pb-c.h: $(UPSTREAM)/t/test.proto
	$(AM_V_GEN)$(MKDIR_P) $(UPSTREAM_B) && $(UPSTREAM_PROTOC) $(UPSTREAM)/t/test.proto
third-party/protobuf-c/t/test-full.pb-c.c third-party/protobuf-c/t/test-full.pb-c.h: $(UPSTREAM)/t/test-full.proto
	$(AM_V_GEN)$(MKDIR_P) $(UPSTREAM_B) && $(UPSTREAM_PROTOC) $(UPSTREAM)/t/test-full.proto
third-party/protobuf-c/t/test-optimized.pb-c.c third-party/protobuf-c/t/test-optimized.pb-c.h: $(UPSTREAM)/t/test-optimized.proto
	$(AM_V_GEN)$(MKDIR_P) $(UPSTREAM_B) && $(UPSTREAM_PROTOC) $(UPSTREAM)/t/test-optimized.proto
third-party/protobuf-c/t/test-proto3.pb-c.c third-party/protobuf-c/t/test-proto3.pb-c.h: $(UPSTREAM)/t/test-proto3.proto
	$(AM_V_GEN)$(MKDIR_P) $(UPSTREAM_B) && $(UPSTREAM_PROTOC) $(UPSTREAM)/t/test-proto3.proto
BUILT_SOURCES += third-party/protobuf-c/t/issue375/issue375.pb-c.c third-party/protobuf-c/t/issue375/issue375.pb-c.h third-party/protobuf-c/t/issue440/issue440.pb-c.c third-party/protobuf-c/t/issue440/issue440.pb-c.h third-party/protobuf-c/t/issue804/issue804.pb-c.c third-party/protobuf-c/t/issue804/issue804.pb-c.h third-party/protobuf-c/t/test.pb-c.c third-party/protobuf-c/t/test.pb-c.h third-party/protobuf-c/t/test-full.pb-c.c third-party/protobuf-c/t/test-full.pb-c.h third-party/protobuf-c/t/test-optimized.pb-c.c third-party/protobuf-c/t/test-optimized.pb-c.h third-party/protobuf-c/t/test-proto3.pb-c.c third-party/protobuf-c/t/test-proto3.pb-c.h
CLEANFILES += third-party/protobuf-c/t/issue375/issue375.pb-c.c third-party/protobuf-c/t/issue375/issue375.pb-c.h third-party/protobuf-c/t/issue440/issue440.pb-c.c third-party/protobuf-c/t/issue440/issue440.pb-c.h third-party/protobuf-c/t/issue804/issue804.pb-c.c third-party/protobuf-c/t/issue804/issue804.pb-c.h third-party/protobuf-c/t/test.pb-c.c third-party/protobuf-c/t/test.pb-c.h third-party/protobuf-c/t/test-full.pb-c.c third-party/protobuf-c/t/test-full.pb-c.h third-party/protobuf-c/t/test-optimized.pb-c.c third-party/protobuf-c/t/test-optimized.pb-c.h third-party/protobuf-c/t/test-proto3.pb-c.c third-party/protobuf-c/t/test-proto3.pb-c.h
EXTRA_DIST += third-party/protobuf-c t/unpack-shim.c
# the configuration server of examples/config-server: its .proto is made by gen-services.py from t/config-service/services
if BUILD_CONFIG_SERVICE_TESTS
check_PROGRAMS += t/test-config-service t/test-config-service-net t/test-config-server-main
TESTS += t/test-config-service t/test-config-service-net t/test-config-server-main
t_test_config_service_SOURCES = t/config-service.c examples/config-server/config-service.c
nodist_t_test_config_service_SOURCES = t/config-service/cfgtest.pb-c.c t/config-service/cfgtest.pb-c.h t/config-service/services.output.pb-c.c t/config-service/services.output.pb-c.h t/config-service/services.output.svc.pb-c.c t/config-service/services.output.svc.pb-c.h t/config-service/config-meta.pb-c.c t/config-service/config-meta.pb-c.h
t_test_config_service_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/t/config-service -I$(srcdir)/examples/config-server
t_test_config_service_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_config_service_net_SOURCES = t/config-service-net.c t/loop-backend-poll.c examples/config-server/config-service.c
nodist_t_test_config_service_net_SOURCES = t/config-service/cfgtest.pb-c.c t/config-service/cfgtest.pb-c.h t/config-service/services.output.pb-c.c t/config-service/services.output.pb-c.h t/config-service/services.output.svc.pb-c.c t/config-service/services.output.svc.pb-c.h t/config-service/config-meta.pb-c.c t/config-service/config-meta.pb-c.h
t_test_config_service_net_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/t/config-service -I$(srcdir)/examples/config-server
t_test_config_service_net_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_config_server_main_SOURCES = t/config-server-main.c t/loop-backend-poll.c examples/config-server/config-service.c examples/config-server/config-server-main.c
nodist_t_test_config_server_main_SOURCES = t/config-service/cfgtest.pb-c.c t/config-service/cfgtest.pb-c.h t/config-service/services.output.pb-c.c t/config-service/services.output.pb-c.h t/config-service/services.output.svc.pb-c.c t/config-service/services.output.svc.pb-c.h t/config-service/config-meta.pb-c.c t/config-service/config-meta.pb-c.h
t_test_config_server_main_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/t/config-service -I$(srcdir)/examples/config-server
t_test_config_server_main_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
# the example server, for the tables of examples/config-server/services (its services.output.proto is kept beside it)
check_PROGRAMS += examples/config-server/location-config-server
examples_config_server_location_config_server_SOURCES = examples/config-server/main.c examples/config-server/config-service.c examples/config-server/config-server-main.c
nodist_examples_config_server_location_config_server_SOURCES = examples/config-server/mygame.pb-c.c examples/config-server/mygame.pb-c.h examples/config-server/services.output.pb-c.c examples/config-server/services.output.pb-c.h examples/config-server/services.output.svc.pb-c.c examples/config-server/services.output.svc.pb-c.h examples/config-server/config-meta.pb-c.c examples/config-server/config-meta.pb-c.h
examples_config_server_location_config_server_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/examples/config-server -I$(builddir)/examples/config-server
examples_config_server_location_config_server_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
examples/config-server/stamp: $(PROTOC_GEN_C_SVC_DEP) $(top_srcdir)/examples/config-server/mygame.proto $(top_srcdir)/examples/config-server/services.output.proto $(top_srcdir)/examples/config-server/config-meta.proto
	$(AM_V_GEN)$(MKDIR_P) examples/config-server && $(PROTOC) --plugin=protoc-gen-c=$(PROTOC_GEN_C) -I$(top_srcdir)/examples/config-server --c_out=examples/config-server $(top_srcdir)/examples/config-server/mygame.proto $(top_srcdir)/examples/config-server/services.output.proto $(top_srcdir)/examples/config-server/config-meta.proto && $(PROTOC) --plugin=protoc-gen-c-svc=$(PROTOC_GEN_C_SVC) -I$(top_srcdir)/examples/config-server --c-svc_out=examples/config-server $(top_srcdir)/examples/config-server/mygame.proto $(top_srcdir)/examples/config-server/services.output.proto && touch $@
examples/config-server/mygame.pb-c.c examples/config-server/mygame.pb-c.h examples/config-server/services.output.pb-c.c examples/config-server/services.output.pb-c.h examples/config-server/services.output.svc.pb-c.c examples/config-server/services.output.svc.pb-c.h examples/config-server/config-meta.pb-c.c examples/config-server/config-meta.pb-c.h: examples/config-server/stamp
BUILT_SOURCES += examples/config-server/stamp
CLEANFILES += examples/config-server/stamp examples/config-server/mygame.pb-c.c examples/config-server/mygame.pb-c.h examples/config-server/services.output.pb-c.c examples/config-server/services.output.pb-c.h examples/config-server/services.output.svc.pb-c.c examples/config-server/services.output.svc.pb-c.h examples/config-server/config-meta.pb-c.c examples/config-server/config-meta.pb-c.h
EXTRA_DIST += examples/config-server/config-meta.proto examples/config-server/TODO.md examples/config-server/config-server-main.c examples/config-server/config-server-main.h examples/config-server/main.c examples/config-server/README.md examples/config-server/mygame.proto examples/config-server/services examples/config-server/services.output.proto t/config-server-main.c
# one run of the generator and of protoc makes all of these
t/config-service/stamp: $(PROTOC_GEN_C_SVC_DEP) $(top_srcdir)/t/config-service/services $(top_srcdir)/t/config-service/cfgtest.proto $(top_srcdir)/examples/config-server/gen-services.py $(top_srcdir)/examples/config-server/config-meta.proto
	$(AM_V_GEN)$(MKDIR_P) t/config-service && $(PYTHON3) $(top_srcdir)/examples/config-server/gen-services.py $(top_srcdir)/t/config-service/services -o t/config-service/services.output.proto && $(PROTOC) --plugin=protoc-gen-c=$(PROTOC_GEN_C) -I$(top_srcdir)/t/config-service -It/config-service -I$(top_srcdir)/examples/config-server --c_out=t/config-service $(top_srcdir)/t/config-service/cfgtest.proto t/config-service/services.output.proto $(top_srcdir)/examples/config-server/config-meta.proto && $(PROTOC) --plugin=protoc-gen-c-svc=$(PROTOC_GEN_C_SVC) -I$(top_srcdir)/t/config-service -It/config-service -I$(top_srcdir)/examples/config-server --c-svc_out=t/config-service $(top_srcdir)/t/config-service/cfgtest.proto t/config-service/services.output.proto && touch $@
t/config-service/cfgtest.pb-c.c t/config-service/cfgtest.pb-c.h t/config-service/services.output.pb-c.c t/config-service/services.output.pb-c.h t/config-service/services.output.svc.pb-c.c t/config-service/services.output.svc.pb-c.h t/config-service/config-meta.pb-c.c t/config-service/config-meta.pb-c.h: t/config-service/stamp
BUILT_SOURCES += t/config-service/stamp
CLEANFILES += t/config-service/stamp t/config-service/services.output.proto t/config-service/cfgtest.pb-c.c t/config-service/cfgtest.pb-c.h t/config-service/services.output.pb-c.c t/config-service/services.output.pb-c.h t/config-service/services.output.svc.pb-c.c t/config-service/services.output.svc.pb-c.h t/config-service/config-meta.pb-c.c t/config-service/config-meta.pb-c.h
EXTRA_DIST += examples/config-server/gen-services.py examples/config-server/config-service.c examples/config-server/config-service.h t/config-service.c t/config-service-net.c t/config-service/services t/config-service/cfgtest.proto
endif
check_PROGRAMS += t/test-syncsvc
TESTS += t/test-syncsvc
t_test_syncsvc_SOURCES = t/syncsvc.c
nodist_t_test_syncsvc_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_syncsvc_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_syncsvc_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-loopback
TESTS += t/test-loopback
t_test_loopback_SOURCES = t/loopback.c t/loopback.pb-c.c t/loopback.svc.pb-c.c
nodist_t_test_loopback_SOURCES = t/loopback.pb-c.h t/loopback.svc.pb-c.h
t_test_loopback_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)

check_PROGRAMS += t/test-reflection
TESTS += t/test-reflection
t_test_reflection_SOURCES = t/reflection.c
nodist_t_test_reflection_SOURCES = t/reflection/a1.pb-c.c t/reflection/a2.pb-c.c t/reflection/b1.pb-c.c t/reflection/b2.pb-c.c t/reflection/main.pb-c.c t/reflection/main.svc.pb-c.c \
	t/reflection/a1.pb-c.h t/reflection/a2.pb-c.h t/reflection/b1.pb-c.h t/reflection/b2.pb-c.h t/reflection/main.pb-c.h t/reflection/main.svc.pb-c.h
t_test_reflection_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/t/reflection
t_test_reflection_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
# one protoc run makes all of these
t/reflection/stamp: $(PROTOC_GEN_C_SVC_DEP) $(top_srcdir)/t/reflection/a1.proto $(top_srcdir)/t/reflection/a2.proto $(top_srcdir)/t/reflection/b1.proto $(top_srcdir)/t/reflection/b2.proto $(top_srcdir)/t/reflection/main.proto
	$(AM_V_GEN)$(MKDIR_P) t/reflection && $(PROTOC) --plugin=protoc-gen-c=$(PROTOC_GEN_C) -I$(top_srcdir)/t/reflection --c_out=t/reflection $(top_srcdir)/t/reflection/a1.proto $(top_srcdir)/t/reflection/a2.proto $(top_srcdir)/t/reflection/b1.proto $(top_srcdir)/t/reflection/b2.proto $(top_srcdir)/t/reflection/main.proto && $(PROTOC) --plugin=protoc-gen-c-svc=$(PROTOC_GEN_C_SVC) -I$(top_srcdir)/t/reflection --c-svc_out=t/reflection $(top_srcdir)/t/reflection/main.proto && touch $@
t/reflection/a1.pb-c.c t/reflection/a1.pb-c.h t/reflection/a2.pb-c.c t/reflection/a2.pb-c.h t/reflection/b1.pb-c.c t/reflection/b1.pb-c.h t/reflection/b2.pb-c.c t/reflection/b2.pb-c.h t/reflection/main.pb-c.c t/reflection/main.svc.pb-c.c t/reflection/main.pb-c.h t/reflection/main.svc.pb-c.h: t/reflection/stamp
BUILT_SOURCES += t/reflection/stamp
CLEANFILES += t/reflection/stamp \
	t/reflection/a1.pb-c.c t/reflection/a2.pb-c.c t/reflection/b1.pb-c.c t/reflection/b2.pb-c.c t/reflection/main.pb-c.c t/reflection/main.svc.pb-c.c \
	t/reflection/a1.pb-c.h t/reflection/a2.pb-c.h t/reflection/b1.pb-c.h t/reflection/b2.pb-c.h t/reflection/main.pb-c.h t/reflection/main.svc.pb-c.h

# protoc-gen-c-svc: the generator of the code of services (the messages are made
# by protoc-gen-c)
if BUILD_SVC_GENERATOR
bin_PROGRAMS = protoc-gen-c-svc
protoc_gen_c_svc_SOURCES = \
	svc-generator/main.cc \
	svc-generator/svc_generator.cc \
	svc-generator/svc_generator.h \
	svc-generator/svc_service.cc \
	svc-generator/svc_service.h \
	svc-generator/svc_helpers.cc \
	svc-generator/svc_helpers.h \
	svc-generator/compat.h
nodist_protoc_gen_c_svc_SOURCES = gen/protobuf-c/protobuf-c.pb.cc gen/protobuf-c/protobuf-c.pb.h
protoc_gen_c_svc_CPPFLAGS = -I$(srcdir)/protoc-gen-c-svc -I$(builddir)/gen $(PROTOBUF_CFLAGS)
protoc_gen_c_svc_CXXFLAGS = $(AM_CXXFLAGS) -std=c++17
protoc_gen_c_svc_LDADD = $(PROTOBUF_LIBS) -lprotoc
# the options of protoc-gen-c, as C++ (they say, for one, the c_package of a file)
gen/protobuf-c/protobuf-c.pb.cc gen/protobuf-c/protobuf-c.pb.h: $(PROTOBUF_C_INCLUDEDIR)/protobuf-c/protobuf-c.proto
	$(AM_V_GEN)$(MKDIR_P) gen && $(PROTOC) -I$(PROTOBUF_C_INCLUDEDIR) -I$(PROTOBUF_INCLUDEDIR) --cpp_out=gen $(PROTOBUF_C_INCLUDEDIR)/protobuf-c/protobuf-c.proto
BUILT_SOURCES += gen/protobuf-c/protobuf-c.pb.h
CLEANFILES += gen/protobuf-c/protobuf-c.pb.cc gen/protobuf-c/protobuf-c.pb.h
endif
EXTRA_DIST += svc-generator/compat.h svc-generator/svc_generator.h svc-generator/svc_service.h svc-generator/svc_helpers.h

check_PROGRAMS += t/test-protocol
TESTS += t/test-protocol
t_test_protocol_SOURCES = t/protocol.c t/loopback.pb-c.c t/loopback.svc.pb-c.c
nodist_t_test_protocol_SOURCES = t/loopback.pb-c.h t/loopback.svc.pb-c.h
t_test_protocol_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS) $(NGHTTP2V2_LIBS)

# fuzz harnesses of the two ends of a connection: here, replaying their corpus
# (see fuzz/README.md for libFuzzer, which the CMake build does with WITH_FUZZ)
check_PROGRAMS += fuzz/replay-server-conn fuzz/replay-client-conn fuzz/gen-seeds
TESTS += fuzz/replay-server-conn fuzz/replay-client-conn
fuzz_replay_server_conn_SOURCES = fuzz/replay-main.c fuzz/fuzz-server-conn.c t/loopback.pb-c.c t/loopback.svc.pb-c.c
nodist_fuzz_replay_server_conn_SOURCES = t/loopback.pb-c.h t/loopback.svc.pb-c.h
fuzz_replay_server_conn_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir) -I$(builddir)/t -DFUZZ_CORPUS_DIR=\"$(srcdir)/fuzz/corpus/server\"
fuzz_replay_server_conn_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS) $(NGHTTP2V2_LIBS)
fuzz_replay_client_conn_SOURCES = fuzz/replay-main.c fuzz/fuzz-client-conn.c t/loopback.pb-c.c t/loopback.svc.pb-c.c
nodist_fuzz_replay_client_conn_SOURCES = t/loopback.pb-c.h t/loopback.svc.pb-c.h
fuzz_replay_client_conn_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir) -I$(builddir)/t -DFUZZ_CORPUS_DIR=\"$(srcdir)/fuzz/corpus/client\"
fuzz_replay_client_conn_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS) $(NGHTTP2V2_LIBS)
fuzz_gen_seeds_SOURCES = fuzz/gen-seeds.c t/loopback.pb-c.c t/loopback.svc.pb-c.c
nodist_fuzz_gen_seeds_SOURCES = t/loopback.pb-c.h t/loopback.svc.pb-c.h
fuzz_gen_seeds_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir) -I$(builddir)/t
fuzz_gen_seeds_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS) $(NGHTTP2V2_LIBS)
if WITH_ZLIB
fuzz_replay_server_conn_CPPFLAGS += -DFUZZ_ZLIB=1
fuzz_replay_server_conn_LDADD += libprotobuf-c-grpc-zlib.la
fuzz_replay_client_conn_CPPFLAGS += -DFUZZ_ZLIB=1
fuzz_replay_client_conn_LDADD += libprotobuf-c-grpc-zlib.la
fuzz_gen_seeds_CPPFLAGS += -DFUZZ_ZLIB=1
fuzz_gen_seeds_LDADD += libprotobuf-c-grpc-zlib.la
endif
EXTRA_DIST += fuzz/fuzz-common.h fuzz/README.md fuzz/corpus

check_PROGRAMS += t/test-idmap
TESTS += t/test-idmap
t_test_idmap_SOURCES = t/idmap.c
# google.rpc.Status as a struct (it uses the registry), and on calls
if PBC_FEATURES
if BUILD_POLL_TESTS
check_PROGRAMS += t/test-status-calls-poll
TESTS += t/test-status-calls-poll
t_test_status_calls_poll_SOURCES = t/status-calls.c t/loop-backend-poll.c
nodist_t_test_status_calls_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_status_calls_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_status_calls_poll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
endif
check_PROGRAMS += t/test-status
TESTS += t/test-status
t_test_status_SOURCES = t/status.c
t_test_status_CPPFLAGS = $(AM_CPPFLAGS)
t_test_status_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
endif

check_PROGRAMS += t/test-file
TESTS += t/test-file
t_test_file_SOURCES = t/file.c t/loopback.pb-c.c t/loopback.svc.pb-c.c
nodist_t_test_file_SOURCES = t/loopback.pb-c.h t/loopback.svc.pb-c.h
t_test_file_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)

check_PROGRAMS += t/test-pipe
TESTS += t/test-pipe
t_test_pipe_SOURCES = t/pipe.c t/loopback.pb-c.c t/loopback.svc.pb-c.c
nodist_t_test_pipe_SOURCES = t/loopback.pb-c.h t/loopback.svc.pb-c.h
t_test_pipe_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)

check_PROGRAMS += t/test-basic-auth
TESTS += t/test-basic-auth
t_test_basic_auth_SOURCES = t/basic-auth.c
t_test_basic_auth_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)

t/loopback.pb-c.c t/loopback.svc.pb-c.c t/loopback.pb-c.h t/loopback.svc.pb-c.h: $(top_srcdir)/t/loopback.proto $(PROTOC_GEN_C_SVC_DEP)
	$(AM_V_GEN)$(MKDIR_P) t && $(PROTOC) --plugin=protoc-gen-c=$(PROTOC_GEN_C) -I$(top_srcdir)/t --c_out=$(top_builddir)/t $(top_srcdir)/t/loopback.proto && $(PROTOC) --plugin=protoc-gen-c-svc=$(PROTOC_GEN_C_SVC) -I$(top_srcdir)/t --c-svc_out=$(top_builddir)/t $(top_srcdir)/t/loopback.proto
BUILT_SOURCES += t/loopback.pb-c.c t/loopback.svc.pb-c.c t/loopback.pb-c.h t/loopback.svc.pb-c.h
CLEANFILES += t/loopback.pb-c.c t/loopback.svc.pb-c.c t/loopback.pb-c.h t/loopback.svc.pb-c.h
endif

# examples/greeter.pb-c.[ch] is shared by the endpoint tests and the examples.
# The endpoint, bulk and client tests run once per I/O backend: the same
# sources, linked with t/loop-backend-<name>.c.
if BUILD_UV_TESTS
check_PROGRAMS += t/test-client-uv t/test-bulk-uv
TESTS += t/test-client-uv t/test-bulk-uv
t_test_client_uv_SOURCES = t/client.c t/loop-backend-uv.c
nodist_t_test_client_uv_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_client_uv_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_client_uv_LDADD = libprotobuf-c-grpc-uv.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(PROTOBUF_C_LIBS)
t_test_bulk_uv_SOURCES = t/bulk.c t/loop-backend-uv.c
nodist_t_test_bulk_uv_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_bulk_uv_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_bulk_uv_LDADD = libprotobuf-c-grpc-uv.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_ENDPOINTS_TEST
check_PROGRAMS += t/test-endpoints-uv
TESTS += t/test-endpoints-uv
t_test_endpoints_uv_SOURCES = t/endpoints.c t/loop-backend-uv.c t/tls-backend-openssl.c
nodist_t_test_endpoints_uv_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_endpoints_uv_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_endpoints_uv_LDADD = libprotobuf-c-grpc-uv.la libprotobuf-c-grpc-openssl.la \
	libprotobuf-c-grpc.la $(LIBUV_LIBS) $(OPENSSL_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_POLL_TESTS
check_PROGRAMS += t/test-poll t/test-client-poll t/test-bulk-poll t/test-retry-policy t/test-unprocessed t/test-retry
TESTS += t/test-poll t/test-client-poll t/test-bulk-poll t/test-retry-policy t/test-unprocessed t/test-retry
t_test_retry_SOURCES = t/retry.c t/loop-backend-poll.c
nodist_t_test_retry_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_retry_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_retry_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_unprocessed_SOURCES = t/unprocessed.c t/loop-backend-poll.c
nodist_t_test_unprocessed_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_unprocessed_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_unprocessed_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_retry_policy_SOURCES = t/retry-policy.c
nodist_t_test_retry_policy_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_retry_policy_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_retry_policy_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_poll_SOURCES = t/poll.c
t_test_poll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_client_poll_SOURCES = t/client.c t/loop-backend-poll.c
nodist_t_test_client_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_client_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_client_poll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
if WITH_ZLIB
check_PROGRAMS += t/test-compress
TESTS += t/test-compress
t_test_compress_SOURCES = t/compress.c t/loop-backend-poll.c
nodist_t_test_compress_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_compress_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_compress_LDADD = libprotobuf-c-grpc-zlib.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
if WITH_ZSTD
t_test_compress_CPPFLAGS += -DHAVE_ZSTD=1
t_test_compress_LDADD += libprotobuf-c-grpc-zstd.la
endif
if WITH_SNAPPY
t_test_compress_CPPFLAGS += -DHAVE_SNAPPY=1
t_test_compress_LDADD += libprotobuf-c-grpc-snappy.la
endif
endif
t_test_bulk_poll_SOURCES = t/bulk.c t/loop-backend-poll.c
nodist_t_test_bulk_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_bulk_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_bulk_poll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
endif
if BUILD_POLL_ENDPOINTS_TEST
check_PROGRAMS += t/test-endpoints-poll
TESTS += t/test-endpoints-poll
t_test_endpoints_poll_SOURCES = t/endpoints.c t/loop-backend-poll.c t/tls-backend-openssl.c
nodist_t_test_endpoints_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_endpoints_poll_CPPFLAGS = $(AM_CPPFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_endpoints_poll_LDADD = libprotobuf-c-grpc-openssl.la \
	libprotobuf-c-grpc.la $(OPENSSL_LIBS) $(PROTOBUF_C_LIBS)
endif

if BUILD_DISPATCH_TESTS
check_PROGRAMS += t/test-dispatch t/test-client-dispatch t/test-bulk-dispatch \
	t/test-client-dispatch-embed t/test-bulk-dispatch-embed
TESTS += t/test-dispatch t/test-client-dispatch t/test-bulk-dispatch \
	t/test-client-dispatch-embed t/test-bulk-dispatch-embed
t_test_dispatch_SOURCES = t/dispatch.c
t_test_dispatch_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS)
t_test_dispatch_LDADD = libprotobuf-c-grpc-dispatch.la libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS) $(PROTOBUF_C_LIBS)
t_test_client_dispatch_SOURCES = t/client.c t/loop-backend-dispatch.c
nodist_t_test_client_dispatch_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_client_dispatch_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_client_dispatch_LDADD = libprotobuf-c-grpc-dispatch.la libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS) $(PROTOBUF_C_LIBS)
t_test_bulk_dispatch_SOURCES = t/bulk.c t/loop-backend-dispatch.c
nodist_t_test_bulk_dispatch_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_bulk_dispatch_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_bulk_dispatch_LDADD = libprotobuf-c-grpc-dispatch.la libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS) $(PROTOBUF_C_LIBS)
t_test_client_dispatch_embed_SOURCES = t/client.c t/loop-backend-dispatch-embed.c
nodist_t_test_client_dispatch_embed_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_client_dispatch_embed_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_client_dispatch_embed_LDADD = libprotobuf-c-grpc-dispatch.la libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS) $(PROTOBUF_C_LIBS)
t_test_bulk_dispatch_embed_SOURCES = t/bulk.c t/loop-backend-dispatch-embed.c
nodist_t_test_bulk_dispatch_embed_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_bulk_dispatch_embed_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_bulk_dispatch_embed_LDADD = libprotobuf-c-grpc-dispatch.la libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_DISPATCH_ENDPOINTS_TEST
check_PROGRAMS += t/test-endpoints-dispatch t/test-endpoints-dispatch-embed
TESTS += t/test-endpoints-dispatch t/test-endpoints-dispatch-embed
t_test_endpoints_dispatch_SOURCES = t/endpoints.c t/loop-backend-dispatch.c t/tls-backend-openssl.c
nodist_t_test_endpoints_dispatch_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_endpoints_dispatch_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_endpoints_dispatch_LDADD = libprotobuf-c-grpc-dispatch.la libprotobuf-c-grpc-openssl.la \
	libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS) $(PROTOBUF_C_LIBS) $(OPENSSL_LIBS)
t_test_endpoints_dispatch_embed_SOURCES = t/endpoints.c t/loop-backend-dispatch-embed.c t/tls-backend-openssl.c
nodist_t_test_endpoints_dispatch_embed_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_endpoints_dispatch_embed_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_endpoints_dispatch_embed_LDADD = libprotobuf-c-grpc-dispatch.la libprotobuf-c-grpc-openssl.la \
	libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS) $(PROTOBUF_C_LIBS) $(OPENSSL_LIBS)
endif

if BUILD_GLIB_TESTS
check_PROGRAMS += t/test-glib t/test-client-glib t/test-bulk-glib
TESTS += t/test-glib t/test-client-glib t/test-bulk-glib
t_test_glib_SOURCES = t/glib.c
t_test_glib_CPPFLAGS = $(AM_CPPFLAGS) $(GLIB_CFLAGS) -I$(srcdir)/t
t_test_glib_LDADD = libprotobuf-c-grpc-glib.la libprotobuf-c-grpc.la $(GLIB_LIBS) $(PROTOBUF_C_LIBS)
t_test_client_glib_SOURCES = t/client.c t/loop-backend-glib.c
nodist_t_test_client_glib_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_client_glib_CPPFLAGS = $(AM_CPPFLAGS) $(GLIB_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_client_glib_LDADD = libprotobuf-c-grpc-glib.la libprotobuf-c-grpc.la $(GLIB_LIBS) $(PROTOBUF_C_LIBS)
t_test_bulk_glib_SOURCES = t/bulk.c t/loop-backend-glib.c
nodist_t_test_bulk_glib_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_bulk_glib_CPPFLAGS = $(AM_CPPFLAGS) $(GLIB_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_bulk_glib_LDADD = libprotobuf-c-grpc-glib.la libprotobuf-c-grpc.la $(GLIB_LIBS) $(PROTOBUF_C_LIBS)
endif
# thread safe clients (the dispatch adapter cannot be woken from another thread)
if BUILD_UV_TESTS
check_PROGRAMS += t/test-threads-uv t/test-threads-server-uv t/test-sync-uv t/test-cancel-uv t/test-keepalive-uv
TESTS += t/test-threads-uv t/test-threads-server-uv t/test-sync-uv t/test-cancel-uv t/test-keepalive-uv
t_test_threads_uv_SOURCES = t/threads.c t/loop-backend-uv.c
nodist_t_test_threads_uv_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_threads_uv_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_threads_uv_LDADD = libprotobuf-c-grpc-uv.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(PROTOBUF_C_LIBS)
t_test_threads_server_uv_SOURCES = t/threads-server.c t/loop-backend-uv.c
nodist_t_test_threads_server_uv_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_threads_server_uv_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_threads_server_uv_LDADD = libprotobuf-c-grpc-uv.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-flow-threads-uv
TESTS += t/test-flow-threads-uv
t_test_flow_threads_uv_SOURCES = t/flow-threads.c t/loop-backend-uv.c
nodist_t_test_flow_threads_uv_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_flow_threads_uv_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_flow_threads_uv_LDADD = libprotobuf-c-grpc-uv.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(PROTOBUF_C_LIBS)
t_test_sync_uv_SOURCES = t/sync.c t/loop-backend-uv.c
nodist_t_test_sync_uv_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_sync_uv_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_sync_uv_LDADD = libprotobuf-c-grpc-uv.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-defer-uv
TESTS += t/test-defer-uv
t_test_defer_uv_SOURCES = t/defer.c t/loop-backend-uv.c
t_test_defer_uv_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) -I$(srcdir)/t
t_test_defer_uv_LDADD = libprotobuf-c-grpc-uv.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(PROTOBUF_C_LIBS)

t_test_cancel_uv_SOURCES = t/cancel.c t/loop-backend-uv.c
nodist_t_test_cancel_uv_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_cancel_uv_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_cancel_uv_LDADD = libprotobuf-c-grpc-uv.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(PROTOBUF_C_LIBS)
t_test_keepalive_uv_SOURCES = t/keepalive.c t/loop-backend-uv.c
nodist_t_test_keepalive_uv_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_keepalive_uv_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_keepalive_uv_LDADD = libprotobuf-c-grpc-uv.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_POLL_TESTS
check_PROGRAMS += t/test-threads-poll t/test-threads-server-poll t/test-sync-poll t/test-cancel-poll t/test-keepalive-poll t/test-lb-poll
TESTS += t/test-threads-poll t/test-threads-server-poll t/test-sync-poll t/test-cancel-poll t/test-keepalive-poll t/test-lb-poll
t_test_threads_poll_SOURCES = t/threads.c t/loop-backend-poll.c
nodist_t_test_threads_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_threads_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_threads_poll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_threads_server_poll_SOURCES = t/threads-server.c t/loop-backend-poll.c
nodist_t_test_threads_server_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_threads_server_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_threads_server_poll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-syncclient-poll
TESTS += t/test-syncclient-poll
t_test_syncclient_poll_SOURCES = t/syncclient.c t/loop-backend-poll.c t/loopback.pb-c.c t/loopback.svc.pb-c.c
nodist_t_test_syncclient_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_syncclient_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(builddir) -I$(srcdir) -I$(srcdir)/t -I$(builddir)/examples
t_test_syncclient_poll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-flow-threads-poll
TESTS += t/test-flow-threads-poll
t_test_flow_threads_poll_SOURCES = t/flow-threads.c t/loop-backend-poll.c
nodist_t_test_flow_threads_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_flow_threads_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_flow_threads_poll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_sync_poll_SOURCES = t/sync.c t/loop-backend-poll.c
nodist_t_test_sync_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_sync_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_sync_poll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-defer-poll
TESTS += t/test-defer-poll
t_test_defer_poll_SOURCES = t/defer.c t/loop-backend-poll.c
t_test_defer_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t
t_test_defer_poll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)

t_test_cancel_poll_SOURCES = t/cancel.c t/loop-backend-poll.c
nodist_t_test_cancel_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_cancel_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_cancel_poll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_keepalive_poll_SOURCES = t/keepalive.c t/loop-backend-poll.c
nodist_t_test_keepalive_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_keepalive_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_keepalive_poll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_lb_poll_SOURCES = t/lb.c t/loop-backend-poll.c
nodist_t_test_lb_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_lb_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_lb_poll_LDADD = libprotobuf-c-grpc-lb.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-least-request
TESTS += t/test-least-request
t_test_least_request_SOURCES = t/least-request.c t/loop-backend-poll.c
nodist_t_test_least_request_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_least_request_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_least_request_LDADD = libprotobuf-c-grpc-lb.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
EXTRA_DIST += t/least-request.c
check_PROGRAMS += t/test-connectivity
TESTS += t/test-connectivity
t_test_connectivity_SOURCES = t/connectivity.c t/loop-backend-poll.c
nodist_t_test_connectivity_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_connectivity_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_connectivity_LDADD = libprotobuf-c-grpc-lb.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
EXTRA_DIST += t/connectivity.c
check_PROGRAMS += t/test-wait-for-ready
TESTS += t/test-wait-for-ready
t_test_wait_for_ready_SOURCES = t/wait-for-ready.c t/loop-backend-poll.c
nodist_t_test_wait_for_ready_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_wait_for_ready_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_wait_for_ready_LDADD = libprotobuf-c-grpc-lb.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
EXTRA_DIST += t/wait-for-ready.c
check_PROGRAMS += t/test-stream-limit
TESTS += t/test-stream-limit
t_test_stream_limit_SOURCES = t/stream-limit.c t/loop-backend-poll.c
nodist_t_test_stream_limit_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_stream_limit_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_stream_limit_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
EXTRA_DIST += t/stream-limit.c
check_PROGRAMS += t/test-buffer-limit
TESTS += t/test-buffer-limit
t_test_buffer_limit_SOURCES = t/buffer-limit.c t/loop-backend-poll.c
nodist_t_test_buffer_limit_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_buffer_limit_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_buffer_limit_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
EXTRA_DIST += t/buffer-limit.c
check_PROGRAMS += t/test-shutdown
TESTS += t/test-shutdown
t_test_shutdown_SOURCES = t/shutdown.c t/loop-backend-poll.c
nodist_t_test_shutdown_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_shutdown_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_shutdown_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
EXTRA_DIST += t/shutdown.c
check_PROGRAMS += t/test-load
TESTS += t/test-load
t_test_load_SOURCES = t/load.c t/loop-backend-poll.c
nodist_t_test_load_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_load_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_load_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
EXTRA_DIST += t/load.c t/orca.c t/lb-orca.c t/wrr.c
if PBC_FEATURES
check_PROGRAMS += t/test-health
TESTS += t/test-health
t_test_health_SOURCES = t/health.c t/loop-backend-poll.c
nodist_t_test_health_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_health_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(srcdir)/health -I$(builddir)/examples
t_test_health_LDADD = libprotobuf-c-grpc-health.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-wrr
TESTS += t/test-wrr
t_test_wrr_SOURCES = t/wrr.c t/loop-backend-poll.c
nodist_t_test_wrr_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_wrr_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_wrr_LDADD = libprotobuf-c-grpc-lb.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-lb-orca
TESTS += t/test-lb-orca
t_test_lb_orca_SOURCES = t/lb-orca.c t/loop-backend-poll.c
nodist_t_test_lb_orca_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_lb_orca_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_lb_orca_LDADD = libprotobuf-c-grpc-lb.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-orca
TESTS += t/test-orca
t_test_orca_SOURCES = t/orca.c t/loop-backend-poll.c
nodist_t_test_orca_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_orca_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_orca_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
endif
if PBC_FEATURES
check_PROGRAMS += t/test-service-config
TESTS += t/test-service-config
t_test_service_config_SOURCES = t/service-config.c
nodist_t_test_service_config_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_service_config_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_service_config_LDADD = libprotobuf-c-grpc-service-config.la libprotobuf-c-grpc-lb.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
endif
endif
if BUILD_GLIB_TESTS
check_PROGRAMS += t/test-threads-glib t/test-threads-server-glib t/test-sync-glib t/test-cancel-glib t/test-keepalive-glib
TESTS += t/test-threads-glib t/test-threads-server-glib t/test-sync-glib t/test-cancel-glib t/test-keepalive-glib
t_test_threads_glib_SOURCES = t/threads.c t/loop-backend-glib.c
nodist_t_test_threads_glib_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_threads_glib_CPPFLAGS = $(AM_CPPFLAGS) $(GLIB_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_threads_glib_LDADD = libprotobuf-c-grpc-glib.la libprotobuf-c-grpc.la $(GLIB_LIBS) $(PROTOBUF_C_LIBS)
t_test_threads_server_glib_SOURCES = t/threads-server.c t/loop-backend-glib.c
nodist_t_test_threads_server_glib_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_threads_server_glib_CPPFLAGS = $(AM_CPPFLAGS) $(GLIB_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_threads_server_glib_LDADD = libprotobuf-c-grpc-glib.la libprotobuf-c-grpc.la $(GLIB_LIBS) $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-flow-threads-glib
TESTS += t/test-flow-threads-glib
t_test_flow_threads_glib_SOURCES = t/flow-threads.c t/loop-backend-glib.c
nodist_t_test_flow_threads_glib_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_flow_threads_glib_CPPFLAGS = $(AM_CPPFLAGS) $(GLIB_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_flow_threads_glib_LDADD = libprotobuf-c-grpc-glib.la libprotobuf-c-grpc.la $(GLIB_LIBS) $(PROTOBUF_C_LIBS)
t_test_sync_glib_SOURCES = t/sync.c t/loop-backend-glib.c
nodist_t_test_sync_glib_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_sync_glib_CPPFLAGS = $(AM_CPPFLAGS) $(GLIB_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_sync_glib_LDADD = libprotobuf-c-grpc-glib.la libprotobuf-c-grpc.la $(GLIB_LIBS) $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-defer-glib
TESTS += t/test-defer-glib
t_test_defer_glib_SOURCES = t/defer.c t/loop-backend-glib.c
t_test_defer_glib_CPPFLAGS = $(AM_CPPFLAGS) $(GLIB_CFLAGS) -I$(srcdir)/t
t_test_defer_glib_LDADD = libprotobuf-c-grpc-glib.la libprotobuf-c-grpc.la $(GLIB_LIBS) $(PROTOBUF_C_LIBS)

t_test_cancel_glib_SOURCES = t/cancel.c t/loop-backend-glib.c
nodist_t_test_cancel_glib_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_cancel_glib_CPPFLAGS = $(AM_CPPFLAGS) $(GLIB_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_cancel_glib_LDADD = libprotobuf-c-grpc-glib.la libprotobuf-c-grpc.la $(GLIB_LIBS) $(PROTOBUF_C_LIBS)
t_test_keepalive_glib_SOURCES = t/keepalive.c t/loop-backend-glib.c
nodist_t_test_keepalive_glib_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_keepalive_glib_CPPFLAGS = $(AM_CPPFLAGS) $(GLIB_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_keepalive_glib_LDADD = libprotobuf-c-grpc-glib.la libprotobuf-c-grpc.la $(GLIB_LIBS) $(PROTOBUF_C_LIBS)
endif
# authentication, on every backend
if BUILD_UV_TESTS
check_PROGRAMS += t/test-auth-uv
TESTS += t/test-auth-uv
t_test_auth_uv_SOURCES = t/auth.c t/loop-backend-uv.c
nodist_t_test_auth_uv_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_auth_uv_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_auth_uv_LDADD = libprotobuf-c-grpc-uv.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_POLL_TESTS
check_PROGRAMS += t/test-auth-poll
TESTS += t/test-auth-poll
t_test_auth_poll_SOURCES = t/auth.c t/loop-backend-poll.c
nodist_t_test_auth_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_auth_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_auth_poll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
endif
if BUILD_GLIB_TESTS
check_PROGRAMS += t/test-auth-glib
TESTS += t/test-auth-glib
t_test_auth_glib_SOURCES = t/auth.c t/loop-backend-glib.c
nodist_t_test_auth_glib_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_auth_glib_CPPFLAGS = $(AM_CPPFLAGS) $(GLIB_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_auth_glib_LDADD = libprotobuf-c-grpc-glib.la libprotobuf-c-grpc.la $(GLIB_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_DISPATCH_TESTS
check_PROGRAMS += t/test-auth-dispatch
TESTS += t/test-auth-dispatch
t_test_auth_dispatch_SOURCES = t/auth.c t/loop-backend-dispatch.c
nodist_t_test_auth_dispatch_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_auth_dispatch_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_auth_dispatch_LDADD = libprotobuf-c-grpc-dispatch.la libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_DISPATCH_TESTS
check_PROGRAMS += t/test-auth-dispatch-embed
TESTS += t/test-auth-dispatch-embed
t_test_auth_dispatch_embed_SOURCES = t/auth.c t/loop-backend-dispatch-embed.c
nodist_t_test_auth_dispatch_embed_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_auth_dispatch_embed_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_auth_dispatch_embed_LDADD = libprotobuf-c-grpc-dispatch.la libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS) $(PROTOBUF_C_LIBS)
endif
# statistics, on every backend
if BUILD_UV_TESTS
check_PROGRAMS += t/test-stats-uv
TESTS += t/test-stats-uv
t_test_stats_uv_SOURCES = t/stats.c t/loop-backend-uv.c
nodist_t_test_stats_uv_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_stats_uv_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_stats_uv_LDADD = libprotobuf-c-grpc-uv.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_POLL_TESTS
check_PROGRAMS += t/test-stats-poll
TESTS += t/test-stats-poll
t_test_stats_poll_SOURCES = t/stats.c t/loop-backend-poll.c
nodist_t_test_stats_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_stats_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_stats_poll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
endif
# events, observers and the log
if BUILD_UV_TESTS
check_PROGRAMS += t/test-log-uv
TESTS += t/test-log-uv
t_test_log_uv_SOURCES = t/log.c t/loop-backend-uv.c
nodist_t_test_log_uv_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_log_uv_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_log_uv_LDADD = libprotobuf-c-grpc-uv.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_POLL_TESTS
check_PROGRAMS += t/test-log-poll
TESTS += t/test-log-poll
t_test_log_poll_SOURCES = t/log.c t/loop-backend-poll.c
nodist_t_test_log_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_log_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_log_poll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
endif
# tracing: a tracer for chosen calls
if BUILD_UV_TESTS
check_PROGRAMS += t/test-trace-uv
TESTS += t/test-trace-uv
t_test_trace_uv_SOURCES = t/trace.c t/loop-backend-uv.c
nodist_t_test_trace_uv_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_trace_uv_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_trace_uv_LDADD = libprotobuf-c-grpc-uv.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_POLL_TESTS
check_PROGRAMS += t/test-trace-poll
TESTS += t/test-trace-poll
t_test_trace_poll_SOURCES = t/trace.c t/loop-backend-poll.c
nodist_t_test_trace_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_trace_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_trace_poll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
endif
# validators: the factories of a server's checks
if BUILD_UV_TESTS
check_PROGRAMS += t/test-validator-uv
TESTS += t/test-validator-uv
t_test_validator_uv_SOURCES = t/validator.c t/loop-backend-uv.c
nodist_t_test_validator_uv_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_validator_uv_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_validator_uv_LDADD = libprotobuf-c-grpc-uv.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_POLL_TESTS
check_PROGRAMS += t/test-validator-poll
TESTS += t/test-validator-poll
t_test_validator_poll_SOURCES = t/validator.c t/loop-backend-poll.c
nodist_t_test_validator_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_validator_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_validator_poll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
endif
# the protovalidate adapter, with a service whose messages have rules
if BUILD_PROTOVALIDATE_TESTS
check_PROGRAMS += t/protovalidate/test-protovalidate
TESTS += t/protovalidate/test-protovalidate
t_protovalidate_test_protovalidate_SOURCES = t/protovalidate/grpc-test.c t/loop-backend-poll.c
nodist_t_protovalidate_test_protovalidate_SOURCES = t/protovalidate/checker.pb-c.c t/protovalidate/checker.svc.pb-c.c t/protovalidate/checker.protovalidate.pb-c.c \
	t/protovalidate/checker.pb-c.h t/protovalidate/checker.svc.pb-c.h t/protovalidate/checker.protovalidate.pb-c.h
t_protovalidate_test_protovalidate_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOVALIDATE_CFLAGS) -I$(srcdir) -I$(srcdir)/t -I$(builddir)/t/protovalidate
t_protovalidate_test_protovalidate_LDADD = libprotobuf-c-grpc-protovalidate.la libprotobuf-c-grpc.la $(PROTOVALIDATE_LIBS) $(PROTOBUF_C_LIBS)
BUILT_SOURCES += t/protovalidate/checker.stamp
CLEANFILES += t/protovalidate/checker.stamp t/protovalidate/checker.pb-c.c t/protovalidate/checker.pb-c.h t/protovalidate/checker.svc.pb-c.c t/protovalidate/checker.svc.pb-c.h t/protovalidate/checker.protovalidate.pb-c.c t/protovalidate/checker.protovalidate.pb-c.h
t/protovalidate/checker.stamp: t/protovalidate/checker.proto $(PROTOC_GEN_C_SVC_DEP)
	$(AM_V_GEN)$(MKDIR_P) t/protovalidate && $(PROTOC) --plugin=protoc-gen-c=$(PROTOC_GEN_C) --plugin=protoc-gen-c-svc=$(PROTOC_GEN_C_SVC) --plugin=protoc-gen-c-protovalidate=$(PV_PLUGIN) -I$(top_srcdir)/t/protovalidate -I$(PV_PROTODIR) --c_out=t/protovalidate --c-svc_out=t/protovalidate --c-protovalidate_out=t/protovalidate checker.proto && touch $@
endif
# the HTTP/1.1 front of a server
if BUILD_POLL_TESTS
check_PROGRAMS += t/test-http1-server-poll
TESTS += t/test-http1-server-poll
t_test_http1_server_poll_SOURCES = t/http1-server.c t/loop-backend-poll.c
nodist_t_test_http1_server_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_http1_server_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_http1_server_poll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
endif
# Prometheus plugin and its endpoint
if BUILD_POLL_TESTS
check_PROGRAMS += t/test-prometheus-labels
TESTS += t/test-prometheus-labels
t_test_prometheus_labels_SOURCES = t/prometheus-labels.c
nodist_t_test_prometheus_labels_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_prometheus_labels_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_prometheus_labels_LDADD = libprotobuf-c-grpc-prometheus.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-health-metrics
TESTS += t/test-health-metrics
t_test_health_metrics_SOURCES = t/health-metrics.c
t_test_health_metrics_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t
t_test_health_metrics_LDADD = libprotobuf-c-grpc-prometheus.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
EXTRA_DIST += t/health-metrics.c
endif
if BUILD_UV_TESTS
check_PROGRAMS += t/test-prometheus-uv
TESTS += t/test-prometheus-uv
t_test_prometheus_uv_SOURCES = t/prometheus.c t/loop-backend-uv.c
nodist_t_test_prometheus_uv_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_prometheus_uv_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_prometheus_uv_LDADD = libprotobuf-c-grpc-prometheus.la libprotobuf-c-grpc-uv.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(PROTOBUF_C_LIBS)
if WITH_ZLIB
t_test_prometheus_uv_CPPFLAGS += -DPROM_TEST_ZLIB=1
t_test_prometheus_uv_LDADD += libprotobuf-c-grpc-zlib.la
endif
endif
if BUILD_POLL_TESTS
check_PROGRAMS += t/test-prometheus-poll
TESTS += t/test-prometheus-poll
t_test_prometheus_poll_SOURCES = t/prometheus.c t/loop-backend-poll.c
nodist_t_test_prometheus_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_prometheus_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_prometheus_poll_LDADD = libprotobuf-c-grpc-prometheus.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
if WITH_ZLIB
t_test_prometheus_poll_CPPFLAGS += -DPROM_TEST_ZLIB=1
t_test_prometheus_poll_LDADD += libprotobuf-c-grpc-zlib.la
endif
endif
# OTLP exporter (protobuf-c 1.5.3)
if PBC_FEATURES
if BUILD_UV_TESTS
check_PROGRAMS += t/test-otlp-uv
TESTS += t/test-otlp-uv
t_test_otlp_uv_SOURCES = t/otlp.c t/loop-backend-uv.c
nodist_t_test_otlp_uv_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_otlp_uv_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) -I$(srcdir)/t -I$(srcdir)/otlp -I$(builddir)/examples
t_test_otlp_uv_LDADD = libprotobuf-c-grpc-otlp.la libprotobuf-c-grpc-prometheus.la libprotobuf-c-grpc-uv.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_POLL_TESTS
check_PROGRAMS += t/test-otlp-poll
TESTS += t/test-otlp-poll
t_test_otlp_poll_SOURCES = t/otlp.c t/loop-backend-poll.c
nodist_t_test_otlp_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_otlp_poll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(srcdir)/otlp -I$(builddir)/examples
t_test_otlp_poll_LDADD = libprotobuf-c-grpc-otlp.la libprotobuf-c-grpc-prometheus.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
endif
endif
if BUILD_GLIB_TESTS
check_PROGRAMS += t/test-stats-glib
TESTS += t/test-stats-glib
t_test_stats_glib_SOURCES = t/stats.c t/loop-backend-glib.c
nodist_t_test_stats_glib_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_stats_glib_CPPFLAGS = $(AM_CPPFLAGS) $(GLIB_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_stats_glib_LDADD = libprotobuf-c-grpc-glib.la libprotobuf-c-grpc.la $(GLIB_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_DISPATCH_TESTS
check_PROGRAMS += t/test-stats-dispatch
TESTS += t/test-stats-dispatch
t_test_stats_dispatch_SOURCES = t/stats.c t/loop-backend-dispatch.c
nodist_t_test_stats_dispatch_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_stats_dispatch_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_stats_dispatch_LDADD = libprotobuf-c-grpc-dispatch.la libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_DISPATCH_TESTS
check_PROGRAMS += t/test-stats-dispatch-embed
TESTS += t/test-stats-dispatch-embed
t_test_stats_dispatch_embed_SOURCES = t/stats.c t/loop-backend-dispatch-embed.c
nodist_t_test_stats_dispatch_embed_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_stats_dispatch_embed_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_stats_dispatch_embed_LDADD = libprotobuf-c-grpc-dispatch.la libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_GLIB_ENDPOINTS_TEST
check_PROGRAMS += t/test-endpoints-glib
TESTS += t/test-endpoints-glib
t_test_endpoints_glib_SOURCES = t/endpoints.c t/loop-backend-glib.c t/tls-backend-openssl.c
nodist_t_test_endpoints_glib_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_endpoints_glib_CPPFLAGS = $(AM_CPPFLAGS) $(GLIB_CFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_endpoints_glib_LDADD = libprotobuf-c-grpc-glib.la libprotobuf-c-grpc-openssl.la \
	libprotobuf-c-grpc.la $(GLIB_LIBS) $(OPENSSL_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_GLIB_GNUTLS_ENDPOINTS_TEST
check_PROGRAMS += t/test-endpoints-glib-gnutls
TESTS += t/test-endpoints-glib-gnutls
t_test_endpoints_glib_gnutls_SOURCES = t/endpoints.c t/loop-backend-glib.c t/tls-backend-gnutls.c
nodist_t_test_endpoints_glib_gnutls_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_endpoints_glib_gnutls_CPPFLAGS = $(AM_CPPFLAGS) $(GLIB_CFLAGS) $(GNUTLS_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_endpoints_glib_gnutls_LDADD = libprotobuf-c-grpc-glib.la \
	libprotobuf-c-grpc-gnutls.la libprotobuf-c-grpc.la $(GLIB_LIBS) $(GNUTLS_LIBS) $(PROTOBUF_C_LIBS)
endif

# The endpoint test again on the GnuTLS adapter, and the two TLS adapters
# against each other.
if BUILD_GNUTLS_ENDPOINTS_TEST
check_PROGRAMS += t/test-endpoints-uv-gnutls
TESTS += t/test-endpoints-uv-gnutls
t_test_endpoints_uv_gnutls_SOURCES = t/endpoints.c t/loop-backend-uv.c t/tls-backend-gnutls.c
nodist_t_test_endpoints_uv_gnutls_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_endpoints_uv_gnutls_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) $(GNUTLS_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_endpoints_uv_gnutls_LDADD = libprotobuf-c-grpc-uv.la \
	libprotobuf-c-grpc-gnutls.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(GNUTLS_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_POLL_GNUTLS_ENDPOINTS_TEST
check_PROGRAMS += t/test-endpoints-poll-gnutls
TESTS += t/test-endpoints-poll-gnutls
t_test_endpoints_poll_gnutls_SOURCES = t/endpoints.c t/loop-backend-poll.c t/tls-backend-gnutls.c
nodist_t_test_endpoints_poll_gnutls_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_endpoints_poll_gnutls_CPPFLAGS = $(AM_CPPFLAGS) $(GNUTLS_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_endpoints_poll_gnutls_LDADD = \
	libprotobuf-c-grpc-gnutls.la libprotobuf-c-grpc.la $(GNUTLS_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_DISPATCH_GNUTLS_ENDPOINTS_TEST
check_PROGRAMS += t/test-endpoints-dispatch-gnutls
TESTS += t/test-endpoints-dispatch-gnutls
t_test_endpoints_dispatch_gnutls_SOURCES = t/endpoints.c t/loop-backend-dispatch.c t/tls-backend-gnutls.c
nodist_t_test_endpoints_dispatch_gnutls_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_endpoints_dispatch_gnutls_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS) $(GNUTLS_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_endpoints_dispatch_gnutls_LDADD = libprotobuf-c-grpc-dispatch.la \
	libprotobuf-c-grpc-gnutls.la libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS) $(PROTOBUF_C_LIBS) $(GNUTLS_LIBS)
endif
if BUILD_DISPATCH_GNUTLS_ENDPOINTS_TEST
check_PROGRAMS += t/test-endpoints-dispatch-embed-gnutls
TESTS += t/test-endpoints-dispatch-embed-gnutls
t_test_endpoints_dispatch_embed_gnutls_SOURCES = t/endpoints.c t/loop-backend-dispatch-embed.c t/tls-backend-gnutls.c
nodist_t_test_endpoints_dispatch_embed_gnutls_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_endpoints_dispatch_embed_gnutls_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS) $(GNUTLS_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_endpoints_dispatch_embed_gnutls_LDADD = libprotobuf-c-grpc-dispatch.la \
	libprotobuf-c-grpc-gnutls.la libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS) $(PROTOBUF_C_LIBS) $(GNUTLS_LIBS)
endif
if BUILD_TLS_INTEROP_TEST
check_PROGRAMS += t/test-tls-interop
TESTS += t/test-tls-interop
t_test_tls_interop_SOURCES = t/tls-interop.c
t_test_tls_interop_CPPFLAGS = $(AM_CPPFLAGS) $(OPENSSL_CFLAGS) $(GNUTLS_CFLAGS) -I$(srcdir)/t
t_test_tls_interop_LDADD = libprotobuf-c-grpc-openssl.la libprotobuf-c-grpc-gnutls.la \
	libprotobuf-c-grpc.la $(OPENSSL_LIBS) $(GNUTLS_LIBS) $(PROTOBUF_C_LIBS)
endif

# mutual TLS, end to end
if BUILD_ENDPOINTS_TEST
check_PROGRAMS += t/test-mtls-uv
TESTS += t/test-mtls-uv
t_test_mtls_uv_SOURCES = t/mtls.c t/loop-backend-uv.c t/tls-backend-openssl.c
nodist_t_test_mtls_uv_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_mtls_uv_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_mtls_uv_LDADD = libprotobuf-c-grpc-uv.la libprotobuf-c-grpc-openssl.la \
	libprotobuf-c-grpc.la $(LIBUV_LIBS) $(OPENSSL_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_POLL_ENDPOINTS_TEST
check_PROGRAMS += t/test-mtls-poll
TESTS += t/test-mtls-poll
t_test_mtls_poll_SOURCES = t/mtls.c t/loop-backend-poll.c t/tls-backend-openssl.c
nodist_t_test_mtls_poll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_mtls_poll_CPPFLAGS = $(AM_CPPFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_mtls_poll_LDADD = libprotobuf-c-grpc-openssl.la \
	libprotobuf-c-grpc.la $(OPENSSL_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_DISPATCH_ENDPOINTS_TEST
check_PROGRAMS += t/test-mtls-dispatch t/test-mtls-dispatch-embed
TESTS += t/test-mtls-dispatch t/test-mtls-dispatch-embed
t_test_mtls_dispatch_SOURCES = t/mtls.c t/loop-backend-dispatch.c t/tls-backend-openssl.c
nodist_t_test_mtls_dispatch_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_mtls_dispatch_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_mtls_dispatch_LDADD = libprotobuf-c-grpc-dispatch.la libprotobuf-c-grpc-openssl.la \
	libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS) $(PROTOBUF_C_LIBS) $(OPENSSL_LIBS)
t_test_mtls_dispatch_embed_SOURCES = t/mtls.c t/loop-backend-dispatch-embed.c t/tls-backend-openssl.c
nodist_t_test_mtls_dispatch_embed_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_mtls_dispatch_embed_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_mtls_dispatch_embed_LDADD = libprotobuf-c-grpc-dispatch.la libprotobuf-c-grpc-openssl.la \
	libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS) $(PROTOBUF_C_LIBS) $(OPENSSL_LIBS)
endif
if BUILD_GLIB_ENDPOINTS_TEST
check_PROGRAMS += t/test-mtls-glib
TESTS += t/test-mtls-glib
t_test_mtls_glib_SOURCES = t/mtls.c t/loop-backend-glib.c t/tls-backend-openssl.c
nodist_t_test_mtls_glib_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_mtls_glib_CPPFLAGS = $(AM_CPPFLAGS) $(GLIB_CFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_mtls_glib_LDADD = libprotobuf-c-grpc-glib.la libprotobuf-c-grpc-openssl.la \
	libprotobuf-c-grpc.la $(GLIB_LIBS) $(OPENSSL_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_GLIB_GNUTLS_ENDPOINTS_TEST
check_PROGRAMS += t/test-mtls-glib-gnutls
TESTS += t/test-mtls-glib-gnutls
t_test_mtls_glib_gnutls_SOURCES = t/mtls.c t/loop-backend-glib.c t/tls-backend-gnutls.c
nodist_t_test_mtls_glib_gnutls_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_mtls_glib_gnutls_CPPFLAGS = $(AM_CPPFLAGS) $(GLIB_CFLAGS) $(GNUTLS_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_mtls_glib_gnutls_LDADD = libprotobuf-c-grpc-glib.la \
	libprotobuf-c-grpc-gnutls.la libprotobuf-c-grpc.la $(GLIB_LIBS) $(GNUTLS_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_GNUTLS_ENDPOINTS_TEST
check_PROGRAMS += t/test-mtls-uv-gnutls
TESTS += t/test-mtls-uv-gnutls
t_test_mtls_uv_gnutls_SOURCES = t/mtls.c t/loop-backend-uv.c t/tls-backend-gnutls.c
nodist_t_test_mtls_uv_gnutls_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_mtls_uv_gnutls_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) $(GNUTLS_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_mtls_uv_gnutls_LDADD = libprotobuf-c-grpc-uv.la \
	libprotobuf-c-grpc-gnutls.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(GNUTLS_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_POLL_GNUTLS_ENDPOINTS_TEST
check_PROGRAMS += t/test-mtls-poll-gnutls
TESTS += t/test-mtls-poll-gnutls
t_test_mtls_poll_gnutls_SOURCES = t/mtls.c t/loop-backend-poll.c t/tls-backend-gnutls.c
nodist_t_test_mtls_poll_gnutls_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_mtls_poll_gnutls_CPPFLAGS = $(AM_CPPFLAGS) $(GNUTLS_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_mtls_poll_gnutls_LDADD = \
	libprotobuf-c-grpc-gnutls.la libprotobuf-c-grpc.la $(GNUTLS_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_DISPATCH_GNUTLS_ENDPOINTS_TEST
check_PROGRAMS += t/test-mtls-dispatch-gnutls
TESTS += t/test-mtls-dispatch-gnutls
t_test_mtls_dispatch_gnutls_SOURCES = t/mtls.c t/loop-backend-dispatch.c t/tls-backend-gnutls.c
nodist_t_test_mtls_dispatch_gnutls_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_mtls_dispatch_gnutls_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS) $(GNUTLS_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_mtls_dispatch_gnutls_LDADD = libprotobuf-c-grpc-dispatch.la \
	libprotobuf-c-grpc-gnutls.la libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS) $(PROTOBUF_C_LIBS) $(GNUTLS_LIBS)
endif
if BUILD_DISPATCH_GNUTLS_ENDPOINTS_TEST
check_PROGRAMS += t/test-mtls-dispatch-embed-gnutls
TESTS += t/test-mtls-dispatch-embed-gnutls
t_test_mtls_dispatch_embed_gnutls_SOURCES = t/mtls.c t/loop-backend-dispatch-embed.c t/tls-backend-gnutls.c
nodist_t_test_mtls_dispatch_embed_gnutls_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_mtls_dispatch_embed_gnutls_CPPFLAGS = $(AM_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS) $(GNUTLS_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_mtls_dispatch_embed_gnutls_LDADD = libprotobuf-c-grpc-dispatch.la \
	libprotobuf-c-grpc-gnutls.la libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS) $(PROTOBUF_C_LIBS) $(GNUTLS_LIBS)
endif

# ---- stress: forks a server and N clients (see stress/stress.c) ----
stress/stress.pb-c.c stress/stress.svc.pb-c.c stress/stress.pb-c.h stress/stress.svc.pb-c.h: $(top_srcdir)/stress/stress.proto $(PROTOC_GEN_C_SVC_DEP)
	$(AM_V_GEN)$(MKDIR_P) stress && $(PROTOC) --plugin=protoc-gen-c=$(PROTOC_GEN_C) -I$(top_srcdir)/stress --c_out=$(top_builddir)/stress $(top_srcdir)/stress/stress.proto && $(PROTOC) --plugin=protoc-gen-c-svc=$(PROTOC_GEN_C_SVC) -I$(top_srcdir)/stress --c-svc_out=$(top_builddir)/stress $(top_srcdir)/stress/stress.proto
CLEANFILES += stress/stress.pb-c.c stress/stress.svc.pb-c.c stress/stress.pb-c.h stress/stress.svc.pb-c.h
# the gRPC C++ implementation, if gRPC C++ is there: a library the stress
# programs of every backend link
STRESS_CPP_CPPFLAGS =
STRESS_CPP_LIBS =
if BUILD_STRESS_CPP
STRESS_CPP_CPPFLAGS += -DSTRESS_HAVE_CPP=1
STRESS_CPP_LIBS += stress/libstress-cpp.la
stress/stress.pb.cc stress/stress.pb.h stress/stress.grpc.pb.cc stress/stress.grpc.pb.h: $(top_srcdir)/stress/stress.proto
	$(AM_V_GEN)$(MKDIR_P) stress && $(GRPCPP_PROTOC) --plugin=protoc-gen-grpc=$(GRPCPP_PLUGIN) -I$(top_srcdir)/stress --cpp_out=$(top_builddir)/stress --grpc_out=$(top_builddir)/stress $(top_srcdir)/stress/stress.proto
CLEANFILES += stress/stress.pb.cc stress/stress.pb.h stress/stress.grpc.pb.cc stress/stress.grpc.pb.h
BUILT_SOURCES += stress/stress.pb.cc stress/stress.pb.h stress/stress.grpc.pb.cc stress/stress.grpc.pb.h
check_LTLIBRARIES += stress/libstress-cpp.la
stress_libstress_cpp_la_SOURCES = stress/impl-cpp.cc stress/common.h
nodist_stress_libstress_cpp_la_SOURCES = stress/stress.pb.cc stress/stress.grpc.pb.cc
stress_libstress_cpp_la_CPPFLAGS = $(AM_CPPFLAGS) $(GRPCPP_CFLAGS) -I$(srcdir)/stress -I$(builddir)/stress
stress_libstress_cpp_la_CXXFLAGS = $(AM_CXXFLAGS) $(CXXFLAGS) -std=c++17
stress_libstress_cpp_la_LIBADD = $(GRPCPP_LIBS)
endif
if BUILD_UV_TESTS
BUILT_SOURCES += stress/stress.pb-c.c stress/stress.svc.pb-c.c stress/stress.pb-c.h stress/stress.svc.pb-c.h
check_PROGRAMS += stress/stress-uv
TESTS += stress/smoke.sh
stress_stress_uv_SOURCES = stress/driver.cc stress/common.c stress/impl-c.c t/loop-backend-uv.c
nodist_stress_stress_uv_SOURCES = stress/stress.pb-c.c stress/stress.svc.pb-c.c stress/stress.pb-c.h stress/stress.svc.pb-c.h
stress_stress_uv_CPPFLAGS = $(AM_CPPFLAGS) $(STRESS_CPP_CPPFLAGS) $(LIBUV_CFLAGS) -I$(srcdir)/t -I$(builddir)/stress
stress_stress_uv_LDADD = $(STRESS_CPP_LIBS) libprotobuf-c-grpc-uv.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_POLL_TESTS
BUILT_SOURCES += stress/stress.pb-c.c stress/stress.svc.pb-c.c stress/stress.pb-c.h stress/stress.svc.pb-c.h
check_PROGRAMS += stress/stress-poll
if !BUILD_UV_TESTS
TESTS += stress/smoke.sh
endif
stress_stress_poll_SOURCES = stress/driver.cc stress/common.c stress/impl-c.c t/loop-backend-poll.c
nodist_stress_stress_poll_SOURCES = stress/stress.pb-c.c stress/stress.svc.pb-c.c stress/stress.pb-c.h stress/stress.svc.pb-c.h
stress_stress_poll_CPPFLAGS = $(AM_CPPFLAGS) $(STRESS_CPP_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/stress
stress_stress_poll_LDADD = $(STRESS_CPP_LIBS) libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
endif

if BUILD_DISPATCH_TESTS
BUILT_SOURCES += stress/stress.pb-c.c stress/stress.svc.pb-c.c stress/stress.pb-c.h stress/stress.svc.pb-c.h
check_PROGRAMS += stress/stress-dispatch stress/stress-dispatch-embed
if !BUILD_UV_TESTS
if !BUILD_POLL_TESTS
TESTS += stress/smoke.sh
endif
endif
stress_stress_dispatch_SOURCES = stress/driver.cc stress/common.c stress/impl-c.c t/loop-backend-dispatch.c
nodist_stress_stress_dispatch_SOURCES = stress/stress.pb-c.c stress/stress.svc.pb-c.c stress/stress.pb-c.h stress/stress.svc.pb-c.h
stress_stress_dispatch_CPPFLAGS = $(AM_CPPFLAGS) $(STRESS_CPP_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS) -I$(srcdir)/t -I$(builddir)/stress
stress_stress_dispatch_LDADD = $(STRESS_CPP_LIBS) libprotobuf-c-grpc-dispatch.la libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS) $(PROTOBUF_C_LIBS)
stress_stress_dispatch_embed_SOURCES = stress/driver.cc stress/common.c stress/impl-c.c t/loop-backend-dispatch-embed.c
nodist_stress_stress_dispatch_embed_SOURCES = stress/stress.pb-c.c stress/stress.svc.pb-c.c stress/stress.pb-c.h stress/stress.svc.pb-c.h
stress_stress_dispatch_embed_CPPFLAGS = $(AM_CPPFLAGS) $(STRESS_CPP_CPPFLAGS) $(PROTOBUF_C_RPC_CFLAGS) -I$(srcdir)/t -I$(builddir)/stress
stress_stress_dispatch_embed_LDADD = $(STRESS_CPP_LIBS) libprotobuf-c-grpc-dispatch.la libprotobuf-c-grpc.la $(PROTOBUF_C_RPC_LIBS) $(PROTOBUF_C_LIBS)
endif

if BUILD_GLIB_TESTS
BUILT_SOURCES += stress/stress.pb-c.c stress/stress.svc.pb-c.c stress/stress.pb-c.h stress/stress.svc.pb-c.h
check_PROGRAMS += stress/stress-glib
if !BUILD_UV_TESTS
if !BUILD_POLL_TESTS
if !BUILD_DISPATCH_TESTS
TESTS += stress/smoke.sh
endif
endif
endif
stress_stress_glib_SOURCES = stress/driver.cc stress/common.c stress/impl-c.c t/loop-backend-glib.c
nodist_stress_stress_glib_SOURCES = stress/stress.pb-c.c stress/stress.svc.pb-c.c stress/stress.pb-c.h stress/stress.svc.pb-c.h
stress_stress_glib_CPPFLAGS = $(AM_CPPFLAGS) $(STRESS_CPP_CPPFLAGS) $(GLIB_CFLAGS) -I$(srcdir)/t -I$(builddir)/stress
stress_stress_glib_LDADD = $(STRESS_CPP_LIBS) libprotobuf-c-grpc-glib.la libprotobuf-c-grpc.la $(GLIB_LIBS) $(PROTOBUF_C_LIBS)
endif


# ---- password checkers ----
if BUILD_PASSWORD_TESTS
check_PROGRAMS += t/test-password
TESTS += t/test-password
t_test_password_SOURCES = t/password.c
t_test_password_CPPFLAGS = $(AM_CPPFLAGS) $(PASSWORD_CPPFLAGS)
t_test_password_LDADD = libprotobuf-c-grpc-password.la libprotobuf-c-grpc.la $(PASSWORD_LIBS) $(PROTOBUF_C_LIBS)
endif

# ---- OAuth credentials ----
if WITH_OAUTH
check_PROGRAMS += t/test-oauth
TESTS += t/test-oauth
t_test_oauth_SOURCES = t/oauth.c
t_test_oauth_LDADD = libprotobuf-c-grpc-oauth.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
endif
if BUILD_HTTP1_TEST
check_PROGRAMS += t/test-http1
TESTS += t/test-http1
t_test_http1_SOURCES = t/http1.c t/tls-backend-openssl.c
t_test_http1_CPPFLAGS = $(AM_CPPFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/t
t_test_http1_LDADD = libprotobuf-c-grpc-http1.la libprotobuf-c-grpc-oauth.la \
	libprotobuf-c-grpc-openssl.la libprotobuf-c-grpc.la $(OPENSSL_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_OAUTH_CURL_TEST
check_PROGRAMS += t/test-oauth-curl
TESTS += t/test-oauth-curl
t_test_oauth_curl_SOURCES = t/oauth-curl.c
t_test_oauth_curl_LDADD = libprotobuf-c-grpc-oauth.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
endif

# ---- the default I/O system ----
if BUILD_EPOLL_TESTS
check_PROGRAMS += t/test-main-loop
TESTS += t/test-main-loop
t_test_main_loop_SOURCES = t/main-loop.c
nodist_t_test_main_loop_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_main_loop_CPPFLAGS = $(AM_CPPFLAGS) -I$(builddir)/examples
t_test_main_loop_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
endif
EXTRA_DIST += t/main-loop.c

# ---- epoll ----
if BUILD_EPOLL_TESTS
check_PROGRAMS += t/test-epoll t/test-client-epoll t/test-bulk-epoll \
	t/test-threads-epoll t/test-threads-server-epoll t/test-sync-epoll t/test-cancel-epoll t/test-keepalive-epoll t/test-auth-epoll t/test-stats-epoll
TESTS += t/test-epoll t/test-client-epoll t/test-bulk-epoll \
	t/test-threads-epoll t/test-threads-server-epoll t/test-sync-epoll t/test-cancel-epoll t/test-keepalive-epoll t/test-auth-epoll t/test-stats-epoll
t_test_epoll_SOURCES = t/epoll.c
t_test_epoll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_client_epoll_SOURCES = t/client.c t/loop-backend-epoll.c
nodist_t_test_client_epoll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_client_epoll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_client_epoll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_bulk_epoll_SOURCES = t/bulk.c t/loop-backend-epoll.c
nodist_t_test_bulk_epoll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_bulk_epoll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_bulk_epoll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_threads_epoll_SOURCES = t/threads.c t/loop-backend-epoll.c
nodist_t_test_threads_epoll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_threads_epoll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_threads_epoll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_threads_server_epoll_SOURCES = t/threads-server.c t/loop-backend-epoll.c
nodist_t_test_threads_server_epoll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_threads_server_epoll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_threads_server_epoll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-syncclient-epoll
TESTS += t/test-syncclient-epoll
t_test_syncclient_epoll_SOURCES = t/syncclient.c t/loop-backend-epoll.c t/loopback.pb-c.c t/loopback.svc.pb-c.c
nodist_t_test_syncclient_epoll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_syncclient_epoll_CPPFLAGS = $(AM_CPPFLAGS) -I$(builddir) -I$(srcdir) -I$(srcdir)/t -I$(builddir)/examples
t_test_syncclient_epoll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-flow-threads-epoll
TESTS += t/test-flow-threads-epoll
t_test_flow_threads_epoll_SOURCES = t/flow-threads.c t/loop-backend-epoll.c
nodist_t_test_flow_threads_epoll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_flow_threads_epoll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_flow_threads_epoll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_sync_epoll_SOURCES = t/sync.c t/loop-backend-epoll.c
nodist_t_test_sync_epoll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_sync_epoll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_sync_epoll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-defer-epoll
TESTS += t/test-defer-epoll
t_test_defer_epoll_SOURCES = t/defer.c t/loop-backend-epoll.c
t_test_defer_epoll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t
t_test_defer_epoll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)

t_test_cancel_epoll_SOURCES = t/cancel.c t/loop-backend-epoll.c
nodist_t_test_cancel_epoll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_cancel_epoll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_cancel_epoll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_keepalive_epoll_SOURCES = t/keepalive.c t/loop-backend-epoll.c
nodist_t_test_keepalive_epoll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_keepalive_epoll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_keepalive_epoll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_auth_epoll_SOURCES = t/auth.c t/loop-backend-epoll.c
nodist_t_test_auth_epoll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_auth_epoll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_auth_epoll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_stats_epoll_SOURCES = t/stats.c t/loop-backend-epoll.c
nodist_t_test_stats_epoll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_stats_epoll_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_stats_epoll_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
endif
if BUILD_EPOLL_ENDPOINTS_TEST
check_PROGRAMS += t/test-endpoints-epoll
TESTS += t/test-endpoints-epoll
t_test_endpoints_epoll_SOURCES = t/endpoints.c t/loop-backend-epoll.c t/tls-backend-openssl.c
nodist_t_test_endpoints_epoll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_endpoints_epoll_CPPFLAGS = $(AM_CPPFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_endpoints_epoll_LDADD = libprotobuf-c-grpc-openssl.la \
	libprotobuf-c-grpc.la $(OPENSSL_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_EPOLL_ENDPOINTS_TEST
check_PROGRAMS += t/test-mtls-epoll
TESTS += t/test-mtls-epoll
t_test_mtls_epoll_SOURCES = t/mtls.c t/loop-backend-epoll.c t/tls-backend-openssl.c
nodist_t_test_mtls_epoll_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_mtls_epoll_CPPFLAGS = $(AM_CPPFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_mtls_epoll_LDADD = libprotobuf-c-grpc-openssl.la \
	libprotobuf-c-grpc.la $(OPENSSL_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_EPOLL_GNUTLS_ENDPOINTS_TEST
check_PROGRAMS += t/test-endpoints-epoll-gnutls
TESTS += t/test-endpoints-epoll-gnutls
t_test_endpoints_epoll_gnutls_SOURCES = t/endpoints.c t/loop-backend-epoll.c t/tls-backend-gnutls.c
nodist_t_test_endpoints_epoll_gnutls_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_endpoints_epoll_gnutls_CPPFLAGS = $(AM_CPPFLAGS) $(GNUTLS_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_endpoints_epoll_gnutls_LDADD = \
	libprotobuf-c-grpc-gnutls.la libprotobuf-c-grpc.la $(GNUTLS_LIBS) $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-mtls-epoll-gnutls
TESTS += t/test-mtls-epoll-gnutls
t_test_mtls_epoll_gnutls_SOURCES = t/mtls.c t/loop-backend-epoll.c t/tls-backend-gnutls.c
nodist_t_test_mtls_epoll_gnutls_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_mtls_epoll_gnutls_CPPFLAGS = $(AM_CPPFLAGS) $(GNUTLS_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_mtls_epoll_gnutls_LDADD = \
	libprotobuf-c-grpc-gnutls.la libprotobuf-c-grpc.la $(GNUTLS_LIBS) $(PROTOBUF_C_LIBS)
endif

# ---- io_uring ----
if BUILD_URING_TESTS
check_PROGRAMS += t/test-uring t/test-client-uring t/test-bulk-uring \
	t/test-threads-uring t/test-threads-server-uring t/test-sync-uring t/test-cancel-uring t/test-keepalive-uring t/test-auth-uring t/test-stats-uring
TESTS += t/test-uring t/test-client-uring t/test-bulk-uring \
	t/test-threads-uring t/test-threads-server-uring t/test-sync-uring t/test-cancel-uring t/test-keepalive-uring t/test-auth-uring t/test-stats-uring
t_test_uring_SOURCES = t/uring.c
t_test_uring_LDADD = libprotobuf-c-grpc-uring.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_client_uring_SOURCES = t/client.c t/loop-backend-uring.c
nodist_t_test_client_uring_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_client_uring_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_client_uring_LDADD = libprotobuf-c-grpc-uring.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_bulk_uring_SOURCES = t/bulk.c t/loop-backend-uring.c
nodist_t_test_bulk_uring_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_bulk_uring_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_bulk_uring_LDADD = libprotobuf-c-grpc-uring.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_threads_uring_SOURCES = t/threads.c t/loop-backend-uring.c
nodist_t_test_threads_uring_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_threads_uring_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_threads_uring_LDADD = libprotobuf-c-grpc-uring.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_threads_server_uring_SOURCES = t/threads-server.c t/loop-backend-uring.c
nodist_t_test_threads_server_uring_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_threads_server_uring_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_threads_server_uring_LDADD = libprotobuf-c-grpc-uring.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-flow-threads-uring
TESTS += t/test-flow-threads-uring
t_test_flow_threads_uring_SOURCES = t/flow-threads.c t/loop-backend-uring.c
nodist_t_test_flow_threads_uring_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_flow_threads_uring_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_flow_threads_uring_LDADD = libprotobuf-c-grpc-uring.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_sync_uring_SOURCES = t/sync.c t/loop-backend-uring.c
nodist_t_test_sync_uring_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_sync_uring_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_sync_uring_LDADD = libprotobuf-c-grpc-uring.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-defer-uring
TESTS += t/test-defer-uring
t_test_defer_uring_SOURCES = t/defer.c t/loop-backend-uring.c
t_test_defer_uring_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t
t_test_defer_uring_LDADD = libprotobuf-c-grpc-uring.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)

t_test_cancel_uring_SOURCES = t/cancel.c t/loop-backend-uring.c
nodist_t_test_cancel_uring_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_cancel_uring_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_cancel_uring_LDADD = libprotobuf-c-grpc-uring.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_keepalive_uring_SOURCES = t/keepalive.c t/loop-backend-uring.c
nodist_t_test_keepalive_uring_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_keepalive_uring_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_keepalive_uring_LDADD = libprotobuf-c-grpc-uring.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_auth_uring_SOURCES = t/auth.c t/loop-backend-uring.c
nodist_t_test_auth_uring_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_auth_uring_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_auth_uring_LDADD = libprotobuf-c-grpc-uring.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_stats_uring_SOURCES = t/stats.c t/loop-backend-uring.c
nodist_t_test_stats_uring_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_stats_uring_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_stats_uring_LDADD = libprotobuf-c-grpc-uring.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
endif
if BUILD_URING_ENDPOINTS_TEST
check_PROGRAMS += t/test-endpoints-uring
TESTS += t/test-endpoints-uring
t_test_endpoints_uring_SOURCES = t/endpoints.c t/loop-backend-uring.c t/tls-backend-openssl.c
nodist_t_test_endpoints_uring_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_endpoints_uring_CPPFLAGS = $(AM_CPPFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_endpoints_uring_LDADD = libprotobuf-c-grpc-uring.la libprotobuf-c-grpc-openssl.la \
	libprotobuf-c-grpc.la $(OPENSSL_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_URING_ENDPOINTS_TEST
check_PROGRAMS += t/test-mtls-uring
TESTS += t/test-mtls-uring
t_test_mtls_uring_SOURCES = t/mtls.c t/loop-backend-uring.c t/tls-backend-openssl.c
nodist_t_test_mtls_uring_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_mtls_uring_CPPFLAGS = $(AM_CPPFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_mtls_uring_LDADD = libprotobuf-c-grpc-uring.la libprotobuf-c-grpc-openssl.la \
	libprotobuf-c-grpc.la $(OPENSSL_LIBS) $(PROTOBUF_C_LIBS)
endif
if BUILD_URING_GNUTLS_ENDPOINTS_TEST
check_PROGRAMS += t/test-endpoints-uring-gnutls
TESTS += t/test-endpoints-uring-gnutls
t_test_endpoints_uring_gnutls_SOURCES = t/endpoints.c t/loop-backend-uring.c t/tls-backend-gnutls.c
nodist_t_test_endpoints_uring_gnutls_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_endpoints_uring_gnutls_CPPFLAGS = $(AM_CPPFLAGS) $(GNUTLS_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_endpoints_uring_gnutls_LDADD = libprotobuf-c-grpc-uring.la \
	libprotobuf-c-grpc-gnutls.la libprotobuf-c-grpc.la $(GNUTLS_LIBS) $(PROTOBUF_C_LIBS)
check_PROGRAMS += t/test-mtls-uring-gnutls
TESTS += t/test-mtls-uring-gnutls
t_test_mtls_uring_gnutls_SOURCES = t/mtls.c t/loop-backend-uring.c t/tls-backend-gnutls.c
nodist_t_test_mtls_uring_gnutls_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
t_test_mtls_uring_gnutls_CPPFLAGS = $(AM_CPPFLAGS) $(GNUTLS_CFLAGS) -I$(srcdir)/t -I$(builddir)/examples
t_test_mtls_uring_gnutls_LDADD = libprotobuf-c-grpc-uring.la \
	libprotobuf-c-grpc-gnutls.la libprotobuf-c-grpc.la $(GNUTLS_LIBS) $(PROTOBUF_C_LIBS)
endif

# ---- the text formats: JSON, text format and YAML ----
# (these two need nothing of the descriptors)
check_PROGRAMS += t/test-helpers t/test-parse-helpers
TESTS += t/test-helpers t/test-parse-helpers
t_test_helpers_SOURCES = t/formats/helpers.c
t_test_helpers_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)
t_test_helpers_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
t_test_parse_helpers_SOURCES = t/formats/parse-helpers.c json/protobuf-c-text-parse-helpers.c
t_test_parse_helpers_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir) -I$(srcdir)/json
t_test_parse_helpers_LDADD = $(PROTOBUF_C_LIBS) -lm
# these check the features, the json names and the maps: protobuf-c 1.5.3
if BUILD_FORMAT_TESTS
check_PROGRAMS += t/test-json t/test-text t/test-yaml
TESTS += t/test-json t/test-text t/test-yaml
format_test_protos = t/formats/json.pb-c.c t/formats/json.pb-c.h t/formats/json-proto2.pb-c.c t/formats/json-proto2.pb-c.h
t_test_json_SOURCES = t/formats/json.c
t_test_json_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir) -I$(builddir)
nodist_t_test_json_SOURCES = $(format_test_protos)
t_test_json_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS) -lm
t_test_text_SOURCES = t/formats/text.c
t_test_text_CPPFLAGS = $(t_test_json_CPPFLAGS)
nodist_t_test_text_SOURCES = $(format_test_protos)
t_test_text_LDADD = $(t_test_json_LDADD)
t_test_yaml_SOURCES = t/formats/yaml.c
t_test_yaml_CPPFLAGS = $(t_test_json_CPPFLAGS)
nodist_t_test_yaml_SOURCES = $(format_test_protos)
t_test_yaml_LDADD = $(t_test_json_LDADD)
t/formats/formats.stamp: $(top_srcdir)/t/formats/json.proto $(top_srcdir)/t/formats/json-proto2.proto
	$(AM_V_GEN)$(MKDIR_P) t/formats && $(PROTOC) --plugin=protoc-gen-c=$(PROTOC_GEN_C) -I$(top_srcdir) --c_out=$(top_builddir) $(top_srcdir)/t/formats/json.proto $(top_srcdir)/t/formats/json-proto2.proto && touch $@
$(format_test_protos): t/formats/formats.stamp
BUILT_SOURCES += t/formats/formats.stamp
CLEANFILES += t/formats/formats.stamp $(format_test_protos)
if BUILD_WKT_TESTS
check_PROGRAMS += t/test-json-wkt t/test-text-any
TESTS += t/test-json-wkt t/test-text-any
wkt_test_protos = t/formats/json-wkt.pb-c.c t/formats/json-wkt.pb-c.h \
	google/protobuf/any.pb-c.c google/protobuf/any.pb-c.h \
	google/protobuf/duration.pb-c.c google/protobuf/duration.pb-c.h \
	google/protobuf/empty.pb-c.c google/protobuf/empty.pb-c.h \
	google/protobuf/field_mask.pb-c.c google/protobuf/field_mask.pb-c.h \
	google/protobuf/struct.pb-c.c google/protobuf/struct.pb-c.h \
	google/protobuf/timestamp.pb-c.c google/protobuf/timestamp.pb-c.h \
	google/protobuf/wrappers.pb-c.c google/protobuf/wrappers.pb-c.h
t_test_json_wkt_SOURCES = t/formats/json-wkt.c
t_test_json_wkt_CPPFLAGS = $(t_test_json_CPPFLAGS)
nodist_t_test_json_wkt_SOURCES = $(format_test_protos) $(wkt_test_protos)
t_test_json_wkt_LDADD = $(t_test_json_LDADD)
t_test_text_any_SOURCES = t/formats/text-any.c
t_test_text_any_CPPFLAGS = $(t_test_json_CPPFLAGS)
nodist_t_test_text_any_SOURCES = $(format_test_protos) $(wkt_test_protos)
t_test_text_any_LDADD = $(t_test_json_LDADD)
t/formats/wkt.stamp: $(top_srcdir)/t/formats/json-wkt.proto
	$(AM_V_GEN)$(MKDIR_P) t/formats google/protobuf && $(PROTOC) --plugin=protoc-gen-c=$(PROTOC_GEN_C) -I$(top_srcdir) -I$(PROTOC_INCLUDE) --c_out=$(top_builddir) $(top_srcdir)/t/formats/json-wkt.proto google/protobuf/any.proto google/protobuf/duration.proto google/protobuf/empty.proto google/protobuf/field_mask.proto google/protobuf/struct.proto google/protobuf/timestamp.proto google/protobuf/wrappers.proto && touch $@
$(wkt_test_protos): t/formats/wkt.stamp
BUILT_SOURCES += t/formats/wkt.stamp
CLEANFILES += t/formats/wkt.stamp $(wkt_test_protos)
endif
endif

# ---- the registry ----
if BUILD_FORMAT_TESTS
if BUILD_REGISTRY_TESTS
registry_protos = \
	t/registry/registry.pb-c.c \
	t/registry/registry.pb-c.h \
	t/registry/registry.svc.pb-c.c \
	t/registry/registry.svc.pb-c.h \
	t/registry/registry-top.pb-c.c \
	t/registry/registry-top.pb-c.h \
	t/registry/registry-root.pb-c.c \
	t/registry/registry-root.pb-c.h
parse_protos = \
	t/registry/parse-proto2.pb-c.c \
	t/registry/parse-proto2.pb-c.h \
	t/registry/parse-proto2.svc.pb-c.c \
	t/registry/parse-proto2.svc.pb-c.h
svc_protos = \
	t/registry/svc.pb-c.c \
	t/registry/svc.pb-c.h \
	t/registry/svc.svc.pb-c.c \
	t/registry/svc.svc.pb-c.h
greet_protos = \
	t/registry/greet.pb-c.c \
	t/registry/greet.pb-c.h \
	t/registry/greet.svc.pb-c.c \
	t/registry/greet.svc.pb-c.h
manifest_protos = \
	t/manifest/a.pb-c.c \
	t/manifest/a.pb-c.h \
	t/manifest/a.svc.pb-c.c \
	t/manifest/a.svc.pb-c.h \
	t/manifest/b.pb-c.c \
	t/manifest/b.pb-c.h \
	t/manifest/sub/c.pb-c.c \
	t/manifest/sub/c.pb-c.h \
	mt-manifest.pb-c.c \
	mt-manifest.pb-c.h \
	mt-svc-manifest.pb-c.c \
	mt-svc-manifest.pb-c.h
registry_proto_files = t/registry/registry.proto t/registry/registry-top.proto t/registry/registry-root.proto \
	t/registry/parse-proto2.proto t/registry/svc.proto t/registry/greet.proto
t/registry/registry.stamp: $(registry_proto_files) $(PROTOC_GEN_C_SVC_DEP)
	$(AM_V_GEN)$(MKDIR_P) t/registry && cd $(top_srcdir) && $(PROTOC) --plugin=protoc-gen-c=$(PROTOC_GEN_C) --plugin=protoc-gen-c-svc=$(PROTOC_GEN_C_SVC) -I. --c_out=$(abs_top_builddir) --c-svc_out=$(abs_top_builddir) $(registry_proto_files) && cd $(abs_top_builddir) && touch $@
$(registry_protos) $(parse_protos) $(svc_protos) $(greet_protos): t/registry/registry.stamp
t/manifest/manifest.stamp: t/manifest/a.proto t/manifest/b.proto t/manifest/sub/c.proto $(PROTOC_GEN_C_SVC_DEP)
	$(AM_V_GEN)$(MKDIR_P) t/manifest/sub && cd $(top_srcdir) && $(PROTOC) --plugin=protoc-gen-c=$(PROTOC_GEN_C) --plugin=protoc-gen-c-svc=$(PROTOC_GEN_C_SVC) -I. --c_out=manifest-tag=mt:$(abs_top_builddir) --c-svc_out=manifest-tag=mt:$(abs_top_builddir) t/manifest/a.proto t/manifest/b.proto t/manifest/sub/c.proto && cd $(abs_top_builddir) && touch $@
$(manifest_protos): t/manifest/manifest.stamp
BUILT_SOURCES += t/registry/registry.stamp t/manifest/manifest.stamp
CLEANFILES += t/registry/registry.stamp t/manifest/manifest.stamp $(registry_protos) $(parse_protos) $(svc_protos) $(greet_protos) $(manifest_protos)

check_PROGRAMS += t/test-registry t/test-parse t/test-manifest
TESTS += t/test-registry t/test-parse t/test-manifest
registry_cppflags = $(AM_CPPFLAGS) -I$(srcdir) -I$(builddir)
t_test_registry_SOURCES = t/registry/registry.c
nodist_t_test_registry_SOURCES = $(registry_protos)
t_test_registry_CPPFLAGS = $(registry_cppflags)
t_test_registry_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS) -lm
t_test_parse_SOURCES = t/registry/parse.c
nodist_t_test_parse_SOURCES = $(parse_protos) $(format_test_protos)
t_test_parse_CPPFLAGS = $(registry_cppflags) -DSRCDIR=\"$(abs_srcdir)\"
t_test_parse_LDADD = $(t_test_registry_LDADD)
t_test_manifest_SOURCES = t/manifest/manifest.c
nodist_t_test_manifest_SOURCES = $(manifest_protos)
t_test_manifest_CPPFLAGS = $(registry_cppflags)
t_test_manifest_LDADD = $(t_test_registry_LDADD)
if PROTOC_EDITIONS
# descriptor sets that protoc writes, against the generated code
check_PROGRAMS += t/test-descriptors
TESTS += t/registry/descriptor-sets.sh
t_test_descriptors_SOURCES = t/registry/descriptors.c
nodist_t_test_descriptors_SOURCES = $(svc_protos) $(parse_protos) $(format_test_protos)
t_test_descriptors_CPPFLAGS = $(registry_cppflags) -DSRCDIR=\"$(abs_srcdir)\"
t_test_descriptors_LDADD = $(t_test_registry_LDADD)
registry_descs = t/registry/svc.desc t/registry/editions.desc t/registry/group.desc
t/registry/descs.stamp: t/registry/svc.proto t/registry/editions.proto t/registry/group.proto t/formats/json.proto
	$(AM_V_GEN)$(MKDIR_P) t/registry && cd $(top_srcdir) && for s in svc editions group; do extra=; test $$s = svc && extra=t/formats/json.proto; $(PROTOC) -I. --include_imports --descriptor_set_out=$(abs_top_builddir)/t/registry/$$s.desc t/registry/$$s.proto $$extra || exit 1; done && cd $(abs_top_builddir) && touch $@
$(registry_descs): t/registry/descs.stamp
BUILT_SOURCES += t/registry/descs.stamp
CLEANFILES += t/registry/descs.stamp $(registry_descs)
endif
if BUILD_POLL_TESTS
# a registry filled by reflection, from a server on the same loop
check_PROGRAMS += t/test-registry-reflection
TESTS += t/test-registry-reflection
t_test_registry_reflection_SOURCES = t/registry/reflection.c t/loop-backend-poll.c
nodist_t_test_registry_reflection_SOURCES = $(greet_protos)
t_test_registry_reflection_CPPFLAGS = $(registry_cppflags) -I$(srcdir)/t
t_test_registry_reflection_LDADD = $(t_test_registry_LDADD)
endif
endif
endif

# ---- examples ----
if BUILD_EXAMPLES
check_PROGRAMS += examples/libuv-server examples/libuv-client
TESTS += examples/smoke-test.sh

examples_libuv_server_SOURCES = examples/libuv-server.c
nodist_examples_libuv_server_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
examples_libuv_server_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/examples -I$(builddir)/examples
examples_libuv_server_LDADD = libprotobuf-c-grpc-uv.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(PROTOBUF_C_LIBS)
if WITH_ZLIB
examples_libuv_server_CPPFLAGS += -DHAVE_ZLIB=1
examples_libuv_server_LDADD += libprotobuf-c-grpc-zlib.la
if WITH_ZSTD
examples_libuv_server_CPPFLAGS += -DHAVE_ZSTD=1
examples_libuv_server_LDADD += libprotobuf-c-grpc-zstd.la
endif
if WITH_SNAPPY
examples_libuv_server_CPPFLAGS += -DHAVE_SNAPPY=1
examples_libuv_server_LDADD += libprotobuf-c-grpc-snappy.la
endif
endif
if EXAMPLES_OPENSSL
examples_libuv_server_CPPFLAGS += -DHAVE_OPENSSL=1
examples_libuv_server_LDADD += libprotobuf-c-grpc-openssl.la $(OPENSSL_LIBS)
endif

examples_libuv_client_SOURCES = examples/libuv-client.c
nodist_examples_libuv_client_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
examples_libuv_client_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/examples -I$(builddir)/examples
examples_libuv_client_LDADD = libprotobuf-c-grpc-uv.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(PROTOBUF_C_LIBS)
if EXAMPLES_OPENSSL
examples_libuv_client_CPPFLAGS += -DHAVE_OPENSSL=1
examples_libuv_client_LDADD += libprotobuf-c-grpc-openssl.la $(OPENSSL_LIBS)
endif

# call credentials for the clouds (needs the OAuth library with libcurl)
if WITH_OAUTH
if EXAMPLES_OPENSSL
check_PROGRAMS += examples/cloud-auth-client
examples_cloud_auth_client_SOURCES = examples/cloud-auth-client.c
nodist_examples_cloud_auth_client_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
examples_cloud_auth_client_CPPFLAGS = $(AM_CPPFLAGS) $(LIBUV_CFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/examples -I$(builddir)/examples
examples_cloud_auth_client_LDADD = libprotobuf-c-grpc-uv.la libprotobuf-c-grpc-openssl.la \
	libprotobuf-c-grpc-oauth.la libprotobuf-c-grpc.la $(LIBUV_LIBS) $(OPENSSL_LIBS) $(PROTOBUF_C_LIBS)
endif
endif
endif

# a tool in the manner of grpcurl (examples/grpcurl-clone/), on the generated code
# of the other examples; it is tested against libuv-server
if BUILD_POLL_TESTS
if BUILD_EXAMPLES
if PBC_FEATURES
check_PROGRAMS += examples/grpcurl-clone/grpcurl-clone
examples_grpcurl_clone_grpcurl_clone_SOURCES = examples/grpcurl-clone/grpcurl-clone.c
nodist_examples_grpcurl_clone_grpcurl_clone_SOURCES = \
	examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h \
	examples/etcd/etcd.pb-c.c examples/etcd/etcd.svc.pb-c.c examples/etcd/etcd.pb-c.h examples/etcd/etcd.svc.pb-c.h \
	examples/files/files.pb-c.c examples/files/files.svc.pb-c.c examples/files/files.pb-c.h examples/files/files.svc.pb-c.h
examples_grpcurl_clone_grpcurl_clone_CPPFLAGS = $(AM_CPPFLAGS) -I$(builddir)/examples -I$(builddir)/examples/etcd -I$(builddir)/examples/files -I$(srcdir) -DHAVE_LB=1
examples_grpcurl_clone_grpcurl_clone_LDADD = libprotobuf-c-grpc-lb.la libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
# (the whole example is built with protobuf-c 1.5.3 only, as the service config library is)
examples_grpcurl_clone_grpcurl_clone_CPPFLAGS += -DHAVE_SERVICE_CONFIG=1
examples_grpcurl_clone_grpcurl_clone_LDADD += libprotobuf-c-grpc-service-config.la
if WITH_ZLIB
examples_grpcurl_clone_grpcurl_clone_CPPFLAGS += -DHAVE_ZLIB=1
examples_grpcurl_clone_grpcurl_clone_LDADD += libprotobuf-c-grpc-zlib.la
if WITH_ZSTD
examples_grpcurl_clone_grpcurl_clone_CPPFLAGS += -DHAVE_ZSTD=1
examples_grpcurl_clone_grpcurl_clone_LDADD += libprotobuf-c-grpc-zstd.la
endif
if WITH_SNAPPY
examples_grpcurl_clone_grpcurl_clone_CPPFLAGS += -DHAVE_SNAPPY=1
examples_grpcurl_clone_grpcurl_clone_LDADD += libprotobuf-c-grpc-snappy.la
endif
endif
if EXAMPLES_OPENSSL
examples_grpcurl_clone_grpcurl_clone_CPPFLAGS += -DHAVE_OPENSSL=1 $(OPENSSL_CFLAGS)
examples_grpcurl_clone_grpcurl_clone_LDADD += libprotobuf-c-grpc-openssl.la $(OPENSSL_LIBS)
endif
TESTS += examples/grpcurl-clone/smoke-test.sh
endif
endif
endif

# a client of etcd (examples/etcd/); its smoke test runs etcd in a container and
# is skipped (exit 77) where there is no docker
if BUILD_POLL_TESTS
check_PROGRAMS += examples/etcd/etcd-client
examples_etcd_etcd_client_SOURCES = examples/etcd/etcd-client.c
nodist_examples_etcd_etcd_client_SOURCES = examples/etcd/etcd.pb-c.c examples/etcd/etcd.svc.pb-c.c examples/etcd/etcd.pb-c.h examples/etcd/etcd.svc.pb-c.h
examples_etcd_etcd_client_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/examples/etcd -I$(builddir)/examples/etcd
examples_etcd_etcd_client_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
if EXAMPLES_OPENSSL
examples_etcd_etcd_client_CPPFLAGS += -DHAVE_OPENSSL=1 $(OPENSSL_CFLAGS)
examples_etcd_etcd_client_LDADD += libprotobuf-c-grpc-openssl.la $(OPENSSL_LIBS)
endif
TESTS += examples/etcd/smoke-test.sh
BUILT_SOURCES += examples/etcd/etcd.pb-c.c examples/etcd/etcd.svc.pb-c.c examples/etcd/etcd.pb-c.h examples/etcd/etcd.svc.pb-c.h
CLEANFILES += examples/etcd/etcd.pb-c.c examples/etcd/etcd.svc.pb-c.c examples/etcd/etcd.pb-c.h examples/etcd/etcd.svc.pb-c.h
examples/etcd/etcd.pb-c.c examples/etcd/etcd.svc.pb-c.c examples/etcd/etcd.pb-c.h examples/etcd/etcd.svc.pb-c.h: $(top_srcdir)/examples/etcd/etcd.proto $(PROTOC_GEN_C_SVC_DEP)
	$(AM_V_GEN)$(MKDIR_P) examples/etcd && $(PROTOC) --plugin=protoc-gen-c=$(PROTOC_GEN_C) -I$(top_srcdir)/examples/etcd --c_out=$(top_builddir)/examples/etcd $(top_srcdir)/examples/etcd/etcd.proto && $(PROTOC) --plugin=protoc-gen-c-svc=$(PROTOC_GEN_C_SVC) -I$(top_srcdir)/examples/etcd --c-svc_out=$(top_builddir)/examples/etcd $(top_srcdir)/examples/etcd/etcd.proto
endif

# a file store (examples/files/), on the poll adapter
if BUILD_POLL_TESTS
check_PROGRAMS += examples/files/files-server
examples_files_files_server_SOURCES = examples/files/server.c examples/files/common.c examples/files/common.h
nodist_examples_files_files_server_SOURCES = examples/files/files.pb-c.c examples/files/files.svc.pb-c.c examples/files/files.pb-c.h examples/files/files.svc.pb-c.h
examples_files_files_server_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/examples/files -I$(builddir)/examples/files
examples_files_files_server_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += examples/files/files-client-async
examples_files_files_client_async_SOURCES = examples/files/client-async.c examples/files/common.c examples/files/common.h
nodist_examples_files_files_client_async_SOURCES = examples/files/files.pb-c.c examples/files/files.svc.pb-c.c examples/files/files.pb-c.h examples/files/files.svc.pb-c.h
examples_files_files_client_async_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/examples/files -I$(builddir)/examples/files
examples_files_files_client_async_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += examples/files/files-client-sync
examples_files_files_client_sync_SOURCES = examples/files/client-sync.c examples/files/common.c examples/files/common.h
nodist_examples_files_files_client_sync_SOURCES = examples/files/files.pb-c.c examples/files/files.svc.pb-c.c examples/files/files.pb-c.h examples/files/files.svc.pb-c.h
examples_files_files_client_sync_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)/examples/files -I$(builddir)/examples/files
examples_files_files_client_sync_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
TESTS += examples/files/smoke-test.sh
BUILT_SOURCES += examples/files/files.pb-c.c examples/files/files.svc.pb-c.c examples/files/files.pb-c.h examples/files/files.svc.pb-c.h
CLEANFILES += examples/files/files.pb-c.c examples/files/files.svc.pb-c.c examples/files/files.pb-c.h examples/files/files.svc.pb-c.h
examples/files/files.pb-c.c examples/files/files.svc.pb-c.c examples/files/files.pb-c.h examples/files/files.svc.pb-c.h: $(top_srcdir)/examples/files/files.proto $(PROTOC_GEN_C_SVC_DEP)
	$(AM_V_GEN)$(MKDIR_P) examples/files && $(PROTOC) --plugin=protoc-gen-c=$(PROTOC_GEN_C) -I$(top_srcdir)/examples/files --c_out=$(top_builddir)/examples/files $(top_srcdir)/examples/files/files.proto && $(PROTOC) --plugin=protoc-gen-c-svc=$(PROTOC_GEN_C_SVC) -I$(top_srcdir)/examples/files --c-svc_out=$(top_builddir)/examples/files $(top_srcdir)/examples/files/files.proto
endif
EXTRA_DIST += examples/files/files.proto examples/files/smoke-test.sh examples/files/README.md

# the smallest server and clients (examples/minimal/)
if BUILD_POLL_TESTS
check_PROGRAMS += examples/minimal/minimal-server
examples_minimal_minimal_server_SOURCES = examples/minimal/server.c
nodist_examples_minimal_minimal_server_SOURCES = examples/minimal/echo.pb-c.c examples/minimal/echo.svc.pb-c.c examples/minimal/echo.pb-c.h examples/minimal/echo.svc.pb-c.h
examples_minimal_minimal_server_CPPFLAGS = $(AM_CPPFLAGS) -I$(builddir)/examples/minimal
examples_minimal_minimal_server_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += examples/minimal/minimal-client-sync
examples_minimal_minimal_client_sync_SOURCES = examples/minimal/client-sync.c
nodist_examples_minimal_minimal_client_sync_SOURCES = examples/minimal/echo.pb-c.c examples/minimal/echo.svc.pb-c.c examples/minimal/echo.pb-c.h examples/minimal/echo.svc.pb-c.h
examples_minimal_minimal_client_sync_CPPFLAGS = $(AM_CPPFLAGS) -I$(builddir)/examples/minimal
examples_minimal_minimal_client_sync_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
check_PROGRAMS += examples/minimal/minimal-client-async
examples_minimal_minimal_client_async_SOURCES = examples/minimal/client-async.c
nodist_examples_minimal_minimal_client_async_SOURCES = examples/minimal/echo.pb-c.c examples/minimal/echo.svc.pb-c.c examples/minimal/echo.pb-c.h examples/minimal/echo.svc.pb-c.h
examples_minimal_minimal_client_async_CPPFLAGS = $(AM_CPPFLAGS) -I$(builddir)/examples/minimal
examples_minimal_minimal_client_async_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
TESTS += t/minimal-example.sh
BUILT_SOURCES += examples/minimal/echo.pb-c.c examples/minimal/echo.svc.pb-c.c examples/minimal/echo.pb-c.h examples/minimal/echo.svc.pb-c.h
CLEANFILES += examples/minimal/echo.pb-c.c examples/minimal/echo.svc.pb-c.c examples/minimal/echo.pb-c.h examples/minimal/echo.svc.pb-c.h
examples/minimal/echo.pb-c.c examples/minimal/echo.svc.pb-c.c examples/minimal/echo.pb-c.h examples/minimal/echo.svc.pb-c.h: $(top_srcdir)/examples/minimal/echo.proto $(PROTOC_GEN_C_SVC_DEP)
	$(AM_V_GEN)$(MKDIR_P) examples/minimal && $(PROTOC) --plugin=protoc-gen-c=$(PROTOC_GEN_C) -I$(top_srcdir)/examples/minimal --c_out=$(top_builddir)/examples/minimal $(top_srcdir)/examples/minimal/echo.proto && $(PROTOC) --plugin=protoc-gen-c-svc=$(PROTOC_GEN_C_SVC) -I$(top_srcdir)/examples/minimal --c-svc_out=$(top_builddir)/examples/minimal $(top_srcdir)/examples/minimal/echo.proto
endif
EXTRA_DIST += examples/minimal/echo.proto examples/minimal/README.md t/minimal-example.sh

# gRPC in a thread of its own (examples/background-rpc.c), on the poll adapter
if BUILD_POLL_TESTS
check_PROGRAMS += examples/background-rpc
TESTS += examples/background-rpc
examples_background_rpc_SOURCES = examples/background-rpc.c
nodist_examples_background_rpc_SOURCES = examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
examples_background_rpc_CPPFLAGS = $(AM_CPPFLAGS) $(OPENSSL_CFLAGS) -I$(srcdir)/examples -I$(builddir)/examples
examples_background_rpc_LDADD = libprotobuf-c-grpc.la $(PROTOBUF_C_LIBS)
if EXAMPLES_OPENSSL
examples_background_rpc_CPPFLAGS += -DHAVE_OPENSSL=1
examples_background_rpc_LDADD += libprotobuf-c-grpc-openssl.la $(OPENSSL_LIBS)
endif
endif

examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h: $(top_srcdir)/examples/greeter.proto $(PROTOC_GEN_C_SVC_DEP)
	$(AM_V_GEN)$(MKDIR_P) examples && $(PROTOC) --plugin=protoc-gen-c=$(PROTOC_GEN_C) -I$(top_srcdir)/examples --c_out=$(top_builddir)/examples $(top_srcdir)/examples/greeter.proto && $(PROTOC) --plugin=protoc-gen-c-svc=$(PROTOC_GEN_C_SVC) -I$(top_srcdir)/examples --c-svc_out=$(top_builddir)/examples $(top_srcdir)/examples/greeter.proto
CLEANFILES += examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
if BUILD_UV_TESTS
BUILT_SOURCES += examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
else
if BUILD_POLL_TESTS
BUILT_SOURCES += examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
else
if BUILD_DISPATCH_TESTS
BUILT_SOURCES += examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
else
if BUILD_GLIB_TESTS
BUILT_SOURCES += examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
else
if BUILD_URING_TESTS
BUILT_SOURCES += examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
else
if BUILD_EPOLL_TESTS
BUILT_SOURCES += examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
else
if BUILD_EXAMPLES
BUILT_SOURCES += examples/greeter.pb-c.c examples/greeter.svc.pb-c.c examples/greeter.pb-c.h examples/greeter.svc.pb-c.h
endif
endif
endif
endif
endif
endif
endif

EXTRA_DIST += docs/USING.md docs/TODO.md docs/OLD_README.md examples/README.md
