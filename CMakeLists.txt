# Standalone build of protobuf-c-grpc. It is intentionally independent of the
# top-level protobuf-c build so that distributions can package it separately:
# it needs an installed libprotobuf-c and libnghttp2v2 (nghttp2 version 2).
#
# Three libraries are built, each with its own pkg-config file, so they can
# be split into separate distribution packages:
#   protobuf-c-grpc          the core (no event loop or TLS dependencies)
#   protobuf-c-grpc-uv       libuv I/O system        (needs libuv)
#   protobuf-c-grpc-poll     poll(2) I/O system      (POSIX only)
#   protobuf-c-grpc-epoll    epoll I/O system        (Linux)
#   protobuf-c-grpc-uring    io_uring I/O system     (Linux, needs liburing)
#   protobuf-c-grpc-password password checkers: crypt(3), libsodium
#   protobuf-c-grpc-oauth    OAuth 2.0 client credentials; libcurl transport
#   protobuf-c-grpc-dispatch ProtobufCDispatch I/O system (needs protobuf-c-rpc)
#   protobuf-c-grpc-glib     GLib main-loop I/O system (needs GLib >= 2.36)
#   protobuf-c-grpc-openssl  OpenSSL secure transport (needs OpenSSL)
#   protobuf-c-grpc-gnutls   GnuTLS secure transport  (needs GnuTLS)
#   protobuf-c-grpc-zlib     gzip and deflate message compression (needs zlib)
#   protobuf-c-grpc-zstd     zstd message compression   (needs libzstd)
#   protobuf-c-grpc-protovalidate  protovalidate rules for a server or client
#                            (needs protobuf-c-protovalidate)
#   protobuf-c-grpc-snappy   snappy message compression (needs libsnappy)
cmake_minimum_required(VERSION 3.10 FATAL_ERROR)
project(protobuf-c-grpc VERSION 0.1.0 LANGUAGES C)

include(GNUInstallDirs)
find_package(PkgConfig REQUIRED)
pkg_check_modules(PROTOBUF_C REQUIRED IMPORTED_TARGET libprotobuf-c)
include(CheckCSourceCompiles)
set(CMAKE_REQUIRED_INCLUDES ${PROTOBUF_C_INCLUDE_DIRS})
# The streams, errors, services and their descriptors are this package's own.
# protobuf-c 1.5.3 has what the registry is made of, and what JSON, text and
# the descriptor printer use for editions, json names and maps (see
# protobuf-c-grpc/protobuf-c-grpc-features.h): with an older one, those are
# left out or do with the defaults, and the generated code of this package's
# own .proto files is the one made by an older protoc-gen-c (legacy/).
check_c_source_compiles("
#include <protobuf-c/protobuf-c.h>
#if PROTOBUF_C_VERSION_NUMBER < 1005003
#error protobuf-c is older than 1.5.3
#endif
int main(void) { return PROTOBUF_C_FIELD_FLAG_MAP; }" PROTOBUF_C_HAS_FEATURES)
unset(CMAKE_REQUIRED_INCLUDES)
if(PROTOBUF_C_HAS_FEATURES)
  set(DESCRIPTOR_PBC protobuf-c-grpc/google/protobuf/descriptor.pb-c.c)
  set(REFLECTION_PBC protobuf-c-grpc/grpc-reflection.pb-c.c)
  set(SAKEY_PBC gcp/service-account-key.pb-c.c)
  set(TOKEN_PBC oauth/token-response.pb-c.c)
else()
  message(STATUS "protobuf-c is older than 1.5.3: no registry, no editions, json names or map flag")
  set(DESCRIPTOR_PBC legacy/descriptor.pb-c.c)
  set(REFLECTION_PBC legacy/grpc-reflection.pb-c.c)
  set(SAKEY_PBC legacy/service-account-key.pb-c.c)
  set(TOKEN_PBC legacy/token-response.pb-c.c)
endif()
pkg_check_modules(NGHTTP2V2 REQUIRED IMPORTED_TARGET libnghttp2v2)

option(BUILD_TESTS "Build the tests (need protoc and protoc-gen-c)" ON)
option(BUILD_EXAMPLES "Build the libuv example server and client" ON)
option(WITH_UV "Build the libuv adapter" ON)
option(WITH_EPOLL "Build the epoll adapter" ON)
option(WITH_URING "Build the io_uring adapter" ON)
option(WITH_PASSWORD "Build the password checkers (crypt(3), libsodium)" ON)
option(WITH_OAUTH "Build the OAuth 2.0 call credentials" ON)
option(WITH_DISPATCH "Build the ProtobufCDispatch (protobuf-c-rpc) adapter" ON)
option(WITH_GLIB "Build the GLib main-loop adapter" ON)
option(WITH_OPENSSL "Build the OpenSSL adapter" ON)
option(WITH_GNUTLS "Build the GnuTLS adapter" ON)

if(WITH_UV)
  pkg_check_modules(LIBUV IMPORTED_TARGET libuv)
  if(NOT LIBUV_FOUND)
    message(STATUS "libuv not found: not building protobuf-c-grpc-uv")
  endif()
endif()
if(WITH_EPOLL AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
  set(EPOLL_FOUND TRUE)
endif()
if(WITH_URING AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
  pkg_check_modules(LIBURING IMPORTED_TARGET liburing)
  if(NOT LIBURING_FOUND)
    message(STATUS "liburing not found: not building protobuf-c-grpc-uring")
  endif()
endif()
if(WITH_PASSWORD AND UNIX)
  include(CheckIncludeFile)
  include(CheckLibraryExists)
  check_include_file(crypt.h HAVE_CRYPT_H)
  if(HAVE_CRYPT_H)
    check_library_exists(crypt crypt_r "" HAVE_LIBCRYPT)
    if(NOT HAVE_LIBCRYPT)
      check_library_exists(c crypt_r "" HAVE_CRYPT_R_IN_LIBC)
    endif()
  endif()
  pkg_check_modules(LIBSODIUM IMPORTED_TARGET libsodium)
  if((HAVE_LIBCRYPT OR HAVE_CRYPT_R_IN_LIBC) OR LIBSODIUM_FOUND)
    set(PASSWORD_FOUND TRUE)
  else()
    message(STATUS "neither crypt_r nor libsodium found: not building protobuf-c-grpc-password")
  endif()
endif()
if(WITH_OAUTH AND UNIX)
  # The token answers are parsed with protobuf-c's JSON parser.
  set(OAUTH_FOUND TRUE)
  pkg_check_modules(LIBCURL IMPORTED_TARGET libcurl)
  if(NOT LIBCURL_FOUND)
    message(STATUS "libcurl not found: protobuf-c-grpc-oauth has no curl transport")
  endif()
endif()
if(WITH_DISPATCH AND UNIX)
  pkg_check_modules(PROTOBUF_C_RPC IMPORTED_TARGET libprotobuf-c-rpc)
  if(PROTOBUF_C_RPC_FOUND)
    # the adapter needs the prepare functions of the dispatch
    include(CheckSymbolExists)
    set(CMAKE_REQUIRED_INCLUDES ${PROTOBUF_C_RPC_INCLUDE_DIRS}
                                ${PROTOBUF_C_INCLUDE_DIRS})
    set(CMAKE_REQUIRED_LIBRARIES PkgConfig::PROTOBUF_C_RPC)
    check_symbol_exists(protobuf_c_rpc_dispatch_add_prepare
      protobuf-c-rpc/protobuf-c-rpc-dispatch.h DISPATCH_HAS_PREPARE)
    unset(CMAKE_REQUIRED_INCLUDES)
    unset(CMAKE_REQUIRED_LIBRARIES)
  endif()
  if(PROTOBUF_C_RPC_FOUND AND DISPATCH_HAS_PREPARE)
    set(DISPATCH_FOUND TRUE)
  else()
    message(STATUS "protobuf-c-rpc with prepare functions not found: "
                   "not building protobuf-c-grpc-dispatch")
  endif()
endif()
if(WITH_GLIB AND UNIX)
  pkg_check_modules(GLIB2 IMPORTED_TARGET glib-2.0>=2.36 gio-2.0)
  if(NOT GLIB2_FOUND)
    message(STATUS "GLib 2.36 with GIO not found: not building protobuf-c-grpc-glib")
  endif()
endif()
if(WITH_OPENSSL)
  pkg_check_modules(OPENSSL IMPORTED_TARGET openssl)
  if(NOT OPENSSL_FOUND)
    message(STATUS "OpenSSL not found: not building protobuf-c-grpc-openssl")
  endif()
endif()

option(WITH_PROTOVALIDATE "Build the protovalidate adapter (needs protobuf-c-protovalidate)" ON)
if(WITH_PROTOVALIDATE)
  pkg_check_modules(PROTOVALIDATE IMPORTED_TARGET libprotobuf-c-protovalidate)
  if(NOT PROTOVALIDATE_FOUND)
    message(STATUS "protobuf-c-protovalidate not found: not building protobuf-c-grpc-protovalidate")
  endif()
endif()
option(WITH_ZSTD "Build the zstd compression plugin" ON)
option(WITH_SNAPPY "Build the snappy compression plugin" ON)
if(WITH_ZSTD)
  pkg_check_modules(ZSTD IMPORTED_TARGET libzstd)
  if(NOT ZSTD_FOUND)
    message(STATUS "zstd not found: not building protobuf-c-grpc-zstd")
  endif()
endif()
if(WITH_SNAPPY)
  # snappy has no pkg-config file: look for its C header and library
  find_path(SNAPPY_INCLUDE_DIR snappy-c.h)
  find_library(SNAPPY_LIBRARY snappy)
  if(SNAPPY_INCLUDE_DIR AND SNAPPY_LIBRARY)
    set(SNAPPY_FOUND TRUE)
    add_library(snappy-dep INTERFACE)
    target_include_directories(snappy-dep SYSTEM INTERFACE ${SNAPPY_INCLUDE_DIR})
    target_link_libraries(snappy-dep INTERFACE ${SNAPPY_LIBRARY})
  else()
    message(STATUS "snappy not found: not building protobuf-c-grpc-snappy")
  endif()
endif()
option(WITH_ZLIB "Build the zlib compression plugin" ON)
if(WITH_ZLIB)
  pkg_check_modules(ZLIB IMPORTED_TARGET zlib)
  if(NOT ZLIB_FOUND)
    message(STATUS "zlib not found: not building protobuf-c-grpc-zlib")
  endif()
endif()
if(WITH_GNUTLS)
  pkg_check_modules(GNUTLS IMPORTED_TARGET gnutls)
  if(NOT GNUTLS_FOUND)
    message(STATUS "GnuTLS not found: not building protobuf-c-grpc-gnutls")
  endif()
endif()

set(PUBLIC_HEADERS_DIR protobuf-c-grpc)

# Helper: generate and install lib<name>.pc from lib<name>.pc.in.
function(grpc_pc name)
  set(prefix ${CMAKE_INSTALL_PREFIX})
  set(exec_prefix \${prefix})
  set(libdir ${CMAKE_INSTALL_FULL_LIBDIR})
  set(includedir ${CMAKE_INSTALL_FULL_INCLUDEDIR})
  set(VERSION ${PROJECT_VERSION})
  configure_file(${CMAKE_CURRENT_SOURCE_DIR}/lib${name}.pc.in lib${name}.pc @ONLY)
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/lib${name}.pc
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
endfunction()

# ---- core ----
set(THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)
add_library(protobuf-c-grpc
  protobuf-c-grpc/protobuf-c-grpc.c
  protobuf-c-grpc/protobuf-c-grpc-error.c
  protobuf-c-grpc/protobuf-c-grpc-unix.c
  protobuf-c-grpc/protobuf-c-grpc-streams.c
  protobuf-c-grpc/protobuf-c-grpc-svc.c
  protobuf-c-grpc/protobuf-c-grpc-copy.c
  protobuf-c-grpc/protobuf-c-grpc-describe.c
  protobuf-c-grpc/protobuf-c-message-unpack.c
  ${DESCRIPTOR_PBC}
  json/protobuf-c-json-parser.c
  json/protobuf-c-text-parser.c
  json/protobuf-c-text-printer.c
  json/protobuf-c-yaml-printer.c
  json/protobuf-c-json-printer.c
  json/protobuf-c-json-printer-stream.c
  json/protobuf-c-json-printer-fractured.c
  json/protobuf-c-json-utf8.c
  json/protobuf-c-text-parse-helpers.c
  json/protobuf-c-text-print-helpers.c
  json/protobuf-c-secure-buffer.c
  protobuf-c-grpc/protobuf-c-grpc-pump.c
  protobuf-c-grpc/protobuf-c-grpc-server.c
  protobuf-c-grpc/protobuf-c-grpc-client.c
  protobuf-c-grpc/protobuf-c-grpc-retry.c
  protobuf-c-grpc/protobuf-c-grpc-subchannel.c
  protobuf-c-grpc/protobuf-c-grpc-sync.c
  protobuf-c-grpc/protobuf-c-grpc-threadpool.c
  poll/protobuf-c-grpc-poll.c
  protobuf-c-grpc/protobuf-c-grpc-main.c
  protobuf-c-grpc/protobuf-c-grpc-pipe.c
  protobuf-c-grpc/protobuf-c-grpc-file.c
  protobuf-c-grpc/protobuf-c-grpc-auth.c
  protobuf-c-grpc/protobuf-c-grpc-stats.c
  protobuf-c-grpc/protobuf-c-grpc-observers.c
  protobuf-c-grpc/protobuf-c-grpc-validator.c
  protobuf-c-grpc/protobuf-c-grpc-gateway.c
  protobuf-c-grpc/protobuf-c-grpc-log.c
  protobuf-c-grpc/protobuf-c-grpc-idmap.c
  protobuf-c-grpc/protobuf-c-grpc-reflection.c
  protobuf-c-grpc/protobuf-c-grpc-load.c
  ${REFLECTION_PBC}
  protobuf-c-grpc/grpc-reflection.svc.pb-c.c)
target_include_directories(protobuf-c-grpc PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/protobuf-c-grpc>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_link_libraries(protobuf-c-grpc PUBLIC
  PkgConfig::PROTOBUF_C PkgConfig::NGHTTP2V2 Threads::Threads m)
target_compile_options(protobuf-c-grpc PRIVATE -Wall -Wextra)
# the printer writes floating point numbers with the shortest digits (Schubfach)
target_compile_definitions(protobuf-c-grpc PRIVATE PROTOBUF_C_TEXT_OPTIMIZED_FLOAT_PRINTING=1)
target_include_directories(protobuf-c-grpc PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/json)
set_target_properties(protobuf-c-grpc PROPERTIES
  VERSION ${PROJECT_VERSION} SOVERSION 0)
install(TARGETS protobuf-c-grpc
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES
  protobuf-c-grpc/protobuf-c-grpc.h
  protobuf-c-grpc/protobuf-c-grpc-common.h
  protobuf-c-grpc/protobuf-c-grpc-server.h
  protobuf-c-grpc/protobuf-c-grpc-invocation.h
  protobuf-c-grpc/protobuf-c-grpc-client.h
  protobuf-c-grpc/protobuf-c-grpc-client-call.h
  protobuf-c-grpc/protobuf-c-grpc-retry.h
  protobuf-c-grpc/protobuf-c-grpc-error.h
  protobuf-c-grpc/protobuf-c-grpc-streams.h
  protobuf-c-grpc/protobuf-c-grpc-svc.h
  protobuf-c-grpc/protobuf-c-grpc-svc-descriptor.h
  protobuf-c-grpc/protobuf-c-grpc-async-svc.h
  protobuf-c-grpc/protobuf-c-grpc-sync-svc.h
  protobuf-c-grpc/protobuf-c-grpc-describe.h
  protobuf-c-grpc/protobuf-c-message-unpack.h
  protobuf-c-grpc/protobuf-c-json.h
  protobuf-c-grpc/protobuf-c-text.h
  protobuf-c-grpc/protobuf-c-yaml.h
  protobuf-c-grpc/protobuf-c-text-print-helpers.h
  protobuf-c-grpc/protobuf-c-secure-buffer.h
  protobuf-c-grpc/protobuf-c-grpc-conn.h
  protobuf-c-grpc/protobuf-c-grpc-synchronous.h
  protobuf-c-grpc/protobuf-c-grpc-io.h
  protobuf-c-grpc/protobuf-c-grpc-main.h
  protobuf-c-grpc/protobuf-c-grpc-threadpool.h
  protobuf-c-grpc/protobuf-c-grpc-pipe.h
  protobuf-c-grpc/protobuf-c-grpc-file.h
  protobuf-c-grpc/protobuf-c-grpc-auth.h
  protobuf-c-grpc/protobuf-c-grpc-stats.h
  protobuf-c-grpc/protobuf-c-grpc-events.h
  protobuf-c-grpc/protobuf-c-grpc-log.h
  protobuf-c-grpc/protobuf-c-grpc-validator.h
  protobuf-c-grpc/grpc-reflection.pb-c.h
  protobuf-c-grpc/grpc-reflection.svc.pb-c.h
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
if(PROTOBUF_C_HAS_FEATURES)
  target_sources(protobuf-c-grpc PRIVATE
    registry/protobuf-c-registry.c
    registry/protobuf-c-registry-parse.c
    registry/protobuf-c-registry-build.c
    registry/protobuf-c-registry-descriptors.c
    registry/protobuf-c-registry-reflection.c
    protobuf-c-grpc/protobuf-c-grpc-status.c
    protobuf-c-grpc/protobuf-c-grpc-orca.c
    protobuf-c-grpc/google/rpc/error_details.pb-c.c
    protobuf-c-grpc/google/protobuf/duration.pb-c.c
    protobuf-c-grpc/xds/data/orca/v3/orca_load_report.pb-c.c
    protobuf-c-grpc/xds/service/orca/v3/orca.pb-c.c
    protobuf-c-grpc/xds/service/orca/v3/orca.svc.pb-c.c)
  set_source_files_properties(protobuf-c-grpc/google/rpc/error_details.pb-c.c
    protobuf-c-grpc/google/protobuf/duration.pb-c.c
    protobuf-c-grpc/xds/data/orca/v3/orca_load_report.pb-c.c
    protobuf-c-grpc/xds/service/orca/v3/orca.pb-c.c
    protobuf-c-grpc/xds/service/orca/v3/orca.svc.pb-c.c PROPERTIES COMPILE_OPTIONS "-w")
  install(FILES protobuf-c-grpc/protobuf-c-registry.h
    protobuf-c-grpc/protobuf-c-registry-reflection.h
    protobuf-c-grpc/protobuf-c-grpc-status.h
    protobuf-c-grpc/protobuf-c-grpc-orca.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
  install(FILES protobuf-c-grpc/xds/data/orca/v3/orca_load_report.pb-c.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc/xds/data/orca/v3)
  install(FILES protobuf-c-grpc/xds/service/orca/v3/orca.pb-c.h protobuf-c-grpc/xds/service/orca/v3/orca.svc.pb-c.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc/xds/service/orca/v3)
  install(FILES protobuf-c-grpc/google/rpc/error_details.pb-c.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc/google/rpc)
  install(FILES protobuf-c-grpc/google/protobuf/duration.pb-c.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc/google/protobuf)
endif()
install(FILES protobuf-c-grpc/protobuf-c-grpc-features.h
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
install(FILES protobuf-c-grpc/google/protobuf/descriptor.pb-c.h
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc/google/protobuf)
grpc_pc(protobuf-c-grpc)

set_source_files_properties(${REFLECTION_PBC} protobuf-c-grpc/grpc-reflection.svc.pb-c.c PROPERTIES
  COMPILE_OPTIONS "-Wno-unused-parameter;-Wno-missing-field-initializers")


# ---- protoc-gen-c-svc: generates the code of services (the messages are made by
# protoc-gen-c) ----
option(BUILD_GENERATOR "Build protoc-gen-c-svc, the generator of the service code" ON)
if(BUILD_GENERATOR)
  enable_language(CXX)
  set(CMAKE_CXX_STANDARD 17)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  find_package(Protobuf CONFIG)
  if(NOT Protobuf_FOUND)
    find_package(Protobuf REQUIRED)
  endif()
  find_package(absl CONFIG)
  if(TARGET protobuf::protoc)
    set(GRPC_PROTOC_FOR_PLUGIN $<TARGET_FILE:protobuf::protoc>)
  else()
    set(GRPC_PROTOC_FOR_PLUGIN ${Protobuf_PROTOC_EXECUTABLE})
  endif()
  # where descriptor.proto is, for the options file below
  get_target_property(GRPC_PROTOBUF_INC protobuf::libprotobuf INTERFACE_INCLUDE_DIRECTORIES)
  if(NOT GRPC_PROTOBUF_INC)
    set(GRPC_PROTOBUF_INC ${Protobuf_INCLUDE_DIRS})
  endif()
  # the options of protoc-gen-c, as C++ (they say, for one, the c_package of a file)
  set(PBC_OPTIONS_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen)
  file(MAKE_DIRECTORY ${PBC_OPTIONS_DIR}/protobuf-c)
  find_path(PBC_PROTO_DIR protobuf-c/protobuf-c.proto HINTS ${PROTOBUF_C_INCLUDE_DIRS} REQUIRED)
  add_custom_command(
    OUTPUT ${PBC_OPTIONS_DIR}/protobuf-c/protobuf-c.pb.cc ${PBC_OPTIONS_DIR}/protobuf-c/protobuf-c.pb.h
    COMMAND ${GRPC_PROTOC_FOR_PLUGIN} -I${PBC_PROTO_DIR} -I${GRPC_PROTOBUF_INC}
            --cpp_out=${PBC_OPTIONS_DIR} ${PBC_PROTO_DIR}/protobuf-c/protobuf-c.proto
    DEPENDS ${PBC_PROTO_DIR}/protobuf-c/protobuf-c.proto)
  add_executable(protoc-gen-c-svc
    svc-generator/main.cc
    svc-generator/svc_generator.cc
    svc-generator/svc_service.cc
    svc-generator/svc_helpers.cc
    ${PBC_OPTIONS_DIR}/protobuf-c/protobuf-c.pb.cc)
  target_include_directories(protoc-gen-c-svc PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/svc-generator ${PBC_OPTIONS_DIR})
  target_link_libraries(protoc-gen-c-svc protobuf::libprotoc protobuf::libprotobuf)
  install(TARGETS protoc-gen-c-svc RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  set(PROTOC_GEN_C_SVC $<TARGET_FILE:protoc-gen-c-svc>)
endif()

# ---- adapters ----
if(LIBUV_FOUND)
  add_library(protobuf-c-grpc-uv uv/protobuf-c-grpc-uv.c)
  target_link_libraries(protobuf-c-grpc-uv PUBLIC protobuf-c-grpc PkgConfig::LIBUV)
  target_compile_options(protobuf-c-grpc-uv PRIVATE -Wall -Wextra)
  set_target_properties(protobuf-c-grpc-uv PROPERTIES
    VERSION ${PROJECT_VERSION} SOVERSION 0)
  install(TARGETS protobuf-c-grpc-uv
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(FILES protobuf-c-grpc/protobuf-c-grpc-uv.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
  grpc_pc(protobuf-c-grpc-uv)
endif()
# The poll(2) adapter is part of the core library, which runs the loop of
# synchronous clients with it. This target remains for programs that link it.
set(POLL_FOUND TRUE)
add_library(protobuf-c-grpc-poll INTERFACE)
target_link_libraries(protobuf-c-grpc-poll INTERFACE protobuf-c-grpc)
install(FILES protobuf-c-grpc/protobuf-c-grpc-poll.h
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
if(PASSWORD_FOUND)
  add_library(protobuf-c-grpc-password password/protobuf-c-grpc-password.c)
  target_link_libraries(protobuf-c-grpc-password PUBLIC protobuf-c-grpc)
  if(HAVE_LIBCRYPT OR HAVE_CRYPT_R_IN_LIBC)
    target_compile_definitions(protobuf-c-grpc-password PUBLIC HAVE_CRYPT=1)
    if(HAVE_LIBCRYPT)
      target_link_libraries(protobuf-c-grpc-password PUBLIC crypt)
    endif()
  endif()
  if(LIBSODIUM_FOUND)
    target_compile_definitions(protobuf-c-grpc-password PUBLIC HAVE_SODIUM=1)
    target_link_libraries(protobuf-c-grpc-password PUBLIC PkgConfig::LIBSODIUM)
  endif()
  target_compile_options(protobuf-c-grpc-password PRIVATE -Wall -Wextra)
  set_target_properties(protobuf-c-grpc-password PROPERTIES
    VERSION ${PROJECT_VERSION} SOVERSION 0)
  install(TARGETS protobuf-c-grpc-password
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(FILES protobuf-c-grpc/protobuf-c-grpc-password.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
  grpc_pc(protobuf-c-grpc-password)
endif()
# An HTTP/1.1 client on the I/O and TLS plugins; llhttp (vendored) parses.
add_library(protobuf-c-grpc-http1 http1/protobuf-c-grpc-http1.c
                                   third-party/llhttp/llhttp.c
                                   third-party/llhttp/api.c
                                   third-party/llhttp/http.c)
target_link_libraries(protobuf-c-grpc-http1 PUBLIC protobuf-c-grpc)
target_include_directories(protobuf-c-grpc-http1 PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/third-party/llhttp)
target_compile_options(protobuf-c-grpc-http1 PRIVATE -Wall -Wextra)
set_source_files_properties(third-party/llhttp/llhttp.c third-party/llhttp/api.c
  third-party/llhttp/http.c PROPERTIES COMPILE_OPTIONS "-w")
set_target_properties(protobuf-c-grpc-http1 PROPERTIES
  VERSION ${PROJECT_VERSION} SOVERSION 0)
install(TARGETS protobuf-c-grpc-http1
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(FILES protobuf-c-grpc/protobuf-c-grpc-http1.h
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
grpc_pc(protobuf-c-grpc-http1)
if(OAUTH_FOUND)
  add_library(protobuf-c-grpc-oauth oauth/protobuf-c-grpc-oauth.c
                                     ${TOKEN_PBC})
  target_link_libraries(protobuf-c-grpc-oauth PUBLIC protobuf-c-grpc
                        protobuf-c-grpc-http1 Threads::Threads)
  if(LIBCURL_FOUND)
    target_compile_definitions(protobuf-c-grpc-oauth PUBLIC HAVE_CURL=1)
    target_link_libraries(protobuf-c-grpc-oauth PUBLIC PkgConfig::LIBCURL)
  endif()
  target_compile_options(protobuf-c-grpc-oauth PRIVATE -Wall -Wextra)
  set_source_files_properties(${TOKEN_PBC} PROPERTIES
    COMPILE_OPTIONS "-Wno-unused-parameter;-Wno-missing-field-initializers")
  set_target_properties(protobuf-c-grpc-oauth PROPERTIES
    VERSION ${PROJECT_VERSION} SOVERSION 0)
  install(TARGETS protobuf-c-grpc-oauth
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(FILES protobuf-c-grpc/protobuf-c-grpc-oauth.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
  grpc_pc(protobuf-c-grpc-oauth)
endif()
if(OAUTH_FOUND AND OPENSSL_FOUND)
  add_library(protobuf-c-grpc-gcp gcp/protobuf-c-grpc-gcp.c
                                   ${SAKEY_PBC})
  target_link_libraries(protobuf-c-grpc-gcp PUBLIC protobuf-c-grpc-oauth
                        PkgConfig::OPENSSL)
  target_include_directories(protobuf-c-grpc-gcp PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/gcp ${CMAKE_CURRENT_SOURCE_DIR}/protobuf-c-grpc)
  target_compile_options(protobuf-c-grpc-gcp PRIVATE -Wall -Wextra)
  set_source_files_properties(${SAKEY_PBC} PROPERTIES
    COMPILE_OPTIONS "-Wno-unused-parameter;-Wno-missing-field-initializers")
  set_target_properties(protobuf-c-grpc-gcp PROPERTIES
    VERSION ${PROJECT_VERSION} SOVERSION 0)
  install(TARGETS protobuf-c-grpc-gcp
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(FILES protobuf-c-grpc/protobuf-c-grpc-gcp.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
  grpc_pc(protobuf-c-grpc-gcp)
endif()
# The epoll adapter is part of the core library too, as it is the default I/O
# system on Linux. This target remains for programs that link it.
if(EPOLL_FOUND)
  target_sources(protobuf-c-grpc PRIVATE epoll/protobuf-c-grpc-epoll.c)
  target_compile_definitions(protobuf-c-grpc PRIVATE PROTOBUF_C_GRPC_HAVE_EPOLL)
  add_library(protobuf-c-grpc-epoll INTERFACE)
  target_link_libraries(protobuf-c-grpc-epoll INTERFACE protobuf-c-grpc)
  install(FILES protobuf-c-grpc/protobuf-c-grpc-epoll.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
endif()
if(LIBURING_FOUND)
  add_library(protobuf-c-grpc-uring uring/protobuf-c-grpc-uring.c)
  target_link_libraries(protobuf-c-grpc-uring PUBLIC protobuf-c-grpc
    PkgConfig::LIBURING)
  target_compile_options(protobuf-c-grpc-uring PRIVATE -Wall -Wextra)
  set_target_properties(protobuf-c-grpc-uring PROPERTIES
    VERSION ${PROJECT_VERSION} SOVERSION 0)
  install(TARGETS protobuf-c-grpc-uring
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(FILES protobuf-c-grpc/protobuf-c-grpc-uring.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
  grpc_pc(protobuf-c-grpc-uring)
endif()
if(DISPATCH_FOUND)
  add_library(protobuf-c-grpc-dispatch dispatch/protobuf-c-grpc-dispatch.c)
  target_link_libraries(protobuf-c-grpc-dispatch PUBLIC protobuf-c-grpc
    PkgConfig::PROTOBUF_C_RPC)
  target_compile_options(protobuf-c-grpc-dispatch PRIVATE -Wall -Wextra)
  set_target_properties(protobuf-c-grpc-dispatch PROPERTIES
    VERSION ${PROJECT_VERSION} SOVERSION 0)
  install(TARGETS protobuf-c-grpc-dispatch
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(FILES protobuf-c-grpc/protobuf-c-grpc-dispatch.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
  grpc_pc(protobuf-c-grpc-dispatch)
endif()
if(GLIB2_FOUND)
  add_library(protobuf-c-grpc-glib glib/protobuf-c-grpc-glib.c)
  target_link_libraries(protobuf-c-grpc-glib PUBLIC protobuf-c-grpc
    PkgConfig::GLIB2)
  target_compile_options(protobuf-c-grpc-glib PRIVATE -Wall -Wextra)
  set_target_properties(protobuf-c-grpc-glib PROPERTIES
    VERSION ${PROJECT_VERSION} SOVERSION 0)
  install(TARGETS protobuf-c-grpc-glib
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(FILES protobuf-c-grpc/protobuf-c-grpc-glib.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
  grpc_pc(protobuf-c-grpc-glib)
endif()
if(PROTOVALIDATE_FOUND)
  add_library(protobuf-c-grpc-protovalidate protovalidate/protobuf-c-grpc-protovalidate.c)
  target_include_directories(protobuf-c-grpc-protovalidate PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
  target_link_libraries(protobuf-c-grpc-protovalidate PUBLIC protobuf-c-grpc PkgConfig::PROTOVALIDATE)
  target_compile_options(protobuf-c-grpc-protovalidate PRIVATE -Wall -Wextra)
  set_target_properties(protobuf-c-grpc-protovalidate PROPERTIES VERSION ${PROJECT_VERSION} SOVERSION 0)
  install(TARGETS protobuf-c-grpc-protovalidate ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(FILES protobuf-c-grpc/protobuf-c-grpc-protovalidate.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
  grpc_pc(protobuf-c-grpc-protovalidate)
endif()
# the gRPC health service (grpc.health.v1) as a table of names and statuses: see docs/HEALTH.md
# (protobuf-c 1.5.3 for now: its generated code is made by the plugin that goes with it)
if(PROTOBUF_C_HAS_FEATURES)
  add_library(protobuf-c-grpc-health health/protobuf-c-grpc-health.c health/health.pb-c.c health/health.svc.pb-c.c)
  target_include_directories(protobuf-c-grpc-health PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/health)
  target_link_libraries(protobuf-c-grpc-health PUBLIC protobuf-c-grpc)
  target_compile_options(protobuf-c-grpc-health PRIVATE -Wall -Wextra)
  set_source_files_properties(health/health.pb-c.c health/health.svc.pb-c.c PROPERTIES COMPILE_OPTIONS "-w")
  set_target_properties(protobuf-c-grpc-health PROPERTIES VERSION ${PROJECT_VERSION} SOVERSION 0)
  install(TARGETS protobuf-c-grpc-health ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(FILES protobuf-c-grpc/protobuf-c-grpc-health.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
  grpc_pc(protobuf-c-grpc-health)
endif()
option(WITH_LB "Build the client-side load balancer" ON)
if(WITH_LB)
  add_library(protobuf-c-grpc-lb lb/protobuf-c-grpc-lb.c lb/protobuf-c-grpc-lb-static.c lb/protobuf-c-grpc-lb-dns.c lb/protobuf-c-grpc-lb-wrr.c lb/protobuf-c-grpc-lb-least-request.c)
  target_include_directories(protobuf-c-grpc-lb PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/protobuf-c-grpc)
  target_link_libraries(protobuf-c-grpc-lb PUBLIC protobuf-c-grpc PRIVATE Threads::Threads)
  target_compile_options(protobuf-c-grpc-lb PRIVATE -Wall -Wextra)
  set_target_properties(protobuf-c-grpc-lb PROPERTIES VERSION ${PROJECT_VERSION} SOVERSION 0)
  install(TARGETS protobuf-c-grpc-lb ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(FILES protobuf-c-grpc/protobuf-c-grpc-lb.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
  grpc_pc(protobuf-c-grpc-lb)
  # (protobuf-c 1.5.3: its schema is built with the plugin that refers to ProtobufCFeatures)
  if(PROTOBUF_C_HAS_FEATURES)
    # gRPC service config (JSON), read into balancer and retry settings: see docs/SERVICE_CONFIG.md
    add_library(protobuf-c-grpc-service-config service-config/protobuf-c-grpc-service-config.c
      service-config/service_config.pb-c.c
      protobuf-c-grpc/google/protobuf/struct.pb-c.c protobuf-c-grpc/google/protobuf/wrappers.pb-c.c)
    target_include_directories(protobuf-c-grpc-service-config PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}
      PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/service-config)
    target_link_libraries(protobuf-c-grpc-service-config PUBLIC protobuf-c-grpc-lb protobuf-c-grpc)
    target_compile_options(protobuf-c-grpc-service-config PRIVATE -Wall -Wextra)
    set_source_files_properties(service-config/service_config.pb-c.c
      protobuf-c-grpc/google/protobuf/struct.pb-c.c protobuf-c-grpc/google/protobuf/wrappers.pb-c.c
      PROPERTIES COMPILE_OPTIONS "-w")
    set_target_properties(protobuf-c-grpc-service-config PROPERTIES VERSION ${PROJECT_VERSION} SOVERSION 0)
    install(TARGETS protobuf-c-grpc-service-config ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
      LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
    install(FILES protobuf-c-grpc/protobuf-c-grpc-service-config.h
      DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
    grpc_pc(protobuf-c-grpc-service-config)
  endif()
endif()
if(ZSTD_FOUND)
  add_library(protobuf-c-grpc-zstd zstd/protobuf-c-grpc-zstd.c)
  target_include_directories(protobuf-c-grpc-zstd PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
  target_link_libraries(protobuf-c-grpc-zstd PUBLIC protobuf-c-grpc PkgConfig::ZSTD)
  target_compile_options(protobuf-c-grpc-zstd PRIVATE -Wall -Wextra)
  set_target_properties(protobuf-c-grpc-zstd PROPERTIES VERSION ${PROJECT_VERSION} SOVERSION 0)
  install(TARGETS protobuf-c-grpc-zstd ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(FILES protobuf-c-grpc/protobuf-c-grpc-zstd.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
  grpc_pc(protobuf-c-grpc-zstd)
endif()
if(SNAPPY_FOUND)
  add_library(protobuf-c-grpc-snappy snappy/protobuf-c-grpc-snappy.c)
  target_include_directories(protobuf-c-grpc-snappy PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
  target_link_libraries(protobuf-c-grpc-snappy PUBLIC protobuf-c-grpc snappy-dep)
  target_compile_options(protobuf-c-grpc-snappy PRIVATE -Wall -Wextra)
  set_target_properties(protobuf-c-grpc-snappy PROPERTIES VERSION ${PROJECT_VERSION} SOVERSION 0)
  install(TARGETS protobuf-c-grpc-snappy ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(FILES protobuf-c-grpc/protobuf-c-grpc-snappy.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
  grpc_pc(protobuf-c-grpc-snappy)
endif()
if(ZLIB_FOUND)
  add_library(protobuf-c-grpc-zlib zlib/protobuf-c-grpc-zlib.c)
  target_include_directories(protobuf-c-grpc-zlib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
  target_link_libraries(protobuf-c-grpc-zlib PUBLIC protobuf-c-grpc
    PkgConfig::ZLIB)
  target_compile_options(protobuf-c-grpc-zlib PRIVATE -Wall -Wextra)
  set_target_properties(protobuf-c-grpc-zlib PROPERTIES
    VERSION ${PROJECT_VERSION} SOVERSION 0)
  install(TARGETS protobuf-c-grpc-zlib
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(FILES protobuf-c-grpc/protobuf-c-grpc-zlib.h protobuf-c-grpc/protobuf-c-grpc-compress.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
  grpc_pc(protobuf-c-grpc-zlib)
endif()
add_library(protobuf-c-grpc-prometheus prometheus/protobuf-c-grpc-prometheus.c)
target_include_directories(protobuf-c-grpc-prometheus PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(protobuf-c-grpc-prometheus PUBLIC protobuf-c-grpc)
target_compile_options(protobuf-c-grpc-prometheus PRIVATE -Wall -Wextra)
set_target_properties(protobuf-c-grpc-prometheus PROPERTIES
  VERSION ${PROJECT_VERSION} SOVERSION 0)
install(TARGETS protobuf-c-grpc-prometheus
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(FILES protobuf-c-grpc/protobuf-c-grpc-prometheus.h
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
grpc_pc(protobuf-c-grpc-prometheus)
# the OTLP exporter: needs protobuf-c 1.5.3 (the OTLP protos have proto3 `optional`)
if(PROTOBUF_C_HAS_FEATURES)
  set(OTLP_DIR ${CMAKE_CURRENT_SOURCE_DIR}/otlp/opentelemetry/proto)
  add_library(protobuf-c-grpc-otlp otlp/protobuf-c-grpc-otlp.c
    ${OTLP_DIR}/common/v1/common.pb-c.c ${OTLP_DIR}/resource/v1/resource.pb-c.c
    ${OTLP_DIR}/metrics/v1/metrics.pb-c.c
    ${OTLP_DIR}/collector/metrics/v1/metrics_service.pb-c.c
    ${OTLP_DIR}/collector/metrics/v1/metrics_service.svc.pb-c.c)
  target_include_directories(protobuf-c-grpc-otlp PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
  target_include_directories(protobuf-c-grpc-otlp PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/otlp)
  target_link_libraries(protobuf-c-grpc-otlp PUBLIC protobuf-c-grpc-prometheus protobuf-c-grpc)
  target_compile_options(protobuf-c-grpc-otlp PRIVATE -Wall -Wextra)
  set_source_files_properties(
    ${OTLP_DIR}/collector/metrics/v1/metrics_service.svc.pb-c.c PROPERTIES
    COMPILE_OPTIONS "-Wno-unused-parameter;-Wno-missing-field-initializers")
  set_target_properties(protobuf-c-grpc-otlp PROPERTIES
    VERSION ${PROJECT_VERSION} SOVERSION 0)
  install(TARGETS protobuf-c-grpc-otlp
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(FILES protobuf-c-grpc/protobuf-c-grpc-otlp.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
  grpc_pc(protobuf-c-grpc-otlp)
endif()
if(OPENSSL_FOUND)
  add_library(protobuf-c-grpc-openssl openssl/protobuf-c-grpc-openssl.c)
  target_link_libraries(protobuf-c-grpc-openssl PUBLIC protobuf-c-grpc
    PkgConfig::OPENSSL)
  target_compile_options(protobuf-c-grpc-openssl PRIVATE -Wall -Wextra)
  set_target_properties(protobuf-c-grpc-openssl PROPERTIES
    VERSION ${PROJECT_VERSION} SOVERSION 0)
  install(TARGETS protobuf-c-grpc-openssl
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(FILES protobuf-c-grpc/protobuf-c-grpc-openssl.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
  grpc_pc(protobuf-c-grpc-openssl)
endif()

if(GNUTLS_FOUND)
  add_library(protobuf-c-grpc-gnutls gnutls/protobuf-c-grpc-gnutls.c)
  target_link_libraries(protobuf-c-grpc-gnutls PUBLIC protobuf-c-grpc
    PkgConfig::GNUTLS)
  target_compile_options(protobuf-c-grpc-gnutls PRIVATE -Wall -Wextra)
  set_target_properties(protobuf-c-grpc-gnutls PROPERTIES
    VERSION ${PROJECT_VERSION} SOVERSION 0)
  install(TARGETS protobuf-c-grpc-gnutls
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(FILES protobuf-c-grpc/protobuf-c-grpc-gnutls.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/protobuf-c-grpc)
  grpc_pc(protobuf-c-grpc-gnutls)
endif()

# ---- tests and examples ----
if(BUILD_TESTS OR BUILD_EXAMPLES)
  find_program(PROTOC protoc REQUIRED)
  find_program(PROTOC_GEN_C protoc-gen-c REQUIRED)
  if(NOT BUILD_GENERATOR)
    find_program(PROTOC_GEN_C_SVC protoc-gen-c-svc REQUIRED)
  endif()
  enable_testing()
  file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/t
                      ${CMAKE_CURRENT_BINARY_DIR}/examples)
endif()

function(grpc_protoc dir proto)   # generates ${dir}/${proto}.pb-c.{c,h}, and for a
                                  # file with services ${dir}/${proto}.svc.pb-c.{c,h}
  add_custom_command(
    OUTPUT ${dir}/${proto}.pb-c.c ${dir}/${proto}.pb-c.h
    COMMAND ${PROTOC} --plugin=protoc-gen-c=${PROTOC_GEN_C}
            -I${CMAKE_CURRENT_SOURCE_DIR}/${dir}
            --c_out=${CMAKE_CURRENT_BINARY_DIR}/${dir}
            ${CMAKE_CURRENT_SOURCE_DIR}/${dir}/${proto}.proto
    DEPENDS ${dir}/${proto}.proto)
  file(STRINGS ${CMAKE_CURRENT_SOURCE_DIR}/${dir}/${proto}.proto services REGEX "^service ")
  if(services)
    add_custom_command(
      OUTPUT ${dir}/${proto}.svc.pb-c.c ${dir}/${proto}.svc.pb-c.h
      COMMAND ${PROTOC} --plugin=protoc-gen-c-svc=${PROTOC_GEN_C_SVC}
              -I${CMAKE_CURRENT_SOURCE_DIR}/${dir}
              --c-svc_out=${CMAKE_CURRENT_BINARY_DIR}/${dir}
              ${CMAKE_CURRENT_SOURCE_DIR}/${dir}/${proto}.proto
      DEPENDS ${dir}/${proto}.proto protoc-gen-c-svc)
  endif()
endfunction()

# The I/O backends the loop tests run on: the test sources are linked with
# t/loop-backend-<name>.c. "dispatch-embed" is the dispatch adapter driven by
# an application's own main-loop; it uses the same library as "dispatch".
set(BACKENDS "")
if(LIBUV_FOUND)
  list(APPEND BACKENDS uv)
endif()
if(POLL_FOUND)
  list(APPEND BACKENDS poll)
endif()
if(EPOLL_FOUND)
  list(APPEND BACKENDS epoll)
endif()
if(LIBURING_FOUND)
  list(APPEND BACKENDS uring)
endif()
if(DISPATCH_FOUND)
  list(APPEND BACKENDS dispatch dispatch-embed)
endif()
if(GLIB2_FOUND)
  list(APPEND BACKENDS glib)
endif()

if(BUILD_TESTS)
  # ---- the text formats: JSON, text format and YAML ----
  # C code of the .proto files of t/formats (and, for the well-known types, of
  # the ones that come with protoc), relative to the source directory.
  get_filename_component(PROTOC_BINDIR ${PROTOC} DIRECTORY)
  function(generate_formats_c OUTPUTS_VAR)
    set(outputs)
    foreach(proto ${ARGN})
      string(REGEX REPLACE "\\.proto$" "" base ${proto})
      list(APPEND outputs ${CMAKE_CURRENT_BINARY_DIR}/${base}.pb-c.c
                          ${CMAKE_CURRENT_BINARY_DIR}/${base}.pb-c.h)
    endforeach()
    add_custom_command(OUTPUT ${outputs}
      COMMAND ${CMAKE_COMMAND} -E make_directory
              ${CMAKE_CURRENT_BINARY_DIR}/t/formats ${CMAKE_CURRENT_BINARY_DIR}/google/protobuf
      COMMAND ${PROTOC} --plugin=protoc-gen-c=${PROTOC_GEN_C}
              -I${CMAKE_CURRENT_SOURCE_DIR} -I${PROTOC_BINDIR}/../include
              --c_out=${CMAKE_CURRENT_BINARY_DIR} ${ARGN}
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
      DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/t/formats/json.proto)
    set(${OUTPUTS_VAR} ${outputs} PARENT_SCOPE)
  endfunction()
  function(add_format_test NAME)
    add_executable(test-${NAME} ${ARGN})
    target_include_directories(test-${NAME} PRIVATE
      ${CMAKE_CURRENT_BINARY_DIR} ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(test-${NAME} protobuf-c-grpc)
    add_test(NAME ${NAME} COMMAND test-${NAME})
  endfunction()

  add_format_test(helpers t/formats/helpers.c)
  add_format_test(parse-helpers t/formats/parse-helpers.c json/protobuf-c-text-parse-helpers.c)
  target_include_directories(test-parse-helpers PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/json)

  if(PROTOBUF_C_HAS_FEATURES)   # these tests check the features, json names and maps
  generate_formats_c(FORMATS_PROTOS t/formats/json.proto t/formats/json-proto2.proto)
  add_library(formats-test-protos OBJECT ${FORMATS_PROTOS})
  target_include_directories(formats-test-protos PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
  target_link_libraries(formats-test-protos PRIVATE PkgConfig::PROTOBUF_C)
  foreach(t json text yaml)
    add_format_test(${t} t/formats/${t}.c)
    target_link_libraries(test-${t} formats-test-protos)
  endforeach()

  # the well-known types: needs the .proto files that come with protoc
  file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/conftest-wkt.proto
    "syntax = \"proto3\";\nimport \"google/protobuf/timestamp.proto\";\nmessage ConftestWkt { google.protobuf.Timestamp t = 1; }\n")
  execute_process(COMMAND ${PROTOC}
    --descriptor_set_out=${CMAKE_CURRENT_BINARY_DIR}/conftest-wkt.desc
    -I${CMAKE_CURRENT_BINARY_DIR} -I${PROTOC_BINDIR}/../include conftest-wkt.proto
    RESULT_VARIABLE WKT_RESULT OUTPUT_QUIET ERROR_QUIET)
  if(WKT_RESULT EQUAL 0)
    set(WKT_PROTOS)
    foreach(wkt any duration empty field_mask struct timestamp wrappers)
      list(APPEND WKT_PROTOS google/protobuf/${wkt}.proto)
    endforeach()
    generate_formats_c(WKT_GEN ${WKT_PROTOS} t/formats/json-wkt.proto)
    add_library(wkt-test-protos OBJECT ${WKT_GEN})
    target_include_directories(wkt-test-protos PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
    target_link_libraries(wkt-test-protos PRIVATE PkgConfig::PROTOBUF_C)
    foreach(t json-wkt text-any)
      add_format_test(${t} t/formats/${t}.c)
      target_link_libraries(test-${t} wkt-test-protos formats-test-protos)
    endforeach()
  else()
    message(STATUS "protoc does not find the well-known type .proto files: not building their tests")
  endif()

  # ---- the registry ----
  # protoc-gen-c on protos of t/registry and t/manifest; with TAG, also the
  # manifest of the run (<TAG>-manifest.pb-c.[ch])
  function(generate_registry_c OUTPUTS_VAR TAG)
    set(outputs)
    set(param ${CMAKE_CURRENT_BINARY_DIR})
    foreach(proto ${ARGN})
      string(REGEX REPLACE "\\.proto$" "" base ${proto})
      list(APPEND outputs ${CMAKE_CURRENT_BINARY_DIR}/${base}.pb-c.c
                          ${CMAKE_CURRENT_BINARY_DIR}/${base}.pb-c.h)
    endforeach()
    if(TAG)
      set(param manifest-tag=${TAG}:${CMAKE_CURRENT_BINARY_DIR})
      list(APPEND outputs ${CMAKE_CURRENT_BINARY_DIR}/${TAG}-manifest.pb-c.c
                          ${CMAKE_CURRENT_BINARY_DIR}/${TAG}-manifest.pb-c.h)
    endif()
    set(deps)
    set(svc_outputs)
    foreach(proto ${ARGN})
      list(APPEND deps ${CMAKE_CURRENT_SOURCE_DIR}/${proto})
      # a file with services also gets the code of protoc-gen-c-svc
      file(STRINGS ${CMAKE_CURRENT_SOURCE_DIR}/${proto} svc_lines REGEX "^service ")
      if(svc_lines)
        string(REGEX REPLACE "\\.proto$" "" base ${proto})
        list(APPEND svc_outputs ${CMAKE_CURRENT_BINARY_DIR}/${base}.svc.pb-c.c
                                ${CMAKE_CURRENT_BINARY_DIR}/${base}.svc.pb-c.h)
      endif()
    endforeach()
    if(TAG)
      list(APPEND svc_outputs ${CMAKE_CURRENT_BINARY_DIR}/${TAG}-svc-manifest.pb-c.c
                              ${CMAKE_CURRENT_BINARY_DIR}/${TAG}-svc-manifest.pb-c.h)
    endif()
    add_custom_command(OUTPUT ${outputs}
      COMMAND ${CMAKE_COMMAND} -E make_directory
              ${CMAKE_CURRENT_BINARY_DIR}/t/registry ${CMAKE_CURRENT_BINARY_DIR}/t/manifest/sub
      COMMAND ${PROTOC} --plugin=protoc-gen-c=${PROTOC_GEN_C}
              -I${CMAKE_CURRENT_SOURCE_DIR} --c_out=${param} ${ARGN}
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
      DEPENDS ${deps})
    if(svc_outputs)
      add_custom_command(OUTPUT ${svc_outputs}
        COMMAND ${PROTOC} --plugin=protoc-gen-c-svc=${PROTOC_GEN_C_SVC}
                -I${CMAKE_CURRENT_SOURCE_DIR} --c-svc_out=${param} ${ARGN}
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
        DEPENDS ${deps} protoc-gen-c-svc)
      list(APPEND outputs ${svc_outputs})
    endif()
    set(${OUTPUTS_VAR} ${outputs} PARENT_SCOPE)
  endfunction()

  generate_registry_c(REGISTRY_GEN "" t/registry/registry.proto
                      t/registry/registry-top.proto t/registry/registry-root.proto)
  add_format_test(registry t/registry/registry.c ${REGISTRY_GEN})

  generate_registry_c(PARSE_GEN "" t/registry/parse-proto2.proto)
  add_format_test(parse t/registry/parse.c ${PARSE_GEN})
  target_link_libraries(test-parse formats-test-protos)
  target_compile_definitions(test-parse PRIVATE SRCDIR="${CMAKE_CURRENT_SOURCE_DIR}")

  # descriptor sets that protoc writes, against the generated code; editions
  # need protoc 27 or newer
  execute_process(COMMAND ${PROTOC} --version OUTPUT_VARIABLE PROTOC_VERSION_TEXT
                  OUTPUT_STRIP_TRAILING_WHITESPACE)
  string(REGEX MATCH "([0-9]+)\\.([0-9]+)" PROTOC_VERSION_MATCH "${PROTOC_VERSION_TEXT}")
  if(CMAKE_MATCH_1 GREATER_EQUAL 27)
    generate_registry_c(SVC_GEN "" t/registry/svc.proto)
    # (run by descriptor-sets below, with the sets that protoc writes)
    add_executable(test-descriptors t/registry/descriptors.c ${SVC_GEN} ${PARSE_GEN})
    target_include_directories(test-descriptors PRIVATE
      ${CMAKE_CURRENT_BINARY_DIR} ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(test-descriptors protobuf-c-grpc formats-test-protos)
    target_compile_definitions(test-descriptors PRIVATE SRCDIR="${CMAKE_CURRENT_SOURCE_DIR}")
    set(DESC_SETS)
    foreach(set svc editions group)
      set(out ${CMAKE_CURRENT_BINARY_DIR}/${set}.desc)
      set(extra)
      if(set STREQUAL svc)
        set(extra t/formats/json.proto)
      endif()
      add_custom_command(OUTPUT ${out}
        COMMAND ${PROTOC} -I${CMAKE_CURRENT_SOURCE_DIR}
                --include_imports --descriptor_set_out=${out}
                t/registry/${set}.proto ${extra}
        DEPENDS t/registry/${set}.proto)
      list(APPEND DESC_SETS ${out})
    endforeach()
    add_custom_target(desc-sets ALL DEPENDS ${DESC_SETS})
    add_test(NAME descriptor-sets COMMAND test-descriptors ${DESC_SETS})
  else()
    message(STATUS "protoc ${PROTOC_VERSION_TEXT} is older than 27: not building the descriptor set tests (editions)")
  endif()

  if(POLL_FOUND)
    # a registry filled by reflection, from a server on the same loop
    generate_registry_c(GREET_GEN "" t/registry/greet.proto)
    add_executable(test-registry-reflection t/registry/reflection.c t/loop-backend-poll.c ${GREET_GEN})
    target_include_directories(test-registry-reflection PRIVATE
      ${CMAKE_CURRENT_BINARY_DIR} ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/t)
    target_link_libraries(test-registry-reflection protobuf-c-grpc)
    add_test(NAME registry-reflection COMMAND test-registry-reflection)
    set_tests_properties(registry-reflection PROPERTIES TIMEOUT 60)
  endif()

  generate_registry_c(MANIFEST_GEN mt t/manifest/a.proto t/manifest/b.proto
                      t/manifest/sub/c.proto)
  add_format_test(manifest t/manifest/manifest.c ${MANIFEST_GEN})

  endif()   # PROTOBUF_C_HAS_FEATURES

  grpc_protoc(t unpack)
  add_executable(test-unpack t/unpack.c
    ${CMAKE_CURRENT_BINARY_DIR}/t/unpack.pb-c.c)
  target_include_directories(test-unpack PRIVATE
    ${CMAKE_CURRENT_BINARY_DIR}/t ${CMAKE_CURRENT_SOURCE_DIR})
  target_link_libraries(test-unpack protobuf-c-grpc)
  add_test(NAME unpack COMMAND test-unpack)

  # protobuf-c's own tests of its generated code and of unpacking (third-party/protobuf-c, copied unchanged), built
  # so that every protobuf_c_message_unpack() in them, and in the code generated for them, is
  # protobuf_c_message_unpack_with_options() with no options (t/unpack-shim.c)
  set(UP ${CMAKE_CURRENT_SOURCE_DIR}/third-party/protobuf-c)
  set(UPB ${CMAKE_CURRENT_BINARY_DIR}/third-party/protobuf-c)
  file(MAKE_DIRECTORY ${UPB})
  find_path(UP_PBC_PROTO_DIR protobuf-c/protobuf-c.proto HINTS ${PROTOBUF_C_INCLUDE_DIRS} REQUIRED)
  add_library(pbc-unpack-shim STATIC t/unpack-shim.c)
  target_link_libraries(pbc-unpack-shim PUBLIC protobuf-c-grpc)
  function(upstream_test name)   # upstream_test(name SOURCES src... PROTOS t/x... [DEFS def...])
    cmake_parse_arguments(U "" "" "SOURCES;PROTOS;DEFS" ${ARGN})
    set(gen)
    foreach(p ${U_PROTOS})
      add_custom_command(
        OUTPUT ${UPB}/${p}.pb-c.c ${UPB}/${p}.pb-c.h
        COMMAND ${PROTOC} --plugin=protoc-gen-c=${PROTOC_GEN_C}
                -I${UP} -I${UP_PBC_PROTO_DIR} --c_out=${UPB} ${UP}/${p}.proto
        DEPENDS ${UP}/${p}.proto)
      list(APPEND gen ${UPB}/${p}.pb-c.c)
    endforeach()
    add_executable(pbc-${name} ${U_SOURCES} ${gen})
    target_include_directories(pbc-${name} PRIVATE ${UP} ${UPB} ${PROTOBUF_C_INCLUDE_DIRS})
    target_compile_definitions(pbc-${name} PRIVATE protobuf_c_message_unpack=pbc_unpack_shim ${U_DEFS})
    target_compile_options(pbc-${name} PRIVATE -UNDEBUG)   # they use assert()
    target_link_libraries(pbc-${name} pbc-unpack-shim protobuf-c-grpc)
    add_test(NAME pbc-${name} COMMAND pbc-${name})
  endfunction()
  upstream_test(generated-code SOURCES ${UP}/t/generated-code/test-generated-code.c PROTOS t/test)
  # the same source, for proto3: the generated code of t/test-proto3.proto is used instead
  upstream_test(generated-code-proto3 SOURCES ${UP}/t/generated-code/test-generated-code.c
                PROTOS t/test-proto3 DEFS PROTO3)
  upstream_test(generated-code2 SOURCES ${UP}/t/generated-code2/test-generated-code2.c
                PROTOS t/test-full t/test-optimized)
  upstream_test(issue375 SOURCES ${UP}/t/issue375/issue375.c PROTOS t/issue375/issue375)
  upstream_test(issue440 SOURCES ${UP}/t/issue440/issue440.c PROTOS t/issue440/issue440)
  upstream_test(issue804 SOURCES ${UP}/t/issue804/issue804.c PROTOS t/issue804/issue804)

  # the message copy, on protobuf-c's test messages
  add_executable(test-copy t/copy.c ${CMAKE_CURRENT_SOURCE_DIR}/protobuf-c-grpc/protobuf-c-grpc-copy.c
    ${UPB}/t/test-full.pb-c.c)
  target_include_directories(test-copy PRIVATE ${UPB} ${CMAKE_CURRENT_SOURCE_DIR} ${PROTOBUF_C_INCLUDE_DIRS})
  target_link_libraries(test-copy protobuf-c-grpc)
  add_dependencies(test-copy pbc-generated-code2)
  add_test(NAME copy COMMAND test-copy)

  # the configuration server of examples/config-server: its .proto is made by gen-services.py from t/config-service/services
  find_package(Python3 COMPONENTS Interpreter)
  if(Python3_FOUND)
    set(CSX ${CMAKE_CURRENT_SOURCE_DIR}/examples/config-server)
    set(CS ${CMAKE_CURRENT_SOURCE_DIR}/t/config-service)
    set(CSB ${CMAKE_CURRENT_BINARY_DIR}/t/config-service)
    file(MAKE_DIRECTORY ${CSB})
    add_custom_command(
      OUTPUT ${CSB}/services.output.proto
      COMMAND ${Python3_EXECUTABLE} ${CSX}/gen-services.py ${CS}/services -o ${CSB}/services.output.proto
      DEPENDS ${CS}/services ${CSX}/gen-services.py)
    add_custom_command(
      OUTPUT ${CSB}/cfgtest.pb-c.c ${CSB}/cfgtest.pb-c.h ${CSB}/services.output.pb-c.c ${CSB}/services.output.pb-c.h
             ${CSB}/config-meta.pb-c.c ${CSB}/config-meta.pb-c.h
      COMMAND ${PROTOC} --plugin=protoc-gen-c=${PROTOC_GEN_C} -I${CS} -I${CSB} -I${CSX} --c_out=${CSB}
              ${CS}/cfgtest.proto ${CSB}/services.output.proto ${CSX}/config-meta.proto
      DEPENDS ${CS}/cfgtest.proto ${CSB}/services.output.proto ${CSX}/config-meta.proto)
    add_custom_command(
      OUTPUT ${CSB}/services.output.svc.pb-c.c ${CSB}/services.output.svc.pb-c.h
      COMMAND ${PROTOC} --plugin=protoc-gen-c-svc=${PROTOC_GEN_C_SVC} -I${CS} -I${CSB} -I${CSX} --c-svc_out=${CSB}
              ${CS}/cfgtest.proto ${CSB}/services.output.proto
      DEPENDS ${CS}/cfgtest.proto ${CSB}/services.output.proto ${CSX}/config-meta.proto protoc-gen-c-svc)
    add_executable(test-config-service t/config-service.c ${CSX}/config-service.c
      ${CSB}/cfgtest.pb-c.c ${CSB}/services.output.pb-c.c ${CSB}/services.output.svc.pb-c.c ${CSB}/config-meta.pb-c.c)
    target_include_directories(test-config-service PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/t ${CSX} ${CSB} ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(test-config-service protobuf-c-grpc)
    add_test(NAME config-service COMMAND test-config-service)
    add_executable(test-config-service-net t/config-service-net.c t/loop-backend-poll.c ${CSX}/config-service.c
      ${CSB}/cfgtest.pb-c.c ${CSB}/services.output.pb-c.c ${CSB}/services.output.svc.pb-c.c ${CSB}/config-meta.pb-c.c)
    target_include_directories(test-config-service-net PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/t ${CSX} ${CSB} ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(test-config-service-net protobuf-c-grpc)
    add_test(NAME config-service-net COMMAND test-config-service-net)
    set_tests_properties(config-service-net PROPERTIES TIMEOUT 60)
    add_executable(test-config-server-main t/config-server-main.c t/loop-backend-poll.c ${CSX}/config-service.c
      ${CSX}/config-server-main.c
      ${CSB}/cfgtest.pb-c.c ${CSB}/services.output.pb-c.c ${CSB}/services.output.svc.pb-c.c ${CSB}/config-meta.pb-c.c)
    target_include_directories(test-config-server-main PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/t ${CSX} ${CSB} ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(test-config-server-main protobuf-c-grpc)
    add_test(NAME config-server-main COMMAND test-config-server-main)
    set_tests_properties(config-server-main PROPERTIES TIMEOUT 120)

    # the example: a server for the tables of examples/config-server/services; services.output.proto, which is made from
    # it by gen-services.py and kept beside it, is checked to be up to date
    set(CXB ${CMAKE_CURRENT_BINARY_DIR}/examples/config-server)
    file(MAKE_DIRECTORY ${CXB})
    add_custom_command(
      OUTPUT ${CXB}/mygame.pb-c.c ${CXB}/mygame.pb-c.h ${CXB}/services.output.pb-c.c ${CXB}/services.output.pb-c.h
             ${CXB}/config-meta.pb-c.c ${CXB}/config-meta.pb-c.h
      COMMAND ${PROTOC} --plugin=protoc-gen-c=${PROTOC_GEN_C} -I${CSX} --c_out=${CXB}
              ${CSX}/mygame.proto ${CSX}/services.output.proto ${CSX}/config-meta.proto
      DEPENDS ${CSX}/mygame.proto ${CSX}/services.output.proto ${CSX}/config-meta.proto)
    add_custom_command(
      OUTPUT ${CXB}/services.output.svc.pb-c.c ${CXB}/services.output.svc.pb-c.h
      COMMAND ${PROTOC} --plugin=protoc-gen-c-svc=${PROTOC_GEN_C_SVC} -I${CSX} --c-svc_out=${CXB}
              ${CSX}/mygame.proto ${CSX}/services.output.proto
      DEPENDS ${CSX}/mygame.proto ${CSX}/services.output.proto ${CSX}/config-meta.proto protoc-gen-c-svc)
    add_executable(location-config-server ${CSX}/main.c ${CSX}/config-service.c ${CSX}/config-server-main.c
      ${CXB}/mygame.pb-c.c ${CXB}/services.output.pb-c.c ${CXB}/services.output.svc.pb-c.c ${CXB}/config-meta.pb-c.c)
    target_include_directories(location-config-server PRIVATE ${CSX} ${CXB} ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(location-config-server protobuf-c-grpc)
    add_test(NAME location-config-server-help COMMAND location-config-server --help)
    add_test(NAME location-config-server-proto-up-to-date
      COMMAND ${Python3_EXECUTABLE} ${CSX}/gen-services.py ${CSX}/services --check ${CSX}/services.output.proto)

    add_test(NAME config-service-gen
      COMMAND ${Python3_EXECUTABLE} ${CSX}/gen-services.py ${CS}/services)
  endif()

  add_executable(test-syncsvc t/syncsvc.c
    ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
  target_include_directories(test-syncsvc PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/t ${CMAKE_CURRENT_BINARY_DIR}/examples)
  target_link_libraries(test-syncsvc protobuf-c-grpc)
  add_test(NAME syncsvc COMMAND test-syncsvc)

  grpc_protoc(t loopback)
  add_executable(test-loopback t/loopback.c
    ${CMAKE_CURRENT_BINARY_DIR}/t/loopback.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/t/loopback.svc.pb-c.c)
  target_include_directories(test-loopback PRIVATE
    ${CMAKE_CURRENT_BINARY_DIR}/t ${CMAKE_CURRENT_BINARY_DIR})
  target_link_libraries(test-loopback protobuf-c-grpc)
  add_test(NAME loopback COMMAND test-loopback)

  # reflection (the descriptors it serves are built by protobuf-c)
  set(RD ${CMAKE_CURRENT_SOURCE_DIR}/t/reflection)
  set(RB ${CMAKE_CURRENT_BINARY_DIR}/t/reflection)
  set(RPROTOS a1.proto a2.proto b1.proto b2.proto main.proto)
  set(RGEN)
  foreach(p a1 a2 b1 b2 main)
    list(APPEND RGEN ${RB}/${p}.pb-c.c)
  endforeach()
  file(MAKE_DIRECTORY ${RB})
  add_custom_command(
    OUTPUT ${RGEN}
    COMMAND ${PROTOC} --plugin=protoc-gen-c=${PROTOC_GEN_C} -I${RD}
            --c_out=${RB} ${RPROTOS}
    DEPENDS ${RD}/a1.proto ${RD}/a2.proto ${RD}/b1.proto ${RD}/b2.proto
            ${RD}/main.proto)
  add_custom_command(
    OUTPUT ${RB}/main.svc.pb-c.c ${RB}/main.svc.pb-c.h
    COMMAND ${PROTOC} --plugin=protoc-gen-c-svc=${PROTOC_GEN_C_SVC} -I${RD}
            --c-svc_out=${RB} ${RD}/main.proto
    DEPENDS ${RD}/main.proto protoc-gen-c-svc)
  add_executable(test-reflection t/reflection.c ${RGEN} ${RB}/main.svc.pb-c.c)
  target_include_directories(test-reflection PRIVATE ${RB}
    ${CMAKE_CURRENT_SOURCE_DIR}/t)
  target_link_libraries(test-reflection protobuf-c-grpc)
  add_test(NAME reflection COMMAND test-reflection)
  set_tests_properties(reflection PROPERTIES TIMEOUT 60)

  add_executable(test-protocol t/protocol.c
    ${CMAKE_CURRENT_BINARY_DIR}/t/loopback.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/t/loopback.svc.pb-c.c)
  target_include_directories(test-protocol PRIVATE
    ${CMAKE_CURRENT_BINARY_DIR}/t ${CMAKE_CURRENT_BINARY_DIR})
  target_link_libraries(test-protocol protobuf-c-grpc)
  add_test(NAME protocol COMMAND test-protocol)
  set_tests_properties(protocol PROPERTIES TIMEOUT 60)

  # Fuzzing the two ends of a connection (see fuzz/README.md). The harnesses
  # are built twice: with a driver that replays the files of fuzz/corpus (a
  # test, with any compiler), and, with -DWITH_FUZZ=ON and clang, with libFuzzer
  # (configure with CMAKE_C_FLAGS="-fsanitize=fuzzer-no-link,address,undefined"
  # so that the library is instrumented too).
  option(WITH_FUZZ "Build the libFuzzer harnesses of the connections (needs clang)" OFF)
  set(FUZZ_GEN ${CMAKE_CURRENT_BINARY_DIR}/t/loopback.pb-c.c
      ${CMAKE_CURRENT_BINARY_DIR}/t/loopback.svc.pb-c.c)
  function(fuzz_target name)
    target_include_directories(${name} PRIVATE
      ${CMAKE_CURRENT_BINARY_DIR}/t ${CMAKE_CURRENT_BINARY_DIR}
      ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(${name} protobuf-c-grpc)
    if(TARGET protobuf-c-grpc-zlib)
      target_compile_definitions(${name} PRIVATE FUZZ_ZLIB)
      target_link_libraries(${name} protobuf-c-grpc-zlib)
    endif()
  endfunction()
  add_executable(fuzz-gen-seeds fuzz/gen-seeds.c ${FUZZ_GEN})
  fuzz_target(fuzz-gen-seeds)
  foreach(kind server client)
    add_executable(fuzz-replay-${kind}-conn fuzz/replay-main.c
      fuzz/fuzz-${kind}-conn.c ${FUZZ_GEN})
    fuzz_target(fuzz-replay-${kind}-conn)
    target_compile_definitions(fuzz-replay-${kind}-conn PRIVATE
      FUZZ_CORPUS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus/${kind}")
    add_test(NAME fuzz-corpus-${kind} COMMAND fuzz-replay-${kind}-conn)
    set_tests_properties(fuzz-corpus-${kind} PROPERTIES TIMEOUT 60)
    if(WITH_FUZZ)
      add_executable(fuzz-${kind}-conn fuzz/fuzz-${kind}-conn.c ${FUZZ_GEN})
      fuzz_target(fuzz-${kind}-conn)
      target_compile_options(fuzz-${kind}-conn PRIVATE -fsanitize=fuzzer-no-link)
      target_link_options(fuzz-${kind}-conn PRIVATE -fsanitize=fuzzer)
    endif()
  endforeach()

  add_executable(test-pipe t/pipe.c
    ${CMAKE_CURRENT_BINARY_DIR}/t/loopback.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/t/loopback.svc.pb-c.c)
  target_include_directories(test-pipe PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
  target_link_libraries(test-pipe protobuf-c-grpc)
  add_test(NAME pipe COMMAND test-pipe)
  set_tests_properties(pipe PROPERTIES TIMEOUT 60)

  add_executable(test-file t/file.c
    ${CMAKE_CURRENT_BINARY_DIR}/t/loopback.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/t/loopback.svc.pb-c.c)
  target_include_directories(test-file PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
  target_link_libraries(test-file protobuf-c-grpc)
  add_test(NAME file COMMAND test-file)
  set_tests_properties(file PROPERTIES TIMEOUT 60)

  add_executable(test-idmap t/idmap.c)
  target_include_directories(test-idmap PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME idmap COMMAND test-idmap)

  if(PROTOBUF_C_HAS_FEATURES)
    add_executable(test-status t/status.c)
    target_include_directories(test-status PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/t)
    target_link_libraries(test-status protobuf-c-grpc)
    add_test(NAME status COMMAND test-status)
  endif()

  add_executable(test-basic-auth t/basic-auth.c)
  target_link_libraries(test-basic-auth protobuf-c-grpc)
  add_test(NAME basic-auth COMMAND test-basic-auth)

  if(POLL_FOUND)
    add_executable(test-poll t/poll.c)
    target_link_libraries(test-poll protobuf-c-grpc-poll)
    add_test(NAME poll COMMAND test-poll)
    set_tests_properties(poll PROPERTIES TIMEOUT 60)
    add_executable(test-retry-policy t/retry-policy.c
      ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
    target_include_directories(test-retry-policy PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/t
      ${CMAKE_CURRENT_BINARY_DIR}/examples)
    target_link_libraries(test-retry-policy protobuf-c-grpc-poll)
    add_test(NAME retry-policy COMMAND test-retry-policy)
    set_tests_properties(retry-policy PROPERTIES TIMEOUT 60)
    if(TARGET protobuf-c-grpc-service-config)
      add_executable(test-service-config t/service-config.c
        ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
      target_include_directories(test-service-config PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/t
        ${CMAKE_CURRENT_BINARY_DIR}/examples)
      target_link_libraries(test-service-config protobuf-c-grpc-service-config protobuf-c-grpc-poll)
      add_test(NAME service-config COMMAND test-service-config)
      set_tests_properties(service-config PROPERTIES TIMEOUT 60)
    endif()
    add_executable(test-unprocessed t/unprocessed.c t/loop-backend-poll.c
      ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
    target_include_directories(test-unprocessed PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/t
      ${CMAKE_CURRENT_BINARY_DIR}/examples)
    target_link_libraries(test-unprocessed protobuf-c-grpc-poll)
    add_test(NAME unprocessed COMMAND test-unprocessed)
    set_tests_properties(unprocessed PROPERTIES TIMEOUT 90)
    add_executable(test-retry t/retry.c t/loop-backend-poll.c
      ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
    target_include_directories(test-retry PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/t
      ${CMAKE_CURRENT_BINARY_DIR}/examples)
    target_link_libraries(test-retry protobuf-c-grpc-poll)
    add_test(NAME retry COMMAND test-retry)
    set_tests_properties(retry PROPERTIES TIMEOUT 120)
    if(TARGET protobuf-c-grpc-gcp AND BUILD_EXAMPLES)
      add_executable(gcp-service-account examples/gcp-service-account.c)
      target_link_libraries(gcp-service-account protobuf-c-grpc-gcp
        protobuf-c-grpc-poll protobuf-c-grpc-openssl)
    endif()
    if(TARGET protobuf-c-grpc-gcp)
      add_executable(test-gcp t/gcp.c)
      target_include_directories(test-gcp PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
      target_link_libraries(test-gcp protobuf-c-grpc-gcp)
      add_test(NAME gcp COMMAND test-gcp)
    endif()
    if(OPENSSL_FOUND)
      add_executable(test-http1 t/http1.c t/tls-backend-openssl.c)
      target_include_directories(test-http1 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/t)
      target_link_libraries(test-http1 protobuf-c-grpc-http1 protobuf-c-grpc-poll
                            protobuf-c-grpc-openssl protobuf-c-grpc-oauth)
      add_test(NAME http1 COMMAND test-http1)
      set_tests_properties(http1 PROPERTIES TIMEOUT 60)
    endif()
  endif()

  if(PASSWORD_FOUND AND POLL_FOUND)
    add_executable(test-password t/password.c)
    target_link_libraries(test-password protobuf-c-grpc-password
      protobuf-c-grpc-poll)
    add_test(NAME password COMMAND test-password)
    set_tests_properties(password PROPERTIES TIMEOUT 60)
  endif()

  if(OAUTH_FOUND)
    add_executable(test-oauth t/oauth.c)
    target_link_libraries(test-oauth protobuf-c-grpc-oauth)
    add_test(NAME oauth COMMAND test-oauth)
    set_tests_properties(oauth PROPERTIES TIMEOUT 60)
    if(LIBCURL_FOUND AND POLL_FOUND)
      add_executable(test-oauth-curl t/oauth-curl.c)
      target_link_libraries(test-oauth-curl protobuf-c-grpc-oauth
        protobuf-c-grpc-poll)
      add_test(NAME oauth-curl COMMAND test-oauth-curl)
      set_tests_properties(oauth-curl PROPERTIES TIMEOUT 60)
    endif()
  endif()

  if(EPOLL_FOUND)
    add_executable(test-epoll t/epoll.c)
    target_link_libraries(test-epoll protobuf-c-grpc-epoll)
    add_test(NAME epoll COMMAND test-epoll)
    set_tests_properties(epoll PROPERTIES TIMEOUT 60)
  endif()

  if(LIBURING_FOUND)
    add_executable(test-uring t/uring.c)
    target_link_libraries(test-uring protobuf-c-grpc-uring)
    add_test(NAME uring COMMAND test-uring)
    set_tests_properties(uring PROPERTIES TIMEOUT 60)
  endif()

  if(OPENSSL_FOUND AND GNUTLS_FOUND)
    add_executable(test-tls-interop t/tls-interop.c)
    target_include_directories(test-tls-interop PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/t)
    target_link_libraries(test-tls-interop
      protobuf-c-grpc-openssl protobuf-c-grpc-gnutls)
    add_test(NAME tls-interop COMMAND test-tls-interop)
    set_tests_properties(tls-interop PROPERTIES TIMEOUT 60)
  endif()

  if(GLIB2_FOUND)
    add_executable(test-glib t/glib.c)
    target_include_directories(test-glib PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/t)
    target_link_libraries(test-glib protobuf-c-grpc-glib)
    add_test(NAME glib COMMAND test-glib)
    set_tests_properties(glib PROPERTIES TIMEOUT 60)
  endif()

  if(DISPATCH_FOUND)
    add_executable(test-dispatch t/dispatch.c)
    target_link_libraries(test-dispatch protobuf-c-grpc-dispatch)
    add_test(NAME dispatch COMMAND test-dispatch)
    set_tests_properties(dispatch PROPERTIES TIMEOUT 60)
  endif()

  # The endpoint and client tests run once on every I/O backend: the same
  # sources, linked with t/loop-backend-<name>.c.
  if(BACKENDS)
    grpc_protoc(examples greeter)
  endif()
  foreach(backend ${BACKENDS})
    string(REGEX REPLACE "-embed$" "" lib ${backend})
    # The endpoint test runs on every TLS library as well, through the shim
    # in t/tls-backend.h.
    foreach(tls openssl gnutls)
      string(TOUPPER ${tls} TLS_UP)
      if(${TLS_UP}_FOUND)
        if(tls STREQUAL "openssl")
          set(ep test-endpoints-${backend})
        else()
          set(ep test-endpoints-${backend}-${tls})
        endif()
        add_executable(${ep} t/endpoints.c
          t/loop-backend-${backend}.c t/tls-backend-${tls}.c
          ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
        target_include_directories(${ep} PRIVATE
          ${CMAKE_CURRENT_SOURCE_DIR}/t
          ${CMAKE_CURRENT_BINARY_DIR}/examples)
        target_link_libraries(${ep}
          protobuf-c-grpc-${lib} protobuf-c-grpc-${tls})
        string(REGEX REPLACE "^test-" "" ep_name ${ep})
        add_test(NAME ${ep_name} COMMAND ${ep})
        set_tests_properties(${ep_name} PROPERTIES TIMEOUT 60)

        # mutual TLS, end to end
        if(tls STREQUAL "openssl")
          set(mt test-mtls-${backend})
        else()
          set(mt test-mtls-${backend}-${tls})
        endif()
        add_executable(${mt} t/mtls.c
          t/loop-backend-${backend}.c t/tls-backend-${tls}.c
          ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
        target_include_directories(${mt} PRIVATE
          ${CMAKE_CURRENT_SOURCE_DIR}/t
          ${CMAKE_CURRENT_BINARY_DIR}/examples)
        target_link_libraries(${mt}
          protobuf-c-grpc-${lib} protobuf-c-grpc-${tls})
        string(REGEX REPLACE "^test-" "" mt_name ${mt})
        add_test(NAME ${mt_name} COMMAND ${mt})
        set_tests_properties(${mt_name} PROPERTIES TIMEOUT 60)
      endif()
    endforeach()

    add_executable(test-bulk-${backend} t/bulk.c
      t/loop-backend-${backend}.c
      ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
    target_include_directories(test-bulk-${backend} PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/t
      ${CMAKE_CURRENT_BINARY_DIR}/examples)
    target_link_libraries(test-bulk-${backend}
      protobuf-c-grpc-${lib})
    add_test(NAME bulk-${backend} COMMAND test-bulk-${backend})
    set_tests_properties(bulk-${backend} PROPERTIES TIMEOUT 60)

    if(NOT backend MATCHES "^dispatch")	# the dispatch cannot be woken from another thread
      add_executable(test-threads-${backend} t/threads.c
        t/loop-backend-${backend}.c
        ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
      target_include_directories(test-threads-${backend} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/t
        ${CMAKE_CURRENT_BINARY_DIR}/examples)
      target_link_libraries(test-threads-${backend}
        protobuf-c-grpc-${lib})
      add_test(NAME threads-${backend} COMMAND test-threads-${backend})
      set_tests_properties(threads-${backend} PROPERTIES TIMEOUT 60)

      add_executable(test-threads-server-${backend} t/threads-server.c
        t/loop-backend-${backend}.c
        ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
      target_include_directories(test-threads-server-${backend} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/t
        ${CMAKE_CURRENT_BINARY_DIR}/examples)
      target_link_libraries(test-threads-server-${backend}
        protobuf-c-grpc-${lib})
      add_test(NAME threads-server-${backend}
        COMMAND test-threads-server-${backend})
      set_tests_properties(threads-server-${backend} PROPERTIES TIMEOUT 60)

      add_executable(test-defer-${backend} t/defer.c
        t/loop-backend-${backend}.c)
      target_include_directories(test-defer-${backend} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/t)
      target_link_libraries(test-defer-${backend}
        protobuf-c-grpc-${lib})
      add_test(NAME defer-${backend} COMMAND test-defer-${backend})
      set_tests_properties(defer-${backend} PROPERTIES TIMEOUT 60)

      add_executable(test-sync-${backend} t/sync.c
        t/loop-backend-${backend}.c
        ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
      target_include_directories(test-sync-${backend} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/t
        ${CMAKE_CURRENT_BINARY_DIR}/examples)
      target_link_libraries(test-sync-${backend}
        protobuf-c-grpc-${lib})
      add_test(NAME sync-${backend}
        COMMAND test-sync-${backend})
      set_tests_properties(sync-${backend} PROPERTIES TIMEOUT 60)

      # the backends whose loop threads can take turns to run
      if(backend STREQUAL "poll" OR backend STREQUAL "epoll")
        add_executable(test-syncclient-${backend} t/syncclient.c
          t/loop-backend-${backend}.c
          ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c
          ${CMAKE_CURRENT_BINARY_DIR}/t/loopback.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/t/loopback.svc.pb-c.c)
        target_include_directories(test-syncclient-${backend} PRIVATE
          ${CMAKE_CURRENT_SOURCE_DIR}/t
          ${CMAKE_CURRENT_BINARY_DIR}
          ${CMAKE_CURRENT_BINARY_DIR}/examples)
        target_link_libraries(test-syncclient-${backend}
          protobuf-c-grpc-${lib})
        add_test(NAME syncclient-${backend}
          COMMAND test-syncclient-${backend})
        set_tests_properties(syncclient-${backend} PROPERTIES TIMEOUT 60)
      endif()

      add_executable(test-flow-threads-${backend} t/flow-threads.c
        t/loop-backend-${backend}.c
        ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
      target_include_directories(test-flow-threads-${backend} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/t
        ${CMAKE_CURRENT_BINARY_DIR}/examples)
      target_link_libraries(test-flow-threads-${backend}
        protobuf-c-grpc-${lib})
      add_test(NAME flow-threads-${backend}
        COMMAND test-flow-threads-${backend})
      set_tests_properties(flow-threads-${backend} PROPERTIES TIMEOUT 60)

      add_executable(test-cancel-${backend} t/cancel.c
        t/loop-backend-${backend}.c
        ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
      target_include_directories(test-cancel-${backend} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/t
        ${CMAKE_CURRENT_BINARY_DIR}/examples)
      target_link_libraries(test-cancel-${backend}
        protobuf-c-grpc-${lib})
      add_test(NAME cancel-${backend}
        COMMAND test-cancel-${backend})
      set_tests_properties(cancel-${backend} PROPERTIES TIMEOUT 60)

      if(TARGET protobuf-c-grpc-health AND backend STREQUAL "poll")
        add_executable(test-health t/health.c t/loop-backend-${backend}.c
          ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
        target_include_directories(test-health PRIVATE
          ${CMAKE_CURRENT_SOURCE_DIR}/t ${CMAKE_CURRENT_SOURCE_DIR}/health ${CMAKE_CURRENT_BINARY_DIR}/examples)
        target_link_libraries(test-health protobuf-c-grpc-health protobuf-c-grpc-${lib})
        add_test(NAME health COMMAND test-health)
        set_tests_properties(health PROPERTIES TIMEOUT 120)
      endif()

      if(WITH_LB AND backend STREQUAL "poll")
        add_executable(test-lb-${backend} t/lb.c
          t/loop-backend-${backend}.c
          ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
        target_include_directories(test-lb-${backend} PRIVATE
          ${CMAKE_CURRENT_SOURCE_DIR}/t
          ${CMAKE_CURRENT_BINARY_DIR}/examples)
        target_link_libraries(test-lb-${backend}
          protobuf-c-grpc-lb protobuf-c-grpc-${lib})
        add_test(NAME lb-${backend} COMMAND test-lb-${backend})
        set_tests_properties(lb-${backend} PROPERTIES TIMEOUT 60)

        add_executable(test-least-request t/least-request.c
          t/loop-backend-${backend}.c
          ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
        target_include_directories(test-least-request PRIVATE
          ${CMAKE_CURRENT_SOURCE_DIR}/t
          ${CMAKE_CURRENT_BINARY_DIR}/examples)
        target_link_libraries(test-least-request protobuf-c-grpc-lb protobuf-c-grpc-${lib})
        add_test(NAME least-request COMMAND test-least-request)
        set_tests_properties(least-request PROPERTIES TIMEOUT 120)

        if(PROTOBUF_C_HAS_FEATURES)
          add_executable(test-wrr t/wrr.c
            t/loop-backend-${backend}.c
            ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
          target_include_directories(test-wrr PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/t
            ${CMAKE_CURRENT_BINARY_DIR}/examples)
          target_link_libraries(test-wrr protobuf-c-grpc-lb protobuf-c-grpc-${lib})
          add_test(NAME wrr COMMAND test-wrr)
          set_tests_properties(wrr PROPERTIES TIMEOUT 120)

          add_executable(test-lb-orca t/lb-orca.c
            t/loop-backend-${backend}.c
            ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
          target_include_directories(test-lb-orca PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/t
            ${CMAKE_CURRENT_BINARY_DIR}/examples)
          target_link_libraries(test-lb-orca protobuf-c-grpc-lb protobuf-c-grpc-${lib})
          add_test(NAME lb-orca COMMAND test-lb-orca)
          set_tests_properties(lb-orca PROPERTIES TIMEOUT 120)
        endif()

        add_executable(test-connectivity t/connectivity.c
          t/loop-backend-${backend}.c
          ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
        target_include_directories(test-connectivity PRIVATE
          ${CMAKE_CURRENT_SOURCE_DIR}/t
          ${CMAKE_CURRENT_BINARY_DIR}/examples)
        target_link_libraries(test-connectivity
          protobuf-c-grpc-lb protobuf-c-grpc-${lib})
        add_test(NAME connectivity COMMAND test-connectivity)
        set_tests_properties(connectivity PROPERTIES TIMEOUT 120)

        add_executable(test-wait-for-ready t/wait-for-ready.c
          t/loop-backend-${backend}.c
          ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
        target_include_directories(test-wait-for-ready PRIVATE
          ${CMAKE_CURRENT_SOURCE_DIR}/t
          ${CMAKE_CURRENT_BINARY_DIR}/examples)
        target_link_libraries(test-wait-for-ready
          protobuf-c-grpc-lb protobuf-c-grpc-${lib})
        add_test(NAME wait-for-ready COMMAND test-wait-for-ready)
        set_tests_properties(wait-for-ready PROPERTIES TIMEOUT 120)

        add_executable(test-stream-limit t/stream-limit.c
          t/loop-backend-${backend}.c
          ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
        target_include_directories(test-stream-limit PRIVATE
          ${CMAKE_CURRENT_SOURCE_DIR}/t
          ${CMAKE_CURRENT_BINARY_DIR}/examples)
        target_link_libraries(test-stream-limit protobuf-c-grpc-${lib})
        add_test(NAME stream-limit COMMAND test-stream-limit)
        set_tests_properties(stream-limit PROPERTIES TIMEOUT 120)

        add_executable(test-buffer-limit t/buffer-limit.c
          t/loop-backend-${backend}.c
          ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
        target_include_directories(test-buffer-limit PRIVATE
          ${CMAKE_CURRENT_SOURCE_DIR}/t
          ${CMAKE_CURRENT_BINARY_DIR}/examples)
        target_link_libraries(test-buffer-limit protobuf-c-grpc-${lib})
        add_test(NAME buffer-limit COMMAND test-buffer-limit)
        set_tests_properties(buffer-limit PROPERTIES TIMEOUT 120)

        add_executable(test-shutdown t/shutdown.c
          t/loop-backend-${backend}.c
          ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
        target_include_directories(test-shutdown PRIVATE
          ${CMAKE_CURRENT_SOURCE_DIR}/t
          ${CMAKE_CURRENT_BINARY_DIR}/examples)
        target_link_libraries(test-shutdown protobuf-c-grpc-${lib})
        add_test(NAME shutdown COMMAND test-shutdown)
        set_tests_properties(shutdown PROPERTIES TIMEOUT 120)

        add_executable(test-load t/load.c
          t/loop-backend-${backend}.c
          ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
        target_include_directories(test-load PRIVATE
          ${CMAKE_CURRENT_SOURCE_DIR}/t
          ${CMAKE_CURRENT_BINARY_DIR}/examples)
        target_link_libraries(test-load protobuf-c-grpc-${lib})
        add_test(NAME load COMMAND test-load)
        set_tests_properties(load PROPERTIES TIMEOUT 120)

        if(PROTOBUF_C_HAS_FEATURES)
          add_executable(test-orca t/orca.c
            t/loop-backend-${backend}.c
            ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
          target_include_directories(test-orca PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/t
            ${CMAKE_CURRENT_BINARY_DIR}/examples)
          target_link_libraries(test-orca protobuf-c-grpc-${lib})
          add_test(NAME orca COMMAND test-orca)
          set_tests_properties(orca PROPERTIES TIMEOUT 120)
        endif()
      endif()

      add_executable(test-keepalive-${backend} t/keepalive.c
        t/loop-backend-${backend}.c
        ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
      target_include_directories(test-keepalive-${backend} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/t
        ${CMAKE_CURRENT_BINARY_DIR}/examples)
      target_link_libraries(test-keepalive-${backend}
        protobuf-c-grpc-${lib})
      add_test(NAME keepalive-${backend}
        COMMAND test-keepalive-${backend})
      set_tests_properties(keepalive-${backend} PROPERTIES TIMEOUT 60)
    endif()

    add_executable(test-auth-${backend} t/auth.c
      t/loop-backend-${backend}.c
      ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
    target_include_directories(test-auth-${backend} PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/t
      ${CMAKE_CURRENT_BINARY_DIR}/examples)
    target_link_libraries(test-auth-${backend} protobuf-c-grpc-${lib})
    add_test(NAME auth-${backend} COMMAND test-auth-${backend})
    set_tests_properties(auth-${backend} PROPERTIES TIMEOUT 60)

    add_executable(test-stats-${backend} t/stats.c
      t/loop-backend-${backend}.c
      ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
    target_include_directories(test-stats-${backend} PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/t
      ${CMAKE_CURRENT_BINARY_DIR}/examples)
    target_link_libraries(test-stats-${backend} protobuf-c-grpc-${lib})
    add_test(NAME stats-${backend} COMMAND test-stats-${backend})
    set_tests_properties(stats-${backend} PROPERTIES TIMEOUT 60)

    add_executable(test-prometheus-${backend} t/prometheus.c
      t/loop-backend-${backend}.c
      ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
    target_include_directories(test-prometheus-${backend} PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/t
      ${CMAKE_CURRENT_BINARY_DIR}/examples)
    target_link_libraries(test-prometheus-${backend} protobuf-c-grpc-prometheus
      protobuf-c-grpc-${lib})
    if(TARGET protobuf-c-grpc-zlib)
      target_compile_definitions(test-prometheus-${backend} PRIVATE PROM_TEST_ZLIB)
      target_link_libraries(test-prometheus-${backend} protobuf-c-grpc-zlib)
    endif()
    add_test(NAME prometheus-${backend} COMMAND test-prometheus-${backend})
    set_tests_properties(prometheus-${backend} PROPERTIES TIMEOUT 60)

    if("${backend}" STREQUAL "poll")	# the constant labels: no loop is run
      add_executable(test-prometheus-labels t/prometheus-labels.c
        ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
      target_include_directories(test-prometheus-labels PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/t
        ${CMAKE_CURRENT_BINARY_DIR}/examples)
      target_link_libraries(test-prometheus-labels protobuf-c-grpc-prometheus protobuf-c-grpc)
      add_test(NAME prometheus-labels COMMAND test-prometheus-labels)

      add_executable(test-health-metrics t/health-metrics.c)
      target_include_directories(test-health-metrics PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/t)
      target_link_libraries(test-health-metrics protobuf-c-grpc-prometheus protobuf-c-grpc)
      add_test(NAME health-metrics COMMAND test-health-metrics)
    endif()

    if(TARGET protobuf-c-grpc-otlp)
      add_executable(test-otlp-${backend} t/otlp.c
        t/loop-backend-${backend}.c
        ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
      target_include_directories(test-otlp-${backend} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/t ${CMAKE_CURRENT_SOURCE_DIR}/otlp
        ${CMAKE_CURRENT_BINARY_DIR}/examples)
      target_link_libraries(test-otlp-${backend} protobuf-c-grpc-otlp protobuf-c-grpc-${lib})
      add_test(NAME otlp-${backend} COMMAND test-otlp-${backend})
      set_tests_properties(otlp-${backend} PROPERTIES TIMEOUT 60)
    endif()

    add_executable(test-log-${backend} t/log.c
      t/loop-backend-${backend}.c
      ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
    target_include_directories(test-log-${backend} PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/t
      ${CMAKE_CURRENT_BINARY_DIR}/examples)
    target_link_libraries(test-log-${backend} protobuf-c-grpc-${lib})
    add_test(NAME log-${backend} COMMAND test-log-${backend})
    set_tests_properties(log-${backend} PROPERTIES TIMEOUT 60)

    add_executable(test-validator-${backend} t/validator.c
      t/loop-backend-${backend}.c
      ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
    target_include_directories(test-validator-${backend} PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/t
      ${CMAKE_CURRENT_BINARY_DIR}/examples)
    target_link_libraries(test-validator-${backend} protobuf-c-grpc-${lib})
    add_test(NAME validator-${backend} COMMAND test-validator-${backend})
    set_tests_properties(validator-${backend} PROPERTIES TIMEOUT 60)

    # the protovalidate adapter, with a service whose messages have rules (poll only)
    if(PROTOVALIDATE_FOUND AND BUILD_GENERATOR AND "${backend}" STREQUAL "poll")
      pkg_get_variable(PV_PLUGIN libprotobuf-c-protovalidate plugin)
      pkg_get_variable(PV_PROTODIR libprotobuf-c-protovalidate protodir)
      if(EXISTS "${PV_PLUGIN}")
        set(PVT ${CMAKE_CURRENT_BINARY_DIR}/t/protovalidate)
        file(MAKE_DIRECTORY ${PVT})
        set(PVCHECKER ${PVT}/checker.pb-c.c ${PVT}/checker.pb-c.h ${PVT}/checker.svc.pb-c.c ${PVT}/checker.svc.pb-c.h
                      ${PVT}/checker.protovalidate.pb-c.c ${PVT}/checker.protovalidate.pb-c.h)
        add_custom_command(
          OUTPUT ${PVCHECKER}
          COMMAND ${PROTOC} --plugin=protoc-gen-c=${PROTOC_GEN_C}
                  --plugin=protoc-gen-c-svc=${PROTOC_GEN_C_SVC}
                  --plugin=protoc-gen-c-protovalidate=${PV_PLUGIN}
                  -I${CMAKE_CURRENT_SOURCE_DIR}/t/protovalidate -I${PV_PROTODIR}
                  --c_out=${PVT} --c-svc_out=${PVT} --c-protovalidate_out=${PVT} checker.proto
          DEPENDS t/protovalidate/checker.proto protoc-gen-c-svc)
        add_executable(test-protovalidate t/protovalidate/grpc-test.c t/loop-backend-poll.c ${PVCHECKER})
        target_include_directories(test-protovalidate PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
          ${CMAKE_CURRENT_SOURCE_DIR}/t ${PVT})
        target_link_libraries(test-protovalidate protobuf-c-grpc-protovalidate protobuf-c-grpc-${lib})
        add_test(NAME protovalidate COMMAND test-protovalidate)
        set_tests_properties(protovalidate PROPERTIES TIMEOUT 60)
      endif()
    endif()

    add_executable(test-http1-server-${backend} t/http1-server.c
      t/loop-backend-${backend}.c
      ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
    target_include_directories(test-http1-server-${backend} PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/t
      ${CMAKE_CURRENT_BINARY_DIR}/examples)
    target_link_libraries(test-http1-server-${backend} protobuf-c-grpc-${lib})
    add_test(NAME http1-server-${backend} COMMAND test-http1-server-${backend})
    set_tests_properties(http1-server-${backend} PROPERTIES TIMEOUT 120)

    # the status details of errors, on calls (protobuf-c 1.5.3: the registry)
    if(PROTOBUF_C_HAS_FEATURES)
      add_executable(test-status-calls-${backend} t/status-calls.c
        t/loop-backend-${backend}.c
        ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
      target_include_directories(test-status-calls-${backend} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/t
        ${CMAKE_CURRENT_BINARY_DIR}/examples)
      target_link_libraries(test-status-calls-${backend} protobuf-c-grpc-${lib})
      add_test(NAME status-calls-${backend} COMMAND test-status-calls-${backend})
      set_tests_properties(status-calls-${backend} PROPERTIES TIMEOUT 60)
    endif()

    add_executable(test-trace-${backend} t/trace.c
      t/loop-backend-${backend}.c
      ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
    target_include_directories(test-trace-${backend} PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/t
      ${CMAKE_CURRENT_BINARY_DIR}/examples)
    target_link_libraries(test-trace-${backend} protobuf-c-grpc-${lib})
    add_test(NAME trace-${backend} COMMAND test-trace-${backend})
    set_tests_properties(trace-${backend} PROPERTIES TIMEOUT 60)

    add_executable(test-client-${backend} t/client.c
      t/loop-backend-${backend}.c
      ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
    target_include_directories(test-client-${backend} PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/t
      ${CMAKE_CURRENT_BINARY_DIR}/examples)
    target_link_libraries(test-client-${backend}
      protobuf-c-grpc-${lib})
    add_test(NAME client-${backend} COMMAND test-client-${backend})
    set_tests_properties(client-${backend} PROPERTIES TIMEOUT 60)

    if(ZLIB_FOUND)
      add_executable(test-compress-${backend} t/compress.c
        t/loop-backend-${backend}.c
        ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
      target_include_directories(test-compress-${backend} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/t
        ${CMAKE_CURRENT_BINARY_DIR}/examples)
      target_link_libraries(test-compress-${backend}
        protobuf-c-grpc-${lib} protobuf-c-grpc-zlib)
      if(ZSTD_FOUND)
        target_link_libraries(test-compress-${backend} protobuf-c-grpc-zstd)
        target_compile_definitions(test-compress-${backend} PRIVATE HAVE_ZSTD=1)
      endif()
      if(SNAPPY_FOUND)
        target_link_libraries(test-compress-${backend} protobuf-c-grpc-snappy)
        target_compile_definitions(test-compress-${backend} PRIVATE HAVE_SNAPPY=1)
      endif()
      add_test(NAME compress-${backend} COMMAND test-compress-${backend})
      set_tests_properties(compress-${backend} PROPERTIES TIMEOUT 60)
    endif()
  endforeach()
endif()

# ---- stress: forks a server and N clients (see stress/driver.cc) ----
# The driver is C++; the protobuf-c-grpc implementation (impl-c.c) is linked
# with each backend. If gRPC C++ is installed (pkg-config grpc++, perhaps with
# PKG_CONFIG_PATH), its implementation (impl-cpp.cc) is built too, so the
# stress test can run the C server against C++ clients and the other way
# around (-S, -C).
option(WITH_GRPCPP "Build the gRPC C++ implementation of the stress test" ON)
if(BUILD_TESTS AND BACKENDS)
  include(CheckLanguage)
  check_language(CXX)
endif()
if(BUILD_TESTS AND BACKENDS AND CMAKE_CXX_COMPILER)
  enable_language(CXX)
  file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/stress)
  grpc_protoc(stress stress)

  set(STRESS_CPP_LIB "")
  if(WITH_GRPCPP)
    pkg_check_modules(GRPCPP IMPORTED_TARGET grpc++ protobuf)
  endif()
  if(GRPCPP_FOUND)
    # protoc and the plugin must be the ones of the installation that
    # libprotobuf and libgrpc++ come from, not the protoc used for protobuf-c
    pkg_get_variable(GRPCPP_PREFIX grpc++ prefix)
    find_program(GRPCPP_PROTOC protoc HINTS ${GRPCPP_PREFIX}/bin NO_DEFAULT_PATH)
    find_program(GRPCPP_PLUGIN grpc_cpp_plugin HINTS ${GRPCPP_PREFIX}/bin NO_DEFAULT_PATH)
    if(NOT GRPCPP_PROTOC OR NOT GRPCPP_PLUGIN)
      message(STATUS "grpc++ found, but not its protoc and grpc_cpp_plugin: no C++ stress")
    else()
      set(STRESS_CPP_GEN
        ${CMAKE_CURRENT_BINARY_DIR}/stress/stress.pb.cc
        ${CMAKE_CURRENT_BINARY_DIR}/stress/stress.grpc.pb.cc)
      add_custom_command(
        OUTPUT ${STRESS_CPP_GEN}
               ${CMAKE_CURRENT_BINARY_DIR}/stress/stress.pb.h
               ${CMAKE_CURRENT_BINARY_DIR}/stress/stress.grpc.pb.h
        COMMAND ${GRPCPP_PROTOC} --plugin=protoc-gen-grpc=${GRPCPP_PLUGIN}
                -I${CMAKE_CURRENT_SOURCE_DIR}/stress
                --cpp_out=${CMAKE_CURRENT_BINARY_DIR}/stress
                --grpc_out=${CMAKE_CURRENT_BINARY_DIR}/stress
                ${CMAKE_CURRENT_SOURCE_DIR}/stress/stress.proto
        DEPENDS stress/stress.proto)
      add_library(stress-cpp STATIC stress/impl-cpp.cc ${STRESS_CPP_GEN})
      target_include_directories(stress-cpp PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/stress ${CMAKE_CURRENT_BINARY_DIR}/stress)
      target_link_libraries(stress-cpp PRIVATE PkgConfig::GRPCPP)
      set_target_properties(stress-cpp PROPERTIES CXX_STANDARD 17
        CXX_STANDARD_REQUIRED ON)
      set(STRESS_CPP_LIB stress-cpp)
      message(STATUS "stress: with the gRPC C++ implementation")
    endif()
  endif()

  # The Rust implementation (stress/rust), if cargo is there: built with
  # the protoc found above, into the build directory.
  option(WITH_RUST "Build the Rust implementation of the stress test" ON)
  set(STRESS_RUST_BIN "")
  if(WITH_RUST)
    find_program(CARGO cargo)
  endif()
  if(WITH_RUST AND CARGO)
    set(STRESS_RUST_BIN ${CMAKE_CURRENT_BINARY_DIR}/stress-rust/release/stress-rust)
    file(GLOB STRESS_RUST_SRC stress/rust/src/*.rs)
    add_custom_command(
      OUTPUT ${STRESS_RUST_BIN}
      COMMAND ${CMAKE_COMMAND} -E env --unset=MAKEFLAGS --unset=MFLAGS PROTOC=${PROTOC}
              CARGO_TARGET_DIR=${CMAKE_CURRENT_BINARY_DIR}/stress-rust
              ${CARGO} build --release
              --manifest-path ${CMAKE_CURRENT_SOURCE_DIR}/stress/rust/Cargo.toml
      DEPENDS stress/rust/Cargo.toml stress/rust/build.rs ${STRESS_RUST_SRC}
              stress/stress.proto
      COMMENT "Building the Rust stress implementation (cargo)")
    add_custom_target(stress-rust ALL DEPENDS ${STRESS_RUST_BIN})
    message(STATUS "stress: with the Rust implementation")
  endif()

  # The Go implementation (stress/go), if go is there: build.sh runs the
  # generators of its module and builds ./stress-go.
  option(WITH_GO "Build the Go implementation of the stress test" ON)
  set(STRESS_GO_BIN "")
  if(WITH_GO)
    find_program(GO go)
  endif()
  if(WITH_GO AND GO)
    set(STRESS_GO_BIN ${CMAKE_CURRENT_BINARY_DIR}/stress-go)
    file(GLOB STRESS_GO_SRC stress/go/*.go)
    add_custom_command(
      OUTPUT ${STRESS_GO_BIN}
      COMMAND ${CMAKE_COMMAND} -E env PROTOC=${PROTOC}
              ${CMAKE_CURRENT_SOURCE_DIR}/stress/go/build.sh ${STRESS_GO_BIN}
      DEPENDS stress/go/go.mod stress/go/build.sh ${STRESS_GO_SRC}
              stress/stress.proto
      COMMENT "Building the Go stress implementation")
    add_custom_target(stress-go ALL DEPENDS ${STRESS_GO_BIN})
    message(STATUS "stress: with the Go implementation")
  endif()

  set(STRESS_BINARIES "")
  foreach(backend ${BACKENDS})
    string(REGEX REPLACE "-embed$" "" lib ${backend})
    add_executable(stress-${backend} stress/driver.cc stress/common.c
      stress/impl-c.c t/loop-backend-${backend}.c
      ${CMAKE_CURRENT_BINARY_DIR}/stress/stress.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/stress/stress.svc.pb-c.c)
    target_include_directories(stress-${backend} PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/t
      ${CMAKE_CURRENT_BINARY_DIR}/stress)
    target_link_libraries(stress-${backend} protobuf-c-grpc-${lib} m)
    if(STRESS_CPP_LIB)
      target_compile_definitions(stress-${backend} PRIVATE STRESS_HAVE_CPP=1)
      target_link_libraries(stress-${backend} ${STRESS_CPP_LIB})
    endif()
    list(APPEND STRESS_BINARIES $<TARGET_FILE:stress-${backend}>)
  endforeach()
  add_test(NAME stress-smoke
    COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/stress/smoke.sh ${STRESS_BINARIES})
  set_tests_properties(stress-smoke PROPERTIES TIMEOUT 600)
  set(STRESS_ENV "")
  if(STRESS_RUST_BIN)
    list(APPEND STRESS_ENV STRESS_RUST=${STRESS_RUST_BIN})
  endif()
  if(STRESS_GO_BIN)
    list(APPEND STRESS_ENV STRESS_GO=${STRESS_GO_BIN})
  endif()
  if(STRESS_ENV)
    set_tests_properties(stress-smoke PROPERTIES ENVIRONMENT "${STRESS_ENV}")
  endif()
endif()

if(BUILD_EXAMPLES AND LIBUV_FOUND)
  grpc_protoc(examples greeter)
  foreach(prog libuv-server libuv-client)
    add_executable(${prog} examples/${prog}.c
      ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
    target_include_directories(${prog} PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/examples
      ${CMAKE_CURRENT_BINARY_DIR}/examples)
    target_link_libraries(${prog} protobuf-c-grpc-uv)
    if(OPENSSL_FOUND)
      target_link_libraries(${prog} protobuf-c-grpc-openssl)
      target_compile_definitions(${prog} PRIVATE HAVE_OPENSSL=1)
    endif()
    if(ZLIB_FOUND)
      target_link_libraries(${prog} protobuf-c-grpc-zlib)
      target_compile_definitions(${prog} PRIVATE HAVE_ZLIB=1)
    endif()
    if(ZSTD_FOUND)
      target_link_libraries(${prog} protobuf-c-grpc-zstd)
      target_compile_definitions(${prog} PRIVATE HAVE_ZSTD=1)
    endif()
    if(SNAPPY_FOUND)
      target_link_libraries(${prog} protobuf-c-grpc-snappy)
      target_compile_definitions(${prog} PRIVATE HAVE_SNAPPY=1)
    endif()
  endforeach()
  add_test(NAME examples-smoke
    COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/examples/smoke-test.sh
            $<TARGET_FILE:libuv-server> $<TARGET_FILE:libuv-client>)
  set_tests_properties(examples-smoke PROPERTIES TIMEOUT 60)
  if(OPENSSL_FOUND AND TARGET protobuf-c-grpc-oauth)
    add_executable(cloud-auth-client examples/cloud-auth-client.c
      ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
    target_include_directories(cloud-auth-client PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/examples
      ${CMAKE_CURRENT_BINARY_DIR}/examples)
    target_link_libraries(cloud-auth-client protobuf-c-grpc-uv
      protobuf-c-grpc-openssl protobuf-c-grpc-oauth)
  endif()
elseif(BUILD_EXAMPLES)
  message(STATUS "libuv not found: not building the libuv examples")
endif()

# a tool in the manner of grpcurl, on the generated code of the examples
if(BUILD_EXAMPLES AND POLL_FOUND AND PROTOC AND PROTOC_GEN_C AND PROTOBUF_C_HAS_FEATURES)
  file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/examples/etcd
                      ${CMAKE_CURRENT_BINARY_DIR}/examples/files)
  grpc_protoc(examples greeter)
  grpc_protoc(examples/etcd etcd)
  grpc_protoc(examples/files files)
  add_executable(grpcurl-clone examples/grpcurl-clone/grpcurl-clone.c
    ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c
    ${CMAKE_CURRENT_BINARY_DIR}/examples/etcd/etcd.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/etcd/etcd.svc.pb-c.c
    ${CMAKE_CURRENT_BINARY_DIR}/examples/files/files.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/files/files.svc.pb-c.c)
  target_include_directories(grpcurl-clone PRIVATE
    ${CMAKE_CURRENT_BINARY_DIR}/examples ${CMAKE_CURRENT_BINARY_DIR}/examples/etcd
    ${CMAKE_CURRENT_BINARY_DIR}/examples/files ${CMAKE_CURRENT_SOURCE_DIR})
  target_link_libraries(grpcurl-clone protobuf-c-grpc-poll)
  if(TARGET protobuf-c-grpc-lb)
    target_link_libraries(grpcurl-clone protobuf-c-grpc-lb)
    target_compile_definitions(grpcurl-clone PRIVATE HAVE_LB=1)
  endif()
  if(TARGET protobuf-c-grpc-service-config)
    target_link_libraries(grpcurl-clone protobuf-c-grpc-service-config)
    target_compile_definitions(grpcurl-clone PRIVATE HAVE_SERVICE_CONFIG=1)
  endif()
  if(OPENSSL_FOUND)
    target_link_libraries(grpcurl-clone protobuf-c-grpc-openssl)
    target_compile_definitions(grpcurl-clone PRIVATE HAVE_OPENSSL=1)
  endif()
  if(ZLIB_FOUND)
    target_link_libraries(grpcurl-clone protobuf-c-grpc-zlib)
    target_compile_definitions(grpcurl-clone PRIVATE HAVE_ZLIB=1)
  endif()
  if(ZSTD_FOUND)
    target_link_libraries(grpcurl-clone protobuf-c-grpc-zstd)
    target_compile_definitions(grpcurl-clone PRIVATE HAVE_ZSTD=1)
  endif()
  if(SNAPPY_FOUND)
    target_link_libraries(grpcurl-clone protobuf-c-grpc-snappy)
    target_compile_definitions(grpcurl-clone PRIVATE HAVE_SNAPPY=1)
  endif()
  if(TARGET libuv-server)
    add_test(NAME examples-grpcurl-clone
      COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/examples/grpcurl-clone/smoke-test.sh
              $<TARGET_FILE:libuv-server> $<TARGET_FILE:grpcurl-clone>)
    set_tests_properties(examples-grpcurl-clone PROPERTIES TIMEOUT 240)
  endif()
endif()

# a client of etcd (smoke-test.sh runs etcd in a container)
if(BUILD_EXAMPLES AND POLL_FOUND AND PROTOC AND PROTOC_GEN_C)
  file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/examples/etcd)
  grpc_protoc(examples/etcd etcd)
  add_executable(etcd-client examples/etcd/etcd-client.c
    ${CMAKE_CURRENT_BINARY_DIR}/examples/etcd/etcd.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/etcd/etcd.svc.pb-c.c)
  target_include_directories(etcd-client PRIVATE
    ${CMAKE_CURRENT_BINARY_DIR}/examples/etcd)
  target_link_libraries(etcd-client protobuf-c-grpc-poll)
  if(OPENSSL_FOUND)
    target_link_libraries(etcd-client protobuf-c-grpc-openssl)
    target_compile_definitions(etcd-client PRIVATE HAVE_OPENSSL=1)
  endif()
  # runs etcd in a container: skipped (exit 77) where there is no docker
  add_test(NAME examples-etcd
    COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/examples/etcd/smoke-test.sh
            $<TARGET_FILE:etcd-client>)
  set_tests_properties(examples-etcd PROPERTIES TIMEOUT 180 SKIP_RETURN_CODE 77)
endif()

# a file store, on the poll adapter
if(BUILD_EXAMPLES AND POLL_FOUND AND PROTOC AND PROTOC_GEN_C)
  file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/examples/files)
  grpc_protoc(examples/files files)
  foreach(prog server client-async client-sync)
    add_executable(files-${prog} examples/files/${prog}.c
      examples/files/common.c
      ${CMAKE_CURRENT_BINARY_DIR}/examples/files/files.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/files/files.svc.pb-c.c)
    target_include_directories(files-${prog} PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/examples/files
      ${CMAKE_CURRENT_BINARY_DIR}/examples/files)
    target_link_libraries(files-${prog} protobuf-c-grpc-poll)
  endforeach()
  add_test(NAME examples-files
    COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/examples/files/smoke-test.sh
            $<TARGET_FILE:files-server> $<TARGET_FILE:files-client-async>
            $<TARGET_FILE:files-client-sync>)
  set_tests_properties(examples-files PROPERTIES TIMEOUT 90)
endif()

# the smallest server and clients
if(BUILD_EXAMPLES AND PROTOC AND PROTOC_GEN_C)
  file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/examples/minimal)
  grpc_protoc(examples/minimal echo)
  foreach(prog server client-sync client-async)
    add_executable(minimal-${prog} examples/minimal/${prog}.c
      ${CMAKE_CURRENT_BINARY_DIR}/examples/minimal/echo.pb-c.c
      ${CMAKE_CURRENT_BINARY_DIR}/examples/minimal/echo.svc.pb-c.c)
    target_include_directories(minimal-${prog} PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/examples/minimal)
    target_link_libraries(minimal-${prog} protobuf-c-grpc)
  endforeach()
  if(BUILD_TESTS AND UNIX)
    add_test(NAME examples-minimal
      COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/t/minimal-example.sh $<TARGET_FILE:minimal-server>
        $<TARGET_FILE:minimal-client-sync> $<TARGET_FILE:minimal-client-async>)
    set_tests_properties(examples-minimal PROPERTIES TIMEOUT 60)
  endif()
endif()

# ops pages (/healthz, /metrics) on the gRPC server's own port
if(BUILD_EXAMPLES AND POLL_FOUND AND PROTOC AND PROTOC_GEN_C)
  file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/examples/metrics)
  grpc_protoc(examples/metrics echo)
  add_executable(metrics-server examples/metrics/metrics-server.c
    ${CMAKE_CURRENT_BINARY_DIR}/examples/metrics/echo.pb-c.c
    ${CMAKE_CURRENT_BINARY_DIR}/examples/metrics/echo.svc.pb-c.c)
  target_include_directories(metrics-server PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/examples/metrics)
  target_link_libraries(metrics-server protobuf-c-grpc-prometheus protobuf-c-grpc-poll)
  find_program(CURL_PROGRAM curl)
  if(CURL_PROGRAM)
    add_test(NAME examples-metrics
      COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/examples/metrics/smoke-test.sh $<TARGET_FILE:metrics-server>)
    set_tests_properties(examples-metrics PROPERTIES TIMEOUT 60)
  endif()
endif()

# the default I/O system
if(BUILD_TESTS AND PROTOC AND PROTOC_GEN_C)
  grpc_protoc(examples greeter)
  add_executable(test-main-loop t/main-loop.c
    ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
  target_include_directories(test-main-loop PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/examples)
  target_link_libraries(test-main-loop protobuf-c-grpc)
  add_test(NAME main-loop COMMAND test-main-loop)
  set_tests_properties(main-loop PROPERTIES TIMEOUT 30)
endif()

# gRPC in a thread of its own, on the poll adapter (no other dependencies)
if(BUILD_EXAMPLES AND POLL_FOUND AND PROTOC AND PROTOC_GEN_C)
  grpc_protoc(examples greeter)
  add_executable(background-rpc examples/background-rpc.c
    ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.pb-c.c ${CMAKE_CURRENT_BINARY_DIR}/examples/greeter.svc.pb-c.c)
  target_include_directories(background-rpc PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/examples
    ${CMAKE_CURRENT_BINARY_DIR}/examples)
  target_link_libraries(background-rpc protobuf-c-grpc-poll)
  if(OPENSSL_FOUND)
    target_link_libraries(background-rpc protobuf-c-grpc-openssl)
    target_compile_definitions(background-rpc PRIVATE HAVE_OPENSSL=1)
  endif()
  add_test(NAME examples-background-rpc COMMAND background-rpc)
  set_tests_properties(examples-background-rpc PROPERTIES TIMEOUT 60)
endif()
