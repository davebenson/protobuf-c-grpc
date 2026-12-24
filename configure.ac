AC_PREREQ([2.63])

AC_INIT([protobuf-c-grpc],
        [0.1.0],
        [https://github.com/protobuf-c/protobuf-c/issues],
        [protobuf-c-grpc],
        [https://github.com/protobuf-c/protobuf-c])
AC_CONFIG_SRCDIR([protobuf-c-grpc/protobuf-c-grpc.c])
AC_CONFIG_AUX_DIR([build-aux])
AC_CONFIG_MACRO_DIR([m4])
AM_INIT_AUTOMAKE([foreign 1.11 -Wall -Wno-portability silent-rules subdir-objects])
AM_SILENT_RULES([yes])
AC_PROG_CC
AC_PROG_CXX
AC_USE_SYSTEM_EXTENSIONS
LT_INIT

PKG_PROG_PKG_CONFIG
PKG_INSTALLDIR

# The core is built against an *installed* libprotobuf-c and nghttp2-v2, so
# it can be released and packaged separately from protobuf-c itself.
PKG_CHECK_MODULES([PROTOBUF_C], [libprotobuf-c])
save_CPPFLAGS="$CPPFLAGS"
CPPFLAGS="$CPPFLAGS $PROTOBUF_C_CFLAGS"
# The streams, errors, services and their descriptors are this package's own;
# what it needs of protobuf-c is the map flag (and the descriptors of editions).
# protobuf-c 1.5.3 has what the registry is made of, and what JSON, text and the
# descriptor printer use for editions, json names and maps (see
# protobuf-c-grpc/protobuf-c-grpc-features.h): with an older one those are left
# out or do with the defaults, and the generated code of this package's own
# .proto files is the one that an older protoc-gen-c made (legacy/).
AC_MSG_CHECKING([whether protobuf-c is 1.5.3 or newer])
AC_COMPILE_IFELSE([AC_LANG_PROGRAM([[#include <protobuf-c/protobuf-c.h>
#if PROTOBUF_C_VERSION_NUMBER < 1005003
#error protobuf-c is older than 1.5.3
#endif]], [[return PROTOBUF_C_FIELD_FLAG_MAP;]])],
  [have_pbc_features=yes], [have_pbc_features=no])
AC_MSG_RESULT([$have_pbc_features])
AM_CONDITIONAL([PBC_FEATURES], [test "$have_pbc_features" = yes])
CPPFLAGS="$save_CPPFLAGS"
PKG_CHECK_MODULES([NGHTTP2V2], [libnghttp2v2])

# Optional adapter libraries; each can be packaged on its own.
AC_ARG_WITH([uv], AS_HELP_STRING([--without-uv], [do not build the libuv adapter]))
have_uv=no
AS_IF([test "x$with_uv" != xno],
      [PKG_CHECK_MODULES([LIBUV], [libuv], [have_uv=yes], [have_uv=no])])
AM_CONDITIONAL([WITH_UV], [test "$have_uv" = yes])

# Thread safe clients use pthread mutexes.
AC_SEARCH_LIBS([pthread_mutex_init], [pthread])
# the stress test takes a square root
AC_SEARCH_LIBS([sqrt], [m])

# The poll(2) adapter needs nothing but POSIX sockets, and is part of the core
# library (which runs the loop of synchronous clients with it).
AM_CONDITIONAL([WITH_POLL], [true])

# The epoll adapter (Linux only).
AC_ARG_WITH([epoll], AS_HELP_STRING([--without-epoll], [do not build the epoll adapter]))
have_epoll=no
AS_IF([test "x$with_epoll" != xno],
      [AC_CHECK_HEADER([sys/epoll.h], [have_epoll=yes])])
AM_CONDITIONAL([WITH_EPOLL], [test "$have_epoll" = yes])

# The io_uring adapter needs liburing (Linux only).
AC_ARG_WITH([uring], AS_HELP_STRING([--without-uring], [do not build the io_uring adapter]))
have_uring=no
AS_IF([test "x$with_uring" != xno],
      [PKG_CHECK_MODULES([LIBURING], [liburing], [have_uring=yes], [have_uring=no])])
AM_CONDITIONAL([WITH_URING], [test "$have_uring" = yes])

# The password checkers need crypt_r(3) or libsodium.
AC_ARG_WITH([password], AS_HELP_STRING([--without-password], [do not build the password checkers]))
have_crypt=no
have_sodium=no
PASSWORD_CPPFLAGS=
PASSWORD_LIBS=
AS_IF([test "x$with_password" != xno],
      [AC_CHECK_HEADER([crypt.h],
         [save_LIBS=$LIBS
          AC_SEARCH_LIBS([crypt_r], [crypt], [have_crypt=yes], [])
          AS_IF([test "$have_crypt" = yes],
                [PASSWORD_LIBS="$LIBS"
                 PASSWORD_CPPFLAGS="$PASSWORD_CPPFLAGS -DHAVE_CRYPT=1"])
          LIBS=$save_LIBS])
       PKG_CHECK_MODULES([LIBSODIUM], [libsodium], [have_sodium=yes], [have_sodium=no])
       AS_IF([test "$have_sodium" = yes],
             [PASSWORD_CPPFLAGS="$PASSWORD_CPPFLAGS -DHAVE_SODIUM=1 $LIBSODIUM_CFLAGS"
              PASSWORD_LIBS="$PASSWORD_LIBS $LIBSODIUM_LIBS"])])
AC_SUBST([PASSWORD_CPPFLAGS])
AC_SUBST([PASSWORD_LIBS])
AM_CONDITIONAL([WITH_PASSWORD], [test "$have_crypt" = yes -o "$have_sodium" = yes])

# The OAuth credentials need nothing; their curl transport needs libcurl.
AC_ARG_WITH([oauth], AS_HELP_STRING([--without-oauth], [do not build the OAuth credentials]))
have_curl=no
OAUTH_CPPFLAGS=
OAUTH_LIBS=
have_oauth=no
AS_IF([test "x$with_oauth" != xno],
      [have_oauth=yes
       PKG_CHECK_MODULES([LIBCURL], [libcurl], [have_curl=yes], [have_curl=no])
       AS_IF([test "$have_curl" = yes],
             [OAUTH_CPPFLAGS="-DHAVE_CURL=1 $LIBCURL_CFLAGS"
              OAUTH_LIBS="$LIBCURL_LIBS"])])
AC_SUBST([OAUTH_CPPFLAGS])
AC_SUBST([OAUTH_LIBS])
AM_CONDITIONAL([WITH_OAUTH], [test "$have_oauth" = yes])

# The ProtobufCDispatch adapter needs protobuf-c-rpc with prepare functions.
AC_ARG_WITH([dispatch], AS_HELP_STRING([--without-dispatch], [do not build the ProtobufCDispatch adapter]))
have_dispatch=no
AS_IF([test "x$with_dispatch" != xno],
      [PKG_CHECK_MODULES([PROTOBUF_C_RPC], [libprotobuf-c-rpc], [have_dispatch=yes], [have_dispatch=no])
       AS_IF([test "$have_dispatch" = yes],
             [save_CPPFLAGS=$CPPFLAGS
              CPPFLAGS="$CPPFLAGS $PROTOBUF_C_RPC_CFLAGS $PROTOBUF_C_CFLAGS"
              AC_CHECK_DECL([protobuf_c_rpc_dispatch_add_prepare],
                            [], [have_dispatch=no],
                            [[#include <protobuf-c-rpc/protobuf-c-rpc-dispatch.h>]])
              CPPFLAGS=$save_CPPFLAGS
              AS_IF([test "$have_dispatch" = no],
                    [AC_MSG_NOTICE([protobuf-c-rpc has no prepare functions: not building the dispatch adapter])])])])
AM_CONDITIONAL([WITH_DISPATCH], [test "$have_dispatch" = yes])

# The GLib adapter needs GLib 2.36 (g_source_add_unix_fd).
AC_ARG_WITH([glib], AS_HELP_STRING([--without-glib], [do not build the GLib main-loop adapter]))
have_glib=no
AS_IF([test "x$with_glib" != xno],
      [PKG_CHECK_MODULES([GLIB], [glib-2.0 >= 2.36 gio-2.0], [have_glib=yes], [have_glib=no])])
AM_CONDITIONAL([WITH_GLIB], [test "$have_glib" = yes])

AC_ARG_WITH([openssl], AS_HELP_STRING([--without-openssl], [do not build the OpenSSL adapter]))
have_openssl=no
AS_IF([test "x$with_openssl" != xno],
      [PKG_CHECK_MODULES([OPENSSL], [openssl], [have_openssl=yes], [have_openssl=no])])
AM_CONDITIONAL([WITH_OPENSSL], [test "$have_openssl" = yes])

AC_ARG_WITH([zlib], AS_HELP_STRING([--without-zlib], [do not build the zlib compression plugin]))
have_zlib=no
AS_IF([test "x$with_zlib" != xno],
      [PKG_CHECK_MODULES([ZLIB], [zlib], [have_zlib=yes], [have_zlib=no])])
AM_CONDITIONAL([WITH_ZLIB], [test "$have_zlib" = yes])

AC_ARG_WITH([protovalidate], AS_HELP_STRING([--without-protovalidate], [do not build the protovalidate adapter]))
have_protovalidate=no
PV_PLUGIN=
AS_IF([test "x$with_protovalidate" != xno],
      [PKG_CHECK_MODULES([PROTOVALIDATE], [libprotobuf-c-protovalidate], [have_protovalidate=yes], [have_protovalidate=no])])
AS_IF([test "$have_protovalidate" = yes],
      [PV_PLUGIN=`$PKG_CONFIG --variable=plugin libprotobuf-c-protovalidate`
       PV_PROTODIR=`$PKG_CONFIG --variable=protodir libprotobuf-c-protovalidate`
       test -x "$PV_PLUGIN" || PV_PLUGIN=])
AC_SUBST([PV_PLUGIN])
AC_SUBST([PV_PROTODIR])
AM_CONDITIONAL([WITH_PROTOVALIDATE], [test "$have_protovalidate" = yes])
AC_ARG_WITH([zstd], AS_HELP_STRING([--without-zstd], [do not build the zstd compression plugin]))
have_zstd=no
AS_IF([test "x$with_zstd" != xno],
      [PKG_CHECK_MODULES([ZSTD], [libzstd], [have_zstd=yes], [have_zstd=no])])
AM_CONDITIONAL([WITH_ZSTD], [test "$have_zstd" = yes])

AC_ARG_WITH([snappy], AS_HELP_STRING([--without-snappy], [do not build the snappy compression plugin]))
have_snappy=no
AS_IF([test "x$with_snappy" != xno],
      [AC_CHECK_HEADER([snappy-c.h],
         [AC_CHECK_LIB([snappy], [snappy_compress], [have_snappy=yes; SNAPPY_LIBS=-lsnappy])])])
AC_SUBST([SNAPPY_LIBS])
AM_CONDITIONAL([WITH_SNAPPY], [test "$have_snappy" = yes])

AC_ARG_WITH([gnutls], AS_HELP_STRING([--without-gnutls], [do not build the GnuTLS adapter]))
have_gnutls=no
AS_IF([test "x$with_gnutls" != xno],
      [PKG_CHECK_MODULES([GNUTLS], [gnutls], [have_gnutls=yes], [have_gnutls=no])])
AM_CONDITIONAL([WITH_GNUTLS], [test "$have_gnutls" = yes])

# Tests and examples are generated with protoc and protoc-gen-c.
AC_ARG_WITH([protoc], AS_HELP_STRING([--with-protoc=PATH], [protoc used to build tests]))
AC_ARG_WITH([protoc-gen-c], AS_HELP_STRING([--with-protoc-gen-c=PATH], [protoc-gen-c used to build tests]))
AS_IF([test "x$with_protoc" != x], [PROTOC="$with_protoc"], [AC_PATH_PROG([PROTOC], [protoc])])
AS_IF([test "x$with_protoc_gen_c" != x], [PROTOC_GEN_C="$with_protoc_gen_c"], [AC_PATH_PROG([PROTOC_GEN_C], [protoc-gen-c])])
AC_SUBST([PROTOC])
# the generator of the configuration server example (examples/config-server/gen-services.py)
AC_PATH_PROG([PYTHON3], [python3])
AC_SUBST([PROTOC_GEN_C])

# The code of services is made by protoc-gen-c-svc: the one given, or the one
# built here (it needs a C++ compiler and libprotoc).
AC_ARG_WITH([protoc-gen-c-svc], AS_HELP_STRING([--with-protoc-gen-c-svc=PATH], [protoc-gen-c-svc used to build tests (default: build it)]))
have_svc_generator=no
PROTOC_GEN_C_SVC_DEP=
AS_IF([test "x$with_protoc_gen_c_svc" != x],
      [PROTOC_GEN_C_SVC="$with_protoc_gen_c_svc"],
      [PKG_CHECK_MODULES([PROTOBUF], [protobuf >= 3.12.0], [have_protobuf=yes], [have_protobuf=no])
       AS_IF([test "$have_protobuf" = yes -a -n "$PROTOC"],
             [AC_PROG_CXX
              save_CPPFLAGS="$CPPFLAGS"
              save_CXXFLAGS="$CXXFLAGS"
              CPPFLAGS="$CPPFLAGS $PROTOBUF_CFLAGS -std=c++17"
              CXXFLAGS="$CXXFLAGS -std=c++17"
              AC_LANG_PUSH([C++])
              AC_CHECK_HEADER([google/protobuf/compiler/plugin.h], [have_svc_generator=yes], [], [])
              AC_LANG_POP([C++])
              CPPFLAGS="$save_CPPFLAGS"
              CXXFLAGS="$save_CXXFLAGS"])
       AS_IF([test "$have_svc_generator" = yes],
             [PKG_CHECK_VAR([PROTOBUF_C_INCLUDEDIR], [libprotobuf-c], [includedir])
              PKG_CHECK_VAR([PROTOBUF_INCLUDEDIR], [protobuf], [includedir])
              PROTOC_GEN_C_SVC='$(abs_top_builddir)/protoc-gen-c-svc$(EXEEXT)'
              PROTOC_GEN_C_SVC_DEP='protoc-gen-c-svc$(EXEEXT)'],
             [AC_PATH_PROG([PROTOC_GEN_C_SVC], [protoc-gen-c-svc])])])
AC_SUBST([PROTOC_GEN_C_SVC])
AC_SUBST([PROTOC_GEN_C_SVC_DEP])
AC_SUBST([PROTOBUF_C_INCLUDEDIR])
AC_SUBST([PROTOBUF_INCLUDEDIR])
AM_CONDITIONAL([BUILD_SVC_GENERATOR], [test "$have_svc_generator" = yes])# gRPC C++ is optional: with it, the stress test can run its server or its
# clients on gRPC C++ (needs the protoc and grpc_cpp_plugin of the same
# installation as libgrpc++ and libprotobuf).
AC_ARG_WITH([grpcpp], AS_HELP_STRING([--without-grpcpp], [do not build the gRPC C++ side of the stress test]))
have_grpcpp=no
AS_IF([test "x$with_grpcpp" != xno],
      [PKG_CHECK_MODULES([GRPCPP], [grpc++ protobuf], [have_grpcpp=yes], [have_grpcpp=no])
       AS_IF([test "$have_grpcpp" = yes],
             [grpcpp_prefix=`$PKG_CONFIG --variable=prefix grpc++`
              AC_PATH_PROG([GRPCPP_PROTOC], [protoc], [], [$grpcpp_prefix/bin])
              AC_PATH_PROG([GRPCPP_PLUGIN], [grpc_cpp_plugin], [], [$grpcpp_prefix/bin])
              AS_IF([test -z "$GRPCPP_PROTOC" -o -z "$GRPCPP_PLUGIN"], [have_grpcpp=no])])])
AM_CONDITIONAL([BUILD_STRESS_CPP],
               [test "$have_grpcpp" = yes -a -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC"])
AC_ARG_ENABLE([examples], AS_HELP_STRING([--disable-examples], [do not build the libuv examples]))
AM_CONDITIONAL([BUILD_TESTS], [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC"])
AM_CONDITIONAL([BUILD_CONFIG_SERVICE_TESTS], [test -n "$PYTHON3" -a -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC"])
AM_CONDITIONAL([BUILD_ENDPOINTS_TEST],
               [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC" -a "$have_uv" = yes -a "$have_openssl" = yes])
AM_CONDITIONAL([BUILD_PROTOVALIDATE_TESTS],
               [test "$have_protovalidate" = yes -a -n "$PV_PLUGIN" -a -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC"])
AM_CONDITIONAL([BUILD_POLL_TESTS],
               [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC" -a "x$with_poll" != xno])
AM_CONDITIONAL([BUILD_POLL_ENDPOINTS_TEST],
               [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC" -a "x$with_poll" != xno -a "$have_openssl" = yes])
AM_CONDITIONAL([BUILD_PASSWORD_TESTS],
               [test \( "$have_crypt" = yes -o "$have_sodium" = yes \) -a "x$with_poll" != xno])
# the tests of the text formats: .proto files turned into C; the well-known
# types come with protoc, in the include directory beside its bin directory
PROTOC_INCLUDE=
AS_IF([test -n "$PROTOC"],
      [protoc_include=`dirname "$PROTOC"`/../include
       AS_IF([test -f "$protoc_include/google/protobuf/any.proto"], [PROTOC_INCLUDE=$protoc_include])])
AC_SUBST([PROTOC_INCLUDE])
# editions need a protoc of version 27 or newer (for the descriptor set tests)
protoc_major=0
AS_IF([test -n "$PROTOC"],
      [protoc_major=`"$PROTOC" --version 2>/dev/null | sed -n 's/^[[^0-9]]*\([[0-9]][[0-9]]*\)\..*/\1/p'`
       AS_IF([test -n "$protoc_major"], [], [protoc_major=0])])
AM_CONDITIONAL([PROTOC_EDITIONS], [test "$protoc_major" -ge 27])
AM_CONDITIONAL([BUILD_REGISTRY_TESTS], [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC" -a "$have_pbc_features" = yes])
AM_CONDITIONAL([BUILD_FORMAT_TESTS], [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a "$have_pbc_features" = yes])
AM_CONDITIONAL([BUILD_WKT_TESTS], [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_INCLUDE"])
AM_CONDITIONAL([BUILD_GCP],
               [test "$have_oauth" = yes -a "$have_openssl" = yes])
AM_CONDITIONAL([BUILD_HTTP1_TEST],
               [test "$have_oauth" = yes -a "$have_openssl" = yes -a "x$with_poll" != xno])
AM_CONDITIONAL([BUILD_OAUTH_CURL_TEST],
               [test "$have_oauth" = yes -a "$have_curl" = yes -a "x$with_poll" != xno])
AM_CONDITIONAL([BUILD_EPOLL_TESTS],
               [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC" -a "$have_epoll" = yes])
AM_CONDITIONAL([BUILD_EPOLL_ENDPOINTS_TEST],
               [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC" -a "$have_epoll" = yes -a "$have_openssl" = yes])
AM_CONDITIONAL([BUILD_EPOLL_GNUTLS_ENDPOINTS_TEST],
               [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC" -a "$have_epoll" = yes -a "$have_gnutls" = yes])
AM_CONDITIONAL([BUILD_URING_TESTS],
               [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC" -a "$have_uring" = yes])
AM_CONDITIONAL([BUILD_URING_ENDPOINTS_TEST],
               [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC" -a "$have_uring" = yes -a "$have_openssl" = yes])
AM_CONDITIONAL([BUILD_URING_GNUTLS_ENDPOINTS_TEST],
               [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC" -a "$have_uring" = yes -a "$have_gnutls" = yes])
AM_CONDITIONAL([BUILD_DISPATCH_TESTS],
               [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC" -a "$have_dispatch" = yes])
AM_CONDITIONAL([BUILD_DISPATCH_ENDPOINTS_TEST],
               [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC" -a "$have_dispatch" = yes -a "$have_openssl" = yes])
AM_CONDITIONAL([BUILD_GLIB_TESTS],
               [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC" -a "$have_glib" = yes])
AM_CONDITIONAL([BUILD_GLIB_ENDPOINTS_TEST],
               [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC" -a "$have_glib" = yes -a "$have_openssl" = yes])
AM_CONDITIONAL([BUILD_GLIB_GNUTLS_ENDPOINTS_TEST],
               [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC" -a "$have_glib" = yes -a "$have_gnutls" = yes])
AM_CONDITIONAL([BUILD_GNUTLS_ENDPOINTS_TEST],
               [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC" -a "$have_gnutls" = yes -a "$have_uv" = yes])
AM_CONDITIONAL([BUILD_POLL_GNUTLS_ENDPOINTS_TEST],
               [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC" -a "$have_gnutls" = yes -a "x$with_poll" != xno])
AM_CONDITIONAL([BUILD_DISPATCH_GNUTLS_ENDPOINTS_TEST],
               [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC" -a "$have_gnutls" = yes -a "$have_dispatch" = yes])
AM_CONDITIONAL([BUILD_TLS_INTEROP_TEST], [test "$have_openssl" = yes -a "$have_gnutls" = yes])
AM_CONDITIONAL([BUILD_UV_TESTS],
               [test -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC" -a "$have_uv" = yes])
AM_CONDITIONAL([BUILD_EXAMPLES],
               [test "x$enable_examples" != xno -a "$have_uv" = yes -a -n "$PROTOC" -a -n "$PROTOC_GEN_C" -a -n "$PROTOC_GEN_C_SVC"])
AM_CONDITIONAL([EXAMPLES_OPENSSL], [test "$have_openssl" = yes])

AC_CONFIG_FILES([Makefile libprotobuf-c-grpc-lb.pc libprotobuf-c-grpc-protovalidate.pc libprotobuf-c-grpc.pc libprotobuf-c-grpc-uv.pc libprotobuf-c-grpc-uring.pc libprotobuf-c-grpc-password.pc libprotobuf-c-grpc-oauth.pc libprotobuf-c-grpc-http1.pc libprotobuf-c-grpc-gcp.pc libprotobuf-c-grpc-dispatch.pc libprotobuf-c-grpc-glib.pc libprotobuf-c-grpc-openssl.pc libprotobuf-c-grpc-gnutls.pc libprotobuf-c-grpc-zlib.pc libprotobuf-c-grpc-zstd.pc libprotobuf-c-grpc-snappy.pc libprotobuf-c-grpc-prometheus.pc libprotobuf-c-grpc-otlp.pc libprotobuf-c-grpc-service-config.pc libprotobuf-c-grpc-health.pc])
AC_OUTPUT
