/**
 * @file
 * OpenSSL adapter for protobuf-c-grpc (library: protobuf-c-grpc-openssl).
 * Works with any I/O system: it uses memory BIOs, never sockets.
 */
#ifndef PROTOBUF_C_GRPC_OPENSSL_H
#define PROTOBUF_C_GRPC_OPENSSL_H

#include <openssl/ssl.h>

#include <protobuf-c-grpc/protobuf-c-grpc-common.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Options for protobuf_c_grpc_secure_transport_system_new_openssl(). Like the
 * other options structs of this library, set `struct_size` to sizeof the
 * struct (the _INIT macro does) and leave the fields you do not use zeroed.
 *
 *   ProtobufCGrpcOpensslOptions o = PROTOBUF_C_GRPC_OPENSSL_OPTIONS_INIT;
 *   o.ctx = ctx;
 *   sts = protobuf_c_grpc_secure_transport_system_new_openssl(&o);
 */
typedef struct ProtobufCGrpcOpensslOptions {
	/** sizeof(ProtobufCGrpcOpensslOptions). */
	size_t struct_size;
	/** Required: the context the sessions are created from. */
	SSL_CTX *ctx;
	/**
	 * Servers: whether to ask clients for a certificate (mutual TLS). Any
	 * value but NONE sets the context's verify mode accordingly (and so
	 * replaces a verify callback set before); configure the trust roots
	 * that client certificates must chain to on the context, with
	 * SSL_CTX_load_verify_locations() or its X509 store, and, if clients
	 * need to be told which CAs are acceptable,
	 * SSL_CTX_set_client_CA_list(). With NONE (the default) the context's
	 * own verify mode is left alone, so SSL_CTX_set_verify() works too.
	 * Clients present a certificate if the context has one
	 * (SSL_CTX_use_certificate() and SSL_CTX_use_PrivateKey()).
	 */
	int client_auth;		/* a ProtobufCGrpcClientAuth */
	/**
	 * What the identity of a verified peer certificate is (see
	 * ProtobufCGrpcPeerIdentity). Both ends get one: a server for its
	 * client, a client for its server, when the certificate verified.
	 */
	int peer_identity;		/* a ProtobufCGrpcPeerIdentity */
} ProtobufCGrpcOpensslOptions;

#define PROTOBUF_C_GRPC_OPENSSL_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcOpensslOptions) }

/**
 * A secure transport system whose sessions are created from `options->ctx`
 * (the struct is not kept). It is
 * created floating: the first server or client to take it claims the creation
 * reference, and further ones share it. The
 * reference count of the context is incremented, so the caller may free its own
 * reference. Stops the program if it cannot (and
 * protobuf_c_grpc_secure_transport_system_try_new_openssl() takes no
 * reference when it fails).
 *
 * This modifies the context: it installs an ALPN selection callback that accepts
 * "h2" (replacing any you set), and raises the minimum protocol version to
 * TLS 1.2 if it was lower, as gRPC requires. Client sessions offer only "h2". Configure
 * certificates, keys, protocol versions and (for clients) trust roots and
 * verification on `ctx` as usual. Client sessions verify the peer against
 * `server_name` when the context has SSL_VERIFY_PEER set.
 */
ProtobufCGrpcSecureTransportSystem *
protobuf_c_grpc_secure_transport_system_new_openssl(
	const ProtobufCGrpcOpensslOptions *options);
/** protobuf_c_grpc_secure_transport_system_new_openssl(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcSecureTransportSystem *protobuf_c_grpc_secure_transport_system_try_new_openssl(
	const ProtobufCGrpcOpensslOptions *options, ProtobufCError *error);



#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_OPENSSL_H */
