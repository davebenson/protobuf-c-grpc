/**
 * @file
 * Google Cloud service accounts as call credentials for clients (library:
 * protobuf-c-grpc-gcp, which needs OpenSSL for the RS256 signatures).
 *
 * A service account is a key pair: Google holds the public half, the program
 * the private half in a "key file" (JSON). The program proves who it is by
 * signing a JWT with it, and what it sends with its calls is made from that,
 * in one of three ways (ProtobufCGrpcGcpKind):
 *
 *   SELF_SIGNED_JWT  The signed JWT itself is the bearer token, for one
 *                    audience (the API's URL, "https://pubsub.googleapis.com/")
 *                    or a scope. Google's APIs accept it, and no request to a
 *                    token endpoint is made: it is how Google's own gRPC
 *                    libraries call Google APIs. Made locally and cached.
 *   ACCESS_TOKEN     The JWT is exchanged at the token endpoint (RFC 7523,
 *                    the "JWT bearer" grant of protobuf-c-grpc-oauth) for an
 *                    OAuth access token for the given scopes, which is cached
 *                    and renewed. For APIs that want an access token.
 *   ID_TOKEN         The same exchange, asking for an OpenID Connect ID token
 *                    for a `audience`: what your own services behind Cloud
 *                    Run, IAP or API Gateway check.
 *
 * Like the other credentials these are created floating, refused without TLS
 * unless the client allows insecure credentials, and never log the key or a
 * token. The private key is held in an OpenSSL key object; the key file's text
 * is wiped once it has been read.
 *
 * Everything runs on the loop's thread, like the other credentials; signing
 * (an RSA operation of a millisecond or so) happens there, once an hour.
 */
#ifndef PROTOBUF_C_GRPC_GCP_H
#define PROTOBUF_C_GRPC_GCP_H

#include <stdbool.h>
#include <stddef.h>

#include "protobuf-c-grpc-oauth.h"

#ifdef __cplusplus
extern "C" {
#endif

/** A service account key: who the account is and its private key. Opaque.
 *  Not thread safe (the credentials made from it keep their own references to
 *  what they need, so it may be freed once they are made). */
typedef struct ProtobufCGrpcGcpKey ProtobufCGrpcGcpKey;

/**
 * Read a key file's contents (a service account's, `"type": "service_account"`;
 * the user credentials of "gcloud auth application-default login" are a
 * different thing and are refused). Stops the program if it cannot; the
 * message never quotes the key.
 */
ProtobufCGrpcGcpKey *protobuf_c_grpc_gcp_key_from_json(size_t len, const char *json);
/** protobuf_c_grpc_gcp_key_from_json(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcGcpKey *protobuf_c_grpc_gcp_key_try_from_json(
	size_t len, const char *json, ProtobufCError *error);

/** The same, from the file at `path`. */
ProtobufCGrpcGcpKey *protobuf_c_grpc_gcp_key_from_file(const char *path);
/** protobuf_c_grpc_gcp_key_from_file(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcGcpKey *protobuf_c_grpc_gcp_key_try_from_file(const char *path, ProtobufCError *error);

/**
 * The key that Google's libraries find: the file named by the environment
 * variable GOOGLE_APPLICATION_CREDENTIALS. Stops the program if it is not set
 * or cannot be read.
 */
ProtobufCGrpcGcpKey *protobuf_c_grpc_gcp_key_from_environment(void);
/** protobuf_c_grpc_gcp_key_from_environment(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcGcpKey *protobuf_c_grpc_gcp_key_try_from_environment(ProtobufCError *error);

/** The account's email address, which is its name ("iss" of its JWTs). */
const char *protobuf_c_grpc_gcp_key_client_email(const ProtobufCGrpcGcpKey *key);
/** The project it belongs to; may be NULL. */
const char *protobuf_c_grpc_gcp_key_project_id(const ProtobufCGrpcGcpKey *key);

void protobuf_c_grpc_gcp_key_free(ProtobufCGrpcGcpKey *key);

typedef enum ProtobufCGrpcGcpKind {
	PROTOBUF_C_GRPC_GCP_SELF_SIGNED_JWT = 1,
	PROTOBUF_C_GRPC_GCP_ACCESS_TOKEN = 2,
	PROTOBUF_C_GRPC_GCP_ID_TOKEN = 3
} ProtobufCGrpcGcpKind;

typedef struct ProtobufCGrpcGcpOptions {
	/** sizeof(ProtobufCGrpcGcpOptions). */
	size_t struct_size;
	/** Required. */
	const ProtobufCGrpcGcpKey *key;
	ProtobufCGrpcGcpKind kind;
	/**
	 * SELF_SIGNED_JWT: the audience of the JWT, the URL of the API with no
	 * path to speak of ("https://pubsub.googleapis.com/"); give this or
	 * `scope`.
	 * ID_TOKEN: the audience the ID token is for (required), usually the
	 * service's URL.
	 * ACCESS_TOKEN: not used.
	 */
	const char *audience;
	/**
	 * ACCESS_TOKEN: the scopes wanted, separated by spaces (required), such
	 * as "https://www.googleapis.com/auth/devstorage.read_only".
	 * SELF_SIGNED_JWT: instead of `audience`.
	 * ID_TOKEN: not used.
	 */
	const char *scope;
	/** ACCESS_TOKEN and ID_TOKEN: how the token endpoint is reached, such
	 *  as protobuf_c_grpc_token_transport_new_http1(). Owned by the
	 *  credentials from the moment this call returns non-NULL; on failure
	 *  it is untouched. Not used by SELF_SIGNED_JWT. */
	ProtobufCGrpcTokenTransport *transport;
	/** Renew this many seconds before expiry; 0 means 300. */
	unsigned refresh_leeway_s;
	/** For tests: allow an http:// token endpoint (the key file names it). */
	bool allow_insecure_http;
	/** ACCESS_TOKEN and ID_TOKEN: use this instead of the key file's
	 *  "token_uri" (for tests, or a private endpoint). */
	const char *token_uri;
} ProtobufCGrpcGcpOptions;

#define PROTOBUF_C_GRPC_GCP_OPTIONS_INIT { sizeof(ProtobufCGrpcGcpOptions) }

/** The credentials. Stops the program if the options are bad. */
ProtobufCGrpcCallCredentials *protobuf_c_grpc_call_credentials_new_gcp(
	const ProtobufCGrpcGcpOptions *options);
/** protobuf_c_grpc_call_credentials_new_gcp(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcCallCredentials *protobuf_c_grpc_call_credentials_try_new_gcp(
	const ProtobufCGrpcGcpOptions *options, ProtobufCError *error);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_GCP_H */
