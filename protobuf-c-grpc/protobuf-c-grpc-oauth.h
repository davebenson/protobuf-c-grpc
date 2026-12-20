/**
 * @file
 * OAuth 2.0 call credentials for clients (library: protobuf-c-grpc-oauth).
 *
 * Credentials that fetch an access token from an authorization server's token
 * endpoint (RFC 6749), keep it until shortly before it expires, and send it
 * with every call as "authorization: Bearer <token>". Only the client side is
 * here: what a server accepts depends on the backend, so servers keep using
 * ProtobufCGrpcServerAuth (see protobuf_c_grpc_server_auth_new_bearer()).
 *
 * The grant types differ in what they send, what they get back and what a
 * failure means, so each is handled on its own terms (ProtobufCGrpcOAuthGrant):
 *
 *   CLIENT_CREDENTIALS  the client is the resource owner (service to service).
 *                       The answer has no refresh token: when the access token
 *                       is about to expire the grant is simply asked again.
 *   METADATA_SERVER     there is no client to speak of: the token is whatever a
 *                       GET of `token_url` answers, with the headers given in
 *                       `request_headers`. This is how a workload gets a token
 *                       for the identity it runs as from the metadata server
 *                       of the cloud it runs in (Google Cloud's answers in the
 *                       form of an OAuth token response). Like CLIENT_CREDENTIALS
 *                       it is simply asked again before the token expires.
 *   JWT_BEARER          RFC 7523: the client proves itself with a signed JWT
 *                       (`make_assertion` makes a new one for every request)
 *                       instead of a secret, as a Google Cloud service account
 *                       does. No client id or secret. With `use_id_token` the
 *                       token that is kept is the answer's "id_token" (a JWT
 *                       for an audience, not an OAuth access token).
 *   REFRESH_TOKEN       the program holds a refresh token (from an interactive
 *                       login done elsewhere). The server may rotate it: a new
 *                       one in an answer replaces the old and is passed to
 *                       `on_refresh_token`, so that the program can store it. A
 *                       refresh token the server rejects (invalid_grant) is
 *                       dead for good: calls fail UNAUTHENTICATED rather than
 *                       hammering the server with it.
 *
 * Not (yet) here: the password grant (deprecated by OAuth 2.1), the device
 * code and authorization code grants (interactive), JWT client authentication.
 *
 * How the HTTP request gets made is a plugin, ProtobufCGrpcTokenTransport, so
 * the library needs no HTTP stack; protobuf_c_grpc_token_transport_new_curl()
 * is a ready-made one on libcurl.
 *
 * Behaviour, all on the loop's thread:
 *  - Calls that need a token while one is being fetched wait for that one
 *    fetch ("single flight"); a fresh token answers at once.
 *  - A token is renewed `refresh_leeway_s` before it expires (never earlier
 *    than half its lifetime), by the first call that needs it. If renewing
 *    fails while the old token is still good, that is used.
 *  - A failed fetch is not retried for `retry_backoff_ms`: calls in that time
 *    fail at once with the same error. Network trouble, 429 and 5xx answers
 *    are UNAVAILABLE (the client may retry); a refusal by the server
 *    (invalid_client, invalid_grant, ...) is UNAUTHENTICATED.
 *  - The token endpoint must be https unless `allow_insecure_http` (it gets
 *    the client's secret). Redirects are not followed.
 */
#ifndef PROTOBUF_C_GRPC_OAUTH_H
#define PROTOBUF_C_GRPC_OAUTH_H

#include <protobuf-c-grpc/protobuf-c-grpc-common.h>
#include "protobuf-c-grpc-auth.h"
#include "protobuf-c-grpc-http1.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Transport: one HTTP POST */

/** One request to a token endpoint: POST, form-encoded, or a GET (see `method`).
 *  Valid only during `post`: copy what you keep. */
typedef struct ProtobufCGrpcTokenRequest {
	/** sizeof(ProtobufCGrpcTokenRequest) in the library that made it. */
	size_t struct_size;
	/** The endpoint, "https://host/path" (or http:// if allowed). */
	const char *url;
	/** The value of the "authorization" header to send, or NULL for none. A
	 *  secret. */
	const char *authorization;
	/** The body, with content type application/x-www-form-urlencoded. May
	 *  hold secrets. Empty (not NULL) for a GET. */
	const char *body;
	/** "POST", or "GET": a GET has no body and no content type. NULL is
	 *  "POST" (as in transports written before this member). */
	const char *method;
	/** More headers to send, `n_headers` of them. */
	size_t n_headers;
	const ProtobufCGrpcHeader *headers;
} ProtobufCGrpcTokenRequest;

/**
 * The answer: the HTTP status and the response body (not NUL terminated;
 * `body_len` bytes, valid only during the call). If no HTTP answer could be
 * had (connection refused, timeout, TLS failure...), `http_status` is 0 and
 * the body is a NUL terminated description of the problem.
 */
typedef void (*ProtobufCGrpcTokenResponseFunc)(void *done_data, int http_status,
					      size_t body_len, const char *body);

typedef struct ProtobufCGrpcTokenTransport ProtobufCGrpcTokenTransport;
struct ProtobufCGrpcTokenTransport {
	/**
	 * Send `request` and call `done` exactly once, on the loop's thread
	 * (possibly before returning). Many requests may be outstanding.
	 */
	void (*post)(ProtobufCGrpcTokenTransport *self,
		     const ProtobufCGrpcTokenRequest *request,
		     ProtobufCGrpcTokenResponseFunc done, void *done_data);
	/** Free it, after every request has been answered. */
	void (*destroy)(ProtobufCGrpcTokenTransport *self);
};

/** Options of protobuf_c_grpc_token_transport_new_curl(). */
typedef struct ProtobufCGrpcCurlTransportOptions {
	/** sizeof(ProtobufCGrpcCurlTransportOptions). */
	size_t struct_size;
	/** Required: the I/O system of the loop the answers are delivered on,
	 *  which must have `run_in_background` or `post`. A reference is taken and released when the
	 *  transport is destroyed. */
	ProtobufCGrpcIoSystem *io;
	/** Total time allowed per request; 0 means 10 seconds. */
	unsigned timeout_ms;
	/** A file of CA certificates to trust instead of the system's, or
	 *  NULL. */
	const char *ca_file;
} ProtobufCGrpcCurlTransportOptions;

#define PROTOBUF_C_GRPC_CURL_TRANSPORT_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcCurlTransportOptions) }

/**
 * A transport on libcurl that runs each request in the background (so the
 * loop never blocks), with the I/O system's run_in_background(). Responses
 * over 1 MiB fail. Stops the program if it cannot, as when the library was
 * built without libcurl. It belongs to the credentials it is given to; if you never
 * give it to any, call its `destroy`.
 */
ProtobufCGrpcTokenTransport *protobuf_c_grpc_token_transport_new_curl(
	const ProtobufCGrpcCurlTransportOptions *options);
/** protobuf_c_grpc_token_transport_new_curl(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcTokenTransport *protobuf_c_grpc_token_transport_try_new_curl(
	const ProtobufCGrpcCurlTransportOptions *options, ProtobufCError *error);

/**
 * A transport on the library's own HTTP/1.1 client (protobuf-c-grpc-http1,
 * llhttp), which needs no libcurl and no threads: it connects, and does TLS,
 * on the I/O and TLS plugins of the loop it is made for. `options` is that of
 * protobuf_c_grpc_http1_request(): `io` is required, `secure_transport` is
 * needed for an https endpoint (which is what the token endpoint must be): it
 * verifies the server, so set it up with the roots to trust. Both are
 * referenced, and released when the transport is destroyed. Stops the program
 * if it cannot.
 */
ProtobufCGrpcTokenTransport *protobuf_c_grpc_token_transport_new_http1(
	const ProtobufCGrpcHttp1Options *options);
/** protobuf_c_grpc_token_transport_new_http1(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcTokenTransport *protobuf_c_grpc_token_transport_try_new_http1(
	const ProtobufCGrpcHttp1Options *options, ProtobufCError *error);

/* ------------------------------------------------------------------ */
/* Credentials */

typedef enum ProtobufCGrpcOAuthGrant {
	PROTOBUF_C_GRPC_OAUTH_CLIENT_CREDENTIALS = 1,
	PROTOBUF_C_GRPC_OAUTH_REFRESH_TOKEN = 2,
	PROTOBUF_C_GRPC_OAUTH_METADATA_SERVER = 3,
	PROTOBUF_C_GRPC_OAUTH_JWT_BEARER = 4
} ProtobufCGrpcOAuthGrant;

/** How the client proves who it is to the token endpoint (RFC 6749 2.3.1). */
typedef enum ProtobufCGrpcOAuthClientAuth {
	/** client_secret_basic: HTTP Basic with the id and secret (the
	 *  default, which every server must support). */
	PROTOBUF_C_GRPC_OAUTH_CLIENT_AUTH_BASIC = 0,
	/** client_secret_post: client_id and client_secret in the body. */
	PROTOBUF_C_GRPC_OAUTH_CLIENT_AUTH_POST = 1,
	/** A public client: just client_id in the body, no secret. */
	PROTOBUF_C_GRPC_OAUTH_CLIENT_AUTH_NONE = 2
} ProtobufCGrpcOAuthClientAuth;

/**
 * Options for protobuf_c_grpc_call_credentials_new_oauth(). Like the other
 * options structs, set `struct_size` (the _INIT macro does) and leave unused
 * fields zeroed. Strings are copied.
 */
typedef struct ProtobufCGrpcOAuthOptions {
	/** sizeof(ProtobufCGrpcOAuthOptions). */
	size_t struct_size;
	/** Required. */
	ProtobufCGrpcOAuthGrant grant;
	/** Required: how to reach the endpoint. Owned by the credentials from
	 *  the moment this call returns non-NULL; on failure it is untouched. */
	ProtobufCGrpcTokenTransport *transport;
	/** Required: the token endpoint URL. */
	const char *token_url;
	/** The client's id: required, except for REFRESH_TOKEN with a client
	 *  that needs none (CLIENT_AUTH_NONE). */
	const char *client_id;
	/** The client's secret: required unless CLIENT_AUTH_NONE. */
	const char *client_secret;
	/** Default CLIENT_AUTH_BASIC. */
	ProtobufCGrpcOAuthClientAuth client_auth;
	/** The scopes wanted, separated by spaces, or NULL for the server's
	 *  default. */
	const char *scope;
	/** More form parameters, such as "audience" or "resource", which servers
	 *  differ in. Names and values are encoded for you. */
	size_t n_extra_params;
	const ProtobufCGrpcHeader *extra_params;

	/** REFRESH_TOKEN: the refresh token to start with (required). */
	const char *refresh_token;
	/** REFRESH_TOKEN: optional. Called, on the loop's thread, with the new
	 *  refresh token whenever the server rotates it, so that it can be
	 *  stored (it replaces the old one, which the server will refuse from
	 *  then on). The string is valid only during the call. */
	void (*on_refresh_token)(void *user_data, const char *refresh_token);
	void *user_data;

	/** Renew this many seconds before expiry; 0 means 30. */
	unsigned refresh_leeway_s;
	/** The lifetime to assume when the server says none ("expires_in" is
	 *  optional); 0 means 3600 seconds. */
	unsigned default_lifetime_s;
	/** After a failed fetch, wait this long before trying again; 0 means
	 *  1000. */
	unsigned retry_backoff_ms;
	/** JWT_BEARER (required): returns the signed assertion, a NUL terminated
	 *  string from malloc() that the library wipes and frees; or NULL if it
	 *  cannot be made, which fails the fetch. Called, with `user_data`, on the
	 *  loop's thread for every request to the token endpoint. */
	char *(*make_assertion)(void *user_data);
	/** JWT_BEARER: keep the answer's "id_token" instead of its
	 *  "access_token". The answer then carries no lifetime: set
	 *  `default_lifetime_s` to what the issuer gives (Google: one hour). */
	bool use_id_token;
	/** Allow an http:// token endpoint (tests; never for real secrets, but
	 *  needed for a metadata server, which is on a link-local address and is
	 *  asked for no secret). */
	bool allow_insecure_http;
	/** METADATA_SERVER: headers to send with the GET, such as Google Cloud's
	 *  "Metadata-Flavor: Google". Names and values are copied. */
	size_t n_request_headers;
	const ProtobufCGrpcHeader *request_headers;
} ProtobufCGrpcOAuthOptions;

#define PROTOBUF_C_GRPC_OAUTH_OPTIONS_INIT { sizeof(ProtobufCGrpcOAuthOptions) }

/**
 * Credentials that send "authorization: Bearer <access token>", getting the
 * token as `options` say. Created floating, like the other credentials; they
 * are refused without TLS unless the client allows insecure credentials. The
 * first call fetches the first token. Stops the program if the options are
 * bad.
 *
 * The transport must be able to answer on the thread that makes the calls (the
 * loop's thread), where these credentials are only ever used.
 */
ProtobufCGrpcCallCredentials *protobuf_c_grpc_call_credentials_new_oauth(
	const ProtobufCGrpcOAuthOptions *options);
/** protobuf_c_grpc_call_credentials_new_oauth(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcCallCredentials *protobuf_c_grpc_call_credentials_try_new_oauth(
	const ProtobufCGrpcOAuthOptions *options, ProtobufCError *error);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_OAUTH_H */
