/**
 * @file
 * Authentication for protobuf-c-grpc: call credentials for clients and an
 * authenticator for servers. Both are plugin objects like the I/O and TLS
 * systems: embed the base struct as the first member of your own and fill in
 * the function pointers. The core only ever passes them what a call looks
 * like (ProtobufCGrpcAuthCallInfo) and, on the server, the request headers it
 * asked for; no message is involved, so the decision is made before any
 * request data is parsed.
 *
 * Both hooks are asynchronous: they report their result by calling the `done`
 * function they are given, which may be done before the hook returns (the
 * fast path, which costs nothing extra) or later, for example after fetching
 * or refreshing a token. `done` is called exactly once, always from the
 * thread that runs the event loop, and the strings and arrays passed to a hook
 * are valid only until it returns: copy what you need to keep. A plugin that
 * works in other threads must post its answer back to the loop (see
 * ProtobufCGrpcIoSystem::post).
 *
 * Credentials and the contents of headers are secrets: the library never logs
 * them, and sends credential headers with HPACK's "never index" flag.
 */
#ifndef PROTOBUF_C_GRPC_AUTH_H
#define PROTOBUF_C_GRPC_AUTH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <protobuf-c/protobuf-c.h>
#include <protobuf-c-grpc/protobuf-c-grpc-svc.h>

#include "protobuf-c-grpc-io.h"

#ifdef __cplusplus
extern "C" {
#endif

/** One HTTP/2 header (a gRPC metadata entry). Names are lower case. */
typedef struct ProtobufCGrpcHeader {
	const char *name;
	const char *value;
} ProtobufCGrpcHeader;

/** What a call is, as told to authentication plugins (authenticators and
 *  call credentials). Valid only during the hook. */
typedef struct ProtobufCGrpcAuthCallInfo {
	/** sizeof(ProtobufCGrpcAuthCallInfo) in the library that made it: fields
	 *  are only ever added at the end, so read a field only if
	 *  struct_size covers it. */
	size_t struct_size;
	const ProtobufCSvcDescriptor *service;
	const ProtobufCSvcMethodDescriptor *method;
	/** Server side: the identity of the TLS client if its certificate
	 *  was verified (see ProtobufCGrpcClientAuth and
	 *  ProtobufCGrpcPeerIdentity), else NULL, as for a cleartext
	 *  connection or a client without a certificate. Always NULL on the
	 *  client side. */
	const char *peer;
	/** Client side: the call's ID, as `begin_call` is told it (and
	 *  protobuf_c_grpc_client_call_next_id() foretells it), so that
	 *  credentials can find what the program has noted about the call.
	 *  0 on a server. */
	int64_t call_id;
} ProtobufCGrpcAuthCallInfo;

/* ------------------------------------------------------------------ */
/* Clients: call credentials */

/**
 * The result of ProtobufCGrpcCallCredentials::get. `status` is
 * PROTOBUF_C_ERROR_OK (0) with the `headers` to send with the call, or an
 * error status (typically UNAUTHENTICATED or UNAVAILABLE) and a `message`,
 * which fails the call. Header names must be lower case, must not start with
 * ':' or "grpc-", and are not to be content-type, te or user-agent; a bad
 * header fails the call with INTERNAL. The library copies the headers during
 * the call to `done`; they need only live that long.
 */
typedef void (*ProtobufCGrpcCredentialsDone)(
	void *done_data, ProtobufCErrorCode status, const char *message,
	size_t n_headers, const ProtobufCGrpcHeader *headers);

typedef struct ProtobufCGrpcCallCredentials ProtobufCGrpcCallCredentials;
struct ProtobufCGrpcCallCredentials {
	/**
	 * Supply the headers for one call that is about to start (at most
	 * once per call; the call waits for the answer, and its deadline keeps
	 * running meanwhile). `io` is the client's I/O system, for timers and
	 * the like. `info` is valid only until `get` returns (copy what you
	 * need to keep).
	 */
	void (*get)(ProtobufCGrpcCallCredentials *self,
		    ProtobufCGrpcIoSystem *io,
		    const ProtobufCGrpcAuthCallInfo *info,
		    ProtobufCGrpcCredentialsDone done, void *done_data);
	/**
	 * Optional. Release one reference, freeing the object with the last.
	 * Called when the client is freed; requests that are still
	 * outstanding must still be answered (or dropped, which leaks the
	 * call's memory).
	 */
	void (*destroy)(ProtobufCGrpcCallCredentials *self);
	/** Optional. Take one reference; floating, as for
	 *  ProtobufCGrpcIoSystem::ref. */
	void (*ref)(ProtobufCGrpcCallCredentials *self);
};

/* ------------------------------------------------------------------ */
/* Servers: authenticator */

/**
 * The verdict of ProtobufCGrpcServerAuth::check. PROTOBUF_C_ERROR_OK lets
 * the call proceed; `principal` is then an optional identity (a user name, say)
 * that the handler can read with protobuf_c_grpc_invocation_principal() (see
 * protobuf_c_grpc_current_invocation()).
 * Any other status (UNAUTHENTICATED, PERMISSION_DENIED...) ends the call with
 * that status and `message`; the handler is never invoked.
 */
typedef void (*ProtobufCGrpcAuthDone)(void *done_data,
				       ProtobufCErrorCode status,
				       const char *message,
				       const char *principal);

typedef struct ProtobufCGrpcServerAuth ProtobufCGrpcServerAuth;
struct ProtobufCGrpcServerAuth {
	/**
	 * Which request headers `check` wants to see, by lower case name.
	 * NULL (with n_header_names 0) means just "authorization". Read when
	 * the server is created.
	 */
	size_t n_header_names;
	const char *const *header_names;
	/**
	 * Decide whether a call may proceed, once its request headers are in
	 * and its method is known (unknown methods are answered
	 * UNIMPLEMENTED without asking). `headers` holds the requested
	 * headers that the request had, possibly none. While the answer is
	 * outstanding the library holds back the request's data, which flow
	 * control limits to one window, and the call's deadline keeps running.
	 *
	 * `info`, `headers` and everything they point to (names, values) are
	 * valid only until `check` returns, even if the answer comes later:
	 * copy what you need to keep. (`info->service` and `info->method`
	 * describe static data and stay valid; `info->peer` does not.)
	 */
	void (*check)(ProtobufCGrpcServerAuth *self,
		      const ProtobufCGrpcAuthCallInfo *info,
		      size_t n_headers, const ProtobufCGrpcHeader *headers,
		      ProtobufCGrpcAuthDone done, void *done_data);
	/** Optional; see ProtobufCGrpcCallCredentials::destroy. */
	void (*destroy)(ProtobufCGrpcServerAuth *self);
	/** Optional; see ProtobufCGrpcCallCredentials::ref. */
	void (*ref)(ProtobufCGrpcServerAuth *self);
};

/* ------------------------------------------------------------------ */
/* Ready-made implementations (no dependencies) */

/** Options for protobuf_c_grpc_call_credentials_new_bearer(). */
typedef struct ProtobufCGrpcBearerCredentialsOptions {
	/** sizeof(ProtobufCGrpcBearerCredentialsOptions). */
	size_t struct_size;
	/** Required: the token; copied. */
	const char *token;
} ProtobufCGrpcBearerCredentialsOptions;

#define PROTOBUF_C_GRPC_BEARER_CREDENTIALS_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcBearerCredentialsOptions) }

/**
 * Credentials that send "authorization: Bearer <token>" with every call.
 * Created floating, like the I/O systems.
 * Stops the program if it cannot.
 */
ProtobufCGrpcCallCredentials *protobuf_c_grpc_call_credentials_new_bearer(
	const ProtobufCGrpcBearerCredentialsOptions *options);
/** protobuf_c_grpc_call_credentials_new_bearer(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcCallCredentials *protobuf_c_grpc_call_credentials_try_new_bearer(
	const ProtobufCGrpcBearerCredentialsOptions *options, ProtobufCError *error);

/** Options for protobuf_c_grpc_call_credentials_new_basic(). */
typedef struct ProtobufCGrpcBasicCredentialsOptions {
	/** sizeof(ProtobufCGrpcBasicCredentialsOptions). */
	size_t struct_size;
	/** Required: the user name, which must not contain ':'; copied. */
	const char *username;
	/** Required: the password; copied. */
	const char *password;
} ProtobufCGrpcBasicCredentialsOptions;

#define PROTOBUF_C_GRPC_BASIC_CREDENTIALS_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcBasicCredentialsOptions) }

/**
 * Credentials that send "authorization: Basic <base64(user:password)>" (RFC
 * 7617) with every call. Like all call credentials they are refused without
 * TLS unless the client allows insecure credentials: basic authentication
 * sends the password itself. Created floating. Stops the program if it
 * cannot (a user name may not contain ':').
 *
 * There is no server counterpart: a server decides with a
 * ProtobufCGrpcServerAuth of its own that watches "authorization".
 */
ProtobufCGrpcCallCredentials *protobuf_c_grpc_call_credentials_new_basic(
	const ProtobufCGrpcBasicCredentialsOptions *options);
/** protobuf_c_grpc_call_credentials_new_basic(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcCallCredentials *protobuf_c_grpc_call_credentials_try_new_basic(
	const ProtobufCGrpcBasicCredentialsOptions *options, ProtobufCError *error);

/**
 * Checks a bearer token. Called with the token from the request (the
 * "authorization" header without its "Bearer " prefix); answer through `done`,
 * now or later. `token` and `info` are valid only until this function
 * returns, even if the answer comes later: copy what you need to keep.
 */
typedef void (*ProtobufCGrpcBearerVerifyFunc)(
	void *user_data, const char *token, const ProtobufCGrpcAuthCallInfo *info,
	ProtobufCGrpcAuthDone done, void *done_data);

/** Options for protobuf_c_grpc_server_auth_new_bearer(). */
typedef struct ProtobufCGrpcBearerAuthOptions {
	/** sizeof(ProtobufCGrpcBearerAuthOptions). */
	size_t struct_size;
	/** Required. */
	ProtobufCGrpcBearerVerifyFunc verify;
	void *user_data;
	/** Optional: called with `user_data` when the authenticator is
	 *  destroyed. */
	void (*free_user_data)(void *user_data);
} ProtobufCGrpcBearerAuthOptions;

#define PROTOBUF_C_GRPC_BEARER_AUTH_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcBearerAuthOptions) }

/**
 * An authenticator for bearer tokens: a call with no "authorization: Bearer
 * ..." header is answered UNAUTHENTICATED without calling `verify`, the others
 * are decided by it. Created floating.
 * Stops the program if it cannot.
 */
ProtobufCGrpcServerAuth *protobuf_c_grpc_server_auth_new_bearer(
	const ProtobufCGrpcBearerAuthOptions *options);
/** protobuf_c_grpc_server_auth_new_bearer(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcServerAuth *protobuf_c_grpc_server_auth_try_new_bearer(
	const ProtobufCGrpcBearerAuthOptions *options, ProtobufCError *error);

/* ------------------------------------------------------------------ */
/* Servers: authorizers and basic authentication */

/**
 * An authorizer decides whether an authenticated caller may make a call: the
 * "what is this caller allowed to do" half that comes after "who is it". It
 * is a function plus the data that tells it about the caller (a role, a list
 * of permitted methods, a connection to a policy service...), which the
 * authenticator that knows the caller hands it.
 *
 * Answer through `done`, exactly once, now or later (from the loop thread):
 * PROTOBUF_C_ERROR_OK to allow the call, else PERMISSION_DENIED (or another
 * status) and a message. `principal` may be NULL, or replace the identity the
 * authenticator found. Answering before returning is the fast path and costs
 * nothing extra. `info` is valid only until the function returns, like the
 * arguments of ProtobufCGrpcServerAuth::check.
 */
typedef void (*ProtobufCGrpcAuthorizerFunc)(
	const ProtobufCGrpcAuthCallInfo *info, void *authorizer_data,
	ProtobufCGrpcAuthDone done, void *done_data);

/** The answer of ProtobufCGrpcPasswordChecker::check: true if it matches. */
typedef void (*ProtobufCGrpcCheckPasswordDone)(void *done_data, bool matches);

/**
 * Checks passwords against the hashed form stored for a user. A plugin object
 * like the others of this file: embed the struct as the first member of your
 * own (to keep a thread pool, a cost setting... in it) and fill in the
 * function pointers. A checker that needs no state can be one static object
 * with a NULL `destroy`.
 */
typedef struct ProtobufCGrpcPasswordChecker ProtobufCGrpcPasswordChecker;
struct ProtobufCGrpcPasswordChecker {
	/** Optional: what the hash is, for logs and messages ("bcrypt",
	 *  "argon2id", "plain"...). Must stay valid as long as the checker. */
	const char *name;
	/**
	 * Check `password` against `hashed_password`, in whatever format
	 * that is: any hash (bcrypt, scrypt, argon2, PBKDF2...). Hashes that
	 * are slow on purpose should run somewhere else, such as a thread
	 * pool, and answer through `done` later, on the loop thread (an I/O
	 * system's `post` brings a result back to it): the loop keeps serving
	 * meanwhile. Answering before returning is the fast path. `done` is
	 * called exactly once. `password` and `hashed_password` are valid
	 * only until this function returns: copy them to keep them.
	 */
	void (*check)(ProtobufCGrpcPasswordChecker *self,
		      const char *password, const char *hashed_password,
		      ProtobufCGrpcCheckPasswordDone done, void *done_data);
	/** Optional. Frees the checker. Called once, when the authenticator
	 *  it was given to is destroyed, and not until every check that is
	 *  still outstanding has answered. */
	void (*destroy)(ProtobufCGrpcPasswordChecker *self);
};

/**
 * A ready-made checker for tests and development: the "hashed" password is
 * the password itself, compared in constant time. Do not store plain
 * passwords. A static object: no need to destroy it.
 */
ProtobufCGrpcPasswordChecker *protobuf_c_grpc_password_checker_plain(void);

/** One user of a basic-authentication server. */
typedef struct ProtobufCGrpcBasicAuthUser {
	/** Required, must not contain ':'; copied. */
	const char *username;
	/** Required: what the options' `password_checker` compares the password
	 *  with; copied. */
	const char *hashed_password;
	/** Optional: decides which calls this user may make, after the
	 *  password is right. NULL allows every call. */
	ProtobufCGrpcAuthorizerFunc authorizer;
	/** Passed to `authorizer`. */
	void *authorizer_data;
	/** Optional: called with `authorizer_data` when the authenticator is
	 *  destroyed. (Not called if its constructor fails.) */
	void (*destroy_authorizer_data)(void *authorizer_data);
} ProtobufCGrpcBasicAuthUser;

/** Options for protobuf_c_grpc_server_auth_new_basic(). */
typedef struct ProtobufCGrpcBasicAuthOptions {
	/** sizeof(ProtobufCGrpcBasicAuthOptions). */
	size_t struct_size;
	/** The users, copied; at most one entry per user name. */
	size_t n_users;
	const ProtobufCGrpcBasicAuthUser *users;
	/** Required: the password checker. The authenticator takes
	 *  ownership of it (it calls `destroy` when it is destroyed itself),
	 *  unless the constructor fails, which leaves the checker alone. */
	ProtobufCGrpcPasswordChecker *password_checker;
	/** Optional: a hash, in the format the checker takes, that is
	 *  checked (and its result ignored) when the user name is unknown.
	 *  Without it an unknown user is refused at once, which, with a slow
	 *  hash, tells a caller who measures the time that the user does not
	 *  exist. */
	const char *unknown_user_hashed_password;
} ProtobufCGrpcBasicAuthOptions;

#define PROTOBUF_C_GRPC_BASIC_AUTH_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcBasicAuthOptions) }

/**
 * An authenticator for HTTP basic authentication (RFC 7617), the server end
 * of protobuf_c_grpc_call_credentials_new_basic(). A call without
 * "authorization: Basic ..." credentials, with a user or password that does
 * not check out, is answered UNAUTHENTICATED (the same message for an unknown
 * user and a wrong password). Otherwise the user's authorizer, if any,
 * decides; the principal the handler sees is the user name. The password
 * check and the authorizer may each answer later, and a call that is waiting
 * for them is held like any other pending authentication.
 *
 * The password arrives in the clear: use it only on TLS connections.
 * Created floating. Stops the program if it cannot (bad options, a duplicate
 * user name, out of memory); protobuf_c_grpc_server_auth_try_new_basic()
 * then calls none of the destroy functions.
 */
ProtobufCGrpcServerAuth *protobuf_c_grpc_server_auth_new_basic(
	const ProtobufCGrpcBasicAuthOptions *options);
/** protobuf_c_grpc_server_auth_new_basic(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcServerAuth *protobuf_c_grpc_server_auth_try_new_basic(
	const ProtobufCGrpcBasicAuthOptions *options, ProtobufCError *error);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_AUTH_H */
