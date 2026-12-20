/*
 * The basic-authentication server plugin, called directly (no loop, no
 * network): decoding, the password checker (immediate and deferred), per-user
 * authorizers, the unknown-user decoy, lifetimes and destruction.
 */
#include "t/test-assert.h"
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"

/* ---- what the authenticator told us ---- */
static int n_done, last_status;
static char last_message[64], last_principal[64];
static int principal_given;

static void
verdict(void *data, ProtobufCErrorCode status, const char *message, const char *principal)
{
	(void) data;
	n_done++;
	last_status = status;
	snprintf(last_message, sizeof last_message, "%s", message ? message : "");
	principal_given = principal != NULL;
	snprintf(last_principal, sizeof last_principal, "%s", principal ? principal : "");
}

/* ---- a password checker that can answer later, like a thread pool ---- */
static int n_checks, defer;
static char seen_password[64], seen_hash[64];
static ProtobufCGrpcCheckPasswordDone held_done;
static void *held_data;
static bool held_matches;
static int checker_freed;

static void
checker_check(ProtobufCGrpcPasswordChecker *self, const char *password,
	      const char *hashed, ProtobufCGrpcCheckPasswordDone done,
	      void *done_data)
{
	(void) self;
	n_checks++;
	snprintf(seen_password, sizeof seen_password, "%s", password);
	snprintf(seen_hash, sizeof seen_hash, "%s", hashed);
	held_matches = strncmp(hashed, "H:", 2) == 0 &&
		       strcmp(hashed + 2, password) == 0;	/* "H:" + password */
	if (defer) {
		held_done = done;
		held_data = done_data;
	} else {
		done(done_data, held_matches);
	}
}

static void
release_held(void)
{
	ProtobufCGrpcCheckPasswordDone d = held_done;

	test_assert(d != NULL);
	held_done = NULL;
	d(held_data, held_matches);
}

static void
checker_destroy(ProtobufCGrpcPasswordChecker *self)
{
	(void) self;
	checker_freed++;
}

static ProtobufCGrpcPasswordChecker the_checker = {
	"test", checker_check, checker_destroy
};

/* ---- authorizers ---- */
static int authorizer_calls, authz_defer, authorizers_freed;
static char authz_seen_peer[64];
static ProtobufCGrpcAuthDone authz_done;
static void *authz_done_data;

static void
authorizer(const ProtobufCGrpcAuthCallInfo *info, void *data,
	   ProtobufCGrpcAuthDone done, void *done_data)
{
	const char *mode = data;

	authorizer_calls++;
	snprintf(authz_seen_peer, sizeof authz_seen_peer, "%s",
		 info->peer ? info->peer : "(none)");
	if (strcmp(mode, "deny") == 0) {
		done(done_data, PROTOBUF_C_ERROR_PERMISSION_DENIED, "no", NULL);
	} else if (strcmp(mode, "rename") == 0) {
		done(done_data, PROTOBUF_C_ERROR_OK, NULL, "admin-role");
	} else if (authz_defer) {
		authz_done = done;
		authz_done_data = done_data;
	} else {
		done(done_data, PROTOBUF_C_ERROR_OK, NULL, NULL);
	}
}

static void
free_authorizer_data(void *data)
{
	(void) data;
	authorizers_freed++;
}

/* ---- helpers ---- */
static const char b64[] =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void
encode(const char *s, char *out)
{
	size_t n = strlen(s), i;

	for (i = 0; i < n; i += 3) {
		unsigned v = (unsigned char) s[i] << 16;

		if (i + 1 < n) v |= (unsigned char) s[i + 1] << 8;
		if (i + 2 < n) v |= (unsigned char) s[i + 2];
		*out++ = b64[v >> 18 & 63];
		*out++ = b64[v >> 12 & 63];
		*out++ = i + 1 < n ? b64[v >> 6 & 63] : '=';
		*out++ = i + 2 < n ? b64[v & 63] : '=';
	}
	*out = 0;
}

static ProtobufCGrpcServerAuth *auth;
static ProtobufCGrpcAuthCallInfo info = { sizeof(ProtobufCGrpcAuthCallInfo) };

/* Run one check with "authorization: <scheme> base64(user:pass)". */
static void
check_cred(const char *scheme, const char *userpass)
{
	char enc[200], value[256];
	ProtobufCGrpcHeader h = { "authorization", value };

	encode(userpass, enc);
	snprintf(value, sizeof value, "%s%s", scheme, enc);
	auth->check(auth, &info, 1, &h, verdict, NULL);
}

static void
check_raw(const char *value)
{
	ProtobufCGrpcHeader h = { "authorization", value };

	auth->check(auth, &info, 1, &h, verdict, NULL);
}

#define expect(s, m) expect_at(__LINE__, s, m)
static void
expect_at(int line, int status, const char *message)
{
	if (n_done != 1 || last_status != status)
		fprintf(stderr, "line %d: n_done=%d status=%d (wanted %d)\n",
			line, n_done, last_status, status);
	test_assert(n_done == 1);
	test_assert(last_status == status);
	if (message != NULL)
		test_assert(strcmp(last_message, message) == 0);
	n_done = 0;
}

int
main(void)
{
	static char data_deny[] = "deny", data_rename[] = "rename",
		    data_wait[] = "wait";
	ProtobufCGrpcBasicAuthUser users[] = {
		{ "alice", "H:wonderland", NULL, NULL, NULL },
		{ "bob", "H:builder", authorizer, data_deny, free_authorizer_data },
		{ "carol", "H:p:w:d", authorizer, data_rename, free_authorizer_data },
		{ "dave", "H:", authorizer, data_wait, free_authorizer_data },
	};
	ProtobufCGrpcBasicAuthOptions o = PROTOBUF_C_GRPC_BASIC_AUTH_OPTIONS_INIT;
	ProtobufCGrpcBasicAuthUser dup[2] = {
		{ "x", "H:1", NULL, NULL, NULL }, { "x", "H:2", NULL, NULL, NULL } };
	ProtobufCGrpcBasicAuthUser colon = { "a:b", "H:1", NULL, NULL, NULL };

	/* bad options */
	test_assert(protobuf_c_grpc_server_auth_try_new_basic(NULL, NULL) == NULL);
	test_assert(protobuf_c_grpc_server_auth_try_new_basic(&o, NULL) == NULL);	/* no checker */
	o.password_checker = &the_checker;
	o.users = dup;
	o.n_users = 2;
	test_assert(protobuf_c_grpc_server_auth_try_new_basic(&o, NULL) == NULL);	/* duplicate */
	o.users = &colon;
	o.n_users = 1;
	test_assert(protobuf_c_grpc_server_auth_try_new_basic(&o, NULL) == NULL);	/* ':' in name */
	o.users = NULL;
	test_assert(protobuf_c_grpc_server_auth_try_new_basic(&o, NULL) == NULL);
	test_assert(checker_freed == 0 && authorizers_freed == 0);	/* not ours yet */

	o.users = users;
	o.n_users = 4;
	auth = protobuf_c_grpc_server_auth_new_basic(&o);
	test_assert(auth != NULL);
	auth->ref(auth);			/* claim the floating reference */

	/* the fast path: the verdict is in before check returns */
	check_cred("Basic ", "alice:wonderland");
	expect(PROTOBUF_C_ERROR_OK, NULL);
	test_assert(strcmp(last_principal, "alice") == 0);
	test_assert(strcmp(seen_password, "wonderland") == 0);
	test_assert(strcmp(seen_hash, "H:wonderland") == 0);

	/* the scheme is case-insensitive, extra spaces are fine */
	check_cred("basic  ", "alice:wonderland");
	expect(PROTOBUF_C_ERROR_OK, NULL);
	check_cred("BASIC ", "alice:wonderland");
	expect(PROTOBUF_C_ERROR_OK, NULL);

	/* wrong password, unknown user: the same answer; no decoy, no check */
	n_checks = 0;
	check_cred("Basic ", "alice:wrong");
	expect(PROTOBUF_C_ERROR_UNAUTHENTICATED, "invalid credentials");
	test_assert(n_checks == 1 && !principal_given);
	check_cred("Basic ", "mallory:wonderland");
	expect(PROTOBUF_C_ERROR_UNAUTHENTICATED, "invalid credentials");
	test_assert(n_checks == 1);

	/* colons in the password, empty password */
	check_cred("Basic ", "carol:p:w:d");
	expect(PROTOBUF_C_ERROR_OK, NULL);
	test_assert(strcmp(last_principal, "admin-role") == 0);	/* authorizer's */
	test_assert(strcmp(seen_password, "p:w:d") == 0);
	check_cred("Basic ", "dave:");
	expect(PROTOBUF_C_ERROR_OK, NULL);

	/* malformed or missing credentials never reach the checker */
	n_checks = 0;
	check_raw("Basic !!!!");
	expect(PROTOBUF_C_ERROR_UNAUTHENTICATED, "missing or malformed credentials");
	check_raw("Basic ");
	expect(PROTOBUF_C_ERROR_UNAUTHENTICATED, NULL);
	check_raw("Basic YWxpY2U=");		/* "alice", no colon */
	expect(PROTOBUF_C_ERROR_UNAUTHENTICATED, NULL);
	check_raw("Basic YWxpY2U6d29uZGVybGFuZA=x");
	expect(PROTOBUF_C_ERROR_UNAUTHENTICATED, NULL);
	check_raw("Bearer abc");
	expect(PROTOBUF_C_ERROR_UNAUTHENTICATED, NULL);
	check_raw("Basicxyz");
	expect(PROTOBUF_C_ERROR_UNAUTHENTICATED, NULL);
	auth->check(auth, &info, 0, NULL, verdict, NULL);
	expect(PROTOBUF_C_ERROR_UNAUTHENTICATED, NULL);
	test_assert(n_checks == 0);
	/* an embedded NUL is refused rather than truncating the password */
	check_raw("Basic YWxpY2U6YQBi");	/* "alice:a\0b" */
	expect(PROTOBUF_C_ERROR_UNAUTHENTICATED, NULL);
	test_assert(n_checks == 0);

	/* an authorizer can refuse */
	authorizer_calls = 0;
	info.peer = "spiffe://peer";
	check_cred("Basic ", "bob:builder");
	expect(PROTOBUF_C_ERROR_PERMISSION_DENIED, "no");
	test_assert(authorizer_calls == 1 && !principal_given);
	test_assert(strcmp(authz_seen_peer, "spiffe://peer") == 0);
	info.peer = NULL;
	check_cred("Basic ", "bob:wrong");	/* the authorizer is not asked */
	expect(PROTOBUF_C_ERROR_UNAUTHENTICATED, NULL);
	test_assert(authorizer_calls == 1);

	/* a deferred password check: nothing until the checker answers; the
	 * password is gone from our side by then */
	defer = 1;
	check_cred("Basic ", "alice:wonderland");
	test_assert(n_done == 0 && held_done != NULL);
	release_held();
	expect(PROTOBUF_C_ERROR_OK, NULL);
	test_assert(strcmp(last_principal, "alice") == 0);

	/* ... and a deferred authorizer after a deferred check */
	authz_defer = 1;
	check_cred("Basic ", "dave:");
	test_assert(n_done == 0);
	release_held();
	test_assert(n_done == 0 && authz_done != NULL);
	{
		ProtobufCGrpcAuthDone d = authz_done;
		authz_done = NULL;
		d(authz_done_data, PROTOBUF_C_ERROR_PERMISSION_DENIED, "later", NULL);
	}
	expect(PROTOBUF_C_ERROR_PERMISSION_DENIED, "later");
	authz_defer = 0;

	/* the authenticator may be released while a check is in flight: the
	 * check still completes, and the plugin goes away after it */
	check_cred("Basic ", "alice:wonderland");
	test_assert(n_done == 0);
	auth->destroy(auth);			/* the server lets go */
	test_assert(checker_freed == 0 && authorizers_freed == 0);
	release_held();
	expect(PROTOBUF_C_ERROR_OK, NULL);
	test_assert(checker_freed == 1 && authorizers_freed == 3);
	defer = 0;

	/* the decoy: with it, an unknown user costs one check, answered no
	 * even when the "hash" matches */
	o.unknown_user_hashed_password = "H:mallory-pw";
	auth = protobuf_c_grpc_server_auth_new_basic(&o);
	test_assert(auth != NULL);
	auth->ref(auth);
	n_checks = 0;
	check_cred("Basic ", "mallory:mallory-pw");
	expect(PROTOBUF_C_ERROR_UNAUTHENTICATED, "invalid credentials");
	test_assert(n_checks == 1 && strcmp(seen_hash, "H:mallory-pw") == 0);
	auth->destroy(auth);
	test_assert(checker_freed == 2 && authorizers_freed == 6);

	/* the stock plain checker: a static object, named */
	test_assert(strcmp(protobuf_c_grpc_password_checker_plain()->name, "plain") == 0);
	{
		ProtobufCGrpcBasicAuthOptions p = PROTOBUF_C_GRPC_BASIC_AUTH_OPTIONS_INIT;
		ProtobufCGrpcBasicAuthUser u = { "u", "secret", NULL, NULL, NULL };

		p.users = &u;
		p.n_users = 1;
		p.password_checker = protobuf_c_grpc_password_checker_plain();
		auth = protobuf_c_grpc_server_auth_new_basic(&p);
		test_assert(auth != NULL);
		auth->ref(auth);
		check_cred("Basic ", "u:secret");
		expect(PROTOBUF_C_ERROR_OK, NULL);
		check_cred("Basic ", "u:secre");
		expect(PROTOBUF_C_ERROR_UNAUTHENTICATED, NULL);
		check_cred("Basic ", "u:secrets");
		expect(PROTOBUF_C_ERROR_UNAUTHENTICATED, NULL);
		check_cred("Basic ", "u:");
		expect(PROTOBUF_C_ERROR_UNAUTHENTICATED, NULL);
		auth->destroy(auth);
	}

	/* an empty user list is legal and refuses everyone */
	{
		ProtobufCGrpcBasicAuthOptions p = PROTOBUF_C_GRPC_BASIC_AUTH_OPTIONS_INIT;

		p.password_checker = protobuf_c_grpc_password_checker_plain();
		auth = protobuf_c_grpc_server_auth_new_basic(&p);
		test_assert(auth != NULL);
		auth->ref(auth);
		check_cred("Basic ", "u:secret");
		expect(PROTOBUF_C_ERROR_UNAUTHENTICATED, NULL);
		auth->destroy(auth);
	}

	printf("basic-auth: ok\n");
	return 0;
}
