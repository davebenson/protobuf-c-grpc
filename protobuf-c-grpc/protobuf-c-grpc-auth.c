/*
 * Ready-made authentication plugins: bearer-token and basic-auth credentials
 * for clients; bearer-token and basic-auth authenticators for servers.
 */
#include <stdbool.h>
#include <strings.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc-internal.h"

#include <protobuf-c-grpc/protobuf-c-text-print-helpers.h>

/* ---- client: a fixed bearer token ---- */

typedef struct {
	ProtobufCGrpcCallCredentials base;	/* must be first */
	int refs;
	bool floating;
	char *value;			/* "Bearer <token>" */
} BearerCredentials;

static void
bearer_get(ProtobufCGrpcCallCredentials *self, ProtobufCGrpcIoSystem *io,
	   const ProtobufCGrpcAuthCallInfo *info,
	   ProtobufCGrpcCredentialsDone done, void *done_data)
{
	BearerCredentials *b = (BearerCredentials *) self;
	ProtobufCGrpcHeader h;
	(void) io; (void) info;

	h.name = "authorization";
	h.value = b->value;
	done(done_data, PROTOBUF_C_ERROR_OK, NULL, 1, &h);	/* at once */
}

static void
bearer_ref(ProtobufCGrpcCallCredentials *self)
{
	BearerCredentials *b = (BearerCredentials *) self;

	if (b->floating)
		b->floating = false;
	else
		b->refs++;
}

static void
bearer_destroy(ProtobufCGrpcCallCredentials *self)
{
	BearerCredentials *b = (BearerCredentials *) self;

	if (--b->refs > 0)
		return;
	if (b->value != NULL) {
		memset(b->value, 0, strlen(b->value));	/* a secret */
		free(b->value);
	}
	free(b);
}

/* Credentials that send `prefix` + `text` as the authorization header. */
static ProtobufCGrpcCallCredentials *
fixed_credentials_new(const char *value)
{
	BearerCredentials *b = calloc(1, sizeof(*b));

	if (b == NULL)
		return NULL;
	b->value = strdup(value);
	if (b->value == NULL) {
		free(b);
		return NULL;
	}
	b->base.get = bearer_get;
	b->base.destroy = bearer_destroy;
	b->base.ref = bearer_ref;
	b->refs = 1;
	b->floating = true;
	return &b->base;
}

ProtobufCGrpcCallCredentials *
protobuf_c_grpc_call_credentials_try_new_bearer(const ProtobufCGrpcBearerCredentialsOptions *options,
			ProtobufCError *error)
{
	ProtobufCGrpcBearerCredentialsOptions o;
	ProtobufCGrpcCallCredentials *c;
	char *value;

	if (options == NULL ||
	    PROTOBUF_C_GRPC__COPY_OPTIONS(&o, options) != 0 || o.token == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the options need a token");
		return NULL;
	}
	value = malloc(strlen(o.token) + sizeof "Bearer ");
	if (value == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	strcpy(value, "Bearer ");
	strcat(value, o.token);
	c = fixed_credentials_new(value);
	memset(value, 0, strlen(value));	/* a secret */
	free(value);
	if (c == NULL)
		protobuf_c_grpc__error_set(error,
			PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
	return c;
}

ProtobufCGrpcCallCredentials *
protobuf_c_grpc_call_credentials_new_bearer(
	const ProtobufCGrpcBearerCredentialsOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcCallCredentials *made =
		protobuf_c_grpc_call_credentials_try_new_bearer(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("call_credentials_new_bearer", &error);
	return made;
}

/* ---- client: basic authentication (RFC 7617) ---- */

/* (the decoder of the server, below, uses the alphabet) */
static const char b64_alphabet[] =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

ProtobufCGrpcCallCredentials *
protobuf_c_grpc_call_credentials_try_new_basic(const ProtobufCGrpcBasicCredentialsOptions *options,
			ProtobufCError *error)
{
	ProtobufCGrpcBasicCredentialsOptions o;
	ProtobufCGrpcCallCredentials *c;
	size_t nu, np, n;
	unsigned char *pair;
	char *value;

	if (options == NULL ||
	    PROTOBUF_C_GRPC__COPY_OPTIONS(&o, options) != 0 ||
	    o.username == NULL || o.password == NULL ||
	    strchr(o.username, ':') != NULL) {	/* it would end the user-id */
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the options need a username (without \":\") and a password");
		return NULL;
	}
	nu = strlen(o.username);
	np = strlen(o.password);
	n = nu + 1 + np;
	pair = malloc(n);
	value = malloc(sizeof "Basic " + PROTOBUF_C_TEXT_BASE64_SIZE(n));
	if (pair == NULL || value == NULL) {
		free(pair);
		free(value);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	memcpy(pair, o.username, nu);
	pair[nu] = ':';
	memcpy(pair + nu + 1, o.password, np);
	strcpy(value, "Basic ");
	protobuf_c_text_print_base64(value + 6, n, pair);
	c = fixed_credentials_new(value);
	memset(pair, 0, n);			/* secrets */
	memset(value, 0, strlen(value));
	free(pair);
	free(value);
	if (c == NULL)
		protobuf_c_grpc__error_set(error,
			PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
	return c;
}

ProtobufCGrpcCallCredentials *
protobuf_c_grpc_call_credentials_new_basic(
	const ProtobufCGrpcBasicCredentialsOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcCallCredentials *made =
		protobuf_c_grpc_call_credentials_try_new_basic(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("call_credentials_new_basic", &error);
	return made;
}

/* ---- server: bearer tokens, decided by a callback ---- */

typedef struct {
	ProtobufCGrpcServerAuth base;		/* must be first */
	int refs;
	bool floating;
	ProtobufCGrpcBearerVerifyFunc verify;
	void *user_data;
	void (*free_user_data)(void *);
} BearerAuth;

static void
bearer_check(ProtobufCGrpcServerAuth *self, const ProtobufCGrpcAuthCallInfo *info,
	     size_t n_headers, const ProtobufCGrpcHeader *headers,
	     ProtobufCGrpcAuthDone done, void *done_data)
{
	BearerAuth *a = (BearerAuth *) self;
	size_t i;

	for (i = 0; i < n_headers; i++) {
		const char *v;

		if (strcmp(headers[i].name, "authorization") != 0)
			continue;
		v = headers[i].value;
		if (strlen(v) > 7 && strncasecmp(v, "Bearer ", 7) == 0) {
			a->verify(a->user_data, v + 7, info, done, done_data);
			return;
		}
	}
	done(done_data, PROTOBUF_C_ERROR_UNAUTHENTICATED,
	     "missing or malformed credentials", NULL);
}

static void
bearer_auth_ref(ProtobufCGrpcServerAuth *self)
{
	BearerAuth *a = (BearerAuth *) self;

	if (a->floating)
		a->floating = false;
	else
		a->refs++;
}

static void
bearer_auth_destroy(ProtobufCGrpcServerAuth *self)
{
	BearerAuth *a = (BearerAuth *) self;

	if (--a->refs > 0)
		return;
	if (a->free_user_data != NULL)
		a->free_user_data(a->user_data);
	free(a);
}

ProtobufCGrpcServerAuth *
protobuf_c_grpc_server_auth_try_new_bearer(const ProtobufCGrpcBearerAuthOptions *options,
			ProtobufCError *error)
{
	ProtobufCGrpcBearerAuthOptions o;
	BearerAuth *a;

	if (options == NULL ||
	    PROTOBUF_C_GRPC__COPY_OPTIONS(&o, options) != 0 || o.verify == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the options need a verify function");
		return NULL;
	}
	a = calloc(1, sizeof(*a));
	if (a == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	a->verify = o.verify;
	a->user_data = o.user_data;
	a->free_user_data = o.free_user_data;
	a->base.check = bearer_check;
	a->base.destroy = bearer_auth_destroy;
	a->base.ref = bearer_auth_ref;
	a->refs = 1;
	a->floating = true;
	return &a->base;
}

ProtobufCGrpcServerAuth *
protobuf_c_grpc_server_auth_new_bearer(const ProtobufCGrpcBearerAuthOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcServerAuth *made =
		protobuf_c_grpc_server_auth_try_new_bearer(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("server_auth_new_bearer", &error);
	return made;
}


/* ---- server: basic authentication, with a password checker and
 *      per-user authorizers ---- */

typedef struct {
	char *username;
	char *hashed_password;
	ProtobufCGrpcAuthorizerFunc authorizer;
	void *authorizer_data;
	void (*destroy_authorizer_data)(void *);
} BasicUser;

typedef struct {
	ProtobufCGrpcServerAuth base;		/* must be first */
	int refs;
	bool floating;
	size_t n_users;
	BasicUser *users;
	ProtobufCGrpcPasswordChecker *checker;
	char *unknown_hash;
} BasicAuth;

/* One check in flight. Holds a reference to the authenticator, so an answer
 * that comes after the server let go of it still has something to use. */
typedef struct {
	BasicAuth *a;
	size_t user;				/* a->n_users: unknown user */
	ProtobufCGrpcAuthCallInfo info;		/* copies: the hook's are gone */
	char *peer;
	ProtobufCGrpcAuthDone done;
	void *done_data;
} BasicPending;

static void basic_auth_destroy(ProtobufCGrpcServerAuth *self);

static void
basic_finish(BasicPending *p, int status, const char *message,
	     const char *principal)
{
	ProtobufCGrpcAuthDone done = p->done;
	void *done_data = p->done_data;
	BasicAuth *a = p->a;

	done(done_data, status, message, principal);
	free(p->peer);
	free(p);
	basic_auth_destroy(&a->base);		/* drops the pending's reference */
}

static void
basic_authorized(void *data, ProtobufCErrorCode status, const char *message,
		 const char *principal)
{
	BasicPending *p = data;

	if (status == PROTOBUF_C_ERROR_OK && principal == NULL)
		principal = p->a->users[p->user].username;
	basic_finish(p, status, message,
		     status == PROTOBUF_C_ERROR_OK ? principal : NULL);
}

static void
basic_password_checked(void *data, bool matches)
{
	BasicPending *p = data;
	BasicAuth *a = p->a;

	if (!matches || p->user >= a->n_users) {
		basic_finish(p, PROTOBUF_C_ERROR_UNAUTHENTICATED,
			     "invalid credentials", NULL);
		return;
	}
	if (a->users[p->user].authorizer != NULL)
		a->users[p->user].authorizer(&p->info,
					     a->users[p->user].authorizer_data,
					     basic_authorized, p);
	else
		basic_finish(p, PROTOBUF_C_ERROR_OK, NULL,
			     a->users[p->user].username);
}

/* Decode standard base64 (padding optional) into a new NUL-terminated buffer;
 * NULL if malformed, if there is a NUL byte in it or out of memory. */
static unsigned char *
base64_decode(size_t n, const char *in, size_t *out_len)
{
	unsigned char *out = malloc(n / 4 * 3 + 4);
	size_t o = 0;
	unsigned acc = 0;
	int bits = 0;
	size_t i;

	if (out == NULL)
		return NULL;
	for (i = 0; i < n; i++) {
		const char *p;

		if (in[i] == '=') {		/* only padding may follow */
			size_t j;

			for (j = i; j < n; j++)
				if (in[j] != '=')
					goto bad;
			if (n - i > 2)
				goto bad;
			break;
		}
		p = in[i] != 0 ? strchr(b64_alphabet, in[i]) : NULL;
		if (p == NULL)
			goto bad;
		acc = (acc << 6) | (unsigned) (p - b64_alphabet);
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			out[o++] = (unsigned char) (acc >> bits);
			acc &= (1u << bits) - 1;
		}
	}
	if (memchr(out, 0, o) != NULL)
		goto bad;
	out[o] = 0;
	*out_len = o;
	return out;
bad:
	memset(out, 0, n / 4 * 3 + 4);
	free(out);
	return NULL;
}

static void
basic_check(ProtobufCGrpcServerAuth *self, const ProtobufCGrpcAuthCallInfo *info,
	    size_t n_headers, const ProtobufCGrpcHeader *headers,
	    ProtobufCGrpcAuthDone done, void *done_data)
{
	BasicAuth *a = (BasicAuth *) self;
	const char *v = NULL;
	unsigned char *decoded = NULL;
	size_t i, len = 0, ulen;
	char *colon;
	BasicPending *p;
	const char *hashed;

	for (i = 0; i < n_headers; i++)
		if (strcmp(headers[i].name, "authorization") == 0 &&
		    strncasecmp(headers[i].value, "Basic ", 6) == 0) {
			v = headers[i].value + 6;
			break;
		}
	while (v != NULL && *v == ' ')
		v++;
	if (v == NULL || *v == 0 ||
	    (decoded = base64_decode(strlen(v), v, &len)) == NULL ||
	    (colon = memchr(decoded, ':', len)) == NULL) {
		if (decoded != NULL) {
			memset(decoded, 0, len);
			free(decoded);
		}
		done(done_data, PROTOBUF_C_ERROR_UNAUTHENTICATED,
		     "missing or malformed credentials", NULL);
		return;
	}
	*colon = 0;				/* user name, password */
	ulen = (size_t) (colon - (char *) decoded);

	p = calloc(1, sizeof(*p));
	if (p == NULL) {
		memset(decoded, 0, len);
		free(decoded);
		done(done_data, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
		     "out of memory", NULL);
		return;
	}
	memcpy(&p->info, info, info->struct_size < sizeof p->info ?
	       info->struct_size : sizeof p->info);
	p->info.struct_size = sizeof p->info;
	if (info->peer != NULL) {
		p->peer = strdup(info->peer);
		p->info.peer = p->peer;
		if (p->peer == NULL) {
			free(p);
			memset(decoded, 0, len);
			free(decoded);
			done(done_data, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			     "out of memory", NULL);
			return;
		}
	}
	p->a = a;
	p->done = done;
	p->done_data = done_data;
	for (p->user = 0; p->user < a->n_users; p->user++)
		if (strlen(a->users[p->user].username) == ulen &&
		    memcmp(a->users[p->user].username, decoded, ulen) == 0)
			break;
	hashed = p->user < a->n_users ? a->users[p->user].hashed_password
				      : a->unknown_hash;
	a->refs++;				/* the pending's reference */
	if (hashed == NULL) {			/* unknown user, no decoy */
		basic_finish(p, PROTOBUF_C_ERROR_UNAUTHENTICATED,
			     "invalid credentials", NULL);
	} else {
		a->checker->check(a->checker, colon + 1, hashed,
				  basic_password_checked, p);
	}
	memset(decoded, 0, len);		/* secrets */
	free(decoded);
}

static void
basic_auth_ref(ProtobufCGrpcServerAuth *self)
{
	BasicAuth *a = (BasicAuth *) self;

	if (a->floating)
		a->floating = false;
	else
		a->refs++;
}

static void
basic_auth_destroy(ProtobufCGrpcServerAuth *self)
{
	BasicAuth *a = (BasicAuth *) self;
	size_t i;

	if (--a->refs > 0)
		return;
	for (i = 0; i < a->n_users; i++) {
		BasicUser *u = &a->users[i];

		if (u->destroy_authorizer_data != NULL)
			u->destroy_authorizer_data(u->authorizer_data);
		free(u->username);
		if (u->hashed_password != NULL) {
			memset(u->hashed_password, 0, strlen(u->hashed_password));
			free(u->hashed_password);
		}
	}
	free(a->users);
	if (a->checker != NULL && a->checker->destroy != NULL)
		a->checker->destroy(a->checker);
	free(a->unknown_hash);
	free(a);
}

ProtobufCGrpcServerAuth *
protobuf_c_grpc_server_auth_try_new_basic(const ProtobufCGrpcBasicAuthOptions *options,
			ProtobufCError *error)
{
	ProtobufCGrpcBasicAuthOptions o;
	BasicAuth *a;
	size_t i, j;

	if (options == NULL ||
	    PROTOBUF_C_GRPC__COPY_OPTIONS(&o, options) != 0 ||
	    o.password_checker == NULL || o.password_checker->check == NULL || (o.users == NULL && o.n_users > 0)) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the options need a password checker with a check function");
		return NULL;
	}
	for (i = 0; i < o.n_users; i++) {
		if (o.users[i].username == NULL ||
		    o.users[i].hashed_password == NULL ||
		    strchr(o.users[i].username, ':') != NULL) {
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
				"each user needs a name (without \":\") and a hashed password");
			return NULL;
		}
		for (j = 0; j < i; j++)
			if (strcmp(o.users[j].username, o.users[i].username) == 0) {
				protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
					"a user name is given twice");
				return NULL;
			}
	}
	a = calloc(1, sizeof(*a));
	if (a == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	a->users = calloc(o.n_users ? o.n_users : 1, sizeof(*a->users));
	if (a->users == NULL ||
	    (o.unknown_user_hashed_password != NULL &&
	     (a->unknown_hash = strdup(o.unknown_user_hashed_password)) == NULL))
		goto fail;
	for (i = 0; i < o.n_users; i++) {
		BasicUser *u = &a->users[i];

		u->username = strdup(o.users[i].username);
		u->hashed_password = strdup(o.users[i].hashed_password);
		u->authorizer = o.users[i].authorizer;
		u->authorizer_data = o.users[i].authorizer_data;
		u->destroy_authorizer_data = o.users[i].destroy_authorizer_data;
		a->n_users = i + 1;
		if (u->username == NULL || u->hashed_password == NULL)
			goto fail;
	}
	a->checker = o.password_checker;
	a->base.check = basic_check;
	a->base.destroy = basic_auth_destroy;
	a->base.ref = basic_auth_ref;
	a->refs = 1;
	a->floating = true;
	return &a->base;
fail:
	for (i = 0; i < a->n_users; i++) {
		free(a->users[i].username);
		free(a->users[i].hashed_password);
	}
	free(a->users);
	free(a->unknown_hash);
	free(a);
	protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
		"out of memory");
	return NULL;
}

ProtobufCGrpcServerAuth *
protobuf_c_grpc_server_auth_new_basic(const ProtobufCGrpcBasicAuthOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcServerAuth *made =
		protobuf_c_grpc_server_auth_try_new_basic(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("server_auth_new_basic", &error);
	return made;
}

static void
plain_check(ProtobufCGrpcPasswordChecker *self, const char *password,
	    const char *hashed_password, ProtobufCGrpcCheckPasswordDone done,
	    void *done_data)
{
	size_t a = strlen(password), b = strlen(hashed_password), i;
	unsigned char diff = a != b;

	(void) self;
	for (i = 0; i < b; i++)
		diff |= (unsigned char) ((i < a ? password[i] : 0) ^ hashed_password[i]);
	done(done_data, diff == 0);
}

static ProtobufCGrpcPasswordChecker plain_checker = { "plain", plain_check, NULL };

ProtobufCGrpcPasswordChecker *
protobuf_c_grpc_password_checker_plain(void)
{
	return &plain_checker;
}
