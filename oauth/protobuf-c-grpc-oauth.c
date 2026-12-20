/*
 * OAuth 2.0 call credentials: the token cache and the grants (this file), and
 * a libcurl transport that runs in the background (second half).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdbool.h>
#include <stdint.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc-oauth.h"
#include "token-response.pb-c.h"

#include <protobuf-c-grpc/protobuf-c-json.h>
#include <protobuf-c-grpc/protobuf-c-text-print-helpers.h>

#ifdef HAVE_CURL
#include <curl/curl.h>
#endif

/* ------------------------------------------------------------------ */
/* small helpers */

/* Not optimised away, unlike memset() before free(). */
static void
wipe(size_t n, void *p)
{
	volatile unsigned char *v = p;

	while (n-- > 0)
		*v++ = 0;
}

static void
free_secret(char *s)
{
	if (s != NULL) {
		wipe(strlen(s), s);
		free(s);
	}
}

static int64_t
now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* A growing string. */
typedef struct {
	size_t len, cap;
	char *s;
	bool failed;
} Buf;

static void
buf_add(Buf *b, size_t n, const char *p)
{
	if (b->failed)
		return;
	if (b->len + n + 1 > b->cap) {
		size_t cap = b->cap ? b->cap : 128;
		char *s;

		while (cap < b->len + n + 1)
			cap *= 2;
		s = realloc(b->s, cap);
		if (s == NULL) {
			b->failed = true;
			return;
		}
		b->s = s;
		b->cap = cap;
	}
	memcpy(b->s + b->len, p, n);
	b->len += n;
	b->s[b->len] = '\0';
}

static void
buf_str(Buf *b, const char *s)
{
	buf_add(b, strlen(s), s);
}

/* Percent-encoding of everything but the unreserved characters, which is what
 * application/x-www-form-urlencoded needs (a space is %20, which every server
 * decodes as well as '+'). */
static void
buf_urlencoded(Buf *b, const char *s)
{
	static const char hex[] = "0123456789ABCDEF";

	for (; *s != '\0'; s++) {
		unsigned char c = (unsigned char) *s;

		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9') || c == '-' || c == '.' ||
		    c == '_' || c == '~') {
			buf_add(b, 1, (const char *) &c);
		} else {
			char e[3] = { '%', hex[c >> 4], hex[c & 15] };

			buf_add(b, 3, e);
		}
	}
}

static void
buf_param(Buf *b, const char *name, const char *value)
{
	if (b->len > 0)
		buf_add(b, 1, "&");
	buf_urlencoded(b, name);
	buf_add(b, 1, "=");
	buf_urlencoded(b, value);
}

/* Base64 of a secret: in pieces of a multiple of 3 bytes, so that only the
 * last one has padding; the pieces are wiped. */
static void
buf_base64(Buf *b, size_t n, const unsigned char *in)
{
	char t[PROTOBUF_C_TEXT_BASE64_SIZE(192)];

	while (n > 0) {
		size_t take = n < 192 ? n : 192;

		buf_add(b, protobuf_c_text_print_base64(t, take, in), t);
		in += take;
		n -= take;
	}
	memset(t, 0, sizeof t);
}

/* ------------------------------------------------------------------ */
/* A token endpoint's answer: a JSON object (token-response.proto), read with
 * protobuf-c's JSON parser. The reader owns the message and wipes it (it is
 * secure), so what is kept is copied out. */

typedef struct {
	char *access_token, *token_type, *refresh_token, *id_token;
	char *error, *error_description;
	bool has_expires_in;
	double expires_in;
	char why[192];			/* why the answer could not be read */
} TokenFields;

static void
fields_clear(TokenFields *f)
{
	free_secret(f->access_token);
	free(f->token_type);
	free_secret(f->refresh_token);
	free_secret(f->id_token);
	free(f->error);
	free(f->error_description);
	f->access_token = f->token_type = f->refresh_token = f->id_token = NULL;
	f->error = f->error_description = NULL;
	f->has_expires_in = false;
	f->expires_in = 0;
}

static char *
dup_nonempty(const char *s)
{
	return s != NULL && s[0] != '\0' ? strdup(s) : NULL;
}

static protobuf_c_boolean
token_message(const ProtobufCMessage *m, void *data)
{
	TokenFields *f = data;
	const Grpc__Oauth__TokenResponse *r = (const Grpc__Oauth__TokenResponse *) m;

	f->access_token = dup_nonempty(r->access_token);
	f->token_type = dup_nonempty(r->token_type);
	f->refresh_token = dup_nonempty(r->refresh_token);
	f->id_token = dup_nonempty(r->id_token);
	f->error = dup_nonempty(r->error);
	f->error_description = dup_nonempty(r->error_description);
	f->has_expires_in = r->has_expires_in;
	f->expires_in = r->expires_in;
	return 1;
}

/* Read one JSON object; other members are ignored. False if it is not one
 * (f->why says what is wrong, without quoting the answer). */
static bool
parse_token_json(size_t len, const char *body, TokenFields *f)
{
	ProtobufCJsonParserOptions ro;
	ProtobufCJsonParser *r;
	bool ok;

	memset(f, 0, sizeof *f);
	memset(&ro, 0, sizeof ro);
	ro.struct_size = sizeof ro;
	ro.descriptor = &grpc__oauth__token_response__descriptor;
	ro.on_message = token_message;
	ro.user_data = f;
	ro.flags = PROTOBUF_C_JSON_PARSER_SECURE |
		   PROTOBUF_C_JSON_PARSER_IGNORE_UNKNOWN_FIELDS |
		   PROTOBUF_C_JSON_PARSER_SINGLE_VALUE;
	r = protobuf_c_json_parser_new(&ro);
	if (r == NULL) {
		snprintf(f->why, sizeof f->why, "out of memory");
		return false;
	}
	ok = protobuf_c_json_parser_feed(r, len, body) &&
	     protobuf_c_json_parser_finish(r);
	if (!ok) {
		snprintf(f->why, sizeof f->why, "%s",
			 protobuf_c_json_parser_error(r)->message);
		fields_clear(f);
	}
	protobuf_c_json_parser_free(r);
	return ok;
}

/* ------------------------------------------------------------------ */
/* the credentials */

typedef struct Waiter Waiter;
struct Waiter {
	Waiter *next;
	ProtobufCGrpcCredentialsDone done;
	void *done_data;
};

typedef struct {
	ProtobufCGrpcCallCredentials base;	/* must be first */
	int refs;
	bool floating;

	ProtobufCGrpcOAuthGrant grant;
	ProtobufCGrpcTokenTransport *transport;
	char *token_url;
	char *client_id, *client_secret;
	ProtobufCGrpcOAuthClientAuth client_auth;
	char *scope;
	size_t n_extra;
	ProtobufCGrpcHeader *extra;
	size_t n_req_headers;
	ProtobufCGrpcHeader *req_headers;	/* METADATA_SERVER */
	char *refresh_token;
	void (*on_refresh_token)(void *, const char *);
	void *user_data;
	char *(*make_assertion)(void *);	/* JWT_BEARER */
	bool use_id_token;
	int64_t leeway_ms, default_lifetime_ms, backoff_ms;

	/* the cache */
	char *header_value;		/* "Bearer <token>", or NULL */
	int64_t expires_at;		/* when it stops being valid, ms */
	int64_t renew_at;		/* when to get another */
	/* the last failure */
	int64_t retry_at;		/* no fetching before this; 0: no failure */
	int fail_status;
	char *fail_message;
	bool dead;			/* refused for good (a bad refresh token) */
	/* the fetch */
	bool fetching;
	Waiter *waiters, **waiters_tail;
} OAuth;

static void
oauth_ref(ProtobufCGrpcCallCredentials *self)
{
	OAuth *o = (OAuth *) self;

	if (o->floating)
		o->floating = false;
	else
		o->refs++;
}

static void
oauth_destroy(ProtobufCGrpcCallCredentials *self)
{
	OAuth *o = (OAuth *) self;
	size_t i;

	if (--o->refs > 0)
		return;
	if (o->transport != NULL && o->transport->destroy != NULL)
		o->transport->destroy(o->transport);
	free(o->token_url);
	free(o->client_id);
	free_secret(o->client_secret);
	free(o->scope);
	for (i = 0; i < o->n_extra; i++) {
		free((char *) o->extra[i].name);
		free((char *) o->extra[i].value);
	}
	free(o->extra);
	for (i = 0; i < o->n_req_headers; i++) {
		free((char *) o->req_headers[i].name);
		free((char *) o->req_headers[i].value);
	}
	free(o->req_headers);
	free_secret(o->refresh_token);
	free_secret(o->header_value);
	free(o->fail_message);
	free(o);
}

static bool
token_unexpired(const OAuth *o, int64_t now)
{
	return o->header_value != NULL && now < o->expires_at;
}

/* Answer one call from the state, which has a verdict: a usable token, else the
 * last failure. */
static void
answer(OAuth *o, ProtobufCGrpcCredentialsDone done, void *done_data,
       int64_t now)
{
	if (token_unexpired(o, now)) {
		ProtobufCGrpcHeader h = { "authorization", o->header_value };

		done(done_data, PROTOBUF_C_ERROR_OK, NULL, 1, &h);
	} else {
		done(done_data, o->fail_status != 0 ? o->fail_status :
				PROTOBUF_C_ERROR_UNAVAILABLE,
		     o->fail_message != NULL ? o->fail_message :
					       "oauth: no access token",
		     0, NULL);
	}
}

static void
set_failure(OAuth *o, int status, const char *what, const char *code,
	    const char *description, int64_t now)
{
	char message[512];

	if (code != NULL && description != NULL && description[0] != '\0')
		snprintf(message, sizeof message, "oauth: %s: %s (%.150s)", what,
			 code, description);
	else if (code != NULL)
		snprintf(message, sizeof message, "oauth: %s: %s", what, code);
	else
		snprintf(message, sizeof message, "oauth: %s", what);
	free(o->fail_message);
	o->fail_message = strdup(message);
	o->fail_status = status;
	o->retry_at = now + o->backoff_ms;
}

static void
flush_waiters(OAuth *o)
{
	Waiter *w = o->waiters;

	o->waiters = NULL;
	o->waiters_tail = &o->waiters;
	while (w != NULL) {
		Waiter *next = w->next;
		ProtobufCGrpcCredentialsDone done = w->done;
		void *data = w->done_data;

		free(w);
		answer(o, done, data, now_ms());
		w = next;
	}
}

/* An error answer from the server: 4xx with {"error": ...}. */
static void
handle_error_answer(OAuth *o, int http_status, const TokenFields *f, int64_t now)
{
	const char *code = f->error;
	int status;

	if (http_status == 429 || http_status >= 500 ||
	    (code != NULL && strcmp(code, "temporarily_unavailable") == 0)) {
		set_failure(o, PROTOBUF_C_ERROR_UNAVAILABLE,
			    "the token endpoint is unavailable", code,
			    f->error_description, now);
		if (code == NULL) {
			char m[64];

			snprintf(m, sizeof m, "HTTP status %d", http_status);
			set_failure(o, PROTOBUF_C_ERROR_UNAVAILABLE,
				    "the token endpoint is unavailable", m, NULL,
				    now);
		}
		return;
	}
	status = PROTOBUF_C_ERROR_UNAUTHENTICATED;
	if (code != NULL && strcmp(code, "invalid_scope") == 0)
		status = PROTOBUF_C_ERROR_PERMISSION_DENIED;
	if (code == NULL) {
		char m[64];

		snprintf(m, sizeof m, "HTTP status %d", http_status);
		set_failure(o, status, "the token request was refused", m, NULL,
			    now);
		return;
	}
	set_failure(o, status, "the token request was refused", code,
		    f->error_description, now);
	/* A refresh token that is refused is not going to work next time. */
	if (o->grant == PROTOBUF_C_GRPC_OAUTH_REFRESH_TOKEN &&
	    strcmp(code, "invalid_grant") == 0)
		o->dead = true;
}

static bool
is_bearer_type(const char *t)
{
	return t != NULL && strcasecmp(t, "bearer") == 0;
}

static void
fetch_done(void *data, int http_status, size_t body_len, const char *body)
{
	OAuth *o = data;
	TokenFields f;
	int64_t now = now_ms();

	o->fetching = false;
	if (http_status == 0) {
		set_failure(o, PROTOBUF_C_ERROR_UNAVAILABLE,
			    "the token endpoint could not be reached", body, NULL,
			    now);
		goto done;
	}
	if (!parse_token_json(body_len, body, &f)) {
		if (http_status >= 200 && http_status < 300) {
			set_failure(o, PROTOBUF_C_ERROR_UNAVAILABLE,
				    "the token endpoint's answer cannot be read",
				    f.why, NULL, now);
		} else {
			TokenFields none;

			memset(&none, 0, sizeof none);
			handle_error_answer(o, http_status, &none, now);
		}
		goto done;
	}
	if (http_status < 200 || http_status >= 300) {
		handle_error_answer(o, http_status, &f, now);
	} else if ((o->use_id_token ? f.id_token : f.access_token) == NULL ||
		   (o->use_id_token ? f.id_token : f.access_token)[0] == '\0') {
		set_failure(o, PROTOBUF_C_ERROR_UNAVAILABLE,
			    o->use_id_token ? "the token endpoint's answer has no id_token"
					    : "the token endpoint's answer has no access_token",
			    f.error, f.error_description, now);
	} else if (!o->use_id_token && !is_bearer_type(f.token_type)) {
		set_failure(o, PROTOBUF_C_ERROR_UNAUTHENTICATED,
			    "the token is not a bearer token", f.token_type,
			    NULL, now);
	} else {
		int64_t lifetime = o->default_lifetime_ms, leeway;
		const char *token = o->use_id_token ? f.id_token : f.access_token;
		char *value = malloc(strlen(token) + sizeof "Bearer ");

		if (f.has_expires_in) {
			if (f.expires_in > 0 && f.expires_in < 1e9)
				lifetime = (int64_t) (f.expires_in * 1000);
			else if (f.expires_in <= 0)
				lifetime = 0;
		}
		if (value == NULL) {
			set_failure(o, PROTOBUF_C_ERROR_UNAVAILABLE,
				    "out of memory", NULL, NULL, now);
			goto parsed;
		}
		strcpy(value, "Bearer ");
		strcat(value, token);
		free_secret(o->header_value);
		o->header_value = value;
		/* never renew sooner than half way through the lifetime */
		leeway = o->leeway_ms < lifetime / 2 ? o->leeway_ms : lifetime / 2;
		o->expires_at = now + lifetime;
		o->renew_at = now + lifetime - leeway;
		o->retry_at = 0;
		o->fail_status = 0;
		free(o->fail_message);
		o->fail_message = NULL;
		if (o->grant == PROTOBUF_C_GRPC_OAUTH_REFRESH_TOKEN &&
		    f.refresh_token != NULL && f.refresh_token[0] != '\0' &&
		    strcmp(f.refresh_token, o->refresh_token) != 0) {
			char *fresh = strdup(f.refresh_token);

			if (fresh != NULL) {
				free_secret(o->refresh_token);
				o->refresh_token = fresh;
				if (o->on_refresh_token != NULL)
					o->on_refresh_token(o->user_data, fresh);
			}
		}
	}
parsed:
	fields_clear(&f);
done:
	flush_waiters(o);
	oauth_destroy(&o->base);		/* the fetch's reference */
}

static void
start_fetch(OAuth *o)
{
	Buf body = { 0 }, auth = { 0 };
	ProtobufCGrpcTokenRequest req;
	size_t i;
	bool ok;

	/* the grant: what it sends differs */
	switch (o->grant) {
	case PROTOBUF_C_GRPC_OAUTH_METADATA_SERVER:
		break;				/* a GET: no body, no client */
	case PROTOBUF_C_GRPC_OAUTH_JWT_BEARER: {
		/* RFC 7523: a signed assertion made afresh for every request */
		char *assertion = o->make_assertion(o->user_data);

		buf_param(&body, "grant_type",
			  "urn:ietf:params:oauth:grant-type:jwt-bearer");
		if (assertion == NULL) {
			body.failed = true;
		} else {
			buf_param(&body, "assertion", assertion);
			free_secret(assertion);
		}
		break;
	}
	case PROTOBUF_C_GRPC_OAUTH_CLIENT_CREDENTIALS:
		buf_param(&body, "grant_type", "client_credentials");
		break;
	case PROTOBUF_C_GRPC_OAUTH_REFRESH_TOKEN:
		buf_param(&body, "grant_type", "refresh_token");
		buf_param(&body, "refresh_token", o->refresh_token);
		break;
	}
	if (o->grant == PROTOBUF_C_GRPC_OAUTH_METADATA_SERVER) {
		buf_str(&body, "");		/* empty, not NULL */
	} else {
		if (o->scope != NULL)
			buf_param(&body, "scope", o->scope);
		for (i = 0; i < o->n_extra; i++)
			buf_param(&body, o->extra[i].name, o->extra[i].value);
	}
	/* the client: how it says who it is */
	switch (o->grant == PROTOBUF_C_GRPC_OAUTH_METADATA_SERVER ||
		o->grant == PROTOBUF_C_GRPC_OAUTH_JWT_BEARER
		? PROTOBUF_C_GRPC_OAUTH_CLIENT_AUTH_NONE : o->client_auth) {
	case PROTOBUF_C_GRPC_OAUTH_CLIENT_AUTH_BASIC: {
		Buf cred = { 0 };

		buf_urlencoded(&cred, o->client_id);
		buf_add(&cred, 1, ":");
		buf_urlencoded(&cred, o->client_secret);
		buf_str(&auth, "Basic ");
		if (!cred.failed && cred.s != NULL)
			buf_base64(&auth, cred.len, (const unsigned char *) cred.s);
		free_secret(cred.s);
		break;
	}
	case PROTOBUF_C_GRPC_OAUTH_CLIENT_AUTH_POST:
		buf_param(&body, "client_id", o->client_id);
		buf_param(&body, "client_secret", o->client_secret);
		break;
	case PROTOBUF_C_GRPC_OAUTH_CLIENT_AUTH_NONE:
		if (o->client_id != NULL && o->grant != PROTOBUF_C_GRPC_OAUTH_METADATA_SERVER &&
		    o->grant != PROTOBUF_C_GRPC_OAUTH_JWT_BEARER)
			buf_param(&body, "client_id", o->client_id);
		break;
	}
	ok = !body.failed && !auth.failed && body.s != NULL;

	o->fetching = true;
	o->refs++;				/* the fetch's, until fetch_done */
	if (!ok) {
		set_failure(o, PROTOBUF_C_ERROR_UNAVAILABLE, "out of memory",
			    NULL, NULL, now_ms());
		free_secret(body.s);
		free_secret(auth.s);
		fetch_done(o, 0, 13, "out of memory");
		return;
	}
	memset(&req, 0, sizeof req);
	req.struct_size = sizeof req;
	req.url = o->token_url;
	req.authorization = auth.s;
	req.body = body.s;
	if (o->grant == PROTOBUF_C_GRPC_OAUTH_METADATA_SERVER) {
		req.method = "GET";
		req.headers = o->req_headers;
		req.n_headers = o->n_req_headers;
	} else {
		req.method = "POST";
	}
	o->transport->post(o->transport, &req, fetch_done, o);
	/* The transport has copied the request, or answered already (in which
	 * case fetch_done may have freed everything but these). */
	free_secret(body.s);
	free_secret(auth.s);
}

static void
oauth_get(ProtobufCGrpcCallCredentials *self, ProtobufCGrpcIoSystem *io,
	  const ProtobufCGrpcAuthCallInfo *info,
	  ProtobufCGrpcCredentialsDone done, void *done_data)
{
	OAuth *o = (OAuth *) self;
	int64_t now = now_ms();
	Waiter *w;
	(void) io; (void) info;

	if (o->dead) {
		answer(o, done, done_data, now);	/* the token is no help */
		return;
	}
	if (o->header_value != NULL && now < o->renew_at) {
		answer(o, done, done_data, now);
		return;
	}
	/* after a failure: no new attempt for a while, the old token if any */
	if (o->retry_at != 0 && now < o->retry_at && !o->fetching) {
		answer(o, done, done_data, now);
		return;
	}
	w = malloc(sizeof *w);
	if (w == NULL) {
		done(done_data, PROTOBUF_C_ERROR_UNAVAILABLE, "out of memory",
		     0, NULL);
		return;
	}
	w->next = NULL;
	w->done = done;
	w->done_data = done_data;
	*o->waiters_tail = w;
	o->waiters_tail = &w->next;
	if (!o->fetching)
		start_fetch(o);
}

static char *
dup_opt(const char *s)
{
	return s != NULL ? strdup(s) : NULL;
}

ProtobufCGrpcCallCredentials *
protobuf_c_grpc_call_credentials_try_new_oauth(const ProtobufCGrpcOAuthOptions *options,
			ProtobufCError *error)
{
	ProtobufCGrpcOAuthOptions op;
	OAuth *o;
	size_t i;
	bool needs_secret, needs_id;

	if (options == NULL ||
	    protobuf_c_grpc_options_copy(&op, sizeof op, options) != 0 ||
	    op.transport == NULL || op.transport->post == NULL ||
	    op.token_url == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the options need a transport and a token_url");
		return NULL;
	}
	if (op.grant != PROTOBUF_C_GRPC_OAUTH_CLIENT_CREDENTIALS &&
	    op.grant != PROTOBUF_C_GRPC_OAUTH_REFRESH_TOKEN &&
	    op.grant != PROTOBUF_C_GRPC_OAUTH_METADATA_SERVER &&
	    op.grant != PROTOBUF_C_GRPC_OAUTH_JWT_BEARER) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"unknown grant");
		return NULL;
	}
	if (op.grant == PROTOBUF_C_GRPC_OAUTH_JWT_BEARER &&
	    op.make_assertion == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the jwt-bearer grant needs make_assertion");
		return NULL;
	}
	if (op.client_auth != PROTOBUF_C_GRPC_OAUTH_CLIENT_AUTH_BASIC &&
	    op.client_auth != PROTOBUF_C_GRPC_OAUTH_CLIENT_AUTH_POST &&
	    op.client_auth != PROTOBUF_C_GRPC_OAUTH_CLIENT_AUTH_NONE) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"unknown client_auth");
		return NULL;
	}
	if (strncmp(op.token_url, "https://", 8) != 0 &&
	    !(op.allow_insecure_http && strncmp(op.token_url, "http://", 7) == 0)) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the token_url must be https (or http with allow_insecure_http)");
		return NULL;
	}
	if (op.grant == PROTOBUF_C_GRPC_OAUTH_METADATA_SERVER ||
	    op.grant == PROTOBUF_C_GRPC_OAUTH_JWT_BEARER) {
		/* no client: whoever asks from the right place is who the answer is for */
		op.client_auth = PROTOBUF_C_GRPC_OAUTH_CLIENT_AUTH_NONE;
		op.client_id = NULL;
		op.client_secret = NULL;
	}
	needs_secret = op.client_auth != PROTOBUF_C_GRPC_OAUTH_CLIENT_AUTH_NONE;
	needs_id = needs_secret ||
		   op.grant == PROTOBUF_C_GRPC_OAUTH_CLIENT_CREDENTIALS;
	if ((needs_id && op.client_id == NULL) ||
	    (needs_secret && op.client_secret == NULL)) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the grant needs a client_id and a client_secret");
		return NULL;
	}
	/* a public client has no credentials of its own to get a token with */
	if (op.grant == PROTOBUF_C_GRPC_OAUTH_CLIENT_CREDENTIALS && !needs_secret) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the client credentials grant needs client authentication");
		return NULL;
	}
	if (op.grant == PROTOBUF_C_GRPC_OAUTH_REFRESH_TOKEN &&
	    (op.refresh_token == NULL || op.refresh_token[0] == '\0')) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the refresh token grant needs a refresh_token");
		return NULL;
	}
	if (op.n_extra_params > 0 && op.extra_params == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"n_extra_params without extra_params");
		return NULL;
	}
	if (op.n_request_headers > 0 && op.request_headers == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"n_request_headers without request_headers");
		return NULL;
	}

	o = calloc(1, sizeof(*o));
	if (o == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	o->grant = op.grant;
	o->client_auth = op.client_auth;
	o->token_url = strdup(op.token_url);
	o->client_id = dup_opt(op.client_id);
	o->client_secret = dup_opt(op.client_secret);
	o->scope = dup_opt(op.scope);
	o->refresh_token = dup_opt(op.refresh_token);
	o->on_refresh_token = op.on_refresh_token;
	o->user_data = op.user_data;
	o->make_assertion = op.make_assertion;
	o->use_id_token = op.use_id_token;
	o->leeway_ms = (op.refresh_leeway_s != 0 ? op.refresh_leeway_s : 30) * 1000;
	o->default_lifetime_ms =
		(int64_t) (op.default_lifetime_s != 0 ? op.default_lifetime_s : 3600) * 1000;
	o->backoff_ms = op.retry_backoff_ms != 0 ? op.retry_backoff_ms : 1000;
	o->waiters_tail = &o->waiters;
	if (op.n_extra_params > 0) {
		o->extra = calloc(op.n_extra_params, sizeof(*o->extra));
		if (o->extra == NULL)
			goto fail;
		for (i = 0; i < op.n_extra_params; i++) {
			if (op.extra_params[i].name == NULL ||
			    op.extra_params[i].value == NULL)
				goto fail;
			o->extra[i].name = strdup(op.extra_params[i].name);
			o->extra[i].value = strdup(op.extra_params[i].value);
			o->n_extra = i + 1;
			if (o->extra[i].name == NULL || o->extra[i].value == NULL)
				goto fail;
		}
	}
	if (op.n_request_headers > 0) {
		o->req_headers = calloc(op.n_request_headers, sizeof(*o->req_headers));
		if (o->req_headers == NULL)
			goto fail;
		for (i = 0; i < op.n_request_headers; i++) {
			if (op.request_headers[i].name == NULL ||
			    op.request_headers[i].value == NULL)
				goto fail;
			o->req_headers[i].name = strdup(op.request_headers[i].name);
			o->req_headers[i].value = strdup(op.request_headers[i].value);
			o->n_req_headers = i + 1;
			if (o->req_headers[i].name == NULL || o->req_headers[i].value == NULL)
				goto fail;
		}
	}
	if (o->token_url == NULL ||
	    (op.client_id != NULL && o->client_id == NULL) ||
	    (op.client_secret != NULL && o->client_secret == NULL) ||
	    (op.scope != NULL && o->scope == NULL) ||
	    (op.refresh_token != NULL && o->refresh_token == NULL))
		goto fail;
	o->transport = op.transport;		/* ours from here on */
	o->base.get = oauth_get;
	o->base.destroy = oauth_destroy;
	o->base.ref = oauth_ref;
	o->refs = 1;
	o->floating = true;
	return &o->base;
fail:
	o->refs = 1;
	oauth_destroy(&o->base);		/* the transport is not ours yet */
	protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
		"an extra parameter or request header lacks a name or value, or out of memory");
	return NULL;
}

ProtobufCGrpcCallCredentials *
protobuf_c_grpc_call_credentials_new_oauth(const ProtobufCGrpcOAuthOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcCallCredentials *made =
		protobuf_c_grpc_call_credentials_try_new_oauth(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("call_credentials_new_oauth", &error);
	return made;
}

/* ------------------------------------------------------------------ */
/* libcurl transport: requests run in the background, answers on the loop */

#ifdef HAVE_CURL

typedef struct CurlPool CurlPool;
typedef struct CurlJob CurlJob;

struct CurlJob {
	CurlPool *pool;
	char *url, *authorization, *body;
	bool get;
	size_t n_header_lines;
	char **header_lines;		/* "Name: value", n_header_lines of them */
	ProtobufCGrpcTokenResponseFunc done;
	void *done_data;
	int http_status;
	size_t answer_len;
	char *answer;			/* the response body, or an error text */
};

struct CurlPool {
	ProtobufCGrpcTokenTransport base;	/* must be first */
	ProtobufCGrpcIoSystem *io;
	unsigned timeout_ms;
	char *ca_file;
};

#ifdef HAVE_CURL

#define MAX_RESPONSE (1024 * 1024)

static pthread_once_t curl_once = PTHREAD_ONCE_INIT;
static int curl_ok;

static void
curl_setup(void)
{
	curl_ok = curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK;
}

static size_t
curl_write(char *p, size_t size, size_t n, void *arg)
{
	Buf *b = arg;
	size_t bytes = size * n;

	if (b->len + bytes > MAX_RESPONSE)
		return 0;			/* too much: aborts the transfer */
	buf_add(b, bytes, p);
	return b->failed ? 0 : bytes;
}

static void
curl_job_run(CurlPool *p, CURL *easy, CurlJob *job)
{
	struct curl_slist *headers = NULL;
	Buf resp = { 0 };
	char errbuf[CURL_ERROR_SIZE] = "";
	CURLcode rc;
	long status = 0;
	char *line = NULL;

	size_t i;

	curl_easy_reset(easy);
	if (!job->get)
		headers = curl_slist_append(headers,
			"Content-Type: application/x-www-form-urlencoded");
	headers = curl_slist_append(headers, "Accept: application/json");
	for (i = 0; i < job->n_header_lines; i++)
		headers = curl_slist_append(headers, job->header_lines[i]);
	if (job->authorization != NULL) {
		size_t n = strlen(job->authorization) + 32;

		line = malloc(n);
		if (line != NULL) {
			snprintf(line, n, "Authorization: %s", job->authorization);
			headers = curl_slist_append(headers, line);
		}
	}
	curl_easy_setopt(easy, CURLOPT_URL, job->url);
	if (job->get) {
		curl_easy_setopt(easy, CURLOPT_HTTPGET, 1L);
	} else {
		curl_easy_setopt(easy, CURLOPT_POST, 1L);
		curl_easy_setopt(easy, CURLOPT_POSTFIELDS, job->body);
	}
	curl_easy_setopt(easy, CURLOPT_HTTPHEADER, headers);
	curl_easy_setopt(easy, CURLOPT_FOLLOWLOCATION, 0L);
	curl_easy_setopt(easy, CURLOPT_PROTOCOLS_STR, "http,https");
	curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, (long) p->timeout_ms);
	curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(easy, CURLOPT_ERRORBUFFER, errbuf);
	curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, curl_write);
	curl_easy_setopt(easy, CURLOPT_WRITEDATA, &resp);
	if (p->ca_file != NULL)
		curl_easy_setopt(easy, CURLOPT_CAINFO, p->ca_file);
	rc = curl_easy_perform(easy);
	if (rc == CURLE_OK) {
		curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &status);
		job->http_status = (int) status;
		job->answer = resp.s != NULL ? resp.s : strdup("");
		job->answer_len = resp.len;
		resp.s = NULL;
	} else {
		const char *why = errbuf[0] != '\0' ? errbuf : curl_easy_strerror(rc);

		job->http_status = 0;
		job->answer = strdup(why);
		job->answer_len = job->answer != NULL ? strlen(job->answer) : 0;
	}
	free_secret(resp.s);
	if (line != NULL)
		free_secret(line);
	curl_slist_free_all(headers);
}

#endif /* HAVE_CURL */

static void
curl_job_free(CurlJob *job)
{
	size_t i;

	for (i = 0; i < job->n_header_lines; i++)
		free_secret(job->header_lines[i]);
	free(job->header_lines);
	free(job->url);
	free_secret(job->authorization);
	free_secret(job->body);
	free_secret(job->answer);
	free(job);
}

static void
curl_job_answer(void *output, void *arg)
{
	CurlJob *job = arg;
	ProtobufCGrpcTokenResponseFunc done = job->done;
	void *done_data = job->done_data;
	static const char oom[] = "out of memory";

	(void) output;
	if (job->answer == NULL)
		done(done_data, 0, sizeof oom - 1, oom);
	else
		done(done_data, job->http_status, job->answer_len, job->answer);
	curl_job_free(job);
}

/* on a background thread */
static void *
curl_job_background(void *arg)
{
	CurlJob *job = arg;
	CURL *easy = curl_easy_init();

	if (easy != NULL) {
		curl_job_run(job->pool, easy, job);
		curl_easy_cleanup(easy);
	} else {
		job->answer = strdup("could not start libcurl");
	}
	if (job->answer != NULL && job->answer_len == 0 &&
	    job->http_status == 0)
		job->answer_len = strlen(job->answer);
	free_secret(job->authorization);
	job->authorization = NULL;
	free_secret(job->body);
	job->body = NULL;
	return NULL;
}

static void
curl_transport_post(ProtobufCGrpcTokenTransport *self,
		    const ProtobufCGrpcTokenRequest *request,
		    ProtobufCGrpcTokenResponseFunc done, void *done_data)
{
	CurlPool *p = (CurlPool *) self;
	CurlJob *job = calloc(1, sizeof(*job));
	static const char oom[] = "out of memory";
	static const char cannot[] = "could not run the request";

	if (job != NULL) {
		job->pool = p;
		job->url = strdup(request->url);
		job->body = strdup(request->body);
		job->authorization = dup_opt(request->authorization);
		job->get = request->method != NULL && strcmp(request->method, "GET") == 0;
		if (job->url == NULL || job->body == NULL ||
		    (request->authorization != NULL &&
		     job->authorization == NULL)) {
			curl_job_free(job);
			job = NULL;
		} else if (request->n_headers > 0) {
			size_t i;

			job->header_lines = calloc(request->n_headers, sizeof(char *));
			for (i = 0; job->header_lines != NULL && i < request->n_headers; i++) {
				const ProtobufCGrpcHeader *h = &request->headers[i];
				size_t n = strlen(h->name) + strlen(h->value) + 3;
				char *line = malloc(n);

				if (line == NULL) {
					curl_job_free(job);
					job = NULL;
					break;
				}
				snprintf(line, n, "%s: %s", h->name, h->value);
				job->header_lines[i] = line;
				job->n_header_lines = i + 1;
			}
			if (job != NULL && job->header_lines == NULL) {
				curl_job_free(job);
				job = NULL;
			}
		}
	}
	if (job == NULL) {
		done(done_data, 0, sizeof oom - 1, oom);
		return;
	}
	job->done = done;
	job->done_data = done_data;
	if (protobuf_c_grpc_io_run_in_background(p->io, curl_job_background,
						  job, curl_job_answer,
						  job) != 0) {
		curl_job_free(job);
		done(done_data, 0, sizeof cannot - 1, cannot);
	}
}

static void
curl_transport_destroy(ProtobufCGrpcTokenTransport *self)
{
	CurlPool *p = (CurlPool *) self;

	if (p->io->destroy != NULL)
		p->io->destroy(p->io);
	free(p->ca_file);
	free(p);
}

#endif /* HAVE_CURL */

/* ------------------------------------------------------------------ */
/* the transport on the library's HTTP/1.1 client */

typedef struct {
	ProtobufCGrpcTokenTransport base;	/* must be first */
	ProtobufCGrpcHttp1Options options;
} Http1Transport;

static void
http1_transport_post(ProtobufCGrpcTokenTransport *self,
		     const ProtobufCGrpcTokenRequest *request,
		     ProtobufCGrpcTokenResponseFunc done, void *done_data)
{
	Http1Transport *t = (Http1Transport *) self;
	ProtobufCGrpcHttp1Request r;
	ProtobufCGrpcHeader hs[3 + 8], *h = hs;
	ProtobufCGrpcHeader *more = NULL;
	bool get = request->method != NULL && strcmp(request->method, "GET") == 0;
	size_t i, n = 0;
	static const char fail[] = "could not start the request";
	int rc;

	if (request->n_headers > 8) {
		more = calloc(3 + request->n_headers, sizeof(*more));
		if (more == NULL) {
			done(done_data, 0, sizeof fail - 1, fail);
			return;
		}
		h = more;
	}
	if (!get) {
		h[n].name = "Content-Type";
		h[n++].value = "application/x-www-form-urlencoded";
	}
	h[n].name = "Accept";
	h[n++].value = "application/json";
	if (request->authorization != NULL) {
		h[n].name = "Authorization";
		h[n++].value = request->authorization;
	}
	for (i = 0; i < request->n_headers; i++)
		h[n++] = request->headers[i];
	memset(&r, 0, sizeof r);
	r.struct_size = sizeof r;
	r.method = get ? "GET" : "POST";
	r.url = request->url;
	r.headers = h;
	r.n_headers = n;
	r.body = request->body;
	r.body_len = get ? 0 : strlen(request->body);
	/* the type of the callback is that of ProtobufCGrpcHttp1Done */
	rc = protobuf_c_grpc_http1_request(&t->options, &r, done, done_data);
	free(more);
	if (rc != 0)
		done(done_data, 0, sizeof fail - 1, fail);
}

static void
http1_transport_destroy(ProtobufCGrpcTokenTransport *self)
{
	Http1Transport *t = (Http1Transport *) self;

	if (t->options.secure_transport != NULL &&
	    t->options.secure_transport->destroy != NULL)
		t->options.secure_transport->destroy(t->options.secure_transport);
	if (t->options.io->destroy != NULL)
		t->options.io->destroy(t->options.io);
	free(t);
}

ProtobufCGrpcTokenTransport *
protobuf_c_grpc_token_transport_try_new_http1(const ProtobufCGrpcHttp1Options *options,
			ProtobufCError *error)
{
	Http1Transport *t;

	t = calloc(1, sizeof(*t));
	if (t == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	if (protobuf_c_grpc_options_copy(&t->options, sizeof t->options, options) != 0 ||
	    t->options.io == NULL) {
		free(t);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the options need io");
		return NULL;
	}
	/* This reference is the caller's creation reference if the system is
	 * floating, so the requests' own references are real ones. */
	if (t->options.io->ref != NULL)
		t->options.io->ref(t->options.io);
	if (t->options.secure_transport != NULL &&
	    t->options.secure_transport->ref != NULL)
		t->options.secure_transport->ref(t->options.secure_transport);
	t->base.post = http1_transport_post;
	t->base.destroy = http1_transport_destroy;
	return &t->base;
}

ProtobufCGrpcTokenTransport *
protobuf_c_grpc_token_transport_new_http1(const ProtobufCGrpcHttp1Options *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcTokenTransport *made =
		protobuf_c_grpc_token_transport_try_new_http1(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("token_transport_new_http1", &error);
	return made;
}

ProtobufCGrpcTokenTransport *
protobuf_c_grpc_token_transport_try_new_curl(const ProtobufCGrpcCurlTransportOptions *options,
			ProtobufCError *error)
{
#ifdef HAVE_CURL
	ProtobufCGrpcCurlTransportOptions o;
	CurlPool *p;

	pthread_once(&curl_once, curl_setup);
	if (!curl_ok || options == NULL ||
	    protobuf_c_grpc_options_copy(&o, sizeof o, options) != 0 ||
	    o.io == NULL ||
	    (o.io->post == NULL && o.io->run_in_background == NULL)) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the options need an io that has post() or run_in_background()");
		return NULL;
	}
	p = calloc(1, sizeof(*p));
	if (p == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	p->timeout_ms = o.timeout_ms != 0 ? o.timeout_ms : 10000;
	p->ca_file = dup_opt(o.ca_file);
	if (o.ca_file != NULL && p->ca_file == NULL) {
		free(p);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	p->base.post = curl_transport_post;
	p->base.destroy = curl_transport_destroy;
	p->io = o.io;
	if (p->io->ref != NULL)
		p->io->ref(p->io);
	return &p->base;
#else
	(void) options;
	protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_UNIMPLEMENTED,
		"built without libcurl");
	return NULL;
#endif
}

ProtobufCGrpcTokenTransport *
protobuf_c_grpc_token_transport_new_curl(
	const ProtobufCGrpcCurlTransportOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcTokenTransport *made =
		protobuf_c_grpc_token_transport_try_new_curl(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("token_transport_new_curl", &error);
	return made;
}
