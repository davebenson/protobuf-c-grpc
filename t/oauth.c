/*
 * OAuth credentials. A scripted token transport (answers when the test says,
 * records what was asked) covers the grants, caching, single flight, renewal,
 * rotation and the failure kinds; with libcurl, a small HTTP server on a
 * thread checks the real request and answer.
 */
#include "t/test-assert.h"
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "protobuf-c-grpc/protobuf-c-grpc-oauth.h"

/* ---- the scripted transport ---- */

typedef struct Fake {
	ProtobufCGrpcTokenTransport base;
	int n_requests;
	char url[200], authorization[200], body[600];
	char method[8], header_line[300];
	size_t n_headers;
	ProtobufCGrpcTokenResponseFunc pending_func;	/* NULL: none waiting */
	void *pending_data;
	/* answer at once with this, if set */
	int auto_status;
	const char *auto_body;
	bool destroyed;
} Fake;

static void
fake_post(ProtobufCGrpcTokenTransport *self, const ProtobufCGrpcTokenRequest *r,
	  ProtobufCGrpcTokenResponseFunc done, void *data)
{
	Fake *f = (Fake *) self;

	f->n_requests++;
	snprintf(f->url, sizeof f->url, "%s", r->url);
	snprintf(f->authorization, sizeof f->authorization, "%s",
		 r->authorization != NULL ? r->authorization : "");
	snprintf(f->body, sizeof f->body, "%s", r->body);
	snprintf(f->method, sizeof f->method, "%s", r->method != NULL ? r->method : "");
	f->n_headers = r->n_headers;
	snprintf(f->header_line, sizeof f->header_line, "%s: %s",
		 r->n_headers > 0 ? r->headers[0].name : "",
		 r->n_headers > 0 ? r->headers[0].value : "");
	if (f->auto_body != NULL) {
		done(data, f->auto_status, strlen(f->auto_body), f->auto_body);
		return;
	}
	test_assert(f->pending_func == NULL);
	f->pending_func = done;
	f->pending_data = data;
}

static void
fake_destroy(ProtobufCGrpcTokenTransport *self)
{
	((Fake *) self)->destroyed = true;
}

static void
fake_answer(Fake *f, int status, const char *body)
{
	ProtobufCGrpcTokenResponseFunc func = f->pending_func;
	void *data = f->pending_data;

	test_assert(func != NULL);
	f->pending_func = NULL;
	func(data, status, strlen(body), body);
}

static Fake *
fake_new(void)
{
	Fake *f = calloc(1, sizeof *f);

	f->base.post = fake_post;
	f->base.destroy = fake_destroy;
	return f;
}

/* ---- collecting answers ---- */

typedef struct {
	int calls;
	int status;
	char message[300];
	char authorization[200];
} Got;

static void
got_done(void *data, ProtobufCErrorCode status, const char *message,
	 size_t n, const ProtobufCGrpcHeader *h)
{
	Got *g = data;

	g->calls++;
	g->status = status;
	snprintf(g->message, sizeof g->message, "%s", message != NULL ? message : "");
	if (status == 0) {
		test_assert(n == 1 && strcmp(h[0].name, "authorization") == 0);
		snprintf(g->authorization, sizeof g->authorization, "%s", h[0].value);
	} else {
		test_assert(n == 0);
		g->authorization[0] = '\0';
	}
}

static void
get(ProtobufCGrpcCallCredentials *c, Got *g)
{
	c->get(c, NULL, NULL, got_done, g);
}

static void
sleep_ms(long ms)
{
	struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };

	nanosleep(&ts, NULL);
}

static ProtobufCGrpcOAuthOptions
cc_options(Fake *f)
{
	ProtobufCGrpcOAuthOptions o = PROTOBUF_C_GRPC_OAUTH_OPTIONS_INIT;

	o.grant = PROTOBUF_C_GRPC_OAUTH_CLIENT_CREDENTIALS;
	o.transport = &f->base;
	o.token_url = "https://auth.example/token";
	o.client_id = "my id";
	o.client_secret = "s:ecret+";
	return o;
}

/* ---- tests ---- */

static void
test_bad_options(void)
{
	Fake *f = fake_new();
	ProtobufCGrpcOAuthOptions o = cc_options(f);
	ProtobufCGrpcHeader extra = { "audience", NULL };

	o.token_url = "http://auth.example/token";	/* secrets in clear */
	test_assert(protobuf_c_grpc_call_credentials_try_new_oauth(&o, NULL) == NULL);
	o = cc_options(f);
	o.client_secret = NULL;
	test_assert(protobuf_c_grpc_call_credentials_try_new_oauth(&o, NULL) == NULL);
	o = cc_options(f);
	o.client_auth = PROTOBUF_C_GRPC_OAUTH_CLIENT_AUTH_NONE;	/* no grant */
	test_assert(protobuf_c_grpc_call_credentials_try_new_oauth(&o, NULL) == NULL);
	o = cc_options(f);
	o.extra_params = &extra;
	o.n_extra_params = 1;
	test_assert(protobuf_c_grpc_call_credentials_try_new_oauth(&o, NULL) == NULL);
	o = cc_options(f);
	o.grant = PROTOBUF_C_GRPC_OAUTH_REFRESH_TOKEN;	/* no refresh token */
	test_assert(protobuf_c_grpc_call_credentials_try_new_oauth(&o, NULL) == NULL);
	o = cc_options(f);
	o.transport = NULL;
	test_assert(protobuf_c_grpc_call_credentials_try_new_oauth(&o, NULL) == NULL);
	test_assert(!f->destroyed);		/* a failed call leaves it ours */
	free(f);
}

static void
test_client_credentials(void)
{
	Fake *f = fake_new();
	ProtobufCGrpcOAuthOptions o = cc_options(f);
	ProtobufCGrpcHeader extra[] = { { "audience", "api/v 1" } };
	ProtobufCGrpcCallCredentials *c;
	Got a = { 0 }, b = { 0 }, d = { 0 }, e = { 0 };

	o.scope = "read write";
	o.extra_params = extra;
	o.n_extra_params = 1;
	c = protobuf_c_grpc_call_credentials_new_oauth(&o);
	test_assert(c != NULL);
	test_assert(f->n_requests == 0);		/* lazily */

	/* two calls at once make one request */
	get(c, &a);
	get(c, &b);
	test_assert(f->n_requests == 1 && a.calls == 0 && b.calls == 0);
	test_assert(strcmp(f->url, "https://auth.example/token") == 0);
	test_assert(strcmp(f->authorization, "Basic bXklMjBpZDpzJTNBZWNyZXQlMkI=") == 0);
	test_assert(strcmp(f->body, "grant_type=client_credentials&scope=read%20write"
			       "&audience=api%2Fv%201") == 0);
	fake_answer(f, 200,
		"{\"access_token\":\"tok\\u00e9-1\",\"token_type\":\"Bearer\","
		"\"expires_in\":3600,\"ext\":{\"a\":[1,2,{\"b\":\"}\"}]},"
		"\"scope\":\"read write\"}");
	test_assert(a.calls == 1 && b.calls == 1);
	test_assert(a.status == 0 && strcmp(a.authorization, "Bearer tok\xc3\xa9-1") == 0);
	test_assert(strcmp(b.authorization, a.authorization) == 0);

	/* cached */
	get(c, &d);
	test_assert(f->n_requests == 1 && d.calls == 1 && d.status == 0);

	/* it expires: a lifetime of 1 s is renewed by half of it */
	{
		Fake *f2 = fake_new();
		ProtobufCGrpcOAuthOptions o2 = cc_options(f2);
		ProtobufCGrpcCallCredentials *c2;

		o2.client_auth = PROTOBUF_C_GRPC_OAUTH_CLIENT_AUTH_POST;
		o2.refresh_leeway_s = 1;
		c2 = protobuf_c_grpc_call_credentials_new_oauth(&o2);
		get(c2, &e);
		test_assert(strcmp(f2->body,
			"grant_type=client_credentials&client_id=my%20id"
			"&client_secret=s%3Aecret%2B") == 0);
		test_assert(f2->authorization[0] == '\0');
		fake_answer(f2, 200, "{\"access_token\":\"one\",\"token_type\":\"bearer\","
				     "\"expires_in\":\"1\"}");
		test_assert(e.status == 0 && strcmp(e.authorization, "Bearer one") == 0);
		sleep_ms(700);			/* past half of its life */
		get(c2, &e);
		test_assert(f2->n_requests == 2);	/* renewing */
		/* the renewal fails: the old token still serves */
		fake_answer(f2, 503, "busy");
		test_assert(e.calls == 2 && e.status == 0);
		test_assert(strcmp(e.authorization, "Bearer one") == 0);
		/* ...and the failure is not retried at once */
		get(c2, &e);
		test_assert(f2->n_requests == 2 && e.status == 0);
		sleep_ms(500);			/* it has expired now, as has the
						 * back off (1 s was too long) */
		get(c2, &e);
		test_assert(e.calls == 4 && e.status == PROTOBUF_C_ERROR_UNAVAILABLE);
		c2->destroy(c2);
		test_assert(f2->destroyed);
		free(f2);
	}
	/* the first credentials: destroyed with the last reference */
	c->destroy(c);
	test_assert(f->destroyed);
	free(f);
}

/* A token from a GET (the metadata server of a cloud): no client, no body, the
 * headers given. */
static void
test_metadata_server(void)
{
	Fake *f = fake_new();
	ProtobufCGrpcOAuthOptions o = PROTOBUF_C_GRPC_OAUTH_OPTIONS_INIT;
	ProtobufCGrpcHeader h = { "Metadata-Flavor", "Google" };
	ProtobufCGrpcCallCredentials *c;
	Got a = { 0 }, b = { 0 }, d = { 0 };

	o.grant = PROTOBUF_C_GRPC_OAUTH_METADATA_SERVER;
	o.transport = &f->base;
	o.token_url = "http://metadata.google.internal/computeMetadata/v1/instance/"
		      "service-accounts/default/token";
	o.request_headers = &h;
	o.n_request_headers = 1;
	/* http: only if said so (and nothing here is a secret) */
	test_assert(protobuf_c_grpc_call_credentials_try_new_oauth(&o, NULL) == NULL);
	o.allow_insecure_http = true;
	/* a header without a value */
	h.value = NULL;
	test_assert(protobuf_c_grpc_call_credentials_try_new_oauth(&o, NULL) == NULL);
	h.value = "Google";
	c = protobuf_c_grpc_call_credentials_new_oauth(&o);
	test_assert(c != NULL);
	test_assert(f->n_requests == 0);

	get(c, &a);
	get(c, &b);			/* shares the one request */
	test_assert(f->n_requests == 1 && a.calls == 0);
	test_assert(strcmp(f->method, "GET") == 0 && f->body[0] == '\0');
	test_assert(f->authorization[0] == '\0');
	test_assert(f->n_headers == 1);
	test_assert(strcmp(f->header_line, "Metadata-Flavor: Google") == 0);
	test_assert(strcmp(f->url, o.token_url) == 0);
	fake_answer(f, 200, "{\"access_token\":\"ya29.abc\",\"expires_in\":3599,"
			    "\"token_type\":\"Bearer\"}");
	test_assert(a.calls == 1 && b.calls == 1 && a.status == 0);
	test_assert(strcmp(a.authorization, "Bearer ya29.abc") == 0);
	get(c, &d);			/* cached */
	test_assert(f->n_requests == 1 && d.calls == 1 && d.status == 0);
	c->destroy(c);
	test_assert(f->destroyed);
	free(f);

	/* a refusal that is not OAuth's: the metadata server says 404 */
	f = fake_new();
	o.transport = &f->base;
	c = protobuf_c_grpc_call_credentials_new_oauth(&o);
	test_assert(c != NULL);
	get(c, &a);
	fake_answer(f, 404, "no such service account");
	test_assert(a.calls == 2 && a.status == PROTOBUF_C_ERROR_UNAUTHENTICATED);
	c->destroy(c);
	free(f);
}

static void
test_failures(void)
{
	Fake *f = fake_new();
	ProtobufCGrpcOAuthOptions o = cc_options(f);
	ProtobufCGrpcCallCredentials *c;
	Got g = { 0 };

	o.retry_backoff_ms = 300;
	c = protobuf_c_grpc_call_credentials_new_oauth(&o);
	f->auto_status = 401;
	f->auto_body = "{\"error\":\"invalid_client\",\"error_description\":\"no\"}";
	get(c, &g);
	test_assert(g.calls == 1 && g.status == PROTOBUF_C_ERROR_UNAUTHENTICATED);
	test_assert(strstr(g.message, "invalid_client") != NULL);
	test_assert(strstr(g.message, "s:ecret") == NULL);
	get(c, &g);			/* within the back off: no request */
	test_assert(f->n_requests == 1 && g.calls == 2 &&
	       g.status == PROTOBUF_C_ERROR_UNAUTHENTICATED);
	sleep_ms(350);
	f->auto_status = 400;
	f->auto_body = "{\"error\":\"invalid_scope\"}";
	get(c, &g);
	test_assert(f->n_requests == 2 && g.status == PROTOBUF_C_ERROR_PERMISSION_DENIED);
	sleep_ms(350);
	f->auto_status = 503;
	f->auto_body = "<html>oops</html>";
	get(c, &g);
	test_assert(g.status == PROTOBUF_C_ERROR_UNAVAILABLE);
	sleep_ms(350);
	f->auto_status = 0;
	f->auto_body = "connection refused";
	get(c, &g);
	test_assert(g.status == PROTOBUF_C_ERROR_UNAVAILABLE);
	test_assert(strstr(g.message, "connection refused") != NULL);
	sleep_ms(350);
	f->auto_status = 200;
	f->auto_body = "{\"access_token\":\"x\",\"token_type\":\"mac\"}";
	get(c, &g);
	test_assert(g.status == PROTOBUF_C_ERROR_UNAUTHENTICATED);
	sleep_ms(350);
	f->auto_body = "{\"token_type\":\"Bearer\"}";
	get(c, &g);
	test_assert(g.status == PROTOBUF_C_ERROR_UNAVAILABLE);
	sleep_ms(350);
	f->auto_body = "not json";
	get(c, &g);
	test_assert(g.status == PROTOBUF_C_ERROR_UNAVAILABLE);
	sleep_ms(350);
	/* an error that is not a string (some servers send an object), and
	 * members of other types that we do not use */
	sleep_ms(350);
	f->auto_status = 400;
	f->auto_body = "{\"error\":{\"message\":\"nested\"},\"scope\":[1,2]}";
	get(c, &g);
	test_assert(g.status == PROTOBUF_C_ERROR_UNAUTHENTICATED &&
	       strstr(g.message, "HTTP status 400") != NULL);
	/* a member we use with the wrong type: unreadable, and the message says
	 * where, without quoting the value */
	sleep_ms(350);
	f->auto_status = 200;
	f->auto_body = "{\"access_token\":12345678,\"token_type\":\"Bearer\"}";
	get(c, &g);
	test_assert(g.status == PROTOBUF_C_ERROR_UNAVAILABLE &&
	       strstr(g.message, "cannot be read") != NULL &&
	       strstr(g.message, "access_token") != NULL &&
	       strstr(g.message, "12345678") == NULL);
	/* two objects, or one and more: not an answer */
	sleep_ms(350);
	f->auto_body = "{\"access_token\":\"a\",\"token_type\":\"Bearer\"} {}";
	get(c, &g);
	test_assert(g.status == PROTOBUF_C_ERROR_UNAVAILABLE);
	sleep_ms(350);
	f->auto_body = "";
	get(c, &g);
	test_assert(g.status == PROTOBUF_C_ERROR_UNAVAILABLE);
	sleep_ms(350);
	/* it recovers, with a default lifetime when none is given */
	f->auto_body = "{\"access_token\":\"good\",\"token_type\":\"Bearer\"}";
	get(c, &g);
	test_assert(g.status == 0 && strcmp(g.authorization, "Bearer good") == 0);
	c->destroy(c);
	test_assert(f->destroyed);
	free(f);
}

typedef struct {
	int n;
	char last[64];
} Rotations;

static void
on_rotate(void *data, const char *token)
{
	Rotations *r = data;

	r->n++;
	snprintf(r->last, sizeof r->last, "%s", token);
}

static void
test_refresh_token(void)
{
	Fake *f = fake_new();
	ProtobufCGrpcOAuthOptions o = PROTOBUF_C_GRPC_OAUTH_OPTIONS_INIT;
	ProtobufCGrpcCallCredentials *c;
	Rotations rot = { 0 };
	Got g = { 0 };

	o.grant = PROTOBUF_C_GRPC_OAUTH_REFRESH_TOKEN;
	o.transport = &f->base;
	o.token_url = "https://auth.example/token";
	o.client_id = "app";
	o.client_auth = PROTOBUF_C_GRPC_OAUTH_CLIENT_AUTH_NONE;	/* public */
	o.refresh_token = "r1";
	o.on_refresh_token = on_rotate;
	o.user_data = &rot;
	o.default_lifetime_s = 1;
	o.refresh_leeway_s = 1;
	o.retry_backoff_ms = 100;
	c = protobuf_c_grpc_call_credentials_new_oauth(&o);
	test_assert(c != NULL);

	get(c, &g);
	test_assert(strcmp(f->body, "grant_type=refresh_token&refresh_token=r1"
			       "&client_id=app") == 0);
	test_assert(f->authorization[0] == '\0');
	/* no expires_in: the default (1 s); the server rotates the token */
	fake_answer(f, 200, "{\"access_token\":\"a1\",\"token_type\":\"Bearer\","
			    "\"refresh_token\":\"r2\"}");
	test_assert(g.status == 0 && rot.n == 1 && strcmp(rot.last, "r2") == 0);

	sleep_ms(700);
	get(c, &g);
	test_assert(strcmp(f->body, "grant_type=refresh_token&refresh_token=r2"
			       "&client_id=app") == 0);
	/* no new refresh token in the answer: r2 is kept */
	fake_answer(f, 200, "{\"access_token\":\"a2\",\"token_type\":\"Bearer\","
			    "\"expires_in\":1}");
	test_assert(strcmp(g.authorization, "Bearer a2") == 0 && rot.n == 1);

	sleep_ms(700);
	get(c, &g);
	test_assert(strcmp(f->body, "grant_type=refresh_token&refresh_token=r2"
			       "&client_id=app") == 0);
	/* the same one back is not a rotation */
	fake_answer(f, 200, "{\"access_token\":\"a3\",\"token_type\":\"Bearer\","
			    "\"expires_in\":1,\"refresh_token\":\"r2\"}");
	test_assert(rot.n == 1);

	/* the server refuses the refresh token: that is final */
	sleep_ms(700);
	get(c, &g);
	test_assert(g.status == 0);			/* a3 is still good */
	fake_answer(f, 400, "{\"error\":\"invalid_grant\"}");
	test_assert(g.status == 0 && g.calls == 4);
	sleep_ms(450);				/* a3 has expired */
	get(c, &g);
	test_assert(f->n_requests == 4);		/* no new request */
	test_assert(g.status == PROTOBUF_C_ERROR_UNAUTHENTICATED &&
	       strstr(g.message, "invalid_grant") != NULL);
	sleep_ms(150);
	get(c, &g);
	test_assert(f->n_requests == 4 && g.status == PROTOBUF_C_ERROR_UNAUTHENTICATED);
	c->destroy(c);
	free(f);
}

/* Destroyed with a fetch outstanding: the answer still arrives. */
static void
test_destroy_while_fetching(void)
{
	Fake *f = fake_new();
	ProtobufCGrpcOAuthOptions o = cc_options(f);
	ProtobufCGrpcCallCredentials *c =
		protobuf_c_grpc_call_credentials_new_oauth(&o);
	Got g = { 0 };

	get(c, &g);
	c->destroy(c);			/* the creator's reference */
	test_assert(!f->destroyed && g.calls == 0);
	fake_answer(f, 200, "{\"access_token\":\"t\",\"token_type\":\"Bearer\"}");
	test_assert(g.calls == 1 && g.status == 0);
	test_assert(f->destroyed);
	free(f);
}

int
main(void)
{
	test_bad_options();
	test_client_credentials();
	test_metadata_server();
	test_failures();
	test_refresh_token();
	test_destroy_while_fetching();
	puts("oauth: ok");
	return 0;
}
