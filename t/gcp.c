/*
 * Google Cloud service account credentials, with a key made for the test: the
 * key file's reading and what is refused, the JWTs (header, claims and a
 * signature that verifies with the public key), the three kinds of
 * credentials, and what the exchanges send and make of the answers.
 */
#include "t/test-assert.h"
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include "protobuf-c-grpc/protobuf-c-grpc-gcp.h"

static EVP_PKEY *test_pkey;
static char key_json[4096];

static void
make_key(void)
{
	BIO *bio = BIO_new(BIO_s_mem());
	char *pem, *p, *q;
	long n;
	EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);

	test_assert(c != NULL && EVP_PKEY_keygen_init(c) == 1 &&
		    EVP_PKEY_CTX_set_rsa_keygen_bits(c, 2048) == 1 &&
		    EVP_PKEY_keygen(c, &test_pkey) == 1);
	EVP_PKEY_CTX_free(c);
	test_assert(PEM_write_bio_PrivateKey(bio, test_pkey, NULL, NULL, 0, NULL, NULL) == 1);
	n = BIO_get_mem_data(bio, &pem);
	/* the PEM as a JSON string: newlines escaped */
	q = key_json + sprintf(key_json,
		"{\"type\":\"service_account\",\"project_id\":\"proj\","
		"\"private_key_id\":\"kid1\",\"client_email\":\"sa@proj.example\","
		"\"token_uri\":\"https://auth.example/token\",\"extra\":[1,{\"a\":2}],"
		"\"private_key\":\"");
	for (p = pem; p < pem + n; p++) {
		if (*p == '\n') {
			*q++ = '\\';
			*q++ = 'n';
		} else {
			*q++ = *p;
		}
	}
	strcpy(q, "\"}");
	BIO_free(bio);
}

/* ---- reading a JWT ---- */

static int
b64v(char c)
{
	if (c >= 'A' && c <= 'Z') return c - 'A';
	if (c >= 'a' && c <= 'z') return c - 'a' + 26;
	if (c >= '0' && c <= '9') return c - '0' + 52;
	if (c == '-') return 62;
	if (c == '_') return 63;
	return -1;
}

static size_t
b64url_decode(size_t n, const char *in, unsigned char *out)
{
	size_t o = 0, i;
	unsigned acc = 0;
	int bits = 0;

	for (i = 0; i < n; i++) {
		int v = b64v(in[i]);

		test_assert(v >= 0);
		acc = (acc << 6) | (unsigned) v;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			out[o++] = (unsigned char) (acc >> bits);
			acc &= (1u << bits) - 1;
		}
	}
	return o;
}

typedef struct {
	char header[256], claims[1024];
} Jwt;

/* Splits and checks the signature; `jwt` is the bare token. */
static Jwt
read_jwt(const char *jwt)
{
	Jwt j;
	const char *d1 = strchr(jwt, '.'), *d2 = d1 != NULL ? strchr(d1 + 1, '.') : NULL;
	unsigned char sig[512];
	size_t sl;
	EVP_MD_CTX *ctx = EVP_MD_CTX_new();
	size_t n;

	test_assert(d1 != NULL && d2 != NULL && strchr(d2 + 1, '.') == NULL);
	test_assert(strchr(jwt, '=') == NULL && strchr(jwt, '+') == NULL &&
		    strchr(jwt, '/') == NULL);	/* base64url, unpadded */
	memset(&j, 0, sizeof j);
	n = b64url_decode((size_t) (d1 - jwt), jwt, (unsigned char *) j.header);
	j.header[n] = '\0';
	n = b64url_decode((size_t) (d2 - d1 - 1), d1 + 1, (unsigned char *) j.claims);
	j.claims[n] = '\0';
	sl = b64url_decode(strlen(d2 + 1), d2 + 1, sig);
	test_assert(EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, test_pkey) == 1);
	test_assert(EVP_DigestVerify(ctx, sig, sl, (const unsigned char *) jwt,
				     (size_t) (d2 - jwt)) == 1);
	EVP_MD_CTX_free(ctx);
	return j;
}

static long long
claim_int(const Jwt *j, const char *name)
{
	char pat[64];
	const char *p;

	snprintf(pat, sizeof pat, "\"%s\":", name);
	p = strstr(j->claims, pat);
	test_assert(p != NULL);
	return atoll(p + strlen(pat));
}

static bool
has(const char *s, const char *what)
{
	return strstr(s, what) != NULL;
}

/* ---- collecting answers ---- */

typedef struct {
	int calls, status;
	char authorization[4096], message[300];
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
	}
}

/* ---- a scripted token transport ---- */

typedef struct {
	ProtobufCGrpcTokenTransport base;
	int n_requests;
	char url[200], authorization[100], body[8192];
	ProtobufCGrpcTokenResponseFunc func;
	void *data;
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
	f->func = done;
	f->data = data;
}

static void
fake_destroy(ProtobufCGrpcTokenTransport *self)
{
	((Fake *) self)->destroyed = true;
}

static Fake *
fake_new(void)
{
	Fake *f = calloc(1, sizeof *f);

	f->base.post = fake_post;
	f->base.destroy = fake_destroy;
	return f;
}

static void
fake_answer(Fake *f, int status, const char *body)
{
	ProtobufCGrpcTokenResponseFunc func = f->func;

	test_assert(func != NULL);
	f->func = NULL;
	func(f->data, status, strlen(body), body);
}

/* The assertion in a form body. */
static const char *
assertion_of(const Fake *f)
{
	const char *p = strstr(f->body, "assertion=");

	test_assert(p != NULL);
	return p + 10;
}

/* ---- tests ---- */

static void
test_key_reading(void)
{
	ProtobufCError err = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcGcpKey *k;
	char *bad;

	k = protobuf_c_grpc_gcp_key_from_json(strlen(key_json), key_json);
	test_assert(k != NULL);
	test_assert(strcmp(protobuf_c_grpc_gcp_key_client_email(k), "sa@proj.example") == 0);
	test_assert(strcmp(protobuf_c_grpc_gcp_key_project_id(k), "proj") == 0);
	protobuf_c_grpc_gcp_key_free(k);

	protobuf_c_error_clear(&err);
	test_assert(protobuf_c_grpc_gcp_key_try_from_json(5, "{nope", &err) == NULL);
	test_assert(!has(err.message, "BEGIN"));
	/* a user credential is not a service account */
	bad = "{\"type\":\"authorized_user\",\"client_email\":\"x\",\"private_key\":\"y\"}";
	protobuf_c_error_clear(&err);
	test_assert(protobuf_c_grpc_gcp_key_try_from_json(strlen(bad), bad, &err) == NULL);
	test_assert(has(err.message, "authorized_user"));
	bad = "{\"type\":\"service_account\",\"client_email\":\"x\"}";
	protobuf_c_error_clear(&err);
	test_assert(protobuf_c_grpc_gcp_key_try_from_json(strlen(bad), bad, &err) == NULL);
	bad = "{\"type\":\"service_account\",\"client_email\":\"x\",\"private_key\":\"SECRET-NOT-PEM\"}";
	protobuf_c_error_clear(&err);
	test_assert(protobuf_c_grpc_gcp_key_try_from_json(strlen(bad), bad, &err) == NULL);
	test_assert(!has(err.message, "SECRET"));
	protobuf_c_error_clear(&err);
	test_assert(protobuf_c_grpc_gcp_key_try_from_file("/nonexistent/key.json", &err) == NULL);
	unsetenv("GOOGLE_APPLICATION_CREDENTIALS");
	protobuf_c_error_clear(&err);
	test_assert(protobuf_c_grpc_gcp_key_try_from_environment(&err) == NULL);
	test_assert(has(err.message, "GOOGLE_APPLICATION_CREDENTIALS"));
	protobuf_c_error_clear(&err);
}

static void
test_self_signed(void)
{
	ProtobufCGrpcGcpOptions o = PROTOBUF_C_GRPC_GCP_OPTIONS_INIT;
	ProtobufCGrpcGcpKey *k = protobuf_c_grpc_gcp_key_from_json(strlen(key_json),
		key_json);
	ProtobufCGrpcCallCredentials *c;
	Got a = { 0 }, b = { 0 };
	Jwt j;
	long long now = (long long) time(NULL);

	o.key = k;
	o.kind = PROTOBUF_C_GRPC_GCP_SELF_SIGNED_JWT;
	test_assert(protobuf_c_grpc_call_credentials_try_new_gcp(&o, NULL) == NULL);	/* neither */
	o.audience = "https://pubsub.googleapis.com/";
	o.scope = "x";
	test_assert(protobuf_c_grpc_call_credentials_try_new_gcp(&o, NULL) == NULL);	/* both */
	o.scope = NULL;
	c = protobuf_c_grpc_call_credentials_new_gcp(&o);
	test_assert(c != NULL);
	protobuf_c_grpc_gcp_key_free(k);		/* the credentials keep their own */

	c->get(c, NULL, NULL, got_done, &a);
	test_assert(a.calls == 1 && a.status == 0 && strncmp(a.authorization, "Bearer ", 7) == 0);
	j = read_jwt(a.authorization + 7);
	test_assert(has(j.header, "\"alg\":\"RS256\"") && has(j.header, "\"kid\":\"kid1\""));
	test_assert(has(j.claims, "\"iss\":\"sa@proj.example\"") &&
		    has(j.claims, "\"sub\":\"sa@proj.example\"") &&
		    has(j.claims, "\"aud\":\"https://pubsub.googleapis.com/\""));
	test_assert(llabs(claim_int(&j, "iat") - now) < 5);
	test_assert(claim_int(&j, "exp") - claim_int(&j, "iat") == 3600);
	c->get(c, NULL, NULL, got_done, &b);		/* cached: the same token */
	test_assert(strcmp(a.authorization, b.authorization) == 0);
	c->destroy(c);

	/* a scope instead of an audience */
	k = protobuf_c_grpc_gcp_key_from_json(strlen(key_json), key_json);
	o.key = k;
	o.audience = NULL;
	o.scope = "https://www.googleapis.com/auth/cloud-platform";
	c = protobuf_c_grpc_call_credentials_new_gcp(&o);
	protobuf_c_grpc_gcp_key_free(k);
	c->get(c, NULL, NULL, got_done, &a);
	j = read_jwt(a.authorization + 7);
	test_assert(has(j.claims, "\"scope\":\"https://www.googleapis.com/auth/cloud-platform\"") &&
		    !has(j.claims, "\"aud\""));
	c->destroy(c);
}

static void
test_exchange(ProtobufCGrpcGcpKind kind)
{
	ProtobufCGrpcGcpOptions o = PROTOBUF_C_GRPC_GCP_OPTIONS_INIT;
	ProtobufCGrpcGcpKey *k = protobuf_c_grpc_gcp_key_from_json(strlen(key_json),
		key_json);
	Fake *f = fake_new();
	ProtobufCGrpcCallCredentials *c;
	Got a = { 0 }, b = { 0 }, d = { 0 };
	Jwt j;
	char jwt[2048];
	const char *as;
	size_t n;

	o.key = k;
	o.kind = kind;
	o.transport = &f->base;
	if (kind == PROTOBUF_C_GRPC_GCP_ACCESS_TOKEN)
		o.scope = "https://www.googleapis.com/auth/devstorage.read_only";
	else
		o.audience = "https://svc.example/";
	c = protobuf_c_grpc_call_credentials_new_gcp(&o);
	test_assert(c != NULL);			/* its https token_uri, from the key */
	protobuf_c_grpc_gcp_key_free(k);
	test_assert(f->n_requests == 0);

	c->get(c, NULL, NULL, got_done, &a);
	c->get(c, NULL, NULL, got_done, &b);	/* one request for both */
	test_assert(f->n_requests == 1 && a.calls == 0);
	test_assert(strcmp(f->url, "https://auth.example/token") == 0);
	test_assert(f->authorization[0] == '\0');	/* the JWT is the proof */
	test_assert(strncmp(f->body, "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=", 74) == 0);
	as = assertion_of(f);
	n = strcspn(as, "&");
	memcpy(jwt, as, n);
	jwt[n] = '\0';
	j = read_jwt(jwt);
	test_assert(has(j.claims, "\"iss\":\"sa@proj.example\"") &&
		    has(j.claims, "\"aud\":\"https://auth.example/token\""));
	if (kind == PROTOBUF_C_GRPC_GCP_ACCESS_TOKEN)
		test_assert(has(j.claims, "\"scope\":\"https://www.googleapis.com/auth/devstorage.read_only\"") &&
			    !has(j.claims, "target_audience"));
	else
		test_assert(has(j.claims, "\"target_audience\":\"https://svc.example/\"") &&
			    !has(j.claims, "\"scope\""));
	if (kind == PROTOBUF_C_GRPC_GCP_ACCESS_TOKEN)
		fake_answer(f, 200, "{\"access_token\":\"ya29.tok\",\"token_type\":\"Bearer\",\"expires_in\":3599}");
	else
		fake_answer(f, 200, "{\"id_token\":\"eyJ.eyJ.sig\"}");
	test_assert(a.calls == 1 && b.calls == 1 && a.status == 0);
	test_assert(strcmp(a.authorization, kind == PROTOBUF_C_GRPC_GCP_ACCESS_TOKEN
			   ? "Bearer ya29.tok" : "Bearer eyJ.eyJ.sig") == 0);
	c->get(c, NULL, NULL, got_done, &d);	/* cached */
	test_assert(f->n_requests == 1 && d.calls == 1 && d.status == 0);
	c->destroy(c);
	test_assert(f->destroyed);
	free(f);
}

static void
test_exchange_failures(void)
{
	ProtobufCGrpcGcpOptions o = PROTOBUF_C_GRPC_GCP_OPTIONS_INIT;
	ProtobufCGrpcGcpKey *k = protobuf_c_grpc_gcp_key_from_json(strlen(key_json),
		key_json);
	Fake *f = fake_new();
	ProtobufCGrpcCallCredentials *c;
	Got a = { 0 };

	o.key = k;
	o.kind = PROTOBUF_C_GRPC_GCP_ID_TOKEN;
	o.audience = "https://svc.example/";
	o.transport = NULL;			/* an exchange needs one */
	test_assert(protobuf_c_grpc_call_credentials_try_new_gcp(&o, NULL) == NULL);
	o.transport = &f->base;
	o.token_uri = "http://plain.example/token";	/* secrets in clear: refused */
	test_assert(protobuf_c_grpc_call_credentials_try_new_gcp(&o, NULL) == NULL);
	test_assert(!f->destroyed);			/* and the transport is still ours */
	o.token_uri = NULL;
	c = protobuf_c_grpc_call_credentials_new_gcp(&o);
	c->get(c, NULL, NULL, got_done, &a);
	/* an ID token answer with only an access token is no use */
	fake_answer(f, 200, "{\"access_token\":\"ya29\",\"token_type\":\"Bearer\"}");
	test_assert(a.calls == 1 && a.status != 0 && !has(a.message, "ya29"));
	c->destroy(c);
	free(f);
	protobuf_c_grpc_gcp_key_free(k);
}

int
main(void)
{
	make_key();
	test_key_reading();
	test_self_signed();
	test_exchange(PROTOBUF_C_GRPC_GCP_ACCESS_TOKEN);
	test_exchange(PROTOBUF_C_GRPC_GCP_ID_TOKEN);
	test_exchange_failures();
	puts("gcp: ok");
	return 0;
}
