/* Google Cloud service account credentials: see protobuf-c-grpc-gcp.h. */
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc-gcp.h"
#include "service-account-key.pb-c.h"

#include <protobuf-c-grpc/protobuf-c-json.h>

#define DEFAULT_TOKEN_URI "https://oauth2.googleapis.com/token"
#define JWT_LIFETIME_S 3600
#define MAX_KEY_FILE (64 * 1024)

/* ------------------------------------------------------------------ */
/* small helpers */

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
mono_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static char *
dup_nonempty(const char *s)
{
	return s != NULL && s[0] != '\0' ? strdup(s) : NULL;
}

/* A malloc'd string made like sprintf; NULL if out of memory. */
static char *
format(const char *fmt, ...)
{
	va_list ap, ap2;
	int n;
	char *s;

	va_start(ap, fmt);
	va_copy(ap2, ap);
	n = vsnprintf(NULL, 0, fmt, ap);
	va_end(ap);
	s = n >= 0 ? malloc((size_t) n + 1) : NULL;
	if (s != NULL)
		vsnprintf(s, (size_t) n + 1, fmt, ap2);
	va_end(ap2);
	return s;
}

/* The JSON string literal for `s`, quotes included. */
static char *
json_string(const char *s)
{
	size_t n = 3;
	const char *p;
	char *out, *q;

	for (p = s; *p != '\0'; p++)
		n += (unsigned char) *p < 0x20 ? 6 : 2;
	out = malloc(n);
	if (out == NULL)
		return NULL;
	q = out;
	*q++ = '"';
	for (p = s; *p != '\0'; p++) {
		unsigned char ch = (unsigned char) *p;

		if (ch == '"' || ch == '\\') {
			*q++ = '\\';
			*q++ = (char) ch;
		} else if (ch < 0x20) {
			q += sprintf(q, "\\u%04x", ch);
		} else {
			*q++ = (char) ch;
		}
	}
	*q++ = '"';
	*q = '\0';
	return out;
}

/* base64url without padding (RFC 7515), appended to `out`; returns the end. */
static char *
base64url(char *out, size_t n, const unsigned char *in)
{
	static const char t[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

	while (n >= 3) {
		*out++ = t[in[0] >> 2];
		*out++ = t[((in[0] & 3) << 4) | (in[1] >> 4)];
		*out++ = t[((in[1] & 15) << 2) | (in[2] >> 6)];
		*out++ = t[in[2] & 63];
		in += 3;
		n -= 3;
	}
	if (n == 1) {
		*out++ = t[in[0] >> 2];
		*out++ = t[(in[0] & 3) << 4];
	} else if (n == 2) {
		*out++ = t[in[0] >> 2];
		*out++ = t[((in[0] & 3) << 4) | (in[1] >> 4)];
		*out++ = t[(in[1] & 15) << 2];
	}
	return out;
}

static size_t
base64url_size(size_t n)
{
	return (n * 4 + 2) / 3 + 1;
}

/* ------------------------------------------------------------------ */
/* the key */

struct ProtobufCGrpcGcpKey {
	char *client_email, *project_id, *private_key_id, *token_uri;
	EVP_PKEY *pkey;
	int refs;
};

void
protobuf_c_grpc_gcp_key_free(ProtobufCGrpcGcpKey *k)
{
	if (k == NULL || --k->refs > 0)
		return;
	free(k->client_email);
	free(k->project_id);
	free(k->private_key_id);
	free(k->token_uri);
	EVP_PKEY_free(k->pkey);
	free(k);
}

const char *
protobuf_c_grpc_gcp_key_client_email(const ProtobufCGrpcGcpKey *k)
{
	return k->client_email;
}

const char *
protobuf_c_grpc_gcp_key_project_id(const ProtobufCGrpcGcpKey *k)
{
	return k->project_id;
}

typedef struct {
	char *type, *project_id, *private_key_id, *private_key, *client_email;
	char *token_uri;
	bool got;
} KeyFields;

static void
key_fields_clear(KeyFields *f)
{
	free(f->type);
	free(f->project_id);
	free(f->private_key_id);
	free_secret(f->private_key);
	free(f->client_email);
	free(f->token_uri);
	memset(f, 0, sizeof *f);
}

static protobuf_c_boolean
key_message(const ProtobufCMessage *m, void *data)
{
	KeyFields *f = data;
	const Grpc__Gcp__ServiceAccountKey *k = (const Grpc__Gcp__ServiceAccountKey *) m;

	f->type = dup_nonempty(k->type);
	f->project_id = dup_nonempty(k->project_id);
	f->private_key_id = dup_nonempty(k->private_key_id);
	f->private_key = dup_nonempty(k->private_key);
	f->client_email = dup_nonempty(k->client_email);
	f->token_uri = dup_nonempty(k->token_uri);
	f->got = true;
	return 1;
}

ProtobufCGrpcGcpKey *
protobuf_c_grpc_gcp_key_try_from_json(size_t len, const char *json,
				   ProtobufCError *error)
{
	ProtobufCJsonParserOptions ro;
	ProtobufCJsonParser *r;
	KeyFields f;
	ProtobufCGrpcGcpKey *k = NULL;
	BIO *bio;
	bool ok;

	memset(&f, 0, sizeof f);
	memset(&ro, 0, sizeof ro);
	ro.struct_size = sizeof ro;
	ro.descriptor = &grpc__gcp__service_account_key__descriptor;
	ro.on_message = key_message;
	ro.user_data = &f;
	ro.flags = PROTOBUF_C_JSON_PARSER_SECURE |
		   PROTOBUF_C_JSON_PARSER_IGNORE_UNKNOWN_FIELDS |
		   PROTOBUF_C_JSON_PARSER_SINGLE_VALUE;
	r = protobuf_c_json_parser_new(&ro);
	if (r == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	ok = protobuf_c_json_parser_feed(r, len, json) &&
	     protobuf_c_json_parser_finish(r);
	if (!ok) {
		/* the parser's message does not quote the input */
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the key file is not valid JSON: %s",
			  protobuf_c_json_parser_error(r)->message);
		protobuf_c_json_parser_free(r);
		key_fields_clear(&f);
		return NULL;
	}
	protobuf_c_json_parser_free(r);
	if (f.type != NULL && strcmp(f.type, "service_account") != 0) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"not a service account key (its type is \"%.40s\")", f.type);
		goto out;
	}
	if (f.private_key == NULL || f.client_email == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the key file has no private_key or client_email");
		goto out;
	}
	k = calloc(1, sizeof *k);
	if (k == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		goto out;
	}
	k->refs = 1;
	k->client_email = f.client_email;	f.client_email = NULL;
	k->project_id = f.project_id;		f.project_id = NULL;
	k->private_key_id = f.private_key_id;	f.private_key_id = NULL;
	k->token_uri = f.token_uri;		f.token_uri = NULL;
	bio = BIO_new_mem_buf(f.private_key, -1);
	if (bio != NULL) {
		k->pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
		BIO_free(bio);
	}
	if (k->pkey == NULL || EVP_PKEY_base_id(k->pkey) != EVP_PKEY_RSA) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the private key is not a PEM RSA key");
		protobuf_c_grpc_gcp_key_free(k);
		k = NULL;
	}
out:
	key_fields_clear(&f);
	return k;
}

ProtobufCGrpcGcpKey *
protobuf_c_grpc_gcp_key_from_json(size_t len, const char *json)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcGcpKey *made =
		protobuf_c_grpc_gcp_key_try_from_json(len, json, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("gcp_key_from_json", &error);
	return made;
}

ProtobufCGrpcGcpKey *
protobuf_c_grpc_gcp_key_try_from_file(const char *path, ProtobufCError *error)
{
	FILE *fp = path != NULL ? fopen(path, "rb") : NULL;
	char *buf;
	size_t n;
	ProtobufCGrpcGcpKey *k;

	if (fp == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_NOT_FOUND,
			"cannot open the key file %s", path != NULL ? path : "(none)");
		return NULL;
	}
	buf = malloc(MAX_KEY_FILE + 1);
	if (buf == NULL) {
		fclose(fp);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	n = fread(buf, 1, MAX_KEY_FILE + 1, fp);
	fclose(fp);
	if (n > MAX_KEY_FILE) {
		wipe(MAX_KEY_FILE + 1, buf);
		free(buf);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the key file is too large");
		return NULL;
	}
	k = protobuf_c_grpc_gcp_key_try_from_json(n, buf, error);
	wipe(MAX_KEY_FILE + 1, buf);
	free(buf);
	return k;
}

ProtobufCGrpcGcpKey *
protobuf_c_grpc_gcp_key_from_file(const char *path)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcGcpKey *made =
		protobuf_c_grpc_gcp_key_try_from_file(path, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("gcp_key_from_file", &error);
	return made;
}

ProtobufCGrpcGcpKey *
protobuf_c_grpc_gcp_key_try_from_environment(ProtobufCError *error)
{
	const char *path = getenv("GOOGLE_APPLICATION_CREDENTIALS");

	if (path == NULL || path[0] == '\0') {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"GOOGLE_APPLICATION_CREDENTIALS is not set");
		return NULL;
	}
	return protobuf_c_grpc_gcp_key_try_from_file(path, error);
}

ProtobufCGrpcGcpKey *
protobuf_c_grpc_gcp_key_from_environment(void)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcGcpKey *made =
		protobuf_c_grpc_gcp_key_try_from_environment(&error);

	if (made == NULL)
		protobuf_c_grpc__fatal("gcp_key_from_environment", &error);
	return made;
}

/* ------------------------------------------------------------------ */
/* JWTs */

/* "<header>.<claims>.<signature>", malloc'd, or NULL. `claims` is a JSON
 * object. */
static char *
jwt_sign(const ProtobufCGrpcGcpKey *k, const char *claims)
{
	char *header_json, *kid = NULL, *signing_input = NULL, *out = NULL;
	char *hdr64, *clm64;
	size_t hl, cl, sig_len;
	unsigned char *sig = NULL;
	EVP_MD_CTX *ctx = NULL;
	char *q;

	if (k->private_key_id != NULL) {
		kid = json_string(k->private_key_id);
		if (kid == NULL)
			return NULL;
		header_json = format("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":%s}", kid);
		free(kid);
	} else {
		header_json = format("{\"alg\":\"RS256\",\"typ\":\"JWT\"}");
	}
	if (header_json == NULL)
		return NULL;
	hl = strlen(header_json);
	cl = strlen(claims);
	signing_input = malloc(base64url_size(hl) + base64url_size(cl) + 2);
	if (signing_input == NULL) {
		free(header_json);
		return NULL;
	}
	hdr64 = signing_input;
	q = base64url(hdr64, hl, (const unsigned char *) header_json);
	*q++ = '.';
	clm64 = q;
	q = base64url(clm64, cl, (const unsigned char *) claims);
	*q = '\0';
	free(header_json);

	sig_len = (size_t) EVP_PKEY_size(k->pkey);
	sig = malloc(sig_len);
	ctx = EVP_MD_CTX_new();
	if (sig == NULL || ctx == NULL ||
	    EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, k->pkey) != 1 ||
	    EVP_DigestSignUpdate(ctx, signing_input, strlen(signing_input)) != 1 ||
	    EVP_DigestSignFinal(ctx, sig, &sig_len) != 1)
		goto done;
	out = malloc(strlen(signing_input) + 1 + base64url_size(sig_len));
	if (out == NULL)
		goto done;
	q = out + sprintf(out, "%s.", signing_input);
	q = base64url(q, sig_len, sig);
	*q = '\0';
done:
	EVP_MD_CTX_free(ctx);
	free(sig);
	free(signing_input);
	return out;
}

/* ------------------------------------------------------------------ */
/* the credentials */

typedef struct {
	ProtobufCGrpcCallCredentials base;	/* must be first */
	int refs;
	bool floating;
	ProtobufCGrpcGcpKind kind;
	ProtobufCGrpcGcpKey *key;
	char *audience, *scope, *token_uri;
	int64_t leeway_ms;
	/* SELF_SIGNED_JWT: the cache */
	char *header_value;			/* "Bearer <jwt>" */
	int64_t renew_at;			/* ms, monotonic */
	/* the exchanges */
	ProtobufCGrpcCallCredentials *inner;
} Gcp;

static void
gcp_ref(ProtobufCGrpcCallCredentials *self)
{
	Gcp *g = (Gcp *) self;

	if (g->floating)
		g->floating = false;
	else
		g->refs++;
}

static void
gcp_destroy(ProtobufCGrpcCallCredentials *self)
{
	Gcp *g = (Gcp *) self;

	if (--g->refs > 0)
		return;
	if (g->inner != NULL && g->inner->destroy != NULL)
		g->inner->destroy(g->inner);
	protobuf_c_grpc_gcp_key_free(g->key);
	free(g->audience);
	free(g->scope);
	free(g->token_uri);
	free_secret(g->header_value);
	free(g);
}

/* The claims of the JWT for this kind. */
static char *
make_claims(const Gcp *g, bool for_exchange)
{
	const ProtobufCGrpcGcpKey *k = g->key;
	long long now = (long long) time(NULL);
	char *email = json_string(k->client_email), *a = NULL, *extra = NULL, *claims = NULL;

	if (email == NULL)
		return NULL;
	if (for_exchange) {
		/* the token endpoint is the audience; what is wanted goes in
		 * "scope", or "target_audience" for an ID token */
		a = json_string(g->token_uri);
		if (g->kind == PROTOBUF_C_GRPC_GCP_ID_TOKEN) {
			char *t = json_string(g->audience);

			extra = t != NULL ? format(",\"target_audience\":%s", t) : NULL;
			free(t);
		} else {
			char *t = json_string(g->scope);

			extra = t != NULL ? format(",\"scope\":%s", t) : NULL;
			free(t);
		}
	} else if (g->audience != NULL) {
		a = json_string(g->audience);
		extra = strdup("");
	} else {
		a = json_string(g->scope);	/* a JWT with a scope has no audience */
		extra = strdup("");
	}
	if (a != NULL && extra != NULL)
		claims = format("{\"iss\":%s,\"sub\":%s,\"%s\":%s,\"iat\":%lld,\"exp\":%lld%s}",
				email, email,
				!for_exchange && g->audience == NULL ? "scope" : "aud", a,
				now, now + JWT_LIFETIME_S, extra);
	free(email);
	free(a);
	free(extra);
	return claims;
}

/* the assertion of the exchanges: asked for by the OAuth credentials */
static char *
make_assertion(void *user_data)
{
	Gcp *g = user_data;
	char *claims = make_claims(g, true), *jwt = NULL;

	if (claims != NULL) {
		jwt = jwt_sign(g->key, claims);
		free_secret(claims);
	}
	return jwt;
}

static void
gcp_get(ProtobufCGrpcCallCredentials *self, ProtobufCGrpcIoSystem *io,
	const ProtobufCGrpcAuthCallInfo *info, ProtobufCGrpcCredentialsDone done,
	void *done_data)
{
	Gcp *g = (Gcp *) self;
	int64_t now = mono_ms();
	ProtobufCGrpcHeader h;

	if (g->kind != PROTOBUF_C_GRPC_GCP_SELF_SIGNED_JWT) {
		g->inner->get(g->inner, io, info, done, done_data);
		return;
	}
	if (g->header_value == NULL || now >= g->renew_at) {
		char *claims = make_claims(g, false), *jwt = NULL, *value;

		if (claims != NULL) {
			jwt = jwt_sign(g->key, claims);
			free_secret(claims);
		}
		value = jwt != NULL ? format("Bearer %s", jwt) : NULL;
		free_secret(jwt);
		if (value == NULL) {
			done(done_data, PROTOBUF_C_ERROR_INTERNAL,
			     "gcp: the JWT could not be signed", 0, NULL);
			return;
		}
		free_secret(g->header_value);
		g->header_value = value;
		g->renew_at = now + (int64_t) JWT_LIFETIME_S * 1000 - g->leeway_ms;
	}
	h.name = "authorization";
	h.value = g->header_value;
	done(done_data, PROTOBUF_C_ERROR_OK, NULL, 1, &h);
}

ProtobufCGrpcCallCredentials *
protobuf_c_grpc_call_credentials_try_new_gcp(const ProtobufCGrpcGcpOptions *options,
			ProtobufCError *error)
{
	ProtobufCGrpcGcpOptions op;
	Gcp *g;

	if (error != NULL)
		protobuf_c_error_init(error);

	if (options == NULL ||
	    protobuf_c_grpc_options_copy(&op, sizeof op, options) != 0 ||
	    op.key == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the options need a key");
		return NULL;
	}
	switch (op.kind) {
	case PROTOBUF_C_GRPC_GCP_SELF_SIGNED_JWT:
		if ((op.audience == NULL) == (op.scope == NULL)) {
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
				"a self-signed JWT needs an audience or a scope, not both");
			return NULL;
		}		/* exactly one */
		break;
	case PROTOBUF_C_GRPC_GCP_ACCESS_TOKEN:
		if (op.scope == NULL || op.transport == NULL) {
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
				"an access token needs a scope and a transport");
			return NULL;
		}
		break;
	case PROTOBUF_C_GRPC_GCP_ID_TOKEN:
		if (op.audience == NULL || op.transport == NULL) {
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
				"an ID token needs an audience and a transport");
			return NULL;
		}
		break;
	default:
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"unknown kind");
		return NULL;
	}
	g = calloc(1, sizeof *g);
	if (g == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	g->kind = op.kind;
	g->key = (ProtobufCGrpcGcpKey *) op.key;
	g->key->refs++;
	g->audience = op.audience != NULL ? strdup(op.audience) : NULL;
	g->scope = op.scope != NULL ? strdup(op.scope) : NULL;
	g->token_uri = strdup(op.token_uri != NULL ? op.token_uri
			      : g->key->token_uri != NULL ? g->key->token_uri
			      : DEFAULT_TOKEN_URI);
	g->leeway_ms = (int64_t) (op.refresh_leeway_s != 0 ? op.refresh_leeway_s : 300) * 1000;
	g->refs = 1;
	g->floating = true;
	g->base.get = gcp_get;
	g->base.destroy = gcp_destroy;
	g->base.ref = gcp_ref;
	if ((op.audience != NULL && g->audience == NULL) ||
	    (op.scope != NULL && g->scope == NULL) || g->token_uri == NULL)
		goto fail;
	if (g->kind != PROTOBUF_C_GRPC_GCP_SELF_SIGNED_JWT) {
		ProtobufCGrpcOAuthOptions oa;

		memset(&oa, 0, sizeof oa);
		oa.struct_size = sizeof oa;
		oa.grant = PROTOBUF_C_GRPC_OAUTH_JWT_BEARER;
		oa.transport = op.transport;
		oa.token_url = g->token_uri;
		oa.make_assertion = make_assertion;
		oa.user_data = g;
		oa.use_id_token = g->kind == PROTOBUF_C_GRPC_GCP_ID_TOKEN;
		/* an ID token's answer says nothing of its lifetime: an hour */
		oa.default_lifetime_s = JWT_LIFETIME_S;
		oa.refresh_leeway_s = op.refresh_leeway_s != 0 ? op.refresh_leeway_s : 300;
		oa.allow_insecure_http = op.allow_insecure_http;
		g->inner = protobuf_c_grpc_call_credentials_try_new_oauth(&oa, error);
		if (g->inner == NULL)
			goto fail;		/* the transport is still the caller's */
		g->inner->ref(g->inner);	/* claims the floating reference */
	}
	return &g->base;
fail:
	if (error != NULL && error->code == PROTOBUF_C_ERROR_OK)
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
	gcp_destroy(&g->base);
	return NULL;
}

ProtobufCGrpcCallCredentials *
protobuf_c_grpc_call_credentials_new_gcp(const ProtobufCGrpcGcpOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcCallCredentials *made =
		protobuf_c_grpc_call_credentials_try_new_gcp(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("call_credentials_new_gcp", &error);
	return made;
}
