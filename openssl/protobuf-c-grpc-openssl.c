/* OpenSSL implementation of ProtobufCGrpcSecureTransport. */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/x509v3.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc-openssl.h"

typedef struct {
	ProtobufCGrpcSecureTransportSystem base;	/* must be first */
	SSL_CTX *ctx;
	int identity_kind;	/* a ProtobufCGrpcPeerIdentity */
	int refs;
	bool floating;	/* the creation reference is not yet claimed */
} OsslSystem;

typedef struct {
	ProtobufCGrpcSecureTransport base;		/* must be first */
	SSL *ssl;
	BIO *rbio;		/* ciphertext in (from the network) */
	BIO *wbio;		/* ciphertext out (to the network) */
	int state;		/* 0 handshaking, 1 done, -1 failed/closed */
	char alpn[16];
	int identity_kind;
	bool identity_done;	/* `identity` has been worked out */
	char *identity;		/* of the verified peer, or NULL */
	bool has_failure;
	ProtobufCGrpcTlsFailure failure;
	char failure_message[256];
} OsslSession;

/* Server: choose "h2" from the client's offer; failing that "http/1.1", which
 * clients of other protocols (protobuf-c-grpc-http1) offer: the gRPC code
 * closes a connection that did not get h2. */
static int
alpn_select(SSL *ssl, const unsigned char **out, unsigned char *outlen,
	    const unsigned char *in, unsigned inlen, void *arg)
{
	static const unsigned char ours[] = { 2, 'h', '2',
					      8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
	(void) ssl; (void) arg;

	if (SSL_select_next_proto((unsigned char **) out, outlen, ours, sizeof ours,
				  in, inlen) == OPENSSL_NPN_NEGOTIATED)
		return SSL_TLSEXT_ERR_OK;
	return SSL_TLSEXT_ERR_ALERT_FATAL;
}

/* Remember why the session failed, from the error queue (which the caller
 * clears) and the verify result: `ssl_err` is SSL_get_error()'s verdict, or 0
 * if it is not known. A session that only ended (close_notify) is no failure. */
static void
record_failure(OsslSession *s, int ssl_err, bool handshake)
{
	unsigned long e = ERR_peek_error();
	long verify = SSL_get_verify_result(s->ssl);
	const char *reason = e != 0 ? ERR_reason_error_string(e) : NULL;
	int alert = -1;

	if (s->has_failure || ssl_err == SSL_ERROR_ZERO_RETURN)
		return;
	if (e != 0 && ERR_GET_LIB(e) == ERR_LIB_SSL &&
	    ERR_GET_REASON(e) >= SSL_AD_REASON_OFFSET &&
	    ERR_GET_REASON(e) < SSL_AD_REASON_OFFSET + 256)
		alert = ERR_GET_REASON(e) - SSL_AD_REASON_OFFSET;
	if (reason == NULL)
		reason = ssl_err == SSL_ERROR_SYSCALL
			? "the connection ended without a TLS close" : "TLS error";
	if (verify != X509_V_OK && handshake)	/* why the certificate was refused */
		snprintf(s->failure_message, sizeof s->failure_message, "%s: %s",
			 reason, X509_verify_cert_error_string(verify));
	else
		snprintf(s->failure_message, sizeof s->failure_message, "%s", reason);
	s->has_failure = true;
	s->failure.struct_size = sizeof s->failure;
	s->failure.library = "openssl";
	s->failure.library_code = (long) e;
	s->failure.message = s->failure_message;
	s->failure.alert = alert;
	s->failure.during_handshake = handshake;
}

/* Run the handshake as far as the data available allows. */
static void
advance(OsslSession *s)
{
	int rv, err;

	if (s->state != 0)
		return;
	rv = SSL_do_handshake(s->ssl);
	if (rv == 1) {
		s->state = 1;
		return;
	}
	err = SSL_get_error(s->ssl, rv);
	if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
		record_failure(s, err, true);
		s->state = -1;
		ERR_clear_error();
	}
}

static int
sess_feed(ProtobufCGrpcSecureTransport *t, size_t len, const uint8_t *data)
{
	OsslSession *s = (OsslSession *) t;

	if (s->state < 0)
		return -1;
	if (len > 0 && BIO_write(s->rbio, data, (int) len) != (int) len) {
		s->state = -1;
		return -1;
	}
	advance(s);
	return s->state < 0 ? -1 : 0;
}

static ssize_t
sess_read_plaintext(ProtobufCGrpcSecureTransport *t, size_t len, uint8_t *buf)
{
	OsslSession *s = (OsslSession *) t;
	int n, err;

	if (s->state < 0)
		return -1;
	if (s->state == 0)
		return 0;
	n = SSL_read(s->ssl, buf, (int) len);
	if (n > 0)
		return n;
	err = SSL_get_error(s->ssl, n);
	if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
		return 0;
	/* close_notify or a real error */
	record_failure(s, err, false);
	s->state = -1;
	ERR_clear_error();
	return -1;
}

static ssize_t
sess_write_plaintext(ProtobufCGrpcSecureTransport *t, size_t len,
		     const uint8_t *data)
{
	OsslSession *s = (OsslSession *) t;
	size_t off = 0;

	if (s->state != 1)
		return -1;
	while (off < len) {
		int n = SSL_write(s->ssl, data + off, (int) (len - off));
		if (n <= 0) {
			record_failure(s, SSL_get_error(s->ssl, n), false);
			s->state = -1;
			ERR_clear_error();
			return -1;
		}
		off += (size_t) n;
	}
	return (ssize_t) len;
}

static ssize_t
sess_read_ciphertext(ProtobufCGrpcSecureTransport *t, size_t len, uint8_t *buf)
{
	OsslSession *s = (OsslSession *) t;
	int n = BIO_read(s->wbio, buf, (int) len);
	return n > 0 ? n : 0;
}

static int
sess_handshake_state(ProtobufCGrpcSecureTransport *t)
{
	return ((OsslSession *) t)->state;
}

static const char *
sess_alpn(ProtobufCGrpcSecureTransport *t)
{
	OsslSession *s = (OsslSession *) t;
	const unsigned char *p = NULL;
	unsigned n = 0;

	SSL_get0_alpn_selected(s->ssl, &p, &n);
	if (p == NULL || n == 0 || n >= sizeof s->alpn)
		return NULL;
	memcpy(s->alpn, p, n);
	s->alpn[n] = 0;
	return s->alpn;
}

/* A copy of an ASN.1 string, or NULL if it is empty or has a NUL in it (which
 * would make a name look shorter to C than to the certificate's checker). */
static char *
asn1_to_string(const ASN1_STRING *a)
{
	const unsigned char *d = ASN1_STRING_get0_data(a);
	int n = ASN1_STRING_length(a);
	char *r;

	if (n <= 0 || memchr(d, 0, (size_t) n) != NULL)
		return NULL;
	r = malloc((size_t) n + 1);
	if (r != NULL) {
		memcpy(r, d, (size_t) n);
		r[n] = 0;
	}
	return r;
}

/* The first subject alternative name of the given GEN_* type. */
static char *
san_of_type(X509 *cert, int type)
{
	GENERAL_NAMES *san = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
	char *r = NULL;
	int i;

	if (san == NULL)
		return NULL;
	for (i = 0; i < sk_GENERAL_NAME_num(san) && r == NULL; i++) {
		const GENERAL_NAME *g = sk_GENERAL_NAME_value(san, i);

		if (g->type == type)
			r = asn1_to_string(type == GEN_URI ? g->d.uniformResourceIdentifier
				: type == GEN_DNS ? g->d.dNSName
				: g->d.rfc822Name);
	}
	GENERAL_NAMES_free(san);
	return r;
}

static char *
cert_identity(X509 *cert, int kind)
{
	char *r = NULL;

	if (kind == PROTOBUF_C_GRPC_PEER_IDENTITY_FINGERPRINT) {
		unsigned char md[EVP_MAX_MD_SIZE];
		unsigned n = 0, i;

		if (X509_digest(cert, EVP_sha256(), md, &n) != 1)
			return NULL;
		r = malloc(2 * (size_t) n + 1);
		for (i = 0; r != NULL && i < n; i++)
			snprintf(r + 2 * i, 3, "%02x", md[i]);
		return r;
	}
	if (kind == PROTOBUF_C_GRPC_PEER_IDENTITY_SUBJECT) {
		BIO *b = BIO_new(BIO_s_mem());
		char *p;
		long n;

		if (b == NULL)
			return NULL;
		if (X509_NAME_print_ex(b, X509_get_subject_name(cert), 0,
				       XN_FLAG_RFC2253) > 0) {
			n = BIO_get_mem_data(b, &p);
			if (n > 0 && memchr(p, 0, (size_t) n) == NULL &&
			    (r = malloc((size_t) n + 1)) != NULL) {
				memcpy(r, p, (size_t) n);
				r[n] = 0;
			}
		}
		BIO_free(b);
		return r;
	}
	/* AUTO */
	if ((r = san_of_type(cert, GEN_URI)) != NULL ||
	    (r = san_of_type(cert, GEN_DNS)) != NULL ||
	    (r = san_of_type(cert, GEN_EMAIL)) != NULL)
		return r;
	{
		X509_NAME *name = X509_get_subject_name(cert);
		int idx = X509_NAME_get_index_by_NID(name, NID_commonName, -1);

		if (idx >= 0)
			r = asn1_to_string(X509_NAME_ENTRY_get_data(
				X509_NAME_get_entry(name, idx)));
	}
	return r;
}

static const ProtobufCGrpcTlsFailure *
sess_failure(ProtobufCGrpcSecureTransport *t)
{
	OsslSession *s = (OsslSession *) t;

	return s->has_failure ? &s->failure : NULL;
}

static const char *
sess_peer_identity(ProtobufCGrpcSecureTransport *t)
{
	OsslSession *s = (OsslSession *) t;

	if (!s->identity_done && s->state == 1) {
		X509 *cert;

		s->identity_done = true;
		/* only a certificate that verified says who the peer is */
		if (SSL_get_verify_result(s->ssl) == X509_V_OK) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
			cert = SSL_get1_peer_certificate(s->ssl);
#else
			cert = SSL_get_peer_certificate(s->ssl);
#endif
			if (cert != NULL) {
				s->identity = cert_identity(cert, s->identity_kind);
				X509_free(cert);
			}
		}
	}
	return s->identity;
}

static void
sess_destroy(ProtobufCGrpcSecureTransport *t)
{
	OsslSession *s = (OsslSession *) t;
	SSL_free(s->ssl);		/* also frees the BIOs */
	free(s->identity);
	free(s);
}

static const ProtobufCGrpcSecureTransportVTable sess_vtable = {
	sess_feed, sess_read_plaintext, sess_write_plaintext,
	sess_read_ciphertext, sess_handshake_state, sess_alpn, sess_destroy,
	sess_peer_identity, sess_failure
};

static OsslSession *
session_new(OsslSystem *sys)
{
	OsslSession *s = calloc(1, sizeof(*s));

	if (s == NULL)
		return NULL;
	s->base.vtable = &sess_vtable;
	s->identity_kind = sys->identity_kind;
	s->ssl = SSL_new(sys->ctx);
	s->rbio = BIO_new(BIO_s_mem());
	s->wbio = BIO_new(BIO_s_mem());
	if (s->ssl == NULL || s->rbio == NULL || s->wbio == NULL) {
		BIO_free(s->rbio);
		BIO_free(s->wbio);
		SSL_free(s->ssl);
		free(s);
		return NULL;
	}
	SSL_set_bio(s->ssl, s->rbio, s->wbio);	/* SSL owns both now */
	return s;
}

static ProtobufCGrpcSecureTransport *
sys_new_server(ProtobufCGrpcSecureTransportSystem *base)
{
	OsslSession *s = session_new((OsslSystem *) base);

	if (s == NULL)
		return NULL;
	SSL_set_accept_state(s->ssl);
	return &s->base;
}

static ProtobufCGrpcSecureTransport *
sys_new_client_alpn(ProtobufCGrpcSecureTransportSystem *base,
		    const char *server_name, const char *alpn)
{
	unsigned char protos[256];
	size_t n = strlen(alpn);
	OsslSession *s;

	if (n == 0 || n > 255)
		return NULL;
	protos[0] = (unsigned char) n;
	memcpy(protos + 1, alpn, n);
	s = session_new((OsslSystem *) base);
	if (s == NULL)
		return NULL;
	SSL_set_connect_state(s->ssl);
	SSL_set_alpn_protos(s->ssl, protos, (unsigned) n + 1);
	if (server_name != NULL) {
		SSL_set_tlsext_host_name(s->ssl, server_name);
		SSL_set1_host(s->ssl, server_name);	/* hostname check */
	}
	advance(s);		/* produces the ClientHello */
	return &s->base;
}

static ProtobufCGrpcSecureTransport *
sys_new_client(ProtobufCGrpcSecureTransportSystem *base, const char *server_name)
{
	return sys_new_client_alpn(base, server_name, "h2");
}

/* Like g_object_ref_sink(): the first reference taken claims the creation
 * reference instead of adding one. */
static void
sys_ref(ProtobufCGrpcSecureTransportSystem *base)
{
	OsslSystem *sys = (OsslSystem *) base;

	if (sys->floating)
		sys->floating = false;
	else
		sys->refs++;
}

static void
sys_destroy(ProtobufCGrpcSecureTransportSystem *base)
{
	OsslSystem *sys = (OsslSystem *) base;

	if (--sys->refs > 0)
		return;
	SSL_CTX_free(sys->ctx);
	free(sys);
}

ProtobufCGrpcSecureTransportSystem *
protobuf_c_grpc_secure_transport_system_try_new_openssl(const ProtobufCGrpcOpensslOptions *options,
			ProtobufCError *error)
{
	ProtobufCGrpcOpensslOptions o;
	OsslSystem *sys;
	SSL_CTX *ctx;

	if (protobuf_c_grpc_options_copy(&o, sizeof o, options) != 0 ||
	    o.ctx == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the options need ctx");
		return NULL;
	}
	ctx = o.ctx;
	if (o.client_auth < PROTOBUF_C_GRPC_CLIENT_AUTH_NONE ||
	    o.client_auth > PROTOBUF_C_GRPC_CLIENT_AUTH_REQUIRED ||
	    o.peer_identity < PROTOBUF_C_GRPC_PEER_IDENTITY_AUTO ||
	    o.peer_identity > PROTOBUF_C_GRPC_PEER_IDENTITY_FINGERPRINT) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad client_auth or peer_identity");
		return NULL;
	}
	sys = calloc(1, sizeof(*sys));
	if (sys == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	sys->identity_kind = o.peer_identity;
	SSL_CTX_up_ref(ctx);
	sys->ctx = ctx;
	sys->base.new_server = sys_new_server;
	sys->base.new_client = sys_new_client;
	sys->base.new_client_alpn = sys_new_client_alpn;
	sys->base.destroy = sys_destroy;
	sys->base.ref = sys_ref;
	sys->refs = 1;
	sys->floating = true;
	SSL_CTX_set_alpn_select_cb(ctx, alpn_select, NULL);
	if (o.client_auth != PROTOBUF_C_GRPC_CLIENT_AUTH_NONE)
		SSL_CTX_set_verify(ctx, o.client_auth == PROTOBUF_C_GRPC_CLIENT_AUTH_REQUIRED
			? SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT
			: SSL_VERIFY_PEER, NULL);
	/* gRPC requires TLS 1.2 or later. */
	if (SSL_CTX_get_min_proto_version(ctx) < TLS1_2_VERSION)
		SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
	return &sys->base;
}

ProtobufCGrpcSecureTransportSystem *
protobuf_c_grpc_secure_transport_system_new_openssl(
	const ProtobufCGrpcOpensslOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcSecureTransportSystem *made =
		protobuf_c_grpc_secure_transport_system_try_new_openssl(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("secure_transport_system_new_openssl", &error);
	return made;
}
