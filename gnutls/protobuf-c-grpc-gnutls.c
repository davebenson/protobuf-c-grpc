/*
 * GnuTLS implementation of ProtobufCGrpcSecureTransport.
 *
 * A session is driven entirely through memory: GnuTLS is given a push and a
 * pull function that append to and take from two buffers, so the I/O system
 * does the networking. The pull function reports "would block" when the
 * input buffer is empty, which is how GnuTLS learns that it must wait for
 * more ciphertext.
 */
#include <stdbool.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <stdio.h>

#include <gnutls/x509.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc-gnutls.h"

#define DEFAULT_PRIORITY "NORMAL:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2"

typedef struct {
	ProtobufCGrpcSecureTransportSystem base;	/* must be first */
	gnutls_certificate_credentials_t cred;
	gnutls_priority_t prio;
	int client_auth;	/* a ProtobufCGrpcClientAuth, for servers */
	int identity_kind;	/* a ProtobufCGrpcPeerIdentity */
	int refs;
	bool floating;	/* the creation reference is not yet claimed */
} GtlsSystem;

/* A byte queue: append at the end, take from the front. */
typedef struct {
	size_t len, off, cap;
	uint8_t *p;
} Buf;

typedef struct {
	ProtobufCGrpcSecureTransport base;		/* must be first */
	gnutls_session_t session;
	Buf in;			/* ciphertext from the network */
	Buf out;		/* ciphertext for the network */
	int state;		/* 0 handshaking, 1 done, -1 failed/closed */
	char alpn[16];
	bool is_server;
	int client_auth;
	int identity_kind;
	bool verified;		/* the peer's certificate chain verified */
	bool identity_done;	/* `identity` has been worked out */
	char *identity;
	bool has_failure;
	ProtobufCGrpcTlsFailure failure;
	char failure_message[320];
} GtlsSession;

static int
buf_append(Buf *b, size_t len, const void *data)
{
	if (b->off == b->len)
		b->off = b->len = 0;
	if (b->len + len > b->cap) {
		size_t cap = b->cap ? b->cap : 4096;
		uint8_t *np;

		if (b->off > 0) {	/* reclaim the consumed prefix first */
			memmove(b->p, b->p + b->off, b->len - b->off);
			b->len -= b->off;
			b->off = 0;
		}
		while (cap < b->len + len)
			cap *= 2;
		np = realloc(b->p, cap);
		if (np == NULL)
			return -1;
		b->p = np;
		b->cap = cap;
	}
	memcpy(b->p + b->len, data, len);
	b->len += len;
	return 0;
}

static size_t
buf_take(Buf *b, size_t len, void *dst)
{
	size_t n = b->len - b->off;

	if (n > len)
		n = len;
	if (n == 0)
		return 0;	/* (the buffer may not even exist yet) */
	memcpy(dst, b->p + b->off, n);
	b->off += n;
	return n;
}

static ssize_t
gt_push(gnutls_transport_ptr_t ptr, const void *data, size_t len)
{
	GtlsSession *s = ptr;

	if (buf_append(&s->out, len, data) != 0) {
		gnutls_transport_set_errno(s->session, ENOMEM);
		return -1;
	}
	return (ssize_t) len;
}

static ssize_t
gt_pull(gnutls_transport_ptr_t ptr, void *data, size_t len)
{
	GtlsSession *s = ptr;

	if (s->in.off == s->in.len) {
		gnutls_transport_set_errno(s->session, EAGAIN);
		return -1;
	}
	return (ssize_t) buf_take(&s->in, len, data);
}

/* Remember why the session failed (before anything else is sent). */
static void
record_failure(GtlsSession *s, int err)
{
	int alert = -1;
	const char *text = gnutls_strerror(err);

	if (s->has_failure)
		return;
	if (err == GNUTLS_E_FATAL_ALERT_RECEIVED || err == GNUTLS_E_WARNING_ALERT_RECEIVED) {
		alert = (int) gnutls_alert_get(s->session);
		snprintf(s->failure_message, sizeof s->failure_message, "%s: %s", text,
			 gnutls_alert_get_name((gnutls_alert_description_t) alert));
	} else if (err == GNUTLS_E_CERTIFICATE_VERIFICATION_ERROR) {
		/* what is wrong with the certificate: expired, unknown issuer... */
		gnutls_datum_t why = { NULL, 0 };
		unsigned status = gnutls_session_get_verify_cert_status(s->session);

		if (gnutls_certificate_verification_status_print(status, GNUTLS_CRT_X509,
								  &why, 0) == 0 && why.data != NULL)
			snprintf(s->failure_message, sizeof s->failure_message,
				 "%s: %s", text, (const char *) why.data);
		else
			snprintf(s->failure_message, sizeof s->failure_message, "%s", text);
		gnutls_free(why.data);
	} else {
		snprintf(s->failure_message, sizeof s->failure_message, "%s", text);
	}
	s->has_failure = true;
	s->failure.struct_size = sizeof s->failure;
	s->failure.library = "gnutls";
	s->failure.library_code = err;
	s->failure.message = s->failure_message;
	s->failure.alert = alert;
	s->failure.during_handshake = s->state == 0;
}

/* The session has failed with GnuTLS error `err`: tell the peer why where
 * the protocol has an alert for it (GnuTLS does not always do that by
 * itself), so that it does not wait for the rest of a handshake that will
 * never come. The alert is left in the output buffer. */
static void
fail(GtlsSession *s, int err)
{
	if (s->state >= 0 && err < 0) {
		record_failure(s, err);
		gnutls_alert_send_appropriate(s->session, err);
	}
	s->state = -1;
}

/* Run the handshake as far as the data available allows. */
static void
advance(GtlsSession *s)
{
	int rv;

	if (s->state != 0)
		return;
	do {
		rv = gnutls_handshake(s->session);
		/* interruptions and warning alerts are not errors: go on */
	} while (rv < 0 && rv != GNUTLS_E_AGAIN && !gnutls_error_is_fatal(rv));
	if (rv == GNUTLS_E_SUCCESS) {
		s->state = 1;
		/* a client's handshake fails unless the server's certificate
		 * verified (see sys_new_client) */
		if (!s->is_server)
			s->verified = true;
	}
	else if (rv != GNUTLS_E_AGAIN)
		fail(s, rv);
}

static int
sess_feed(ProtobufCGrpcSecureTransport *t, size_t len, const uint8_t *data)
{
	GtlsSession *s = (GtlsSession *) t;

	if (s->state < 0)
		return -1;
	if (len > 0 && buf_append(&s->in, len, data) != 0) {
		s->state = -1;
		return -1;
	}
	advance(s);
	return s->state < 0 ? -1 : 0;
}

static ssize_t
sess_read_plaintext(ProtobufCGrpcSecureTransport *t, size_t len, uint8_t *buf)
{
	GtlsSession *s = (GtlsSession *) t;

	if (s->state < 0)
		return -1;
	if (s->state == 0)
		return 0;
	for (;;) {
		ssize_t n = gnutls_record_recv(s->session, buf, len);

		if (n > 0)
			return n;
		if (n == 0) {		/* the peer closed the session */
			s->state = -1;
			return -1;
		}
		if (n == GNUTLS_E_AGAIN)
			return 0;
		if (n == GNUTLS_E_INTERRUPTED ||
		    n == GNUTLS_E_WARNING_ALERT_RECEIVED)
			continue;
		if (n == GNUTLS_E_REHANDSHAKE) {
			/* gRPC over HTTP/2 does not allow renegotiation */
			gnutls_alert_send(s->session, GNUTLS_AL_WARNING,
					  GNUTLS_A_NO_RENEGOTIATION);
			continue;
		}
		fail(s, (int) n);
		return -1;
	}
}

static ssize_t
sess_write_plaintext(ProtobufCGrpcSecureTransport *t, size_t len,
		     const uint8_t *data)
{
	GtlsSession *s = (GtlsSession *) t;
	size_t off = 0;

	if (s->state != 1)
		return -1;
	while (off < len) {
		ssize_t n = gnutls_record_send(s->session, data + off,
					       len - off);

		if (n > 0) {
			off += (size_t) n;
		} else if (n == GNUTLS_E_AGAIN || n == GNUTLS_E_INTERRUPTED) {
			continue;	/* the push function never blocks */
		} else {
			fail(s, (int) n);
			return -1;
		}
	}
	return (ssize_t) len;
}

static ssize_t
sess_read_ciphertext(ProtobufCGrpcSecureTransport *t, size_t len, uint8_t *buf)
{
	GtlsSession *s = (GtlsSession *) t;

	return (ssize_t) buf_take(&s->out, len, buf);
}

static int
sess_handshake_state(ProtobufCGrpcSecureTransport *t)
{
	return ((GtlsSession *) t)->state;
}

static const char *
sess_alpn(ProtobufCGrpcSecureTransport *t)
{
	GtlsSession *s = (GtlsSession *) t;
	gnutls_datum_t d;

	if (gnutls_alpn_get_selected_protocol(s->session, &d) != 0 ||
	    d.data == NULL || d.size == 0 || d.size >= sizeof s->alpn)
		return NULL;
	memcpy(s->alpn, d.data, d.size);
	s->alpn[d.size] = 0;
	return s->alpn;
}

/* A copy of `n` bytes as a string, or NULL if empty or with a NUL in it. */
static char *
bytes_to_string(size_t n, const void *d)
{
	char *r;

	if (n == 0 || memchr(d, 0, n) != NULL)
		return NULL;
	r = malloc(n + 1);
	if (r != NULL) {
		memcpy(r, d, n);
		r[n] = 0;
	}
	return r;
}

/* The first subject alternative name of the given type. */
static char *
san_of_type(gnutls_x509_crt_t crt, int type)
{
	unsigned i;

	for (i = 0; ; i++) {
		char buf[512];
		size_t size = sizeof buf;
		int t = gnutls_x509_crt_get_subject_alt_name(crt, i, buf, &size, NULL);

		if (t == GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE)
			return NULL;	/* no more */
		if (t < 0)
			continue;	/* too long, say: skip it */
		if (t == type)
			return bytes_to_string(size, buf);
	}
}

static char *
cert_identity(gnutls_x509_crt_t crt, int kind)
{
	char *r = NULL;

	if (kind == PROTOBUF_C_GRPC_PEER_IDENTITY_FINGERPRINT) {
		unsigned char md[32];
		size_t n = sizeof md, i;

		if (gnutls_x509_crt_get_fingerprint(crt, GNUTLS_DIG_SHA256, md, &n) != 0)
			return NULL;
		r = malloc(2 * n + 1);
		for (i = 0; r != NULL && i < n; i++)
			snprintf(r + 2 * i, 3, "%02x", md[i]);
		return r;
	}
	if (kind == PROTOBUF_C_GRPC_PEER_IDENTITY_SUBJECT) {
		gnutls_datum_t dn;

		if (gnutls_x509_crt_get_dn3(crt, &dn, 0) != 0)
			return NULL;
		r = bytes_to_string(dn.size, dn.data);
		gnutls_free(dn.data);
		return r;
	}
	if ((r = san_of_type(crt, GNUTLS_SAN_URI)) != NULL ||
	    (r = san_of_type(crt, GNUTLS_SAN_DNSNAME)) != NULL ||
	    (r = san_of_type(crt, GNUTLS_SAN_RFC822NAME)) != NULL)
		return r;
	{
		char buf[512];
		size_t size = sizeof buf;

		if (gnutls_x509_crt_get_dn_by_oid(crt, GNUTLS_OID_X520_COMMON_NAME,
						  0, 0, buf, &size) == 0)
			r = bytes_to_string(size, buf);
	}
	return r;
}

static const ProtobufCGrpcTlsFailure *
sess_failure(ProtobufCGrpcSecureTransport *t)
{
	GtlsSession *s = (GtlsSession *) t;

	return s->has_failure ? &s->failure : NULL;
}

static const char *
sess_peer_identity(ProtobufCGrpcSecureTransport *t)
{
	GtlsSession *s = (GtlsSession *) t;

	if (!s->identity_done && s->state == 1) {
		unsigned n = 0;
		const gnutls_datum_t *certs;

		s->identity_done = true;
		/* only a certificate that verified says who the peer is */
		certs = s->verified ? gnutls_certificate_get_peers(s->session, &n)
				    : NULL;
		if (certs != NULL && n > 0) {
			gnutls_x509_crt_t crt;

			if (gnutls_x509_crt_init(&crt) == 0) {
				if (gnutls_x509_crt_import(crt, &certs[0],
							   GNUTLS_X509_FMT_DER) == 0)
					s->identity = cert_identity(crt,
								    s->identity_kind);
				gnutls_x509_crt_deinit(crt);
			}
		}
	}
	return s->identity;
}

static void
sess_destroy(ProtobufCGrpcSecureTransport *t)
{
	GtlsSession *s = (GtlsSession *) t;

	free(s->identity);
	gnutls_deinit(s->session);
	free(s->in.p);
	free(s->out.p);
	free(s);
}

static const ProtobufCGrpcSecureTransportVTable sess_vtable = {
	sess_feed, sess_read_plaintext, sess_write_plaintext,
	sess_read_ciphertext, sess_handshake_state, sess_alpn, sess_destroy,
	sess_peer_identity, sess_failure
};

static GtlsSession *
session_new(GtlsSystem *sys, int server, const char *alpn)
{
	gnutls_datum_t protos[2];
	unsigned n_protos = 1;
	GtlsSession *s = calloc(1, sizeof(*s));

	protos[0].data = (unsigned char *) alpn;
	protos[0].size = (unsigned) strlen(alpn);
	if (server) {		/* h2, or what other protocols' clients offer */
		protos[1].data = (unsigned char *) "http/1.1";
		protos[1].size = 8;
		n_protos = 2;
	}

	if (s == NULL)
		return NULL;
	s->base.vtable = &sess_vtable;
	s->is_server = server;
	s->identity_kind = sys->identity_kind;
	if (gnutls_init(&s->session, server ? GNUTLS_SERVER : GNUTLS_CLIENT) !=
	    GNUTLS_E_SUCCESS) {
		free(s);
		return NULL;
	}
	if (gnutls_priority_set(s->session, sys->prio) != GNUTLS_E_SUCCESS ||
	    gnutls_credentials_set(s->session, GNUTLS_CRD_CERTIFICATE,
				   sys->cred) != GNUTLS_E_SUCCESS ||
	    /* the server insists on h2; the client only offers it and the
	     * core checks what was chosen */
	    gnutls_alpn_set_protocols(s->session, protos, n_protos,
				      server ? GNUTLS_ALPN_MANDATORY : 0) !=
	    GNUTLS_E_SUCCESS) {
		gnutls_deinit(s->session);
		free(s);
		return NULL;
	}
	gnutls_session_set_ptr(s->session, s);
	gnutls_transport_set_ptr(s->session, s);
	gnutls_transport_set_push_function(s->session, gt_push);
	gnutls_transport_set_pull_function(s->session, gt_pull);
	return s;
}

/* Mutual TLS, server side: runs during the handshake once the client's
 * certificate has arrived, and fails it if the chain does not verify against
 * the trust roots of the credentials. */
static int
verify_client(gnutls_session_t session)
{
	GtlsSession *s = gnutls_session_get_ptr(session);
	unsigned status;
	int rv = gnutls_certificate_verify_peers3(session, NULL, &status);

	if (rv == GNUTLS_E_NO_CERTIFICATE_FOUND)
		return s->client_auth == PROTOBUF_C_GRPC_CLIENT_AUTH_REQUIRED ? -1 : 0;
	if (rv < 0 || status != 0)
		return -1;
	s->verified = true;
	return 0;
}

static ProtobufCGrpcSecureTransport *
sys_new_server(ProtobufCGrpcSecureTransportSystem *base)
{
	GtlsSystem *sys = (GtlsSystem *) base;
	GtlsSession *s = session_new(sys, 1, "h2");

	if (s == NULL)
		return NULL;
	if (sys->client_auth != PROTOBUF_C_GRPC_CLIENT_AUTH_NONE) {
		s->client_auth = sys->client_auth;
		gnutls_certificate_server_set_request(s->session,
			sys->client_auth == PROTOBUF_C_GRPC_CLIENT_AUTH_REQUIRED
				? GNUTLS_CERT_REQUIRE : GNUTLS_CERT_REQUEST);
		gnutls_session_set_verify_function(s->session, verify_client);
	}
	return &s->base;
}

static int
is_ip_literal(const char *name)
{
	/* a name made only of hex digits, '.' and ':' (SNI must not be an IP) */
	return strchr(name, ':') != NULL ||
	       strspn(name, "0123456789.") == strlen(name);
}

static ProtobufCGrpcSecureTransport *
sys_new_client_alpn(ProtobufCGrpcSecureTransportSystem *base,
		    const char *server_name, const char *alpn)
{
	GtlsSession *s = session_new((GtlsSystem *) base, 0, alpn);

	if (s == NULL)
		return NULL;
	if (server_name != NULL && !is_ip_literal(server_name) &&
	    gnutls_server_name_set(s->session, GNUTLS_NAME_DNS, server_name,
				   strlen(server_name)) != GNUTLS_E_SUCCESS)
		goto fail;
	/* the certificate chain and, with a name, the name are checked during
	 * the handshake, which fails if they do not verify */
	gnutls_session_set_verify_cert(s->session, server_name, 0);
	advance(s);		/* produces the ClientHello */
	return &s->base;
fail:
	sess_destroy(&s->base);
	return NULL;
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
	GtlsSystem *sys = (GtlsSystem *) base;

	if (sys->floating)
		sys->floating = false;
	else
		sys->refs++;
}

static void
sys_free(GtlsSystem *sys)
{
	if (sys->prio != NULL)
		gnutls_priority_deinit(sys->prio);
	gnutls_certificate_free_credentials(sys->cred);
	free(sys);
}

static void
sys_destroy(ProtobufCGrpcSecureTransportSystem *base)
{
	GtlsSystem *sys = (GtlsSystem *) base;

	if (--sys->refs > 0)
		return;
	sys_free(sys);
}

ProtobufCGrpcSecureTransportSystem *
protobuf_c_grpc_secure_transport_system_try_new_gnutls(const ProtobufCGrpcGnutlsOptions *options,
			ProtobufCError *error)
{
	ProtobufCGrpcGnutlsOptions o;
	gnutls_certificate_credentials_t cred;
	GtlsSystem *sys;

	if (options == NULL || options->struct_size <
	    offsetof(ProtobufCGrpcGnutlsOptions, credentials) +
	    sizeof options->credentials) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad options: none, or struct_size is not set");
		return NULL;
	}
	/* read only as much as the caller's struct has: the rest is zero */
	memset(&o, 0, sizeof o);
	memcpy(&o, options, options->struct_size < sizeof o ?
			    options->struct_size : sizeof o);
	cred = o.credentials;
	if (cred == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the options need credentials");
		return NULL;
	}
	if (o.client_auth < PROTOBUF_C_GRPC_CLIENT_AUTH_NONE ||
	    o.client_auth > PROTOBUF_C_GRPC_CLIENT_AUTH_REQUIRED ||
	    o.peer_identity < PROTOBUF_C_GRPC_PEER_IDENTITY_AUTO ||
	    o.peer_identity > PROTOBUF_C_GRPC_PEER_IDENTITY_FINGERPRINT) {
		gnutls_certificate_free_credentials(cred);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad client_auth or peer_identity");
		return NULL;
	}
	sys = calloc(1, sizeof(*sys));
	if (sys == NULL) {
		gnutls_certificate_free_credentials(cred);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	sys->cred = cred;		/* ours from here on, whatever happens */
	sys->client_auth = o.client_auth;
	sys->identity_kind = o.peer_identity;
	if (gnutls_priority_init(&sys->prio,
				 o.policy != NULL ? o.policy : DEFAULT_PRIORITY,
				 NULL) != GNUTLS_E_SUCCESS) {
		sys->prio = NULL;
		sys_free(sys);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INTERNAL,
			"GnuTLS refused the priority string");
		return NULL;
	}
	sys->base.new_server = sys_new_server;
	sys->base.new_client = sys_new_client;
	sys->base.new_client_alpn = sys_new_client_alpn;
	sys->base.destroy = sys_destroy;
	sys->base.ref = sys_ref;
	sys->refs = 1;
	sys->floating = true;
	return &sys->base;
}

ProtobufCGrpcSecureTransportSystem *
protobuf_c_grpc_secure_transport_system_new_gnutls(
	const ProtobufCGrpcGnutlsOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcSecureTransportSystem *made =
		protobuf_c_grpc_secure_transport_system_try_new_gnutls(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("secure_transport_system_new_gnutls", &error);
	return made;
}
