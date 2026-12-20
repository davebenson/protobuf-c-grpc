/*
 * The OpenSSL and GnuTLS secure transports talk to each other: every pairing
 * of a client and a server library, with a trusted certificate (handshake,
 * ALPN, data both ways, a large transfer) and an untrusted one (the client
 * must refuse). The sessions are connected directly through their
 * ciphertext interfaces, so no event loop is involved.
 */
#include "t/test-assert.h"
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* the two shims define the same functions: give each library its own names */
#define test_tls_name ossl_name
#define test_tls_new_server ossl_new_server
#define test_tls_new_client ossl_new_client
#define test_tls_new_mtls_server ossl_new_mtls_server
#define test_tls_new_mtls_client ossl_new_mtls_client
#include "tls-backend-openssl.c"
#undef test_tls_name
#undef test_tls_new_server
#undef test_tls_new_client
#undef test_tls_new_mtls_server
#undef test_tls_new_mtls_client
#define test_tls_name gtls_name
#define test_tls_new_server gtls_new_server
#define test_tls_new_client gtls_new_client
#define test_tls_new_mtls_server gtls_new_mtls_server
#define test_tls_new_mtls_client gtls_new_mtls_client
#include "tls-backend-gnutls.c"

typedef ProtobufCGrpcSecureTransport Sess;

/* Move ciphertext both ways until nothing moves. */
static void
pump(Sess *c, Sess *s)
{
	int round;

	for (round = 0; round < 1000; round++) {
		uint8_t buf[4096];
		ssize_t n;
		int moved = 0;

		while ((n = c->vtable->read_ciphertext(c, sizeof buf, buf)) > 0) {
			moved = 1;
			s->vtable->feed_ciphertext(s, (size_t) n, buf);
		}
		while ((n = s->vtable->read_ciphertext(s, sizeof buf, buf)) > 0) {
			moved = 1;
			c->vtable->feed_ciphertext(c, (size_t) n, buf);
		}
		if (!moved)
			return;
	}
	test_assert(!"the handshake does not settle");
}

/* Send `len` bytes from `from` to `to` and check they arrive intact. */
static void
transfer(Sess *from, Sess *to, size_t len, Sess *c, Sess *s)
{
	uint8_t *data = malloc(len), *got = malloc(len);
	size_t i, have = 0;

	for (i = 0; i < len; i++)
		data[i] = (uint8_t) (i * 31 + len);
	test_assert(from->vtable->write_plaintext(from, len, data) == (ssize_t) len);
	while (have < len) {
		ssize_t n;

		pump(c, s);
		n = to->vtable->read_plaintext(to, len - have, got + have);
		test_assert(n >= 0);
		have += (size_t) n;
		if (n == 0 && have < len)
			pump(c, s);
	}
	test_assert(memcmp(data, got, len) == 0);
	free(data);
	free(got);
}

static void
pair(const char *what,
     ProtobufCGrpcSecureTransportSystem *(*new_client)(int),
     ProtobufCGrpcSecureTransportSystem *(*new_server)(void))
{
	ProtobufCGrpcSecureTransportSystem *cs = new_client(1);
	ProtobufCGrpcSecureTransportSystem *ss = new_server();
	ProtobufCGrpcSecureTransportSystem *bad = new_client(0);
	Sess *c, *s;

	cs->ref(cs);
	ss->ref(ss);
	bad->ref(bad);

	/* trusted */
	c = cs->new_client(cs, "localhost");
	s = ss->new_server(ss);
	test_assert(c != NULL && s != NULL);
	pump(c, s);
	test_assert(c->vtable->handshake_state(c) == 1);
	test_assert(s->vtable->handshake_state(s) == 1);
	test_assert(strcmp(c->vtable->alpn(c), "h2") == 0);
	test_assert(strcmp(s->vtable->alpn(s), "h2") == 0);
	transfer(c, s, 5, c, s);
	transfer(s, c, 17, c, s);
	transfer(c, s, 300000, c, s);
	transfer(s, c, 300000, c, s);
	c->vtable->destroy(c);
	s->vtable->destroy(s);

	/* the certificate is for localhost: another name must not verify */
	c = cs->new_client(cs, "example.invalid");
	s = ss->new_server(ss);
	pump(c, s);
	test_assert(c->vtable->handshake_state(c) == -1);
	c->vtable->destroy(c);
	s->vtable->destroy(s);

	/* a client that does not trust the server's certificate refuses it */
	c = bad->new_client(bad, "localhost");
	s = ss->new_server(ss);
	pump(c, s);
	test_assert(c->vtable->handshake_state(c) == -1);
	test_assert(s->vtable->handshake_state(s) != 1 ||
	       s->vtable->read_plaintext(s, 1, (uint8_t[1]) { 0 }) < 0);
	c->vtable->destroy(c);
	s->vtable->destroy(s);

	cs->destroy(cs);
	ss->destroy(ss);
	bad->destroy(bad);
	printf("tls-interop: %s ok\n", what);
}

/* One handshake between a client with certificate `which` and a server
 * (ProtobufCGrpcClientAuth `auth`, identities of kind `kind`). Returns
 * the server session's peer identity (and fills `*client_sees` with what the
 * client makes of the server), or NULL, and *ok says whether both ended up
 * with a working session. The caller destroys the sessions. */
typedef struct {
	ProtobufCGrpcSecureTransportSystem *cs, *ss;
	Sess *c, *s;
	int ok;			/* both handshakes completed */
} Mtls;

static Mtls
mtls_handshake(ProtobufCGrpcSecureTransportSystem *(*new_client)(int),
	       ProtobufCGrpcSecureTransportSystem *(*new_server)(int, int),
	       int which, int auth, int kind)
{
	ProtobufCGrpcSecureTransportSystem *cs = new_client(which);
	ProtobufCGrpcSecureTransportSystem *ss = new_server(auth, kind);
	Mtls m;

	cs->ref(cs);
	ss->ref(ss);
	m.cs = cs;
	m.ss = ss;
	m.c = cs->new_client(cs, "localhost");
	m.s = ss->new_server(ss);
	test_assert(m.c != NULL && m.s != NULL);
	pump(m.c, m.s);
	m.ok = m.c->vtable->handshake_state(m.c) == 1 &&
	       m.s->vtable->handshake_state(m.s) == 1;
	return m;
}

static void
mtls_free(Mtls *m)
{
	m->c->vtable->destroy(m->c);
	m->s->vtable->destroy(m->s);
	m->cs->destroy(m->cs);
	m->ss->destroy(m->ss);
}

static const char *
identity(Sess *x)
{
	return x->vtable->peer_identity(x);
}

static void
mtls_pair(const char *what,
	  ProtobufCGrpcSecureTransportSystem *(*new_client)(int),
	  ProtobufCGrpcSecureTransportSystem *(*new_server)(int, int))
{
	const int REQ = PROTOBUF_C_GRPC_CLIENT_AUTH_REQUIRED;
	const int OPT = PROTOBUF_C_GRPC_CLIENT_AUTH_OPTIONAL;
	const int NONE = PROTOBUF_C_GRPC_CLIENT_AUTH_NONE;
	const int AUTO = PROTOBUF_C_GRPC_PEER_IDENTITY_AUTO;
	Mtls m;

	/* a client with a trusted certificate: each end knows the other */
	m = mtls_handshake(new_client, new_server, 1, REQ, AUTO);
	test_assert(m.ok);
	test_assert(identity(m.s) != NULL && strcmp(identity(m.s), TEST_CLIENT_A_IDENTITY) == 0);
	test_assert(identity(m.c) != NULL && strcmp(identity(m.c), "localhost") == 0);
	transfer(m.c, m.s, 1000, m.c, m.s);
	mtls_free(&m);

	/* no URI, DNS or e-mail name: the common name */
	m = mtls_handshake(new_client, new_server, 2, REQ, AUTO);
	test_assert(m.ok);
	test_assert(identity(m.s) != NULL && strcmp(identity(m.s), TEST_CLIENT_B_IDENTITY) == 0);
	mtls_free(&m);

	/* the other kinds of identity */
	m = mtls_handshake(new_client, new_server, 1, REQ,
			   PROTOBUF_C_GRPC_PEER_IDENTITY_SUBJECT);
	test_assert(m.ok && identity(m.s) != NULL &&
	       strcmp(identity(m.s), TEST_CLIENT_A_SUBJECT) == 0);
	mtls_free(&m);
	m = mtls_handshake(new_client, new_server, 1, REQ,
			   PROTOBUF_C_GRPC_PEER_IDENTITY_FINGERPRINT);
	test_assert(m.ok && identity(m.s) != NULL &&
	       strcmp(identity(m.s), TEST_CLIENT_A_FINGERPRINT) == 0);
	mtls_free(&m);

	/* required, and not given: refused */
	m = mtls_handshake(new_client, new_server, 0, REQ, AUTO);
	test_assert(m.s->vtable->handshake_state(m.s) == -1);
	mtls_free(&m);

	/* a certificate the server does not trust: refused when required */
	m = mtls_handshake(new_client, new_server, 3, REQ, AUTO);
	test_assert(m.s->vtable->handshake_state(m.s) == -1);
	mtls_free(&m);
	/* ... and when optional it is either refused (a client that sends it
	 * anyway) or, if the client holds it back because it is not on the
	 * list of CAs that the server accepts, treated as no certificate at all:
	 * never accepted as an identity */
	m = mtls_handshake(new_client, new_server, 3, OPT, AUTO);
	test_assert(m.s->vtable->handshake_state(m.s) == -1 || identity(m.s) == NULL);
	mtls_free(&m);

	/* optional, and not given: let in, anonymous */
	m = mtls_handshake(new_client, new_server, 0, OPT, AUTO);
	test_assert(m.ok);
	test_assert(identity(m.s) == NULL);
	test_assert(identity(m.c) != NULL);		/* the client knows the server */
	transfer(m.c, m.s, 1000, m.c, m.s);
	mtls_free(&m);

	/* not asked: a client's certificate is not even looked at */
	m = mtls_handshake(new_client, new_server, 1, NONE, AUTO);
	test_assert(m.ok);
	test_assert(identity(m.s) == NULL);
	mtls_free(&m);
	printf("tls-interop: mutual TLS %s ok\n", what);
}

/* The options struct: a zero or too small struct_size, a missing or bad
 * policy, a struct from an older version (fields beyond struct_size are not
 * read), and a policy that restricts the protocol version. Run under a leak
 * checker: whatever fails must still free the credentials, except when the
 * options are unusable. */
static gnutls_certificate_credentials_t
server_creds(void)
{
	gnutls_certificate_credentials_t cred;
	gnutls_datum_t cert = { (unsigned char *) test_server_cert_pem,
				(unsigned) strlen(test_server_cert_pem) };
	gnutls_datum_t key = { (unsigned char *) test_server_key_pem,
			       (unsigned) strlen(test_server_key_pem) };

	test_assert(gnutls_certificate_allocate_credentials(&cred) == 0);
	test_assert(gnutls_certificate_set_x509_key_mem(cred, &cert, &key,
						   GNUTLS_X509_FMT_PEM) == 0);
	return cred;
}

static void
test_options(void)
{
	ProtobufCGrpcGnutlsOptions o = PROTOBUF_C_GRPC_GNUTLS_OPTIONS_INIT;
	ProtobufCGrpcSecureTransportSystem *sys, *cs;
	gnutls_certificate_credentials_t cred;
	Sess *c, *s;

	/* unusable options touch nothing */
	test_assert(protobuf_c_grpc_secure_transport_system_try_new_gnutls(NULL, NULL) == NULL);
	cred = server_creds();
	o.credentials = cred;
	o.struct_size = 0;
	test_assert(protobuf_c_grpc_secure_transport_system_try_new_gnutls(&o, NULL) == NULL);
	o.struct_size = offsetof(ProtobufCGrpcGnutlsOptions, credentials);
	test_assert(protobuf_c_grpc_secure_transport_system_try_new_gnutls(&o, NULL) == NULL);
	o.struct_size = sizeof o;
	o.credentials = NULL;
	test_assert(protobuf_c_grpc_secure_transport_system_try_new_gnutls(&o, NULL) == NULL);

	/* a bad policy fails, and frees the credentials */
	o.credentials = cred;
	o.policy = "NO:SUCH:+POLICY";
	test_assert(protobuf_c_grpc_secure_transport_system_try_new_gnutls(&o, NULL) == NULL);

	/* an older struct (without `policy`) works, whatever follows it */
	cred = server_creds();
	o.credentials = cred;
	o.policy = "NO:SUCH:+POLICY";	/* beyond struct_size: not read */
	o.struct_size = offsetof(ProtobufCGrpcGnutlsOptions, policy);
	sys = protobuf_c_grpc_secure_transport_system_new_gnutls(&o);
	test_assert(sys != NULL);
	sys->destroy(sys);

	/* TLS 1.2 only, client and server */
	o = (ProtobufCGrpcGnutlsOptions) PROTOBUF_C_GRPC_GNUTLS_OPTIONS_INIT;
	o.credentials = server_creds();
	o.policy = "NORMAL:-VERS-ALL:+VERS-TLS1.2";
	sys = protobuf_c_grpc_secure_transport_system_new_gnutls(&o);
	test_assert(sys != NULL);
	cs = gtls_new_client(1);
	sys->ref(sys);
	cs->ref(cs);
	c = cs->new_client(cs, "localhost");
	s = sys->new_server(sys);
	pump(c, s);
	test_assert(c->vtable->handshake_state(c) == 1);
	test_assert(s->vtable->handshake_state(s) == 1);
	c->vtable->destroy(c);
	s->vtable->destroy(s);
	cs->destroy(cs);
	sys->destroy(sys);

	/* TLS 1.2 only against a server that allows nothing else than 1.3 */
	o.credentials = server_creds();
	o.policy = "NORMAL:-VERS-ALL:+VERS-TLS1.3";
	sys = protobuf_c_grpc_secure_transport_system_new_gnutls(&o);
	test_assert(sys != NULL);
	{
		ProtobufCGrpcGnutlsOptions co = PROTOBUF_C_GRPC_GNUTLS_OPTIONS_INIT;
		gnutls_certificate_credentials_t ccred;
		gnutls_datum_t cert = { (unsigned char *) test_server_cert_pem,
					(unsigned) strlen(test_server_cert_pem) };

		test_assert(gnutls_certificate_allocate_credentials(&ccred) == 0);
		test_assert(gnutls_certificate_set_x509_trust_mem(
			ccred, &cert, GNUTLS_X509_FMT_PEM) == 1);
		co.credentials = ccred;
		co.policy = "NORMAL:-VERS-ALL:+VERS-TLS1.2";
		cs = protobuf_c_grpc_secure_transport_system_new_gnutls(&co);
		test_assert(cs != NULL);
	}
	sys->ref(sys);
	cs->ref(cs);
	c = cs->new_client(cs, "localhost");
	s = sys->new_server(sys);
	pump(c, s);
	test_assert(c->vtable->handshake_state(c) == -1);	/* no common version */
	c->vtable->destroy(c);
	s->vtable->destroy(s);
	cs->destroy(cs);
	sys->destroy(sys);
	puts("tls-interop: options ok");
}

int
main(void)
{
	test_options();
	pair("openssl client, openssl server", ossl_new_client, ossl_new_server);
	pair("gnutls client, gnutls server", gtls_new_client, gtls_new_server);
	pair("gnutls client, openssl server", gtls_new_client, ossl_new_server);
	pair("openssl client, gnutls server", ossl_new_client, gtls_new_server);
	mtls_pair("openssl client, openssl server", ossl_new_mtls_client, ossl_new_mtls_server);
	mtls_pair("gnutls client, gnutls server", gtls_new_mtls_client, gtls_new_mtls_server);
	mtls_pair("gnutls client, openssl server", gtls_new_mtls_client, ossl_new_mtls_server);
	mtls_pair("openssl client, gnutls server", ossl_new_mtls_client, gtls_new_mtls_server);
	puts("tls-interop: ok");
	return 0;
}
