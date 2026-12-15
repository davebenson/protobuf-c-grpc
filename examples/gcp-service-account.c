/*
 * gcp-service-account: a Google Cloud service account key as credentials.
 *
 *   usage: gcp-service-account [key.json]
 *          (default key: the file GOOGLE_APPLICATION_CREDENTIALS names)
 *
 * Reads the service account key, makes credentials that exchange a JWT signed
 * with it for an OAuth access token (the scope here is read-only Cloud
 * Storage), asks them for the "authorization" header a call would be sent
 * with, and uses it for one request: the first buckets of the key's project,
 * from the Cloud Storage JSON API. The token itself is never printed.
 *
 * It uses the library's own HTTP/1.1 client for everything, TLS included, on
 * the poll loop. A gRPC client would be given the same credentials, as
 * `credentials` in its options (see cloud-auth-client.c): the JSON API is just
 * the easiest thing to call without a .proto.
 *
 * The other kinds of credentials differ in the options only:
 *   PROTOBUF_C_GRPC_GCP_SELF_SIGNED_JWT  .audience = "https://pubsub.googleapis.com/"
 *                                         (no transport: nothing is fetched)
 *   PROTOBUF_C_GRPC_GCP_ID_TOKEN         .audience = the URL of your service
 *                                         (Cloud Run, IAP...)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/ssl.h>

#include <protobuf-c-grpc/protobuf-c-grpc-gcp.h>
#include <protobuf-c-grpc/protobuf-c-grpc-openssl.h>
#include <protobuf-c-grpc/protobuf-c-grpc-poll.h>

static ProtobufCGrpcPollLoop *loop;
static ProtobufCGrpcHttp1Options http;
static char url[512];
static int failed = 1;

static void
on_buckets(void *data, int status, const char *body, size_t len)
{
	(void) data; (void) len;
	printf("GET %s\n  -> HTTP %d\n%s\n", url, status, body);
	failed = status != 200;
	protobuf_c_grpc_poll_loop_stop(loop);
}

/* The credentials' answer: the headers a call would carry. */
static void
on_headers(void *data, ProtobufCErrorCode status, const char *message,
	   const ProtobufCGrpcHeader *h, size_t n)
{
	ProtobufCGrpcHttp1Request r = { sizeof r };

	(void) data;
	if (status != PROTOBUF_C_ERROR_OK || n != 1) {
		fprintf(stderr, "no credentials: %s: %s\n",
			protobuf_c_grpc_status_name(status), message ? message : "");
		protobuf_c_grpc_poll_loop_stop(loop);
		return;
	}
	printf("got an \"%s\" header of %zu bytes\n", h[0].name, strlen(h[0].value));
	r.url = url;
	r.headers = h;			/* copied by the request */
	r.n_headers = 1;
	if (protobuf_c_grpc_http1_request(&http, &r, on_buckets, NULL) != 0) {
		fprintf(stderr, "cannot start the request\n");
		protobuf_c_grpc_poll_loop_stop(loop);
	}
}

int
main(int argc, char **argv)
{
	ProtobufCGrpcPollOptions po = PROTOBUF_C_GRPC_POLL_OPTIONS_INIT;
	ProtobufCGrpcOpensslOptions so = PROTOBUF_C_GRPC_OPENSSL_OPTIONS_INIT;
	ProtobufCGrpcGcpOptions go = PROTOBUF_C_GRPC_GCP_OPTIONS_INIT;
	ProtobufCGrpcIoSystem *io;
	ProtobufCGrpcSecureTransportSystem *sts;
	ProtobufCGrpcCallCredentials *creds;
	ProtobufCGrpcGcpKey *key;
	SSL_CTX *ctx;
	char err[200];

	key = argc > 1 ? protobuf_c_grpc_gcp_key_from_file(argv[1], err, sizeof err)
		       : protobuf_c_grpc_gcp_key_from_environment(err, sizeof err);
	if (key == NULL) {
		fprintf(stderr, "key: %s\n", err);
		return 2;
	}
	printf("service account: %s\n", protobuf_c_grpc_gcp_key_client_email(key));

	loop = protobuf_c_grpc_poll_loop_new();
	po.loop = loop;
	io = protobuf_c_grpc_io_system_new_poll(&po);
	ctx = SSL_CTX_new(TLS_client_method());
	if (loop == NULL || io == NULL || ctx == NULL ||
	    SSL_CTX_set_default_verify_paths(ctx) != 1) {
		fprintf(stderr, "cannot set up the loop and TLS\n");
		return 2;
	}
	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
	so.ctx = ctx;
	sts = protobuf_c_grpc_secure_transport_system_new_openssl(&so);
	SSL_CTX_free(ctx);
	if (sts == NULL) {
		fprintf(stderr, "cannot set up TLS\n");
		return 2;
	}
	/* the HTTP client for the token endpoint and for the buckets */
	http.struct_size = sizeof http;
	http.io = io;
	http.secure_transport = sts;
	if (io->ref != NULL)
		io->ref(io);
	if (sts->ref != NULL)
		sts->ref(sts);

	go.key = key;
	go.kind = PROTOBUF_C_GRPC_GCP_ACCESS_TOKEN;
	go.scope = "https://www.googleapis.com/auth/devstorage.read_only";
	go.transport = protobuf_c_grpc_token_transport_new_http1(&http);
	creds = go.transport != NULL ? protobuf_c_grpc_call_credentials_new_gcp(&go) : NULL;
	if (creds == NULL) {
		fprintf(stderr, "cannot make the credentials\n");
		return 2;
	}
	snprintf(url, sizeof url,
		 "https://storage.googleapis.com/storage/v1/b?project=%s&maxResults=10",
		 protobuf_c_grpc_gcp_key_project_id(key));
	protobuf_c_grpc_gcp_key_free(key);	/* the credentials keep their own */

	creds->get(creds, io, NULL, on_headers, NULL);
	protobuf_c_grpc_poll_loop_run(loop);
	creds->destroy(creds);
	return failed;
}
