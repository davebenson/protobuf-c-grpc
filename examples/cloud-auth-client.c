/*
 * cloud-auth-client: calling a gRPC service that wants an access token, with
 * the token obtained the way each cloud does it.
 *
 *   usage: cloud-auth-client gcp     host [port [name]]
 *          cloud-auth-client cognito host [port [name]]
 *
 * It makes one Greeter.SayHello call (see greeter.proto) over TLS, with call
 * credentials that send "authorization: Bearer <token>". The two modes differ
 * only in where the token comes from; both use the OAuth credentials of
 * protobuf-c-grpc-oauth (whose HTTP requests go through the library's own
 * HTTP/1.1 client, on the same event loop and TLS system as the calls), which cache the token and renew it before it
 * expires, so a long-running program creates them once and keeps them.
 *
 * gcp      Google Cloud (GCE, GKE, Cloud Run, Cloud Functions...). The
 *          workload's service account has its access tokens served by the
 *          metadata server, with nothing to configure and no secret in the
 *          program: a GET, with the header "Metadata-Flavor: Google". Works only
 *          on Google Cloud; elsewhere there is nothing at that address. This
 *          is an OAuth access token (for Google APIs); an identity token
 *          for one audience, which Cloud Run and IAP want, comes from a
 *          different path as a bare JWT and is not covered.
 *          The metadata server is plain http on purpose (it is link-local and
 *          asked for no secret); the metadata host can be changed with
 *          GCE_METADATA_HOST, as the Google libraries allow.
 *
 * cognito  AWS. Amazon Cognito, or any other OAuth 2.0 provider, issues the
 *          token: an app client with a secret, and the client-credentials
 *          grant (service to service). Set
 *            COGNITO_TOKEN_URL  https://<domain>.auth.<region>.amazoncognito.com/oauth2/token
 *            COGNITO_CLIENT_ID, COGNITO_CLIENT_SECRET
 *            COGNITO_SCOPE      a resource server scope, "<server id>/<scope>"
 *          Behind an Application Load Balancer or API Gateway, the same token
 *          is what their JWT authorizers check. (AWS's own request signing,
 *          SigV4, is not a bearer token and is not shown: it covers the
 *          request, and a call credentials hook does not see it.)
 *
 * The server must be reachable over TLS, verified against the system's CA
 * certificates (or CA_FILE). Credentials are never sent over a connection
 * without TLS.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <uv.h>

#include <protobuf-c-grpc/protobuf-c-grpc.h>
#include <protobuf-c-grpc/protobuf-c-grpc-oauth.h>
#include <protobuf-c-grpc/protobuf-c-grpc-openssl.h>
#include <protobuf-c-grpc/protobuf-c-grpc-uv.h>

#include "greeter.svc.pb-c.h"

static ProtobufCGrpcClient *client;
static uv_timer_t finish_timer;
static int failed;

static void
finish_cb(uv_timer_t *t)
{
	(void) t;
	protobuf_c_grpc_client_free(client);	/* frees the credentials too */
	uv_close((uv_handle_t *) &finish_timer, NULL);
}

static void
on_reply(const Example__HelloReply *reply, const ProtobufCError *error,
	 void *closure_data)
{
	(void) error; (void) closure_data;
	if (reply != NULL)
		printf("reply: %s\n", reply->message);
}

static void
on_call_done(const ProtobufCSvcMethodDescriptor *method,
	     const ProtobufCGrpcCallStatus *s, void *user_data)
{
	(void) user_data;
	printf("%s: %s%s%s\n", method->name, protobuf_c_grpc_status_name(s->code),
	       s->message ? " - " : "", s->message ? s->message : "");
	failed = s->code != PROTOBUF_C_ERROR_OK;
	/* Not freed from inside its own callback: next turn of the loop. */
	uv_timer_start(&finish_timer, finish_cb, 0, 0);
}

static const char *
need_env(const char *name)
{
	const char *v = getenv(name);

	if (v == NULL || v[0] == '\0') {
		fprintf(stderr, "set %s\n", name);
		exit(2);
	}
	return v;
}

/* Google Cloud: the token of the service account the workload runs as. */
static ProtobufCGrpcCallCredentials *
gcp_credentials(ProtobufCGrpcIoSystem *io)
{
	ProtobufCGrpcHttp1Options to = PROTOBUF_C_GRPC_HTTP1_OPTIONS_INIT;
	ProtobufCGrpcOAuthOptions oa = PROTOBUF_C_GRPC_OAUTH_OPTIONS_INIT;
	static const ProtobufCGrpcHeader flavor = { "Metadata-Flavor", "Google" };
	const char *host = getenv("GCE_METADATA_HOST");
	char url[512];

	if (host == NULL || host[0] == '\0')
		host = "metadata.google.internal";
	snprintf(url, sizeof url, "http://%s/computeMetadata/v1/instance/"
			 "service-accounts/default/token", host);
	to.io = io;
	oa.grant = PROTOBUF_C_GRPC_OAUTH_METADATA_SERVER;
	oa.transport = protobuf_c_grpc_token_transport_new_http1(&to);
	oa.token_url = url;
	oa.allow_insecure_http = true;		/* link-local, and no secret is sent */
	oa.request_headers = &flavor;
	oa.n_request_headers = 1;
	return oa.transport != NULL
		? protobuf_c_grpc_call_credentials_new_oauth(&oa) : NULL;
}

/* AWS: a token from a Cognito user pool's app client (or another provider). */
static ProtobufCGrpcCallCredentials *
cognito_credentials(ProtobufCGrpcIoSystem *io,
		    ProtobufCGrpcSecureTransportSystem *sts)
{
	ProtobufCGrpcHttp1Options to = PROTOBUF_C_GRPC_HTTP1_OPTIONS_INIT;
	ProtobufCGrpcOAuthOptions oa = PROTOBUF_C_GRPC_OAUTH_OPTIONS_INIT;

	to.io = io;
	to.secure_transport = sts;		/* the token endpoint is https */
	oa.grant = PROTOBUF_C_GRPC_OAUTH_CLIENT_CREDENTIALS;
	oa.transport = protobuf_c_grpc_token_transport_new_http1(&to);
	oa.token_url = need_env("COGNITO_TOKEN_URL");
	oa.client_id = need_env("COGNITO_CLIENT_ID");
	oa.client_secret = need_env("COGNITO_CLIENT_SECRET");
	oa.scope = getenv("COGNITO_SCOPE");
	return oa.transport != NULL
		? protobuf_c_grpc_call_credentials_new_oauth(&oa) : NULL;
}

int
main(int argc, char **argv)
{
	uv_loop_t *loop = uv_default_loop();
	ProtobufCGrpcClientOptions opts = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcUvOptions uvo = PROTOBUF_C_GRPC_UV_OPTIONS_INIT;
	ProtobufCGrpcOpensslOptions ssl = PROTOBUF_C_GRPC_OPENSSL_OPTIONS_INIT;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	const char *ca_file = getenv("CA_FILE");
	SSL_CTX *ctx;

	if (argc < 3 || (strcmp(argv[1], "gcp") != 0 && strcmp(argv[1], "cognito") != 0)) {
		fprintf(stderr, "usage: %s gcp|cognito host [port [name]]\n", argv[0]);
		return 2;
	}
	opts.host = argv[2];
	opts.port = argc > 3 ? (unsigned) atoi(argv[3]) : 443;
	req.name = argc > 4 ? argv[4] : "world";
	uvo.loop = loop;
	opts.io = protobuf_c_grpc_io_system_new_uv(&uvo);
	opts.on_call_done = on_call_done;

	/* TLS, verifying the server against the system's CAs (or CA_FILE) */
	ctx = SSL_CTX_new(TLS_client_method());
	if (ca_file != NULL ? SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1
			    : SSL_CTX_set_default_verify_paths(ctx) != 1) {
		fprintf(stderr, "cannot load CA certificates\n");
		return 2;
	}
	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
	ssl.ctx = ctx;
	opts.secure_transport = protobuf_c_grpc_secure_transport_system_new_openssl(&ssl);
	SSL_CTX_free(ctx);

	/* The only difference between the clouds is this line. The client takes
	 * the credentials over and frees them with itself. */
	opts.credentials = strcmp(argv[1], "gcp") == 0
		? gcp_credentials(opts.io)
		: cognito_credentials(opts.io, opts.secure_transport);
	if (opts.credentials == NULL) {
		fprintf(stderr, "cannot make the credentials \n");
		return 2;
	}

	client = protobuf_c_grpc_client_new(&opts);
	if (client == NULL) {
		fprintf(stderr, "cannot create the client\n");
		return 2;
	}
	uv_timer_init(loop, &finish_timer);
	example__greeter__async_svc__say_hello(
		protobuf_c_grpc_client_get_service(client,
			&example__greeter__svc_descriptor),
		&req, on_reply, NULL);
	uv_run(loop, UV_RUN_DEFAULT);
	return failed;
}
