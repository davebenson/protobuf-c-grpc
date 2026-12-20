/*
 * The libcurl token transport against a small HTTP server on a thread: the
 * request that arrives (method, headers, form body), the answer that comes
 * back on the loop's thread, an error status, a refused connection, and
 * the credentials on top of it.
 */
#include <arpa/inet.h>
#include "t/test-assert.h"
#include <netinet/in.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc-oauth.h"
#include "protobuf-c-grpc/protobuf-c-grpc-poll.h"

/* ---- the server: answers each connection from `script`, then stops after n */

static int listen_fd;
static int port;
static char seen[4][2048];		/* the requests, as received */
static int n_seen;
static const char *replies[4];		/* "status|body" */

static void *
server_main(void *arg)
{
	int n = *(int *) arg, i;

	for (i = 0; i < n; i++) {
		int fd = accept(listen_fd, NULL, NULL);
		char req[2048];
		size_t len = 0;
		char *hdr_end = NULL;
		char reply[1024];
		int status;
		const char *body;

		if (fd < 0)
			break;
		while (len < sizeof req - 1) {
			ssize_t r = read(fd, req + len, sizeof req - 1 - len);

			if (r <= 0)
				break;
			len += (size_t) r;
			req[len] = '\0';
			hdr_end = strstr(req, "\r\n\r\n");
			if (hdr_end != NULL) {
				const char *cl = strcasestr(req, "content-length:");
				size_t want = cl != NULL ? (size_t) atoi(cl + 15) : 0;

				if (len >= (size_t) (hdr_end + 4 - req) + want)
					break;
			}
		}
		req[len] = '\0';
		memcpy(seen[n_seen], req, len + 1);
		n_seen++;
		status = atoi(replies[i]);
		body = strchr(replies[i], '|') + 1;
		snprintf(reply, sizeof reply,
			 "HTTP/1.1 %d X\r\nContent-Type: application/json\r\n"
			 "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
			 status, strlen(body), body);
		if (write(fd, reply, strlen(reply)) < 0)
			break;
		close(fd);
	}
	return NULL;
}

/* ---- the loop ---- */

static ProtobufCGrpcPollLoop *loop;
static ProtobufCGrpcIoSystem *io;
static void *keepalive;
static int outstanding;
static pthread_t loop_thread;

static void
tick(void *arg)
{
	(void) arg;
	if (outstanding > 0)
		io->timer_start(io, keepalive, 5);
}

typedef struct {
	int calls;
	int status;
	char message[300];
	char authorization[200];
	bool right_thread;
} Got;

static void
got_done(void *data, ProtobufCErrorCode status, const char *message,
	 size_t n, const ProtobufCGrpcHeader *h)
{
	Got *g = data;

	g->calls++;
	g->status = status;
	g->right_thread = pthread_equal(pthread_self(), loop_thread) != 0;
	snprintf(g->message, sizeof g->message, "%s", message != NULL ? message : "");
	if (status == 0 && n == 1)
		snprintf(g->authorization, sizeof g->authorization, "%s", h[0].value);
	outstanding--;
}

static void
run_one(ProtobufCGrpcCallCredentials *c, Got *g)
{
	memset(g, 0, sizeof *g);
	outstanding = 1;
	c->get(c, io, NULL, got_done, g);
	io->timer_start(io, keepalive, 5);
	protobuf_c_grpc_poll_loop_run(loop);
	test_assert(g->calls == 1 && g->right_thread);
}

int
main(void)
{
	ProtobufCGrpcPollOptions po = PROTOBUF_C_GRPC_POLL_OPTIONS_INIT;
	ProtobufCGrpcCurlTransportOptions to =
		PROTOBUF_C_GRPC_CURL_TRANSPORT_OPTIONS_INIT;
	ProtobufCGrpcOAuthOptions o = PROTOBUF_C_GRPC_OAUTH_OPTIONS_INIT;
	ProtobufCGrpcCallCredentials *c;
	struct sockaddr_in addr = { 0 };
	socklen_t alen = sizeof addr;
	pthread_t server;
	char url[100];
	int n_conn = 3;
	Got g;

	loop_thread = pthread_self();
	listen_fd = socket(AF_INET, SOCK_STREAM, 0);
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	test_assert(bind(listen_fd, (struct sockaddr *) &addr, sizeof addr) == 0);
	test_assert(listen(listen_fd, 4) == 0);
	test_assert(getsockname(listen_fd, (struct sockaddr *) &addr, &alen) == 0);
	port = ntohs(addr.sin_port);
	snprintf(url, sizeof url, "http://127.0.0.1:%d/oauth/token", port);
	replies[0] = "200|{\"access_token\":\"abc.def\",\"token_type\":\"Bearer\","
		     "\"expires_in\":600}";
	replies[1] = "401|{\"error\":\"invalid_client\"}";
	replies[2] = "200|{\"access_token\":\"ya29.meta\",\"expires_in\":3599,"
		     "\"token_type\":\"Bearer\"}";
	pthread_create(&server, NULL, server_main, &n_conn);

	loop = protobuf_c_grpc_poll_loop_new();
	test_assert(loop != NULL);
	po.loop = loop;
	io = protobuf_c_grpc_io_system_new_poll(&po);
	test_assert(io != NULL);
	io->ref(io);
	keepalive = io->timer_new(io, tick, NULL);

	to.io = io;
	o.grant = PROTOBUF_C_GRPC_OAUTH_CLIENT_CREDENTIALS;
	o.transport = protobuf_c_grpc_token_transport_new_curl(&to);
	test_assert(o.transport != NULL);
	o.token_url = url;
	o.allow_insecure_http = true;
	o.client_id = "svc";
	o.client_secret = "pw";
	o.scope = "a b";
	o.retry_backoff_ms = 1;
	c = protobuf_c_grpc_call_credentials_new_oauth(&o);
	test_assert(c != NULL);

	run_one(c, &g);
	test_assert(g.status == 0 && strcmp(g.authorization, "Bearer abc.def") == 0);
	test_assert(strncmp(seen[0], "POST /oauth/token HTTP/1.1", 26) == 0);
	test_assert(strcasestr(seen[0], "authorization: Basic c3ZjOnB3\r\n") != NULL);
	test_assert(strcasestr(seen[0], "content-type: application/x-www-form-urlencoded")
	       != NULL);
	test_assert(strstr(seen[0], "\r\n\r\ngrant_type=client_credentials&scope=a%20b")
	       != NULL);

	/* cached: no second connection; so make the token endpoint refuse by
	 * asking another credentials object for a token */
	run_one(c, &g);
	test_assert(g.status == 0 && n_seen == 1);
	c->destroy(c);			/* destroys the transport too */

	to.io = io;
	o.transport = protobuf_c_grpc_token_transport_new_curl(&to);
	c = protobuf_c_grpc_call_credentials_new_oauth(&o);
	run_one(c, &g);
	test_assert(g.status == PROTOBUF_C_ERROR_UNAUTHENTICATED &&
	       strstr(g.message, "invalid_client") != NULL);
	test_assert(n_seen == 2);
	c->destroy(c);

	/* a metadata server: a GET with the header asked for, no body */
	{
		ProtobufCGrpcHeader mh = { "Metadata-Flavor", "Google" };
		ProtobufCGrpcOAuthOptions mo = PROTOBUF_C_GRPC_OAUTH_OPTIONS_INIT;

		to.io = io;
		mo.grant = PROTOBUF_C_GRPC_OAUTH_METADATA_SERVER;
		mo.transport = protobuf_c_grpc_token_transport_new_curl(&to);
		mo.token_url = url;
		mo.allow_insecure_http = true;
		mo.request_headers = &mh;
		mo.n_request_headers = 1;
		c = protobuf_c_grpc_call_credentials_new_oauth(&mo);
		test_assert(c != NULL);
		run_one(c, &g);
		test_assert(g.status == 0 &&
			    strcmp(g.authorization, "Bearer ya29.meta") == 0);
		test_assert(n_seen == 3);
		test_assert(strncmp(seen[2], "GET /oauth/token HTTP/1.1", 25) == 0);
		test_assert(strcasestr(seen[2], "metadata-flavor: Google\r\n") != NULL);
		test_assert(strcasestr(seen[2], "authorization:") == NULL);
		test_assert(strcasestr(seen[2], "content-type:") == NULL);
		c->destroy(c);
	}
	pthread_join(server, NULL);
	close(listen_fd);

	/* nobody listens now: the connection is refused */
	o.transport = protobuf_c_grpc_token_transport_new_curl(&to);
	c = protobuf_c_grpc_call_credentials_new_oauth(&o);
	run_one(c, &g);
	test_assert(g.status == PROTOBUF_C_ERROR_UNAVAILABLE);
	c->destroy(c);

	io->timer_free(io, keepalive);
	io->destroy(io);
	test_assert(protobuf_c_grpc_poll_loop_close(loop) == 0);
	puts("oauth-curl: ok");
	return 0;
}
