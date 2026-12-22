/*
 * Client connection management test (cleartext): connect failure, backoff,
 * lazy reconnect, calls queued while connecting, and reconnecting after the
 * server goes away and comes back.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <errno.h>
#include <netdb.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "t/service-helpers.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"

/* ---- a minimal Greeter ---- */

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	char text[128];
	(void) s;
	snprintf(text, sizeof text, "Hello, %s!", req->name);
	reply.message = text;
	cl(&reply, NULL, d);
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s,
		       const Example__HelloRequest *req,
		       ProtobufCPushStream *responses)
{
	(void) s; (void) req;
	protobuf_c_push_stream_end(responses);
}

static void
greeter_collect(Example__Greeter__AsyncSvc *s, ProtobufCPushStream *requests,
		Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	(void) s;
	protobuf_c_push_stream_discard(requests);
	cl(NULL, NULL, d);
}

/* ---- the test ---- */

static TestLoop *loop;
static unsigned port;
static Example__Greeter__AsyncSvc greeter;
static ProtobufCGrpcServer *server;
static ProtobufCGrpcClient *client;
static ProtobufCAsyncSvc *svc;
static ProtobufCGrpcIoSystem *timer_io;	/* only for step_timer */
static void *step_timer;
static int phase;
static int pending;
static int probing;
static int last_status[8];
static int n_done;
static int sync_status;
static char last_reply[64];

static void step_cb(void *unused);

/* the user-agent that calls arrive with, as the server's authenticator sees it */
static char seen_user_agent[160];

static void
check_user_agent(ProtobufCGrpcServerAuth *self, const ProtobufCGrpcAuthCallInfo *info,
		 size_t n_headers, const ProtobufCGrpcHeader *headers,
		 ProtobufCGrpcAuthDone done, void *done_data)
{
	size_t i;

	(void) self; (void) info;
	for (i = 0; i < n_headers; i++)
		if (strcmp(headers[i].name, "user-agent") == 0)
			snprintf(seen_user_agent, sizeof seen_user_agent, "%s", headers[i].value);
	done(done_data, PROTOBUF_C_ERROR_OK, NULL, "someone");
}

static const char *const wanted_headers[] = { "user-agent" };
static ProtobufCGrpcServerAuth user_agent_auth = {
	1, wanted_headers, check_user_agent, NULL, NULL
};

static void
start_server(void)
{
	ProtobufCAsyncSvc *services[] = { &greeter.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;

	so.io = test_loop_new_io(loop);
	test_assert(so.io != NULL);
	so.auth = &user_agent_auth;
	so.server_header = "client-test";	/* only the library reads it back, see the smoke tests */
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
}

/* what the last failed call said about the connection that failed it */
static struct {
	bool seen;
	int os_errno, operation;
	unsigned port;
	char adapter[16], host[64], message[160], call_message[300];
} last_io;

static void
note_io_failure(const ProtobufCGrpcCallStatus *call_status)
{
	const ProtobufCGrpcIoFailure *f;

	memset(&last_io, 0, sizeof last_io);
	if (call_status->error == NULL)
		return;
	f = protobuf_c_error_get_detail(call_status->error,
					&protobuf_c_grpc_io_failure_key);
	if (f == NULL)
		return;
	last_io.seen = true;
	last_io.os_errno = f->os_errno;
	last_io.operation = f->operation;
	last_io.port = f->port;
	snprintf(last_io.adapter, sizeof last_io.adapter, "%s", f->adapter);
	snprintf(last_io.host, sizeof last_io.host, "%s", f->host);
	snprintf(last_io.message, sizeof last_io.message, "%s", f->message);
	snprintf(last_io.call_message, sizeof last_io.call_message, "%s",
		 call_status->message);
}

static int last_unprocessed[8];	/* of each call, as the status said */

static void
on_call_done(const ProtobufCSvcMethodDescriptor *m,
	const ProtobufCGrpcCallStatus *call_status, void *ud)
{
	ProtobufCErrorCode status = call_status->code;
	const char *msg = call_status->message;

	(void) m; (void) msg; (void) ud;
	note_io_failure(call_status);
	if (probing) {
		sync_status = status;
		return;
	}
	if (n_done < 8) {
		last_status[n_done] = status;
		last_unprocessed[n_done] = call_status->unprocessed;
	}
	n_done++;
	if (--pending == 0)
		timer_io->timer_start(timer_io, step_timer, 0);
}

static void
on_reply(const Example__HelloReply *r, const ProtobufCError *error, void *d)
{
	(void) error;
	(void) d;
	if (r != NULL)
		snprintf(last_reply, sizeof last_reply, "%s", r->message);
}

static void
say(const char *name)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;

	req.name = (char *) name;
	pending++;
	example__greeter__async_svc__say_hello(svc, &req, on_reply, NULL);
}

static void
step_cb(void *unused)
{
	(void) unused;
	switch (phase) {
	case 0:
		/* A: nobody is listening, so connecting fails */
		test_assert(n_done == 1 && last_status[0] == PROTOBUF_C_ERROR_UNAVAILABLE);
		/* it never left the client */
		test_assert(last_unprocessed[0] == PROTOBUF_C_GRPC_UNPROCESSED_NOT_SENT);
		/* the call that was queued behind the failed attempt says why:
		 * refused, by the server at this address */
		test_assert(last_io.seen && last_io.os_errno == ECONNREFUSED);
		test_assert(last_io.operation == PROTOBUF_C_GRPC_IO_CONNECT);
		test_assert(last_io.port == port && strcmp(last_io.host, "127.0.0.1") == 0);
		test_assert(last_io.adapter[0] != '\0' && last_io.message[0] != '\0');
		test_assert(strstr(last_io.call_message, last_io.message) != NULL);
		printf("client: %s: %s\n", last_io.adapter, last_io.call_message);
		{
			/* B: the client is now backing off: this fails at once */
			Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
			req.name = "b";
			probing = 1;
			sync_status = -1;
			example__greeter__async_svc__say_hello(svc, &req, on_reply, NULL);
			probing = 0;
			test_assert(sync_status == PROTOBUF_C_ERROR_UNAVAILABLE);
			/* and so does a call made while it backs off */
			test_assert(last_io.seen && last_io.os_errno == ECONNREFUSED);
			test_assert(strstr(last_io.call_message, "backing off") != NULL);
		}
		puts("client: connect failure and backoff ok");
		start_server();
		phase = 1;
		timer_io->timer_start(timer_io, step_timer, 350);	/* backoff is over */
		break;
	case 1:
		/* C: lazy reconnect; two calls queue behind one connection */
		say("c");
		say("c2");
		phase = 2;
		break;
	case 2:
		test_assert(n_done == 3);
		test_assert(last_status[1] == PROTOBUF_C_ERROR_OK);
		test_assert(last_status[2] == PROTOBUF_C_ERROR_OK);
		test_assert(last_unprocessed[2] == PROTOBUF_C_GRPC_PROCESSED);
		test_assert(strcmp(last_reply, "Hello, c2!") == 0 ||
		       strcmp(last_reply, "Hello, c!") == 0);
		/* the user agent is the application's, then the library's */
		test_assert(strcmp(seen_user_agent, "clienttest/7 protobuf-c-grpc") == 0);
		puts("client: lazy connect and queued calls ok");
		/* the server goes away; the client should notice */
		protobuf_c_grpc_server_free(server);
		server = NULL;
		phase = 3;
		timer_io->timer_start(timer_io, step_timer, 150);
		break;
	case 3:
		start_server();		/* and comes back on the same port */
		phase = 4;
		timer_io->timer_start(timer_io, step_timer, 50);
		break;
	case 4:
		/* D: reconnects at once: a lost working connection is not
		 * a failed attempt, so there is no backoff */
		say("d");
		phase = 5;
		break;
	case 5:
		test_assert(n_done == 4 && last_status[3] == PROTOBUF_C_ERROR_OK);
		test_assert(strcmp(last_reply, "Hello, d!") == 0);
		puts("client: reconnect after server restart ok");
		protobuf_c_grpc_client_free(client);
		client = NULL;
		protobuf_c_grpc_server_free(server);
		server = NULL;
		timer_io->timer_free(timer_io, step_timer);
		step_timer = NULL;
		timer_io->destroy(timer_io);
		timer_io = NULL;
		phase = 6;
		break;
	}
}

/* Freeing a client whose connection attempt is still in flight: the attempt
 * is cancelled, the queued call completes once with UNAVAILABLE, and every
 * libuv handle is released. */
static int free_test_done;
static int free_test_status = -1;

static void
free_test_call_done(const ProtobufCSvcMethodDescriptor *m,
	const ProtobufCGrpcCallStatus *call_status, void *ud)
{
	ProtobufCErrorCode status = call_status->code;
	const char *msg = call_status->message;

	(void) m; (void) msg; (void) ud;
	free_test_done++;
	free_test_status = status;
}

static void
test_free_while_connecting(void)
{
	TestLoop *l = test_loop_new();
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcClient *c;
	ProtobufCAsyncSvc *s;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	int rv;

	co.host = "localhost";
	co.port = 1;
	co.io = test_loop_new_io(l);
	co.on_call_done = free_test_call_done;
	c = protobuf_c_grpc_client_new(&co);
	test_assert(c != NULL);
	s = protobuf_c_grpc_client_add_service(c, &example__greeter__svc_descriptor, NULL);
	req.name = "x";
	example__greeter__async_svc__say_hello(s, &req, on_reply, NULL);	/* starts connecting */
	protobuf_c_grpc_client_free(c);	/* ... which is cancelled */
	test_loop_run(l);
	test_assert(free_test_done == 1 && free_test_status == PROTOBUF_C_ERROR_UNAVAILABLE);
	rv = test_loop_close(l);
	test_assert(rv == 0);
	puts("client: free while connecting ok");
}

/* ---- a connection attempt that never finishes: connect_timeout_ms ---- */

static int hang_attempts, hang_cancelled;
static int hang_done, hang_code;
static char hang_text[200];
static int hang_events;
static char hang_event_text[200];

static int
hang_connect(ProtobufCGrpcIoSystem *io, const char *host, unsigned port,
	     void (*connected)(void *, void *, int), void *connected_data, void **handle)
{
	static int token;

	(void) io; (void) host; (void) port; (void) connected; (void) connected_data;
	hang_attempts++;
	*handle = &token;	/* the attempt is under way, and never reports */
	return 0;
}

static void
hang_cancel(ProtobufCGrpcIoSystem *io, void *handle)
{
	(void) io; (void) handle;
	hang_cancelled++;
}

static void
hang_call_done(const ProtobufCSvcMethodDescriptor *m, const ProtobufCGrpcCallStatus *status, void *ud)
{
	(void) m; (void) ud;
	hang_done++;
	hang_code = status->code;
	snprintf(hang_text, sizeof hang_text, "%s", status->message != NULL ? status->message : "");
}

static void
hang_event(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	(void) self;
	hang_events++;
	snprintf(hang_event_text, sizeof hang_event_text, "%s", ev->message != NULL ? ev->message : "");
}

static ProtobufCGrpcObserver hang_observer = {
	PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CONNECT_FAILED), 0, hang_event, NULL, NULL,
	PROTOBUF_C_GRPC_LOG_DEBUG };

/* A service served under a path of its own is added under the same path; one
 * added without it is not found there. */
static ProtobufCErrorCode path_code;
static ProtobufCGrpcServer *path_server;
static ProtobufCGrpcClient *path_client[2];
static int path_pending;

static void
path_reply(const Example__HelloReply *r, const ProtobufCError *error, void *d)
{
	ProtobufCErrorCode *code = d;

	(void) r;
	*code = error != NULL ? error->code : PROTOBUF_C_ERROR_OK;
	if (--path_pending == 0) {
		protobuf_c_grpc_client_free(path_client[0]);
		protobuf_c_grpc_client_free(path_client[1]);
		protobuf_c_grpc_server_free(path_server);
	}
}

static void
test_service_path(void)
{
	TestLoop *l = test_loop_new();
	Example__Greeter__AsyncSvc impl =
		EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcAddServiceOptions under = PROTOBUF_C_GRPC_ADD_SERVICE_OPTIONS_INIT;
	ProtobufCGrpcClientAddServiceOptions cu =
		PROTOBUF_C_GRPC_CLIENT_ADD_SERVICE_OPTIONS_INIT;
	const ProtobufCSvcDescriptor *d = &example__greeter__svc_descriptor;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCErrorCode plain = PROTOBUF_C_ERROR_INTERNAL;
	ProtobufCAsyncSvc *svc[2];
	unsigned port = test_free_port();
	int i;

	path_code = PROTOBUF_C_ERROR_INTERNAL;
	so.io = test_loop_new_io(l);
	path_server = protobuf_c_grpc_server_new(&so);
	under.path = "/api/v1/greeter";
	protobuf_c_grpc_server_add_service(path_server, &impl.base, &under);
	protobuf_c_grpc_server_listen(path_server, "127.0.0.1", port);

	co.host = "127.0.0.1";
	co.port = port;
	for (i = 0; i < 2; i++) {
		co.io = test_loop_new_io(l);
		path_client[i] = protobuf_c_grpc_client_new(&co);
		test_assert(protobuf_c_grpc_client_get_service(path_client[i], d) == NULL);
	}
	cu.path = "no-leading-slash";
	test_assert(protobuf_c_grpc_client_try_add_service(path_client[0], d,
							    &cu, &error) == NULL);
	test_assert(error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	protobuf_c_error_clear(&error);

	cu.path = "/api/v1/greeter";
	svc[0] = protobuf_c_grpc_client_add_service(path_client[0], d, &cu);
	svc[1] = protobuf_c_grpc_client_add_service(path_client[1], d, NULL);
	test_assert(protobuf_c_grpc_client_get_service(path_client[0], d) == svc[0]);
	test_assert(protobuf_c_grpc_client_try_add_service(path_client[0], d,
							    NULL, &error) == NULL);
	test_assert(error.code == PROTOBUF_C_ERROR_ALREADY_EXISTS);
	protobuf_c_error_clear(&error);

	req.name = "path";
	path_pending = 2;
	example__greeter__async_svc__say_hello(svc[0], &req, path_reply, &path_code);
	example__greeter__async_svc__say_hello(svc[1], &req, path_reply, &plain);
	test_loop_run(l);
	test_assert(path_code == PROTOBUF_C_ERROR_OK);
	test_assert(plain == PROTOBUF_C_ERROR_UNIMPLEMENTED);
	test_assert(test_loop_close(l) == 0);
	printf("client[%s]: a service's path ok\n", test_backend_name());
}

static void
test_connect_timeout(void)
{
	TestLoop *l = test_loop_new();
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcObserver *observers[1] = { &hang_observer };
	ProtobufCGrpcClient *c;
	ProtobufCAsyncSvc *s;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	ProtobufCGrpcIoSystem *io = test_loop_new_io(l);
	int rv;

	/* the adapter's connect() is made to hang: only the client's own timeout ends the attempt */
	io->connect = hang_connect;
	io->cancel_connect = hang_cancel;
	co.host = "127.0.0.1";
	co.port = 9;
	co.io = io;
	co.connect_timeout_ms = 40;
	co.initial_backoff_ms = 20;
	co.max_backoff_ms = 20;
	co.on_call_done = hang_call_done;
	co.observers = observers;
	co.n_observers = 1;
	c = protobuf_c_grpc_client_new(&co);
	test_assert(c != NULL);
	s = protobuf_c_grpc_client_add_service(c, &example__greeter__svc_descriptor, NULL);
	req.name = "x";
	example__greeter__async_svc__say_hello(s, &req, on_reply, NULL);
	test_loop_run(l);		/* the timeout, and then the backoff */
	test_assert(hang_attempts == 1 && hang_cancelled == 1);
	test_assert(hang_done == 1 && hang_code == PROTOBUF_C_ERROR_UNAVAILABLE);
	test_assert(strstr(hang_text, "timed out") != NULL);
	test_assert(hang_events == 1 && strstr(hang_event_text, "timed out") != NULL);
	/* the failure says where the attempt went, and what happened to it */
	test_assert(strcmp(hang_text, "could not connect to 127.0.0.1:9: the connection attempt timed out") == 0);
	test_assert(strcmp(hang_event_text, hang_text) == 0);

	/* after the backoff, the next call starts another attempt, which times out in its turn */
	example__greeter__async_svc__say_hello(s, &req, on_reply, NULL);
	test_loop_run(l);
	test_assert(hang_attempts == 2 && hang_cancelled == 2);
	test_assert(hang_done == 2 && hang_code == PROTOBUF_C_ERROR_UNAVAILABLE);
	test_assert(hang_events == 2);

	/* freeing the client while an attempt hangs cancels it */
	example__greeter__async_svc__say_hello(s, &req, on_reply, NULL);
	protobuf_c_grpc_client_free(c);
	test_loop_run(l);
	test_assert(hang_done == 3 && hang_cancelled == 3);
	rv = test_loop_close(l);
	test_assert(rv == 0);
	printf("client[%s]: connect timeout ok\n", test_backend_name());
}

/* The adapter's own description of its error codes: an errno, and a resolver
 * error (which each adapter has its own code for). */
static void
check_describe_error(ProtobufCGrpcIoSystem *io)
{
	ProtobufCGrpcIoFailure f;
	char buf[160];
	const char *name = test_backend_name();
	int resolver = strcmp(name, "uv") == 0 ? -3008		/* UV_EAI_NONAME */
		     : strcmp(name, "glib") == 0 ? -1000	/* G_RESOLVER_ERROR_NOT_FOUND */
		     : -1000 - (EAI_NONAME < 0 ? -EAI_NONAME : EAI_NONAME);

	test_assert(io->describe_error != NULL);
	memset(&f, 0, sizeof f);
	f.struct_size = sizeof f;
	io->describe_error(io, strcmp(name, "uv") == 0 ? -ECONNRESET : ECONNRESET, &f,
			   sizeof buf, buf);
	test_assert(f.adapter != NULL && f.operation == 0);
	test_assert(f.os_errno == ECONNRESET && f.message[0] != '\0');
	memset(&f, 0, sizeof f);
	f.struct_size = sizeof f;
	io->describe_error(io, resolver, &f, sizeof buf, buf);
	test_assert(f.operation == PROTOBUF_C_GRPC_IO_RESOLVE && f.os_errno == 0);
	test_assert(f.message[0] != '\0' && f.code == resolver);
}

/* ---- a unix-domain socket: "unix:<path>" as the host of server and client ---- */

typedef struct {
	TestLoop *loop;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *good, *missing;
	ProtobufCGrpcIoSystem *tio;
	void *finish_timer;
	int done, replies;
	char reply[2][64];
	int missing_errno;
	bool missing_failed;
} UnixTest;

static void
unix_finish(void *p)
{
	UnixTest *u = p;

	protobuf_c_grpc_client_free(u->good);
	protobuf_c_grpc_client_free(u->missing);
	protobuf_c_grpc_server_free(u->server);
	u->tio->timer_free(u->tio, u->finish_timer);
	u->tio->destroy(u->tio);
}

static void
unix_done(const ProtobufCSvcMethodDescriptor *m, const ProtobufCGrpcCallStatus *st, void *ud)
{
	UnixTest *u = ud;

	(void) m;
	if (st->code != PROTOBUF_C_ERROR_OK && st->error != NULL) {
		const ProtobufCGrpcIoFailure *f = protobuf_c_error_get_detail(
			st->error, &protobuf_c_grpc_io_failure_key);

		u->missing_failed = true;
		if (f != NULL)
			u->missing_errno = f->os_errno;
	}
	if (++u->done == 3)
		u->tio->timer_start(u->tio, u->finish_timer, 0);
}

static void
unix_reply(const Example__HelloReply *r, const ProtobufCError *error, void *d)
{
	UnixTest *u = ((void **) d)[0];
	int which = (int) (intptr_t) ((void **) d)[1];

	(void) error;
	if (r != NULL) {
		snprintf(u->reply[which], sizeof u->reply[which], "%s", r->message);
		u->replies++;
	}
}

static void
test_unix_socket(void)
{
	ProtobufCAsyncSvc *services[] = { &greeter.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	UnixTest u;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	char host[160], missing[160];
	const char *path = host + 5;
	struct sockaddr_un sa;
	struct stat st;
	void *tag0[2], *tag1[2];
	int fd;

	memset(&u, 0, sizeof u);
	snprintf(host, sizeof host, "unix:/tmp/grpc-unix-test-%d.sock", (int) getpid());
	snprintf(missing, sizeof missing, "unix:/tmp/grpc-unix-test-%d.missing", (int) getpid());
	/* a socket that an earlier run left behind does not stop the server */
	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	memset(&sa, 0, sizeof sa);
	sa.sun_family = AF_UNIX;
	snprintf(sa.sun_path, sizeof sa.sun_path, "%s", path);
	unlink(path);
	test_assert(fd >= 0 && bind(fd, (struct sockaddr *) &sa, sizeof sa) == 0);
	close(fd);
	test_assert(stat(path, &st) == 0 && S_ISSOCK(st.st_mode));

	u.loop = test_loop_new();
	so.io = test_loop_new_io(u.loop);
	u.server = protobuf_c_grpc_server_new(&so);
	test_assert(u.server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(u.server,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(u.server, host, 0, NULL) == 0);

	co.host = host;
	co.io = test_loop_new_io(u.loop);
	co.on_call_done = unix_done;
	co.user_data = &u;
	u.good = protobuf_c_grpc_client_new(&co);
	co.host = missing;
	co.io = test_loop_new_io(u.loop);
	u.missing = protobuf_c_grpc_client_new(&co);
	test_assert(u.good != NULL && u.missing != NULL);

	u.tio = test_loop_new_io(u.loop);
	u.tio->ref(u.tio);
	u.finish_timer = u.tio->timer_new(u.tio, unix_finish, &u);
	tag0[0] = tag1[0] = &u;
	tag0[1] = (void *) (intptr_t) 0;
	tag1[1] = (void *) (intptr_t) 1;
	req.name = "unix";
	example__greeter__async_svc__say_hello(
		test_service(u.good, &example__greeter__svc_descriptor),
		&req, unix_reply, tag0);
	req.name = "again";
	example__greeter__async_svc__say_hello(
		test_service(u.good, &example__greeter__svc_descriptor),
		&req, unix_reply, tag1);
	example__greeter__async_svc__say_hello(
		test_service(u.missing, &example__greeter__svc_descriptor),
		&req, unix_reply, tag1);
	test_loop_run(u.loop);

	test_assert(u.replies == 2);
	test_assert(strcmp(u.reply[0], "Hello, unix!") == 0 && strcmp(u.reply[1], "Hello, again!") == 0);
	/* a socket that is not there: ENOENT, as the connection's failure says */
	test_assert(u.missing_failed && u.missing_errno == ENOENT);
	test_assert(test_loop_close(u.loop) == 0);
	/* the server removed its socket file */
	test_assert(stat(path, &st) != 0 && errno == ENOENT);
	printf("client[%s]: unix-domain socket ok\n", test_backend_name());
}

int
main(void)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	int rv;

	greeter = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	test_unix_socket();
	test_free_while_connecting();
	test_connect_timeout();
	test_service_path();
	port = test_free_port();
	loop = test_loop_new();

	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	co.initial_backoff_ms = 100;
	co.max_backoff_ms = 200;
	co.on_call_done = on_call_done;
	co.user_agent = "clienttest/7";
	client = protobuf_c_grpc_client_new(&co);
	test_assert(client != NULL);
	svc = protobuf_c_grpc_client_add_service(client,
						  &example__greeter__svc_descriptor, NULL);
	test_assert(svc != NULL);

	timer_io = test_loop_new_io(loop);
	timer_io->ref(timer_io);	/* claims the creation ref */
	test_assert(timer_io != NULL);
	check_describe_error(timer_io);
	step_timer = timer_io->timer_new(timer_io, step_cb, NULL);
	test_assert(step_timer != NULL);
	say("a");			/* starts connecting, which will fail */
	test_loop_run(loop);

	test_assert(phase == 6 && client == NULL && server == NULL);
	rv = test_loop_close(loop);
	test_assert(rv == 0);
	printf("client[%s]: ok\n", test_backend_name());
	return 0;
}
