/*
 * Endpoint test: a real libuv server and a real libuv client, both created
 * from options structs (with and without TLS), talk to each other. Everything
 * runs on one libuv loop in this process.
 *
 * Modes: 0 plaintext (h2c), 1 TLS with a trusted certificate,
 *        2 TLS where the client does not trust the server certificate
 *        (every call must fail, and nothing must leak or hang).
 */
#include "t/test-assert.h"
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "greeter.svc.pb-c.h"
#include "loop-backend.h"
#include "tls-backend.h"
#include "free-port.h"
#include "stream-helpers.h"

/* ---- the service ---- */

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	size_t n = strlen(req->name) + 16;
	char *text = malloc(n);
	(void) s;
	snprintf(text, n, "Hello, %s!", req->name);
	reply.message = text;
	cl(&reply, NULL, d);
	free(text);
}

static ProtobufCPushStream *slow_responses;
static int slow_cancels;

static void
slow_cancel(ProtobufCPushStream *s)
{
	(void) s;
	slow_cancels++;
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s,
		       const Example__HelloRequest *req,
		       ProtobufCPushStream *responses)
{
	int i;
	(void) s;
	if (strcmp(req->name, "slow") == 0) {
		/* never answers by itself: only the deadline can end this call */
		responses->cancel = slow_cancel;
		slow_responses = responses;
		return;
	}
	for (i = 1; i <= req->count; i++) {
		Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
		char text[64];
		snprintf(text, sizeof text, "#%d", i);
		reply.message = text;
		protobuf_c_push_stream_message(responses, &reply.base);
	}
	protobuf_c_push_stream_end(responses);
}

typedef struct {
	int total;
	Example__HelloReply__AsyncSvcClosure cl;
	void *d;
} SumStream;

static void
sum_message(ProtobufCPushStream *st, const ProtobufCMessage *m)
{
	SumStream *ss = st->consumer_data;

	ss->total += ((const Example__HelloRequest *) m)->count;
}

static void
sum_end(ProtobufCPushStream *st)
{
	SumStream *ss = st->consumer_data;
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	char text[64];

	snprintf(text, sizeof text, "total=%d", ss->total);
	reply.message = text;
	ss->cl(&reply, NULL, ss->d);
}

static void
sum_error(ProtobufCPushStream *st, const ProtobufCError *error)
{
	SumStream *ss = st->consumer_data;

	ss->cl(NULL, error, ss->d);
}

static void
sum_destroy(ProtobufCPushStream *st)
{
	free(st->consumer_data);
}

static void
greeter_collect(Example__Greeter__AsyncSvc *s, ProtobufCPushStream *requests,
		Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	SumStream *ss = calloc(1, sizeof(*ss));
	(void) s;
	test_assert(ss != NULL);
	ss->cl = cl;
	ss->d = d;
	requests->message = sum_message;
	requests->end = sum_end;
	requests->error = sum_error;
	requests->consumer_data = ss;
	requests->consumer_destroy = sum_destroy;
}

/* ---- the run ---- */

static TestLoop *loop;
static ProtobufCGrpcServer *server;
static ProtobufCGrpcClient *client;
static ProtobufCAsyncSvc *svc;
static ProtobufCGrpcIoSystem *timer_io;	/* only for finish_timer */
static void *finish_timer;
static int pending;
static int n_ok, n_failed, n_deadline;
static int reply_count;
static char replies[8][160];
static int mode_;
static int probing;			/* a call that must fail synchronously */
static int fast_fail_status;

static void finish_cb(void *unused);

static int n_tls_failures;

static void
on_call_done(const ProtobufCSvcMethodDescriptor *m,
	const ProtobufCGrpcCallStatus *call_status, void *ud)
{
	ProtobufCErrorCode status = call_status->code;
	const char *msg = call_status->message;

	(void) m; (void) msg; (void) ud;
	if (probing) {
		fast_fail_status = status;
		return;
	}
	if (status == PROTOBUF_C_ERROR_OK)
		n_ok++;
	else
		n_failed++;
	/* a connection that failed in TLS says why: here, that the certificate
	 * was not trusted */
	if (call_status->error != NULL) {
		const ProtobufCGrpcTlsFailure *f = protobuf_c_error_get_detail(
			call_status->error, &protobuf_c_grpc_tls_failure_key);

		if (f != NULL) {
			n_tls_failures++;
			test_assert(strcmp(f->library, test_tls_name()) == 0);
			test_assert(f->message != NULL && strcasestr(f->message, "certificate") != NULL);
			test_assert(f->during_handshake && f->library_code != 0);
			test_assert(strstr(call_status->message, f->message) != NULL);
		}
	}
	if (status == PROTOBUF_C_ERROR_DEADLINE_EXCEEDED)
		n_deadline++;
	if (--pending == 0)
		timer_io->timer_start(timer_io, finish_timer, 0);
}

static void
on_reply(const Example__HelloReply *r, const ProtobufCError *error, void *d)
{
	(void) error;
	(void) d;
	if (r != NULL && reply_count < 8)
		snprintf(replies[reply_count++], sizeof replies[0], "%.150s", r->message);
}

static ProtobufCPushStream *
replies_stream(void)
{
	return test_responses(&example__hello_reply__descriptor,
			      (ProtobufCAsyncSvcClosure) on_reply, NULL);
}

static void
finish_cb(void *unused)
{
	(void) unused;
	if (mode_ == 2) {
		/* the failed handshake put the client into backoff: a new call
		 * must fail at once, from inside invoke() */
		Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
		req.name = "again";
		fast_fail_status = -1;
		probing = 1;
		example__greeter__async_svc__say_hello(svc, &req, on_reply, NULL);
		probing = 0;
		test_assert(fast_fail_status == PROTOBUF_C_ERROR_UNAVAILABLE);
	}
	protobuf_c_grpc_client_free(client);
	client = NULL;
	protobuf_c_grpc_server_free(server);
	server = NULL;
	timer_io->timer_free(timer_io, finish_timer);
	finish_timer = NULL;
	timer_io->destroy(timer_io);
	timer_io = NULL;
}

static void
start_calls(void)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	TestUp *in;
	int i;

	pending = 4;
	req.name = "tls";
	example__greeter__async_svc__say_hello(svc, &req, on_reply, NULL);
	req.count = 2;
	example__greeter__async_svc__say_hello_many(svc, &req, replies_stream());
	in = test_up(&example__hello_request__descriptor);
	example__greeter__async_svc__collect(svc, in->stream, on_reply, NULL);
	for (i = 1; i <= 4; i++) {
		req.count = i;
		test_send(in, &req.base);
	}
	test_end(in);

	/* a call that the server never answers, with a 150 ms deadline: the
	 * server's own timer (set up by the builder) must end it */
	{
		ProtobufCGrpcClientCaller caller;

		test_assert(protobuf_c_grpc_client_caller_init(&caller,
			protobuf_c_grpc_client_get_service(client,
				&example__greeter__svc_descriptor)) == 0);
		caller.timeout_ms = 150;
		req.name = "slow";
		req.count = 1;
		example__greeter__async_svc__say_hello_many(&caller.service, &req,
							     replies_stream());
	}
}

/*
 * Option handling: nothing here starts any I/O. On failure the constructors
 * leave the I/O system with the caller.
 */
static void
check_option_handling(TestLoop *l, ProtobufCAsyncSvc *const *services)
{
	ProtobufCAsyncSvc *twice[2] = { services[0], services[0] };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcIoSystem *io = test_loop_new_io(l);

	test_assert(io != NULL);

	/* a registry for the sans-I/O API: no options, no I/O; listening takes the default one */
	server = protobuf_c_grpc_server_new(NULL);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server, services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_add_service(server, services[0], NULL, NULL) == -1);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", test_free_port(), NULL) == 0);
	protobuf_c_grpc_server_free(server);

	/* struct_size is required */
	so.struct_size = 0;
	so.io = io;
	test_assert(protobuf_c_grpc_server_try_new(&so, NULL) == NULL);
	so.struct_size = sizeof so;
	co.struct_size = 0;
	test_assert(protobuf_c_grpc_client_try_new(&co, NULL) == NULL);
	co.struct_size = sizeof co;

	/* the same service twice is an error */
	{
		ProtobufCGrpcServer *s = protobuf_c_grpc_server_new(NULL);

		test_assert(s != NULL);
		test_assert(protobuf_c_grpc_server_try_add_service(s, twice[0], NULL, NULL) == 0);
		test_assert(protobuf_c_grpc_server_try_add_service(s, twice[1], NULL, NULL) == -1);
		protobuf_c_grpc_server_free(s);
	}

	/* a client needs a host; without an I/O system it takes the default one */
	co.io = io;
	test_assert(protobuf_c_grpc_client_try_new(&co, NULL) == NULL);	/* no host */
	co.host = "localhost";
	co.io = NULL;
	{
		ProtobufCGrpcClient *def = protobuf_c_grpc_client_new(&co);

		test_assert(def != NULL);
		protobuf_c_grpc_client_free(def);
	}

	/* a struct from an older version of the library (fewer fields) works:
	 * the newer fields are read as zero, whatever the memory holds */
	so.io = io;
	so.max_timeout_ms = 12345;		/* beyond the claimed size */
	so.struct_size = offsetof(ProtobufCGrpcServerOptions, max_message_size);
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);			/* it now owns io */
	test_assert(protobuf_c_grpc_server_try_add_service(server,
			services[0], NULL, NULL) == 0);
	protobuf_c_grpc_server_free(server);
	/* let the shutdown complete: it frees the I/O system */
	test_loop_run(l);

	/* io was still ours after the failures above, which is why using it
	 * for the last success was legal */
}

static void
run(int mode)
{
	ProtobufCAsyncSvc *services[] = { NULL };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	Example__Greeter__AsyncSvc greeter = EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	unsigned port = test_free_port();
	int rv;

	mode_ = mode;
	n_ok = n_failed = n_deadline = reply_count = n_tls_failures = 0;
	slow_responses = NULL;
	slow_cancels = 0;
	loop = test_loop_new();
	test_assert(loop != NULL);

	services[0] = &greeter.base;
	check_option_handling(loop, services);

	/* ---- server and client options ---- */
	so.io = test_loop_new_io(loop);
	test_assert(so.io != NULL);
	so.on_call_done = NULL;

	co.host = "localhost";
	co.port = port;
	/* The server and client share one I/O system (one reference each). */
	co.io = so.io;
	co.on_call_done = on_call_done;

	if (mode > 0) {
		so.secure_transport = test_tls_new_server();
		test_assert(so.secure_transport != NULL);

		/* reference counting: the first ref claims the floating
		 * creation reference, so two refs need two releases; a system
		 * nobody took is freed by one release */
		{
			ProtobufCGrpcSecureTransportSystem *t =
				test_tls_new_server();
			test_assert(t != NULL && t->ref != NULL);
			t->ref(t);
			t->ref(t);
			t->destroy(t);
			t->destroy(t);	/* freed here (ASan: no leak, no reuse) */
			t = test_tls_new_server();
			t->destroy(t);
		}

		/* mode 1: the client trusts the server's certificate; mode 2:
		 * only an unrelated one */
		co.secure_transport = test_tls_new_client(mode == 1);
		test_assert(co.secure_transport != NULL);
	}
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);

	client = protobuf_c_grpc_client_new(&co);
	test_assert(client != NULL);
	svc = protobuf_c_grpc_client_add_service(client,
						  &example__greeter__svc_descriptor, NULL);
	test_assert(svc != NULL);

	timer_io = test_loop_new_io(loop);
	timer_io->ref(timer_io);	/* claims the creation ref */
	test_assert(timer_io != NULL);
	finish_timer = timer_io->timer_new(timer_io, finish_cb, NULL);
	test_assert(finish_timer != NULL);
	start_calls();
	test_loop_run(loop);

	/* ---- results ---- */
	if (mode == 2) {
		test_assert(n_ok == 0 && n_failed == 4 && reply_count == 0);
		test_assert(n_tls_failures == 4);	/* each says why */
	} else {
		int i, found_hello = 0, found_total = 0, found_2 = 0;
		test_assert(n_ok == 3 && n_failed == 1 && n_deadline == 1);
		test_assert(slow_responses != NULL && slow_cancels == 1);
		test_assert(reply_count == 4);
		for (i = 0; i < reply_count; i++) {
			found_hello |= strcmp(replies[i], "Hello, tls!") == 0;
			found_2 |= strcmp(replies[i], "#2") == 0;
			found_total |= strcmp(replies[i], "total=10") == 0;
		}
		test_assert(found_hello && found_2 && found_total);
	}
	test_assert(server == NULL && client == NULL);
	if (slow_responses != NULL)
		protobuf_c_push_stream_end(slow_responses);	/* frees the call */
	rv = test_loop_close(loop);		/* fails if anything leaked */
	test_assert(rv == 0);
}

/* The setup functions: try_ returns the failure and says why; the others
 * print it and exit. */
static void
test_setup_errors(void)
{
	Example__Greeter__AsyncSvc svc;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcServer *server = protobuf_c_grpc_server_new(NULL);
	ProtobufCGrpcServer *other = protobuf_c_grpc_server_new(NULL);
	unsigned port = test_free_port();
	char text[256] = "";
	ssize_t n;
	pid_t pid;
	int fd[2], status;

	example__greeter__async_svc_init(&svc, NULL);
	protobuf_c_grpc_server_add_service(server, &svc.base, NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server, &svc.base,
							    NULL, &error) == -1);
	test_assert(error.code == PROTOBUF_C_ERROR_ALREADY_EXISTS &&
		    strstr(error.message, "example.Greeter") != NULL);
	protobuf_c_error_clear(&error);

	test_assert(protobuf_c_grpc_client_try_new(&co, &error) == NULL);
	test_assert(error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT &&
		    strcmp(error.message, "no host") == 0);
	protobuf_c_error_clear(&error);

	protobuf_c_grpc_server_listen(server, "127.0.0.1", port);
	test_assert(protobuf_c_grpc_server_try_listen(other, "127.0.0.1", port,
						       &error) == -1);
	test_assert(error.code == PROTOBUF_C_ERROR_UNAVAILABLE &&
		    strstr(error.message, "cannot listen on 127.0.0.1:") != NULL);
	protobuf_c_error_clear(&error);
	/* the error may be left out */
	test_assert(protobuf_c_grpc_server_try_listen(other, "127.0.0.1", port,
						       NULL) == -1);

	test_assert(pipe(fd) == 0);
	fflush(NULL);
	pid = fork();
	test_assert(pid >= 0);
	if (pid == 0) {
		dup2(fd[1], 2);
		protobuf_c_grpc_server_listen(other, "127.0.0.1", port);
		_exit(0);	/* not reached */
	}
	close(fd[1]);
	n = read(fd[0], text, sizeof text - 1);
	close(fd[0]);
	test_assert(waitpid(pid, &status, 0) == pid);
	test_assert(WIFEXITED(status) && WEXITSTATUS(status) == 1);
	test_assert(n > 0 && strstr(text,
		"protobuf-c-grpc: server_listen: cannot listen on 127.0.0.1:") != NULL);

	protobuf_c_grpc_server_free(server);
	protobuf_c_grpc_server_free(other);
}

int
main(void)
{
	test_setup_errors();
	run(0);
	printf("endpoints[%s/%s]: plaintext ok\n", test_backend_name(), test_tls_name());
	run(1);
	printf("endpoints[%s/%s]: TLS ok\n", test_backend_name(), test_tls_name());
	run(2);
	printf("endpoints[%s/%s]: untrusted certificate rejected ok\n", test_backend_name(), test_tls_name());
	printf("endpoints[%s/%s]: ok\n", test_backend_name(), test_tls_name());
	return 0;
}
