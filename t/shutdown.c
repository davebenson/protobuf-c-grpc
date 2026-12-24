/*
 * A server's graceful shutdown (protobuf_c_grpc_server_shutdown()), which is over when its number of connections
 * (protobuf_c_grpc_server_n_connections(), told by `connections_changed`) is none: calls under way finish, a
 * grace period ends what does not, nothing new is accepted, and `done` is called once.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"

static Example__Greeter__AsyncSvc svc;
static TestLoop *loop;

/* ---- the server: SayHello is held until the test answers it ---- */

#define MAX_HELD 8
static struct {
	Example__HelloReply__AsyncSvcClosure cl;
	void *d;
} held[MAX_HELD];
static int n_held;

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	(void) s;
	if (strcmp(req->name, "now") == 0) {		/* answered at once */
		Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

		reply.message = "hi";
		cl(&reply, NULL, d);
		return;
	}
	test_assert(n_held < MAX_HELD);
	held[n_held].cl = cl;
	held[n_held++].d = d;
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req, ProtobufCPushStream *r)
{
	(void) s; (void) req;
	protobuf_c_push_stream_end(r);
}

static void
greeter_collect(Example__Greeter__AsyncSvc *s, ProtobufCPushStream *rq, Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	(void) s;
	protobuf_c_push_stream_discard(rq);
	cl(NULL, NULL, d);
}

static void
answer_all(void)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	int i, n = n_held;

	reply.message = "hi";
	n_held = 0;
	for (i = 0; i < n; i++)
		held[i].cl(&reply, NULL, held[i].d);
}

static void
wait_done(void *data)
{
	test_loop_stop(data);
}

static void
wait_ms(unsigned ms)
{
	ProtobufCGrpcIoSystem *io = test_loop_new_io(loop);
	void *t;

	io->ref(io);
	t = io->timer_new(io, wait_done, loop);
	io->timer_start(io, t, ms);
	test_loop_run(loop);
	io->timer_free(io, t);
	io->destroy(io);
}

static double
since(const struct timespec *t0)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (double) (t.tv_sec - t0->tv_sec) * 1000.0 + (double) (t.tv_nsec - t0->tv_nsec) / 1e6;
}

/* ---- what the program is told ---- */

static struct {
	size_t told[64];
	int n_told;
	int n_done;
	struct timespec began;
	double done_after_ms;
	bool free_in_done;
	ProtobufCGrpcServer *the_server;
} seen;

static void
conns_changed(ProtobufCGrpcServer *server, size_t n, void *data)
{
	(void) data;
	test_assert(n == protobuf_c_grpc_server_n_connections(server));	/* the count, as it is now */
	test_assert(seen.n_told == 0 || seen.told[seen.n_told - 1] != n);	/* never the same twice in a row */
	if (seen.n_told < 64)
		seen.told[seen.n_told++] = n;
}

static void
shutdown_done(ProtobufCGrpcServer *server, void *data)
{
	(void) data;
	seen.n_done++;
	seen.done_after_ms = since(&seen.began);
	test_assert(protobuf_c_grpc_server_n_connections(server) == 0);
	if (seen.free_in_done) {
		protobuf_c_grpc_server_free(server);	/* from inside: allowed */
		seen.the_server = NULL;
	}
}

static ProtobufCGrpcServer *
start(unsigned port)
{
	ProtobufCAsyncSvc *services[] = { &svc.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcServer *server;

	memset(&seen, 0, sizeof seen);
	n_held = 0;
	so.io = test_loop_new_io(loop);
	so.connections_changed = conns_changed;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server, services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	seen.the_server = server;
	return server;
}

/* ---- the client ---- */

typedef struct {
	int code;		/* -1: not ended */
	bool ended;
} Result;

static void
on_status(const ProtobufCGrpcCallStatus *st, void *data)
{
	((Result *) data)->code = (int) st->code;
	((Result *) data)->ended = true;
}

static void
on_reply(const Example__HelloReply *r, const ProtobufCError *e, void *d)
{
	(void) r; (void) e; (void) d;
}

static ProtobufCGrpcClient *
new_client(unsigned port)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;

	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	return protobuf_c_grpc_client_new(&co);
}

static ProtobufCGrpcClientCaller callers[4];

static void
make_call(ProtobufCAsyncSvc *s, int slot, const char *name, Result *r)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;

	r->code = -1;
	r->ended = false;
	test_assert(protobuf_c_grpc_client_caller_init(&callers[slot], s) == 0);
	callers[slot].status = on_status;
	callers[slot].data = r;
	callers[slot].timeout_ms = 20000;
	req.name = (char *) name;
	example__greeter__async_svc__say_hello(&callers[slot].service, &req, on_reply, NULL);
}

#define WAIT_FOR(cond, ms) do { \
		unsigned waited_ = 0; \
		while (!(cond) && waited_ < (ms)) { wait_ms(20); waited_ += 20; } \
		test_assert(cond); \
	} while (0)

/* ---- the cases ---- */

static void
test_idle(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port);
	ProtobufCGrpcClient *client = new_client(port);
	ProtobufCAsyncSvc *s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	Result r;

	/* a connection with a finished call: shut down, it is warned, and goes */
	make_call(s, 0, "now", &r);
	WAIT_FOR(r.ended, 3000);
	test_assert(r.code == PROTOBUF_C_ERROR_OK);
	test_assert(protobuf_c_grpc_server_n_connections(server) == 1);
	test_assert(!protobuf_c_grpc_server_is_shutting_down(server));
	clock_gettime(CLOCK_MONOTONIC, &seen.began);
	protobuf_c_grpc_server_shutdown(server, 10000, shutdown_done, NULL);
	protobuf_c_grpc_server_shutdown(server, 10000, shutdown_done, NULL);	/* a second does nothing */
	test_assert(protobuf_c_grpc_server_is_shutting_down(server));
	test_assert(protobuf_c_grpc_server_n_connections(server) == 1 && seen.n_done == 0);
	WAIT_FOR(seen.n_done == 1, 5000);
	/* a client of this library that is idle closes its side when it hears the notice; one that did not would be
	 * closed by the server after the final GOAWAY (about 600 ms) */
	test_assert(seen.done_after_ms < 3000);
	test_assert(protobuf_c_grpc_server_n_connections(server) == 0);
	test_assert(seen.told[seen.n_told - 1] == 0);
	wait_ms(300);
	test_assert(seen.n_done == 1);

	/* nothing is accepted now */
	make_call(s, 1, "now", &r);
	WAIT_FOR(r.ended, 5000);
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE);
	/* and the port is free again for the server that takes over (it would not be if this one still listened) */
	{
		ProtobufCGrpcServerOptions so2 = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
		ProtobufCGrpcServer *next;

		so2.io = test_loop_new_io(loop);
		next = protobuf_c_grpc_server_new(&so2);
		test_assert(next != NULL);
		test_assert(protobuf_c_grpc_server_try_listen(next, "127.0.0.1", port, NULL) == 0);
		protobuf_c_grpc_server_free(next);
		wait_ms(50);
	}
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("shutdown: an idle connection is warned and goes; none is accepted after, and done is called once ok");
}

static void
test_calls_finish(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port);
	ProtobufCGrpcClient *client = new_client(port);
	ProtobufCAsyncSvc *s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	Result r;

	/* a call under way is not cut off: the connection waits for it, however long the notice and the rest take */
	make_call(s, 0, "slow", &r);
	WAIT_FOR(n_held == 1, 3000);
	clock_gettime(CLOCK_MONOTONIC, &seen.began);
	protobuf_c_grpc_server_shutdown(server, 20000, shutdown_done, NULL);
	wait_ms(1800);				/* well past both GOAWAYs */
	test_assert(!r.ended && seen.n_done == 0 && protobuf_c_grpc_server_n_connections(server) == 1);
	answer_all();
	WAIT_FOR(r.ended, 3000);
	test_assert(r.code == PROTOBUF_C_ERROR_OK);
	WAIT_FOR(seen.n_done == 1, 5000);
	test_assert(seen.done_after_ms >= 1800 && seen.done_after_ms < 8000);
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("shutdown: a call under way finishes, and the connection goes after it ok");
}

static void
test_grace_period(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port);
	ProtobufCGrpcClient *client = new_client(port);
	ProtobufCAsyncSvc *s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	Result r;

	/* a call that is never answered: the grace period ends it, and the connection with it */
	make_call(s, 0, "never", &r);
	WAIT_FOR(n_held == 1, 3000);
	clock_gettime(CLOCK_MONOTONIC, &seen.began);
	protobuf_c_grpc_server_shutdown(server, 800, shutdown_done, NULL);
	WAIT_FOR(seen.n_done == 1, 5000);
	test_assert(seen.done_after_ms >= 700 && seen.done_after_ms < 3000);
	WAIT_FOR(r.ended, 3000);
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE || r.code == PROTOBUF_C_ERROR_CANCELLED);
	test_assert(protobuf_c_grpc_server_n_connections(server) == 0);
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("shutdown: the grace period closes what does not finish ok");
}

/* A peer that speaks HTTP/2 and does nothing about what it is told: it sees the two GOAWAYs of the protocol (the first,
 * a notice, names no last stream that the server would refuse; the final one names the last that it accepted), a
 * pause, and then the server closes the connection. */
static void
put_frame(uint8_t *out, size_t *n, unsigned type, unsigned flags, uint32_t stream, size_t len)
{
	out[(*n)++] = (uint8_t) (len >> 16);
	out[(*n)++] = (uint8_t) (len >> 8);
	out[(*n)++] = (uint8_t) len;
	out[(*n)++] = (uint8_t) type;
	out[(*n)++] = (uint8_t) flags;
	out[(*n)++] = (uint8_t) (stream >> 24);
	out[(*n)++] = (uint8_t) (stream >> 16);
	out[(*n)++] = (uint8_t) (stream >> 8);
	out[(*n)++] = (uint8_t) stream;
}

static void
test_goaway_protocol(void)
{
	static const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port);
	struct sockaddr_in a;
	uint8_t out[64], in[4096];
	size_t n_out = 0, n_in = 0, consumed = 0;
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	double goaway_at[4];
	uint32_t goaway_last[4];
	int n_goaway = 0;
	bool eof = false;
	unsigned waited = 0;

	test_assert(fd >= 0);
	memset(&a, 0, sizeof a);
	a.sin_family = AF_INET;
	a.sin_port = htons((uint16_t) port);
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	test_assert(connect(fd, (struct sockaddr *) &a, sizeof a) == 0);
	memcpy(out, preface, sizeof preface - 1);
	n_out = sizeof preface - 1;
	put_frame(out, &n_out, 4, 0, 0, 0);		/* an empty SETTINGS */
	test_assert(write(fd, out, n_out) == (ssize_t) n_out);
	test_assert(fcntl(fd, F_SETFL, O_NONBLOCK) == 0);
	WAIT_FOR(protobuf_c_grpc_server_n_connections(server) == 1, 2000);

	clock_gettime(CLOCK_MONOTONIC, &seen.began);
	protobuf_c_grpc_server_shutdown(server, 20000, shutdown_done, NULL);
	while (!eof && waited < 5000) {
		ssize_t r;

		wait_ms(20);
		waited += 20;
		while ((r = read(fd, in + n_in, sizeof in - n_in)) > 0)
			n_in += (size_t) r;
		if (r == 0)
			eof = true;
		while (n_in - consumed >= 9) {
			size_t len = ((size_t) in[consumed] << 16) | ((size_t) in[consumed + 1] << 8) | in[consumed + 2];
			unsigned type = in[consumed + 3];

			if (n_in - consumed < 9 + len)
				break;
			if (type == 7 && len >= 8 && n_goaway < 4) {	/* GOAWAY: the last stream, and an error */
				const uint8_t *pl = in + consumed + 9;

				goaway_last[n_goaway] = (((uint32_t) pl[0] << 24) | ((uint32_t) pl[1] << 16) |
							 ((uint32_t) pl[2] << 8) | pl[3]) & 0x7fffffffu;
				goaway_at[n_goaway++] = since(&seen.began);
			}
			consumed += 9 + len;
		}
	}
	test_assert(eof);
	test_assert(n_goaway == 2);
	test_assert(goaway_last[0] == 0x7fffffffu);	/* the notice: nothing that comes is refused */
	test_assert(goaway_last[1] == 0);		/* the last that was accepted: none */
	test_assert(goaway_at[1] - goaway_at[0] >= 400 && goaway_at[1] - goaway_at[0] < 1500);
	WAIT_FOR(seen.n_done == 1, 3000);
	close(fd);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("shutdown: a peer that ignores it sees the two GOAWAYs, 500 ms apart, and is closed ok");
}

static void
test_no_connections_and_free_in_done(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port);

	/* none open: over at once, and the server is freed from inside done (nothing is touched after) */
	seen.free_in_done = true;
	clock_gettime(CLOCK_MONOTONIC, &seen.began);
	protobuf_c_grpc_server_shutdown(server, 5000, shutdown_done, NULL);
	WAIT_FOR(seen.n_done == 1, 2000);
	test_assert(seen.done_after_ms < 500 && seen.the_server == NULL);
	wait_ms(100);
	puts("shutdown: with no connection it is over at once, and done may free the server ok");
}

/* a service that the server took over: destroyed once, when the server is, and not if it was not registered */
static int n_destroyed_a, n_destroyed_b;

static void
destroyed_a(ProtobufCAsyncSvc *s)
{
	(void) s;
	n_destroyed_a++;
}

static void
destroyed_b(ProtobufCAsyncSvc *s)
{
	(void) s;
	n_destroyed_b++;
}

static void
test_ownership(void)
{
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcAddServiceOptions ao = PROTOBUF_C_GRPC_ADD_SERVICE_OPTIONS_INIT;
	static Example__Greeter__AsyncSvc owned, same_name, no_destroy;
	ProtobufCGrpcServer *server;
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	unsigned port = test_free_port();
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *s;
	Result r = { -1, false };
	ProtobufCGrpcClientCaller caller;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;

	owned = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	owned.base.destroy = destroyed_a;
	same_name = owned;
	same_name.base.destroy = destroyed_b;
	no_destroy = owned;
	no_destroy.base.destroy = NULL;
	ao.take_ownership = true;
	so.io = test_loop_new_io(loop);
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server, &no_destroy.base, &ao, &error) == -1);	/* nothing to destroy it with */
	protobuf_c_error_clear(&error);
	test_assert(protobuf_c_grpc_server_try_add_service(server, &owned.base, &ao, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_add_service(server, &same_name.base, &ao, NULL) == -1);	/* already served: not taken */
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);

	/* with a client connected, the free of the server is not at once, and the service is there until it is */
	client = new_client(port);
	s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	test_assert(protobuf_c_grpc_client_caller_init(&caller, s) == 0);
	caller.status = on_status;
	caller.data = &r;
	req.name = "now";
	example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, NULL);
	WAIT_FOR(r.ended, 3000);
	test_assert(r.code == PROTOBUF_C_ERROR_OK);
	protobuf_c_grpc_server_free(server);
	test_assert(n_destroyed_a == 0);			/* the connection is still open */
	protobuf_c_grpc_client_free(client);
	WAIT_FOR(n_destroyed_a == 1, 3000);
	wait_ms(200);
	test_assert(n_destroyed_a == 1 && n_destroyed_b == 0);	/* once, and the one that was not registered, never */
	puts("shutdown: a service that the server took over is destroyed once, when the server is, and only if it was registered ok");
}

/* hooks of the shutdown: all of them, in order, when it begins; not by a plain free */
static int hook_order[4], n_hooks_called;

static void
hook_one(ProtobufCGrpcServer *server, void *data)
{
	(void) server; (void) data;
	hook_order[n_hooks_called++] = 1;
}

static void
hook_two(ProtobufCGrpcServer *server, void *data)
{
	test_assert(protobuf_c_grpc_server_is_shutting_down(server));
	test_assert(*(int *) data == 7);
	hook_order[n_hooks_called++] = 2;
}

static void
test_hooks(void)
{
	static int seven = 7;
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port);

	n_hooks_called = 0;
	test_assert(protobuf_c_grpc_server_add_shutdown_hook(server, hook_one, NULL) == 0);
	test_assert(protobuf_c_grpc_server_add_shutdown_hook(server, hook_two, &seven) == 0);
	protobuf_c_grpc_server_shutdown(server, 1000, shutdown_done, NULL);
	protobuf_c_grpc_server_shutdown(server, 1000, shutdown_done, NULL);	/* a second does nothing: no hook again */
	test_assert(n_hooks_called == 2 && hook_order[0] == 1 && hook_order[1] == 2);
	WAIT_FOR(seen.n_done == 1, 3000);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);

	server = start(port);
	test_assert(protobuf_c_grpc_server_add_shutdown_hook(server, hook_one, NULL) == 0);
	protobuf_c_grpc_server_free(server);			/* no shutdown: no hook */
	wait_ms(100);
	test_assert(n_hooks_called == 2);
	puts("shutdown: every hook is called, in order, when the shutdown begins, and not by a free ok");
}

int
main(void)
{
	loop = test_loop_new();
	test_assert(loop != NULL);
	svc = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	test_idle();
	test_calls_finish();
	test_grace_period();
	test_goaway_protocol();
	test_no_connections_and_free_in_done();
	test_ownership();
	test_hooks();
	return 0;
}
