/*
 * The connections of a client, and the hook that tells a program when they change
 * (ProtobufCGrpcClientOptions::ready_connections_changed, keep_connected, and
 * protobuf_c_grpc_client_n_connections() and _n_ready_connections()).
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "t/service-helpers.h"
#include "protobuf-c-grpc/protobuf-c-grpc-lb.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"

static Example__Greeter__AsyncSvc svc;

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

	(void) s; (void) req;
	reply.message = "hi";
	cl(&reply, NULL, d);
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

static TestLoop *loop;

static void
wait_done(void *data)
{
	test_loop_stop(data);
}

/* the loop runs for a while (servers and clients that keep connected keep it running by themselves) */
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

static ProtobufCGrpcServer *
start(unsigned port)
{
	ProtobufCAsyncSvc *services[] = { &svc.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcServer *server;

	so.io = test_loop_new_io(loop);
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server, services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	return server;
}

/* what the program was told */
typedef struct {
	size_t ready[256], total[256];
	size_t n;
	ProtobufCGrpcClient *free_it;	/* if set, the callback frees this client */
} Told;

static void
on_ready(ProtobufCGrpcClient *client, size_t n_ready, size_t n_total, void *data)
{
	Told *t = data;

	/* the counts are the client's own, as they are now */
	test_assert(n_ready == protobuf_c_grpc_client_n_ready_connections(client));
	test_assert(n_total == protobuf_c_grpc_client_n_connections(client));
	test_assert(n_ready <= n_total);
	/* never the same twice in a row */
	test_assert(t->n == 0 || t->ready[t->n - 1] != n_ready || t->total[t->n - 1] != n_total);
	test_assert(t->n < 256);
	t->ready[t->n] = n_ready;
	t->total[t->n++] = n_total;
	if (t->free_it != NULL) {
		ProtobufCGrpcClient *c = t->free_it;

		t->free_it = NULL;
		protobuf_c_grpc_client_free(c);	/* from inside: allowed */
	}
}

static ProtobufCGrpcClient *
new_client(unsigned port, bool keep, Told *told)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;

	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	co.keep_connected = keep;
	co.ready_connections_changed = on_ready;
	co.ready_connections_data = told;
	co.initial_backoff_ms = 20;
	co.max_backoff_ms = 100;
	return protobuf_c_grpc_client_new(&co);
}

/* wait (up to `ms`) until the condition holds */
#define WAIT_FOR(cond, ms) do { \
		unsigned waited_ = 0; \
		while (!(cond) && waited_ < (ms)) { wait_ms(20); waited_ += 20; } \
		test_assert(cond); \
	} while (0)

static void
on_status(const ProtobufCGrpcCallStatus *st, void *data)
{
	*(int *) data = st->code;
	test_loop_stop(loop);
}

static void
on_reply(const Example__HelloReply *r, const ProtobufCError *error, void *data)
{
	(void) r; (void) error; (void) data;
}

static int
call(ProtobufCGrpcClient *client)
{
	ProtobufCAsyncSvc *s = test_service(client, &example__greeter__svc_descriptor);
	ProtobufCGrpcClientCaller caller;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	int code = -1;

	test_assert(protobuf_c_grpc_client_caller_init(&caller, s) == 0);
	caller.status = on_status;
	caller.data = &code;
	req.name = "x";
	example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, &code);
	test_loop_run(loop);
	return code;
}

static void
test_plain_client(void)
{
	unsigned port = test_free_port();
	Told told;
	ProtobufCGrpcClient *client;
	ProtobufCGrpcServer *server;
	size_t before;

	/* keep_connected, a server that is not there yet, then is, then goes, then comes back */
	memset(&told, 0, sizeof told);
	client = new_client(port, true, &told);
	test_assert(client != NULL);
	/* the connection exists at once, and is not ready: 0 of 1 */
	test_assert(protobuf_c_grpc_client_n_connections(client) == 1);
	test_assert(protobuf_c_grpc_client_n_ready_connections(client) == 0);
	wait_ms(150);
	test_assert(told.n >= 1 && told.ready[0] == 0 && told.total[0] == 1);
	test_assert(protobuf_c_grpc_client_n_ready_connections(client) == 0);

	server = start(port);
	WAIT_FOR(protobuf_c_grpc_client_n_ready_connections(client) == 1, 3000);
	WAIT_FOR(told.ready[told.n - 1] == 1 && told.total[told.n - 1] == 1, 1000);

	protobuf_c_grpc_server_free(server);
	WAIT_FOR(protobuf_c_grpc_client_n_ready_connections(client) == 0, 3000);
	test_assert(protobuf_c_grpc_client_n_connections(client) == 1);
	server = start(port);
	WAIT_FOR(protobuf_c_grpc_client_n_ready_connections(client) == 1, 5000);	/* it reconnected by itself */
	puts("connectivity: keep_connected connects, and reconnects ok");

	/* after the free, nothing is called */
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	before = told.n;
	wait_ms(150);
	test_assert(told.n == before);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("connectivity: nothing is told after the client is freed ok");

	/* no keep_connected: it stays idle, with a server there, until a call needs it */
	port = test_free_port();
	server = start(port);
	memset(&told, 0, sizeof told);
	client = new_client(port, false, &told);
	wait_ms(250);
	test_assert(protobuf_c_grpc_client_n_connections(client) == 1);
	test_assert(protobuf_c_grpc_client_n_ready_connections(client) == 0);
	test_assert(told.n == 1 && told.ready[0] == 0 && told.total[0] == 1);
	test_assert(call(client) == 0);
	test_assert(protobuf_c_grpc_client_n_ready_connections(client) == 1);
	WAIT_FOR(told.ready[told.n - 1] == 1, 1000);
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("connectivity: without keep_connected a client stays idle ok");
}

static void
test_balancer(void)
{
	unsigned pa = test_free_port(), pb, pc;
	ProtobufCGrpcServer *sa, *sb;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcLbOptions lo = PROTOBUF_C_GRPC_LB_OPTIONS_INIT;
	ProtobufCGrpcLbAddress abc[3], list[3];
	ProtobufCGrpcLbResolver *res;
	ProtobufCGrpcClient *client;
	Told told;

	sa = start(pa);
	pb = test_free_port();
	sb = start(pb);
	pc = test_free_port();			/* nobody listens here */
	test_assert(pa != pb && pb != pc && pa != pc);
	memset(abc, 0, sizeof abc);
	abc[0].host = "127.0.0.1"; abc[0].port = pa;
	abc[1].host = "127.0.0.1"; abc[1].port = pb;
	abc[2].host = "127.0.0.1"; abc[2].port = pc;

	memset(&told, 0, sizeof told);
	res = protobuf_c_grpc_lb_resolver_static_new(3, abc);
	test_assert(res != NULL);
	co.host = "greeter.test";
	co.io = test_loop_new_io(loop);
	co.keep_connected = true;
	co.ready_connections_changed = on_ready;
	co.ready_connections_data = &told;
	co.initial_backoff_ms = 20;
	co.max_backoff_ms = 100;
	lo.client = &co;
	lo.resolver = res;
	client = protobuf_c_grpc_lb_client_new(&lo);
	test_assert(client != NULL);

	/* an address each; two of the three answer, and all are connected without a call */
	test_assert(protobuf_c_grpc_client_n_connections(client) == 3);
	WAIT_FOR(protobuf_c_grpc_client_n_ready_connections(client) == 2, 3000);
	test_assert(protobuf_c_grpc_client_n_connections(client) == 3);
	WAIT_FOR(told.ready[told.n - 1] == 2 && told.total[told.n - 1] == 3, 1000);
	puts("connectivity: a balancer's connections, kept connected ok");

	/* an address that leaves the list is no longer counted, ready or not */
	list[0] = abc[0];
	list[1] = abc[2];
	test_assert(protobuf_c_grpc_lb_resolver_static_set(res, 2, list) == 0);	/* b leaves */
	WAIT_FOR(protobuf_c_grpc_client_n_connections(client) == 2, 1000);
	WAIT_FOR(protobuf_c_grpc_client_n_ready_connections(client) == 1, 1000);
	test_assert(protobuf_c_grpc_client_n_ready_connections(client) <= protobuf_c_grpc_client_n_connections(client));
	test_assert(protobuf_c_grpc_lb_resolver_static_set(res, 0, list) == 0);	/* none */
	WAIT_FOR(protobuf_c_grpc_client_n_connections(client) == 0, 1000);
	test_assert(protobuf_c_grpc_client_n_ready_connections(client) == 0);
	list[0] = abc[1];
	test_assert(protobuf_c_grpc_lb_resolver_static_set(res, 1, list) == 0);	/* b is back */
	WAIT_FOR(protobuf_c_grpc_client_n_connections(client) == 1, 1000);
	WAIT_FOR(protobuf_c_grpc_client_n_ready_connections(client) == 1, 3000);	/* a new address is connected too */
	WAIT_FOR(told.ready[told.n - 1] == 1 && told.total[told.n - 1] == 1, 1000);
	puts("connectivity: addresses added and removed ok");

	protobuf_c_grpc_client_free(client);
	wait_ms(100);
	protobuf_c_grpc_server_free(sa);
	protobuf_c_grpc_server_free(sb);
	wait_ms(50);
}

static void
test_free_in_callback(void)
{
	unsigned port = test_free_port();
	Told told;
	ProtobufCGrpcClient *client;

	/* the program frees the client in the first notice: nothing is touched after it */
	memset(&told, 0, sizeof told);
	client = new_client(port, true, &told);
	told.free_it = client;
	wait_ms(200);
	test_assert(told.n == 1 && told.free_it == NULL);
	wait_ms(100);
	test_assert(told.n == 1);
	puts("connectivity: a client freed from the notice ok");
}

int
main(void)
{
	loop = test_loop_new();
	test_assert(loop != NULL);
	svc = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	test_plain_client();
	test_balancer();
	test_free_in_callback();
	return 0;
}
