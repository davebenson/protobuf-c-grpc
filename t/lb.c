/*
 * The load-balancing client: pick_first over a static resolver whose list changes. Two servers say who they are.
 * An address that stays in the list keeps its subchannel (and so its connection); one that leaves is closed
 * when its calls are done; an empty list fails the calls.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "t/service-helpers.h"
#include "protobuf-c-grpc/protobuf-c-grpc-lb.h"
#include "protobuf-c-grpc/protobuf-c-grpc-stats.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"

static Example__Greeter__AsyncSvc svc_a, svc_b;

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
	  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	(void) req;
	reply.message = s == &svc_a ? "A" : "B";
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

static TestLoop *the_loop;
static ProtobufCGrpcObserver *stats_obs;

typedef struct { char who[8]; int code; char msg[256]; } Result;

static void
on_status(const ProtobufCGrpcCallStatus *st, void *data)
{
	((Result *) data)->code = st->code;
	snprintf(((Result *) data)->msg, sizeof ((Result *) data)->msg, "%s", st->message != NULL ? st->message : "");
	test_loop_stop(the_loop);	/* the servers keep the loop busy */
}

static void
on_reply(const Example__HelloReply *r, const ProtobufCError *error, void *data)
{
	(void) error;
	if (r != NULL && r->message != NULL)
		snprintf(((Result *) data)->who, 8, "%s", r->message);
}

static Result
call(ProtobufCGrpcClient *client, TestLoop *loop)
{
	ProtobufCAsyncSvc *svc = test_service(client, &example__greeter__svc_descriptor);
	ProtobufCGrpcClientCaller caller;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	Result res = { "", -1, "" };

	test_assert(protobuf_c_grpc_client_caller_init(&caller, svc) == 0);
	caller.status = on_status;
	caller.data = &res;
	req.name = "x";
	example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, &res);
	test_loop_run(loop);
	return res;
}

static void
wait_done(void *data)
{
	test_loop_stop(data);
}

/* the loop runs for a while (the servers keep it running by themselves) */
static void
wait_ms(TestLoop *loop, unsigned ms)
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
start(TestLoop *loop, Example__Greeter__AsyncSvc *svc, unsigned port)
{
	ProtobufCAsyncSvc *services[] = { &svc->base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcServer *server;

	so.io = test_loop_new_io(loop);
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	return server;
}

/* a resolver that gives one address and counts how often it is asked to look again */
typedef struct {
	ProtobufCGrpcLbResolver base;
	ProtobufCGrpcLbAddress addr;
	int asked;
} Counting;

static int
counting_start(ProtobufCGrpcLbResolver *self, ProtobufCGrpcIoSystem *io, ProtobufCGrpcLbWatcher *w)
{
	Counting *c = (Counting *) self;

	(void) io;
	protobuf_c_grpc_lb_watcher_update(w, 1, &c->addr);
	return 0;
}

static void
counting_now(ProtobufCGrpcLbResolver *self)
{
	((Counting *) self)->asked++;
}

static void
counting_destroy(ProtobufCGrpcLbResolver *self)
{
	(void) self;		/* static */
}

/* what the events of the first client said */
static struct {
	int n_state, n_lists, n_failed;
	uint64_t last_addresses, last_added, last_removed;
	uint64_t opened_id, ready_id;
	char address[64];
	char states[64];
} seen;

static void
on_event(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	size_t n;

	(void) self;
	switch (ev->kind) {
	case PROTOBUF_C_GRPC_EVENT_SUBCHANNEL_STATE:
		seen.n_state++;
		test_assert(ev->address != NULL);
		snprintf(seen.address, sizeof seen.address, "%s", ev->address);
		if (ev->subchannel_state == PROTOBUF_C_GRPC_SUBCHANNEL_READY)
			seen.ready_id = ev->conn_id;
		n = strlen(seen.states);
		if (n + 2 < sizeof seen.states)
			seen.states[n] = protobuf_c_grpc_subchannel_state_name((ProtobufCGrpcSubchannelState) ev->subchannel_state)[0];
		break;
	case PROTOBUF_C_GRPC_EVENT_LB_ADDRESSES:
		seen.n_lists++;
		seen.last_addresses = ev->n_addresses;
		seen.last_added = ev->n_added;
		seen.last_removed = ev->n_removed;
		break;
	case PROTOBUF_C_GRPC_EVENT_LB_RESOLVE_FAILED:
		seen.n_failed++;
		break;
	case PROTOBUF_C_GRPC_EVENT_CONN_OPENED:
		test_assert(ev->address != NULL);
		if (seen.opened_id == 0)
			seen.opened_id = ev->conn_id;
		break;
	default:
		break;
	}
}

static ProtobufCGrpcObserver recorder = {
	PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_SUBCHANNEL_STATE) |
	PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_LB_ADDRESSES) |
	PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_LB_RESOLVE_FAILED) |
	PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CONN_OPENED), 0, on_event, NULL, NULL,
	PROTOBUF_C_GRPC_LOG_DEBUG };

/* a client owns its I/O system: each gets a new one */
static ProtobufCGrpcClient *
new_client(ProtobufCGrpcClientOptions *co, ProtobufCGrpcLbOptions *lo, TestLoop *loop)
{
	co->io = test_loop_new_io(loop);
	return protobuf_c_grpc_lb_client_new(lo);
}

int
main(void)
{
	TestLoop *loop = test_loop_new();
	unsigned pa = test_free_port(), pb;
	ProtobufCGrpcServer *sa, *sb;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcLbOptions lo = PROTOBUF_C_GRPC_LB_OPTIONS_INIT;
	ProtobufCGrpcLbAddress ab[2], list[2];
	ProtobufCGrpcLbResolver *res;
	ProtobufCGrpcClient *client;
	const ProtobufCGrpcLbSubchannel *a_sub;
	Result r;

	test_assert(loop != NULL);
	the_loop = loop;
	svc_a = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	svc_b = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	sa = start(loop, &svc_a, pa);
	pb = test_free_port();
	test_assert(pb != pa);
	sb = start(loop, &svc_b, pb);

	memset(ab, 0, sizeof ab);
	ab[0].host = "127.0.0.1"; ab[0].port = pa;
	ab[1].host = "127.0.0.1"; ab[1].port = pb;
	res = protobuf_c_grpc_lb_resolver_static_new(2, ab);
	test_assert(res != NULL);
	co.host = "greeter.test";
	co.server_name = NULL;
	{
		static ProtobufCGrpcObserver *obs[2];

		stats_obs = protobuf_c_grpc_stats_observer_new_client_small();
		test_assert(stats_obs != NULL);
		obs[0] = stats_obs;
		obs[1] = &recorder;
		co.observers = obs;
		co.n_observers = 2;
	}
	lo.client = &co;
	lo.resolver = res;
	client = new_client(&co, &lo, loop);
	co.observers = NULL;
	co.n_observers = 0;
	test_assert(client != NULL);
	test_assert(protobuf_c_grpc_lb_client_n_subchannels(client) == 2);

	/* the first address is the one that is used */
	r = call(client, loop);
	test_assert(r.code == 0 && strcmp(r.who, "A") == 0);
	a_sub = protobuf_c_grpc_lb_client_subchannel(client, 0);
	test_assert(protobuf_c_grpc_lb_subchannel_state(a_sub) == PROTOBUF_C_GRPC_LB_READY);
	test_assert(protobuf_c_grpc_lb_subchannel_address(a_sub)->port == pa);
	test_assert(protobuf_c_grpc_lb_subchannel_state(protobuf_c_grpc_lb_client_subchannel(client, 1))
		    == PROTOBUF_C_GRPC_LB_IDLE);

	/* the events and the statistics of the subchannels */
	test_assert(seen.n_lists == 1 && seen.last_addresses == 2 && seen.last_added == 2 && seen.last_removed == 0);
	test_assert(strcmp(seen.states, "iicr") == 0);		/* two made, then A connects and is ready */
	{
		char want[32];

		snprintf(want, sizeof want, "127.0.0.1:%u", pa);
		test_assert(strcmp(seen.address, want) == 0);
	}
	test_assert(seen.opened_id != 0 && seen.opened_id == seen.ready_id);	/* the READY is of the connection that opened */
	{
		ProtobufCGrpcStats *st = protobuf_c_grpc_stats_observer_get_stats(stats_obs);

		test_assert(st != NULL);
		test_assert(st->subchannels_ready == 1 && st->subchannels_idle == 1 && st->subchannels_connecting == 0);
		test_assert(st->lb_updates == 1 && st->lb_addresses == 2 && st->lb_resolve_failures == 0);
		protobuf_c_grpc_stats_observer_free_stats(stats_obs, st);
	}

	/* the same addresses in the other order: nothing is reconnected, and the one in use is still used */
	list[0] = ab[1];
	list[1] = ab[0];
	test_assert(protobuf_c_grpc_lb_resolver_static_set(res, 2, list) == 0);
	test_assert(protobuf_c_grpc_lb_client_n_subchannels(client) == 2);
	test_assert(protobuf_c_grpc_lb_client_subchannel(client, 1) == a_sub);
	r = call(client, loop);
	test_assert(r.code == 0 && strcmp(r.who, "A") == 0);

	/* a duplicate, and an address written another way, are the same address */
	list[0] = ab[0];
	list[1] = ab[0];
	test_assert(protobuf_c_grpc_lb_resolver_static_set(res, 2, list) == 0);
	test_assert(protobuf_c_grpc_lb_client_n_subchannels(client) == 1);
	test_assert(protobuf_c_grpc_lb_client_subchannel(client, 0) == a_sub);
	test_assert(seen.n_lists == 3 && seen.last_addresses == 1 && seen.last_added == 0 && seen.last_removed == 1);

	/* A leaves the list: its connection goes (nothing is on it), and B takes the calls */
	list[0] = ab[1];
	test_assert(protobuf_c_grpc_lb_resolver_static_set(res, 1, list) == 0);
	test_assert(protobuf_c_grpc_lb_client_n_subchannels(client) == 1);
	r = call(client, loop);
	test_assert(r.code == 0 && strcmp(r.who, "B") == 0);

	/* nothing to call */
	test_assert(protobuf_c_grpc_lb_resolver_static_set(res, 0, list) == 0);
	test_assert(protobuf_c_grpc_lb_client_n_subchannels(client) == 0);
	r = call(client, loop);
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE);
	test_assert(strcmp(r.msg, "name resolution found no addresses") == 0);

	/* and A is back, with a new connection */
	list[0] = ab[0];
	test_assert(protobuf_c_grpc_lb_resolver_static_set(res, 1, list) == 0);
	r = call(client, loop);
	test_assert(r.code == 0 && strcmp(r.who, "A") == 0);

	protobuf_c_grpc_client_free(client);

	/* round_robin: the ready subchannels in turn */
	{
		ProtobufCGrpcClient *rr;
		char seq[8];
		int i;

		res = protobuf_c_grpc_lb_resolver_static_new(2, ab);
		test_assert(res != NULL);
		lo.resolver = res;
		lo.policy = protobuf_c_grpc_lb_policy_round_robin_new();
		test_assert(lo.policy != NULL);
		rr = new_client(&co, &lo, loop);
		test_assert(rr != NULL);
		r = call(rr, loop);		/* both are connecting: this one waits for the first */
		test_assert(r.code == 0);
		for (i = 0; i < 6; i++) {
			r = call(rr, loop);
			test_assert(r.code == 0);
			seq[i] = r.who[0];
		}
		for (i = 1; i < 6; i++)
			test_assert(seq[i] != seq[i - 1]);
		test_assert(protobuf_c_grpc_lb_subchannel_state(protobuf_c_grpc_lb_client_subchannel(rr, 1))
			    == PROTOBUF_C_GRPC_LB_READY);
		list[0] = ab[1];
		test_assert(protobuf_c_grpc_lb_resolver_static_set(res, 1, list) == 0);
		for (i = 0; i < 3; i++) {
			r = call(rr, loop);
			test_assert(r.code == 0 && strcmp(r.who, "B") == 0);
		}
		protobuf_c_grpc_client_free(rr);
	}

	/* the DNS resolver: the first lookup is waited for, so the first call has its addresses */
	{
		ProtobufCGrpcClient *dc;
		ProtobufCGrpcLbResolverDnsOptions dopt = PROTOBUF_C_GRPC_LB_RESOLVER_DNS_OPTIONS_INIT;
		int i;

		lo.policy = NULL;
		dopt.host = "127.0.0.1";
		dopt.port = pa;
		lo.resolver = protobuf_c_grpc_lb_resolver_dns_new(&dopt);
		test_assert(lo.resolver != NULL);
		dc = new_client(&co, &lo, loop);
		test_assert(dc != NULL);
		test_assert(protobuf_c_grpc_lb_client_n_subchannels(dc) == 1);
		r = call(dc, loop);
		test_assert(r.code == 0 && strcmp(r.who, "A") == 0);
		protobuf_c_grpc_client_free(dc);

		/* not waited for: the list comes by the loop */
		dopt.first_wait_ms = 0;
		lo.resolver = protobuf_c_grpc_lb_resolver_dns_new(&dopt);
		test_assert(lo.resolver != NULL);
		dc = new_client(&co, &lo, loop);
		test_assert(dc != NULL);
		test_assert(protobuf_c_grpc_lb_client_n_subchannels(dc) == 0);
		r = call(dc, loop);		/* before the list has come: the call says so */
		test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE);
		test_assert(strstr(r.msg, "name resolution has not finished") != NULL);
		for (i = 0; i < 100 && protobuf_c_grpc_lb_client_n_subchannels(dc) == 0; i++)
			wait_ms(loop, 20);
		test_assert(protobuf_c_grpc_lb_client_n_subchannels(dc) == 1);
		r = call(dc, loop);
		test_assert(r.code == 0 && strcmp(r.who, "A") == 0);
		protobuf_c_grpc_client_free(dc);

		/* a name that does not resolve: the client is made, and the calls fail */
		dopt.host = "no-such-host.invalid";
		dopt.first_wait_ms = 5000;
		lo.resolver = protobuf_c_grpc_lb_resolver_dns_new(&dopt);
		test_assert(lo.resolver != NULL);
		dc = new_client(&co, &lo, loop);
		test_assert(dc != NULL);
		test_assert(protobuf_c_grpc_lb_client_n_subchannels(dc) == 0);
		r = call(dc, loop);
		test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE);
		test_assert(strstr(r.msg, "name resolution failed") != NULL);	/* and why: the name and the resolver's words */
		test_assert(strstr(r.msg, "looking up no-such-host.invalid") != NULL);
		protobuf_c_grpc_client_free(dc);
	}

	/* a failed attempt asks the resolver to look again */
	{
		static Counting cnt;
		ProtobufCGrpcClient *fc;

		cnt.base.start = counting_start;
		cnt.base.resolve_now = counting_now;
		cnt.base.destroy = counting_destroy;
		cnt.addr.host = "127.0.0.1";
		cnt.addr.port = test_free_port();	/* nothing there */
		lo.resolver = &cnt.base;
		fc = new_client(&co, &lo, loop);
		test_assert(fc != NULL);
		r = call(fc, loop);
		test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE);
		test_assert(cnt.asked >= 1);
		protobuf_c_grpc_client_free(fc);

		/* and so does a connection that was working and is lost */
		{
			ProtobufCGrpcServer *sc;

			cnt.addr.port = test_free_port();
			sc = start(loop, &svc_a, cnt.addr.port);
			cnt.asked = 0;
			fc = new_client(&co, &lo, loop);
			test_assert(fc != NULL);
			r = call(fc, loop);
			test_assert(r.code == 0 && cnt.asked == 0);
			protobuf_c_grpc_server_free(sc);
			wait_ms(loop, 100);
			test_assert(cnt.asked >= 1);
			protobuf_c_grpc_client_free(fc);
		}
	}
	/* the DNS resolver looks again: by its timer, after a failed lookup, and when a connection fails */
	{
		static ProtobufCGrpcObserver *obs[1];
		ProtobufCGrpcLbResolverDnsOptions dopt = PROTOBUF_C_GRPC_LB_RESOLVER_DNS_OPTIONS_INIT;
		ProtobufCGrpcClient *dc;
		ProtobufCGrpcServer *sc;
		unsigned pc;

		obs[0] = &recorder;
		co.observers = obs;
		co.n_observers = 1;
		lo.policy = NULL;

		/* every refresh_ms, a list comes (unchanged lists are told too) */
		memset(&seen, 0, sizeof seen);
		dopt.host = "127.0.0.1";
		dopt.port = pa;
		dopt.refresh_ms = 30;
		lo.resolver = protobuf_c_grpc_lb_resolver_dns_new(&dopt);
		test_assert(lo.resolver != NULL);
		dc = new_client(&co, &lo, loop);
		test_assert(dc != NULL);
		wait_ms(loop, 300);
		test_assert(seen.n_lists >= 4);
		test_assert(protobuf_c_grpc_lb_client_n_subchannels(dc) == 1);
		protobuf_c_grpc_client_free(dc);

		/* a name that does not resolve is tried again, and each failure is told */
		memset(&seen, 0, sizeof seen);
		dopt.host = "no-such-host.invalid";
		lo.resolver = protobuf_c_grpc_lb_resolver_dns_new(&dopt);
		test_assert(lo.resolver != NULL);
		dc = new_client(&co, &lo, loop);
		test_assert(dc != NULL);
		wait_ms(loop, 300);
		test_assert(seen.n_failed >= 4 && seen.n_lists == 0);
		protobuf_c_grpc_client_free(dc);

		/* a connection that is lost asks for a new lookup at once (no limit on how often) ... */
		pc = test_free_port();
		sc = start(loop, &svc_a, pc);
		memset(&seen, 0, sizeof seen);
		dopt.host = "127.0.0.1";
		dopt.port = pc;
		dopt.refresh_ms = 600000;
		dopt.resolve_now_interval_ms = 0;
		lo.resolver = protobuf_c_grpc_lb_resolver_dns_new(&dopt);
		dc = new_client(&co, &lo, loop);
		test_assert(dc != NULL);
		r = call(dc, loop);
		test_assert(r.code == 0 && seen.n_lists == 1);
		protobuf_c_grpc_server_free(sc);
		wait_ms(loop, 200);
		test_assert(seen.n_lists >= 2);
		protobuf_c_grpc_client_free(dc);

		/* ... and with the default limit, a second lookup is not made so soon */
		pc = test_free_port();
		sc = start(loop, &svc_a, pc);
		memset(&seen, 0, sizeof seen);
		dopt.port = pc;
		dopt.resolve_now_interval_ms = 5000;
		lo.resolver = protobuf_c_grpc_lb_resolver_dns_new(&dopt);
		dc = new_client(&co, &lo, loop);
		test_assert(dc != NULL);
		r = call(dc, loop);
		test_assert(r.code == 0 && seen.n_lists == 1);
		protobuf_c_grpc_server_free(sc);
		wait_ms(loop, 200);
		test_assert(seen.n_lists == 1);
		protobuf_c_grpc_client_free(dc);
		co.observers = NULL;
		co.n_observers = 0;
	}
	protobuf_c_grpc_server_free(sa);
	protobuf_c_grpc_server_free(sb);
	test_loop_run(loop);
	protobuf_c_grpc_stats_observer_free(stats_obs);	/* after the connections have closed */
	test_assert(test_loop_close(loop) == 0);
	printf("lb (%s): ok\n", test_backend_name());
	return 0;
}
