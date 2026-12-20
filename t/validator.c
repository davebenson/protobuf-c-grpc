/*
 * Validators: a server whose factory makes a check of the requests of SayHello and
 * Collect (the name "bad" is refused). A refused request is answered with the
 * validator's status and words and the handler never sees it; a stream of requests
 * ends at the one that fails; a method with no validator is left alone; and the
 * factory is asked once for each method and side when the service is added.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-features.h"
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
#include "protobuf-c-grpc/protobuf-c-grpc-status.h"
#endif
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"
#include "stream-helpers.h"

/* ---- the validator: the name "bad" is refused ---- */

static int n_created[2][2];		/* [server][side] */
static int n_made, n_destroyed, n_validated;

static int
bad_name_validate(ProtobufCGrpcValidator *self, const ProtobufCMessage *message,
		  ProtobufCGrpcValidationFailure *failure)
{
	const Example__HelloRequest *r = (const Example__HelloRequest *) message;

	(void) self;
	n_validated++;
	if (r->name != NULL && strcmp(r->name, "bad") == 0) {
		failure->status = PROTOBUF_C_ERROR_INVALID_ARGUMENT;
		failure->message = strdup("name is bad");
		/* and a status for the caller, as protobuf_c_grpc_status_pack_base64() makes it: code 3,
		 * message "x" (08 03 12 01 78) */
		failure->status_details = strdup("CAMSAXg");
		return -1;
	}
	return 0;
}

static void
bad_name_destroy(ProtobufCGrpcValidator *self)
{
	n_destroyed++;
	free(self);
}

static ProtobufCGrpcValidator *
make_validator(ProtobufCGrpcValidatorFactory *self, bool server, const ProtobufCSvcDescriptor *service,
	       const ProtobufCSvcMethodDescriptor *method, ProtobufCGrpcValidatorSide side)
{
	ProtobufCGrpcValidator *v;

	(void) self;
	test_assert(strcmp(service->name, "example.Greeter") == 0);
	n_created[server ? 1 : 0][side == PROTOBUF_C_GRPC_VALIDATE_RESPONSE]++;
	if (side != PROTOBUF_C_GRPC_VALIDATE_REQUEST)
		return NULL;
	if (strcmp(method->name, "SayHelloMany") == 0)
		return NULL;			/* not this one */
	test_assert(method->input == &example__hello_request__descriptor);
	v = calloc(1, sizeof *v);
	test_assert(v != NULL);
	v->validate = bad_name_validate;
	v->destroy = bad_name_destroy;
	n_made++;
	return v;
}

static ProtobufCGrpcValidatorFactory factory = { make_validator };

/* what an observer of validation failures is told: a refused request is a warning of the server */
static int n_msg_errors, n_warn;
static char last_error[80];

static void
on_event(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	(void) self;
	test_assert(ev->kind == PROTOBUF_C_GRPC_EVENT_VALIDATION_FAILED);
	test_assert(ev->is_server && !ev->response && ev->service != NULL);
	n_msg_errors++;
	if (ev->level == PROTOBUF_C_GRPC_LOG_WARN)
		n_warn++;
	test_assert(ev->status == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	snprintf(last_error, sizeof last_error, "%s", ev->message);
}

static ProtobufCGrpcObserver observer = {
	PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_VALIDATION_FAILED), 0, on_event, NULL, NULL,
	PROTOBUF_C_GRPC_LOG_DEBUG };

/* a tracer, which is given every call and hears of what the call does, the refusals too */
static int n_traced_failed, n_traced_started;

static void
on_trace(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	(void) self;
	test_assert(ev->state != NULL);			/* the events of a call have its state */
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_STARTED)
		n_traced_started++;
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_VALIDATION_FAILED)
		n_traced_failed++;
}

static ProtobufCGrpcObserver tracer = {
	PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_STARTED) |
	PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_VALIDATION_FAILED), 0, on_trace, NULL, NULL,
	PROTOBUF_C_GRPC_LOG_DEBUG };

static ProtobufCGrpcObserver *
get_tracer(void *data, const ProtobufCGrpcCallInfo *call)
{
	(void) data; (void) call;
	return &tracer;
}

/* ---- the Greeter ---- */

static int handler_calls, collected;

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

	(void) s;
	handler_calls++;
	reply.message = (char *) req->name;
	cl(&reply, NULL, d);
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		       ProtobufCPushStream *responses)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

	(void) s;
	handler_calls++;
	reply.message = (char *) req->name;
	protobuf_c_push_stream_message(responses, &reply.base);
	protobuf_c_push_stream_end(responses);
}

typedef struct {
	Example__HelloReply__AsyncSvcClosure cl;
	void *d;
} Collector;

static void
collect_message(ProtobufCPushStream *st, const ProtobufCMessage *m)
{
	(void) st; (void) m;
	collected++;
}

static void
collect_end(ProtobufCPushStream *st)
{
	Collector *c = st->consumer_data;
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

	reply.message = "collected";
	c->cl(&reply, NULL, c->d);
}

static void
collect_error(ProtobufCPushStream *st, const ProtobufCError *error)
{
	Collector *c = st->consumer_data;

	c->cl(NULL, error, c->d);
}

static void
collect_destroy(ProtobufCPushStream *st)
{
	free(st->consumer_data);
}

static void
greeter_collect(Example__Greeter__AsyncSvc *s, ProtobufCPushStream *requests,
		Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Collector *c = calloc(1, sizeof *c);

	(void) s;
	test_assert(c != NULL);
	handler_calls++;
	c->cl = cl;
	c->d = d;
	requests->message = collect_message;
	requests->end = collect_end;
	requests->error = collect_error;
	requests->consumer_data = c;
	requests->consumer_destroy = collect_destroy;
}

static Example__Greeter__AsyncSvc greeter;

/* ---- the calls ---- */

typedef struct {
	int done;
	int code;
	char message[64];		/* the error's, or the reply's */
	int n_replies;
	int has_status;			/* the error has the status that the validator gave (protobuf-c 1.5.3) */
} Result;

static Result res[5];
static TestLoop *loop;
static ProtobufCGrpcServer *server;
static ProtobufCGrpcClient *client;
static ProtobufCAsyncSvc *svc;
static int ticks, phase;
static ProtobufCGrpcIoSystem *tio;
static void *tick_timer;
static ProtobufCGrpcObserver *stats;

static void
finish(Result *r, const ProtobufCError *error)
{
	r->done = 1;
	r->code = error != NULL ? (int) error->code : 0;
	if (error != NULL && error->message != NULL)
		snprintf(r->message, sizeof r->message, "%s", error->message);
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
	if (error != NULL) {
		const ProtobufCGrpcStatus *st = protobuf_c_error_get_detail(error, &protobuf_c_grpc_status_key);

		if (st != NULL && st->code == 3 && strcmp(st->message, "x") == 0)
			r->has_status = 1;
	}
#endif
}

static void
on_reply(const Example__HelloReply *reply, const ProtobufCError *error, void *d)
{
	Result *r = d;

	if (reply != NULL) {
		r->n_replies++;
		snprintf(r->message, sizeof r->message, "%s", reply->message);
	}
	finish(r, error);
}

static void
on_stream(const ProtobufCMessage *m, const ProtobufCError *error, void *d)
{
	Result *r = d;

	if (m != NULL) {
		r->n_replies++;
		return;
	}
	finish(r, error);
}

static void
say_hello(Result *r, const char *name, int many)
{
	ProtobufCGrpcClientCaller caller;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;

	test_assert(protobuf_c_grpc_client_caller_init(&caller, svc) == 0);
	req.name = (char *) name;
	if (many)
		example__greeter__async_svc__say_hello_many(&caller.service, &req,
			test_responses(&example__hello_reply__descriptor, on_stream, r));
	else
		example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, r);
}

static void
collect(Result *r, const char *const *names)
{
	ProtobufCGrpcClientCaller caller;
	TestUp *up = test_up(&example__hello_request__descriptor);

	test_assert(protobuf_c_grpc_client_caller_init(&caller, svc) == 0);
	example__greeter__async_svc__collect(&caller.service, up->stream, on_reply, r);
	for (; *names != NULL; names++) {
		Example__HelloRequest m = EXAMPLE__HELLO_REQUEST__INIT;

		m.name = (char *) *names;
		if (!test_send(up, &m.base))
			break;			/* the server has had enough */
	}
	test_end(up);
}

static void
check(void)
{
	/* the factory was asked, as the service was added to the server: three methods, two sides */
	test_assert(n_created[1][0] == 3 && n_created[1][1] == 3);
	test_assert(n_created[0][0] == 0 && n_created[0][1] == 0);		/* the client has none */
	test_assert(n_made == 2);

	test_assert(res[0].code == 0 && strcmp(res[0].message, "ann") == 0);
	/* "bad": refused with the validator's status and words, and the handler never saw it */
	test_assert(res[1].code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	test_assert(strcmp(res[1].message, "name is bad") == 0 && res[1].n_replies == 0);
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
	test_assert(res[1].has_status && res[3].has_status);	/* the validator's status reached the caller */
	test_assert(!res[0].has_status && !res[2].has_status);
#endif
	/* a method with no validator is not checked */
	test_assert(res[2].code == 0 && res[2].n_replies == 1);
	/* a stream of requests ends at the one that fails: the first two got through */
	test_assert(res[3].code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	test_assert(strcmp(res[3].message, "name is bad") == 0);
	test_assert(res[4].code == 0 && strcmp(res[4].message, "collected") == 0);
	/* the observer was told of the two refusals (the SayHello and the stream), as warnings */
	test_assert(n_msg_errors == 2 && n_warn == 2);
	test_assert(strcmp(last_error, "name is bad") == 0);
	/* the traced calls heard of them: the five calls began, two were refused */
	test_assert(n_traced_started == 5 && n_traced_failed == 2);
	/* and the statistics counted them: as received messages, of SayHello and of Collect */
	{
		ProtobufCGrpcStats *st = protobuf_c_grpc_server_get_stats(server);
		size_t i, found = 0;

		test_assert(st != NULL);
		test_assert(st->invalid_inbound == 2 && st->invalid_outbound == 0);
		for (i = 0; i < st->n_methods; i++) {
			const char *name = st->methods[i].method->name;
			int want = strcmp(name, "SayHello") == 0 || strcmp(name, "Collect") == 0;

			test_assert(st->methods[i].invalid_inbound == (uint64_t) (want ? 1 : 0));
			test_assert(st->methods[i].invalid_outbound == 0);
			found += (size_t) want;
		}
		test_assert(found == 2);
		protobuf_c_grpc_server_free_stats(server, st);
	}
	/* handlers: SayHello "ann", SayHelloMany, both Collects (not the refused SayHello) */
	test_assert(handler_calls == 4);
	test_assert(collected == 2 + 2);		/* "a", "b" before the bad one; "a", "b" of the good call */
	/* SayHello x2, Collect 3 + 2 messages */
	test_assert(n_validated == 7);
	puts("validator: ok");
}

static void
tick(void *unused)
{
	int i, all = 1;

	(void) unused;
	if (++ticks > 400) {
		fprintf(stderr, "stuck\n");
		test_assert(0);
	}
	for (i = 0; i < 5; i++)
		all = all && res[i].done;
	if (phase == 0 && all) {
		phase = 1;
		check();
		tio->timer_free(tio, tick_timer);
		tio->destroy(tio);
		protobuf_c_grpc_client_free(client);
		protobuf_c_grpc_server_free(server);
		return;
	}
	tio->timer_start(tio, tick_timer, 20);
}

int
main(void)
{
	ProtobufCAsyncSvc *services[1];
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	static const char *const refused[] = { "a", "b", "bad", "c", NULL };
	static const char *const fine[] = { "a", "b", NULL };
	unsigned port = test_free_port();

	greeter = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	services[0] = &greeter.base;
	loop = test_loop_new();
	so.io = test_loop_new_io(loop);
	so.validator_factory = &factory;
	so.get_optional_tracer = get_tracer;
	{
		static ProtobufCGrpcObserver *observers[2];

		stats = protobuf_c_grpc_stats_observer_new_server_default();
		test_assert(stats != NULL);
		observers[0] = &observer;
		observers[1] = stats;
		so.observers = observers;
		so.n_observers = 2;
	}
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	client = protobuf_c_grpc_client_new(&co);
	test_assert(client != NULL);
	svc = protobuf_c_grpc_client_get_service_or_die(client, &example__greeter__svc_descriptor);

	tio = test_loop_new_io(loop);
	tio->ref(tio);
	tick_timer = tio->timer_new(tio, tick, NULL);
	tio->timer_start(tio, tick_timer, 20);

	say_hello(&res[0], "ann", 0);
	say_hello(&res[1], "bad", 0);
	say_hello(&res[2], "bad", 1);
	collect(&res[3], refused);
	collect(&res[4], fine);
	test_loop_run(loop);
	test_assert(test_loop_close(loop) == 0);
	protobuf_c_grpc_stats_observer_free(stats);
	test_assert(phase == 1);
	test_assert(n_destroyed == n_made);		/* the server let its validators go */
	return 0;
}
