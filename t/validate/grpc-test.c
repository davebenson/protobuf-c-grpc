/*
 * libprotobuf-c-grpc-validate: the validators that protoc-gen-c-validate made for
 * checker.proto, as the checks of a server (and a client) of the Checker service.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-validate.h"
#include "checker.svc.pb-c.h"
#include "checker.validate.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"
#include "stream-helpers.h"

typedef Validatetest__Checker__Req Req;
typedef Validatetest__Checker__Rep Rep;

/* ---- the service ---- */

static int handler_calls;

static void
checker_check(Validatetest__Checker__Checker_AsyncSvc *s, const Req *req,
	      Validatetest__Checker__Rep_AsyncSvcClosure cl, void *d)
{
	Rep rep = VALIDATETEST__CHECKER__REP__INIT;
	char text[64];

	(void) s;
	handler_calls++;
	/* a name that is "empty" makes a response that breaks the rules of Rep */
	snprintf(text, sizeof text, "%s", strcmp(req->name, "empty") == 0 ? "" : req->name);
	rep.text = text;
	cl(&rep, NULL, d);
}

static void
checker_check_many(Validatetest__Checker__Checker_AsyncSvc *s, const Req *req, ProtobufCPushStream *responses)
{
	Rep rep = VALIDATETEST__CHECKER__REP__INIT;

	(void) s;
	handler_calls++;
	rep.text = (char *) req->name;
	protobuf_c_push_stream_message(responses, &rep.base);
	protobuf_c_push_stream_end(responses);
}

typedef struct {
	Validatetest__Checker__Rep_AsyncSvcClosure cl;
	void *d;
	int n;
} Collector;

static void
collect_message(ProtobufCPushStream *st, const ProtobufCMessage *m)
{
	(void) m;
	((Collector *) st->consumer_data)->n++;
}

static void
collect_end(ProtobufCPushStream *st)
{
	Collector *c = st->consumer_data;
	Rep rep = VALIDATETEST__CHECKER__REP__INIT;

	rep.text = "all";
	c->cl(&rep, NULL, c->d);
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
checker_check_all(Validatetest__Checker__Checker_AsyncSvc *s, ProtobufCPushStream *requests,
		  Validatetest__Checker__Rep_AsyncSvcClosure cl, void *d)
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

static Validatetest__Checker__Checker_AsyncSvc checker;

/* ---- the calls ---- */

typedef struct {
	int done, code, n_replies;
	char message[256];
} Result;

enum { N_CALLS = 4 };
static Result res[N_CALLS];
static TestLoop *loop;
static ProtobufCGrpcServer *server;
static ProtobufCGrpcClient *client;
static ProtobufCAsyncSvc *svc;
static ProtobufCGrpcIoSystem *tio;
static void *tick_timer;
static int ticks, phase;

static void
on_rep(const Rep *rep, const ProtobufCError *error, void *d)
{
	Result *r = d;

	if (rep != NULL) {
		r->n_replies++;
		snprintf(r->message, sizeof r->message, "%s", rep->text);
	}
	r->done = 1;
	r->code = error != NULL ? (int) error->code : 0;
	if (error != NULL && error->message != NULL)
		snprintf(r->message, sizeof r->message, "%s", error->message);
}

static void
check_call(Result *r, const char *name, int age)
{
	ProtobufCGrpcClientCaller caller;
	Req req = VALIDATETEST__CHECKER__REQ__INIT;

	test_assert(protobuf_c_grpc_client_caller_init(&caller, svc) == 0);
	req.name = (char *) name;
	req.age = age;
	validatetest__checker__checker__async_svc__check(&caller.service, &req, on_rep, r);
}

static void
check_all_call(Result *r, const char *const *names)
{
	ProtobufCGrpcClientCaller caller;
	TestUp *up = test_up(&validatetest__checker__req__descriptor);

	test_assert(protobuf_c_grpc_client_caller_init(&caller, svc) == 0);
	validatetest__checker__checker__async_svc__check_all(&caller.service, up->stream, on_rep, r);
	for (; *names != NULL; names++) {
		Req m = VALIDATETEST__CHECKER__REQ__INIT;

		m.name = (char *) *names;
		if (!test_send(up, &m.base))
			break;
	}
	test_end(up);
}

static int
contains(const char *s, const char *needle)
{
	return strstr(s, needle) != NULL;
}

static void
check(void)
{
	test_assert(res[0].code == 0 && strcmp(res[0].message, "alice") == 0);
	/* two rules broken: both are told, with their ids */
	test_assert(res[1].code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	test_assert(contains(res[1].message, "name: must be at least 3 characters (string.min_len)"));
	test_assert(contains(res[1].message, "age: must be greater than or equal to 0 and less than or equal to 150 (int32.gte_lte)"));
	/* a stream of requests: the third fails, the call ends there */
	test_assert(res[2].code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	test_assert(contains(res[2].message, "name: must be at least 3 characters"));
	test_assert(res[3].code == 0 && strcmp(res[3].message, "all") == 0);
	test_assert(handler_calls == 3);	/* alice, and the two CheckAll calls: not the refused Check */
	puts("validate grpc: ok");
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
	for (i = 0; i < N_CALLS; i++)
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

/* the factory finds validators by the type of a method's messages */
static void
test_factory(const ProtobufCValidatorTable *tables)
{
	ProtobufCGrpcValidateOptions vo = PROTOBUF_C_GRPC_VALIDATE_OPTIONS_INIT;
	const ProtobufCSvcDescriptor *d = &validatetest__checker__checker__svc_descriptor;
	ProtobufCGrpcValidatorFactory *f;
	ProtobufCGrpcValidator *v;
	ProtobufCGrpcValidationFailure fail;
	Req bad = VALIDATETEST__CHECKER__REQ__INIT, good = VALIDATETEST__CHECKER__REQ__INIT;

	vo.tables = tables;
	vo.n_tables = 1;
	vo.max_violations = 1;
	f = protobuf_c_grpc_validate_factory_new(&vo);
	test_assert(f != NULL);
	/* by default, a server's requests only */
	v = f->create(f, true, d, &d->methods[0], PROTOBUF_C_GRPC_VALIDATE_REQUEST);
	test_assert(v != NULL);
	test_assert(f->create(f, true, d, &d->methods[0], PROTOBUF_C_GRPC_VALIDATE_RESPONSE) == NULL);
	test_assert(f->create(f, false, d, &d->methods[0], PROTOBUF_C_GRPC_VALIDATE_REQUEST) == NULL);
	bad.name = "x";
	bad.age = 500;
	good.name = "xyz";
	memset(&fail, 0, sizeof fail);
	test_assert(v->validate(v, &bad.base, &fail) == -1);
	test_assert(fail.status == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	/* max_violations 1: only the first */
	test_assert(fail.message != NULL && contains(fail.message, "name:") && !contains(fail.message, "age:"));
	free(fail.message);
	test_assert(v->validate(v, &good.base, &fail) == 0);
	v->destroy(v);
	protobuf_c_grpc_validate_factory_free(f);
}

int
main(void)
{
	ProtobufCAsyncSvc *services[1];
	ProtobufCValidatorTable tables[1] = { { checker__validators, &checker__n_validators } };
	ProtobufCGrpcValidateOptions vo = PROTOBUF_C_GRPC_VALIDATE_OPTIONS_INIT;
	ProtobufCGrpcValidatorFactory *f, *factories[1];
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	static const char *const refused[] = { "alice", "bob", "al", "carol", NULL };
	static const char *const fine[] = { "alice", "bob", NULL };
	unsigned port = test_free_port();

	test_factory(tables);
	vo.tables = tables;
	vo.n_tables = 1;
	f = protobuf_c_grpc_validate_factory_new(&vo);
	test_assert(f != NULL);
	factories[0] = f;
	checker = (Validatetest__Checker__Checker_AsyncSvc) VALIDATETEST__CHECKER__CHECKER__ASYNC_SVC_INIT(checker_);
	services[0] = &checker.base;
	loop = test_loop_new();
	so.services = services;
	so.n_services = 1;
	so.io = test_loop_new_io(loop);
	so.validator_factories = factories;
	so.n_validator_factories = 1;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_listen(server, "127.0.0.1", port) == 0);
	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	client = protobuf_c_grpc_client_new(&co);
	test_assert(client != NULL);
	svc = protobuf_c_grpc_client_get_service(client, &validatetest__checker__checker__svc_descriptor);
	tio = test_loop_new_io(loop);
	tio->ref(tio);
	tick_timer = tio->timer_new(tio, tick, NULL);
	tio->timer_start(tio, tick_timer, 20);

	check_call(&res[0], "alice", 30);
	check_call(&res[1], "al", 500);
	check_all_call(&res[2], refused);
	check_all_call(&res[3], fine);
	test_loop_run(loop);
	test_assert(test_loop_close(loop) == 0);
	test_assert(phase == 1);
	protobuf_c_grpc_validate_factory_free(f);
	return 0;
}
