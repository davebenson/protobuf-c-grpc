/*
 * libprotobuf-c-grpc-protovalidate: the validators that protoc-gen-c-protovalidate made for
 * checker.proto, as the checks of a server (and a client) of the Checker service.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-protovalidate.h"
#include "protobuf-c-grpc/protobuf-c-grpc-status.h"
#include "protobuf-c-grpc/google/rpc/error_details.pb-c.h"
#include "checker.svc.pb-c.h"
#include "checker.protovalidate.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"
#include "stream-helpers.h"

typedef Validatetest__Checker__Req Req;
typedef Validatetest__Checker__Rep Rep;

/* ---- the service ---- */

static int handler_calls;
static char seen[512];			/* the names the handlers got, `,` after each */

static void
saw(const char *name)
{
	if (strlen(seen) + strlen(name) + 2 < sizeof seen)
		strcat(strcat(seen, name), ",");
}

static void
checker_check(Validatetest__Checker__Checker__AsyncSvc *s, const Req *req,
	      Validatetest__Checker__Rep__AsyncSvcClosure cl, void *d)
{
	Rep rep = VALIDATETEST__CHECKER__REP__INIT;
	char text[64];

	(void) s;
	handler_calls++;
	saw(req->name);
	/* a name that is "empty" makes a response that breaks the rules of Rep */
	snprintf(text, sizeof text, "%s", strcmp(req->name, "empty") == 0 ? "" : req->name);
	rep.text = text;
	cl(&rep, NULL, d);
}

static void
checker_check_many(Validatetest__Checker__Checker__AsyncSvc *s, const Req *req, ProtobufCPushStream *responses)
{
	Rep rep = VALIDATETEST__CHECKER__REP__INIT;

	(void) s;
	handler_calls++;
	saw(req->name);
	rep.text = strcmp(req->name, "empty") == 0 ? "" : (char *) req->name;
	protobuf_c_push_stream_message(responses, &rep.base);
	protobuf_c_push_stream_end(responses);
}

typedef struct {
	Validatetest__Checker__Rep__AsyncSvcClosure cl;
	int n;
	void *d;
} Collector;

static void
collect_message(ProtobufCPushStream *st, const ProtobufCMessage *m)
{
	saw(((const Req *) m)->name);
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
checker_check_all(Validatetest__Checker__Checker__AsyncSvc *s, ProtobufCPushStream *requests,
		  Validatetest__Checker__Rep__AsyncSvcClosure cl, void *d)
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

static Validatetest__Checker__Checker__AsyncSvc checker;

/* ---- the calls ---- */

typedef struct {
	int done, code, n_replies;
	char message[256];
	int has_status;			/* the error has a status as a detail, with a BadRequest */
	size_t n_fv;			/* its FieldViolations */
	char field[4][32], reason[4][40], description[4][96];
} Result;

/* what the error says of the fields that were wrong */
static void
note_status(Result *r, const ProtobufCError *error)
{
	const ProtobufCGrpcStatus *st = error != NULL
		? protobuf_c_error_get_detail(error, &protobuf_c_grpc_status_key) : NULL;
	const Google__Rpc__BadRequest *br = st != NULL ? protobuf_c_grpc_status_find_detail_bad_request(st) : NULL;
	size_t i;

	if (st == NULL)
		return;
	r->has_status = 1;
	if (br == NULL)
		return;
	r->n_fv = br->n_field_violations;
	for (i = 0; i < br->n_field_violations && i < 4; i++) {
		snprintf(r->field[i], sizeof r->field[i], "%s", br->field_violations[i]->field);
		snprintf(r->reason[i], sizeof r->reason[i], "%s", br->field_violations[i]->reason);
		snprintf(r->description[i], sizeof r->description[i], "%s", br->field_violations[i]->description);
	}
}

enum { N_CALLS = 10 };
static Result res[N_CALLS];
static TestLoop *loop;
static ProtobufCGrpcServer *server, *server_b;	/* A checks requests, B responses */
static ProtobufCGrpcClient *client, *client_xa, *client_xb;	/* X checks its own messages */
static ProtobufCAsyncSvc *svc, *svc_xa, *svc_xb;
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
	note_status(r, error);
}

static void
on_many(const ProtobufCMessage *m, const ProtobufCError *error, void *d)
{
	Result *r = d;

	if (m != NULL) {
		r->n_replies++;
		return;
	}
	r->done = 1;
	r->code = error != NULL ? (int) error->code : 0;
	if (error != NULL && error->message != NULL)
		snprintf(r->message, sizeof r->message, "%s", error->message);
	note_status(r, error);
}

static void
check_many_call(ProtobufCAsyncSvc *where, Result *r, const char *name)
{
	ProtobufCGrpcClientCaller caller;
	Req req = VALIDATETEST__CHECKER__REQ__INIT;

	test_assert(protobuf_c_grpc_client_caller_init(&caller, where) == 0);
	req.name = (char *) name;
	validatetest__checker__checker__async_svc__check_many(&caller.service, &req,
		test_responses(&validatetest__checker__rep__descriptor, on_many, r));
}

static void
check_call(ProtobufCAsyncSvc *where, Result *r, const char *name, int age)
{
	ProtobufCGrpcClientCaller caller;
	Req req = VALIDATETEST__CHECKER__REQ__INIT;

	test_assert(protobuf_c_grpc_client_caller_init(&caller, where) == 0);
	req.name = (char *) name;
	req.age = age;
	validatetest__checker__checker__async_svc__check(&caller.service, &req, on_rep, r);
}

static void
check_all_call(ProtobufCAsyncSvc *where, Result *r, const char *const *names)
{
	ProtobufCGrpcClientCaller caller;
	TestUp *up = test_up(&validatetest__checker__req__descriptor);

	test_assert(protobuf_c_grpc_client_caller_init(&caller, where) == 0);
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
	/* the server told the client which fields, in a BadRequest */
	test_assert(res[1].has_status && res[1].n_fv == 2);
	test_assert(strcmp(res[1].field[0], "name") == 0 && strcmp(res[1].reason[0], "string.min_len") == 0);
	test_assert(strcmp(res[1].description[0], "must be at least 3 characters") == 0);
	test_assert(strcmp(res[1].field[1], "age") == 0 && strcmp(res[1].reason[1], "int32.gte_lte") == 0);
	/* a stream of requests: the third fails, the call ends there */
	test_assert(res[2].code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	test_assert(contains(res[2].message, "name: must be at least 3 characters"));
	test_assert(res[2].has_status && res[2].n_fv == 1 && strcmp(res[2].field[0], "name") == 0);
	test_assert(res[3].code == 0 && strcmp(res[3].message, "all") == 0);
	/* what the handlers got: "empty" three times (two to B, one to A), "alice" sometimes, never "al" */
	{
		const char *p;
		int n_empty = 0;

		for (p = seen; (p = strstr(p, "empty,")) != NULL; p += 6)
			n_empty++;
		test_assert(n_empty == 3);
	}
	/* the server's own response check: the handler answers "" (breaks Rep): INTERNAL, with the words;
	 * a stream of responses too */
	test_assert(!res[4].has_status && !res[5].has_status && !res[8].has_status);	/* responses: no BadRequest */
	test_assert(!res[6].has_status && !res[7].has_status);			/* nor a client's own refusal */
	test_assert(res[4].code == PROTOBUF_C_ERROR_INTERNAL);
	test_assert(contains(res[4].message, "text: must be at least 1 characters (string.min_len)"));
	test_assert(res[5].code == PROTOBUF_C_ERROR_INTERNAL && res[5].n_replies == 0);
	test_assert(contains(res[5].message, "text:"));
	/* the client's own request check: nothing is sent, so no handler saw "al" */
	test_assert(res[6].code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	test_assert(contains(res[6].message, "name: must be at least 3 characters"));
	/* ... also for a stream of requests: "alice" went, then the stream was stopped at "al" */
	test_assert(res[7].code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	test_assert(contains(res[7].message, "name: must be at least 3 characters"));
	/* the client's check of responses: server A does not check them, and answers "" */
	test_assert(res[8].code == PROTOBUF_C_ERROR_INTERNAL);
	test_assert(contains(res[8].message, "text: must be at least 1 characters (string.min_len)"));
	test_assert(res[9].code == 0 && res[9].n_replies == 1);		/* all valid: goes through */
	/* no handler ever saw the name "al" or "x" */
	test_assert(strstr(seen, ",al,") == NULL && strncmp(seen, "al,", 3) != 0);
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
		protobuf_c_grpc_client_free(client_xa);
		protobuf_c_grpc_client_free(client_xb);
		protobuf_c_grpc_server_free(server);
		protobuf_c_grpc_server_free(server_b);
		return;
	}
	tio->timer_start(tio, tick_timer, 20);
}

/* VALIDATION_FAILED events, by side and by what was refused: [is_server][response] */
static int n_failed_ev[2][2], n_failed_warn[2][2];

static void
on_failed(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	(void) self;
	test_assert(ev->kind == PROTOBUF_C_GRPC_EVENT_VALIDATION_FAILED);
	test_assert(ev->service != NULL && ev->message != NULL && ev->status != PROTOBUF_C_ERROR_OK);
	n_failed_ev[ev->is_server ? 1 : 0][ev->response ? 1 : 0]++;
	if (ev->level == PROTOBUF_C_GRPC_LOG_WARN)
		n_failed_warn[ev->is_server ? 1 : 0][ev->response ? 1 : 0]++;
}

static ProtobufCGrpcObserver failed_observer = {
	PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_VALIDATION_FAILED), 0, on_failed, NULL, NULL,
	PROTOBUF_C_GRPC_LOG_DEBUG };
static ProtobufCGrpcObserver *failed_observers[1] = { &failed_observer };

/* the factory finds validators by the type of a method's messages */
static void
test_factory(const ProtobufCValidatorTable *tables)
{
	ProtobufCGrpcProtovalidateOptions vo = PROTOBUF_C_GRPC_PROTOVALIDATE_OPTIONS_INIT;
	const ProtobufCSvcDescriptor *d = &validatetest__checker__checker__svc_descriptor;
	ProtobufCGrpcValidatorFactory *f;
	ProtobufCGrpcValidator *v;
	int side;
	ProtobufCGrpcValidationFailure fail;
	Req bad = VALIDATETEST__CHECKER__REQ__INIT, good = VALIDATETEST__CHECKER__REQ__INIT;

	vo.tables = tables;
	vo.n_tables = 1;
	vo.max_violations = 1;
	f = protobuf_c_grpc_protovalidate_factory_new(&vo);
	test_assert(f != NULL);
	/* by default, everything: a server's requests and responses, a client's */
	v = f->create(f, true, d, &d->methods[0], PROTOBUF_C_GRPC_VALIDATE_REQUEST);
	test_assert(v != NULL);
	for (side = 0; side < 3; side++) {
		ProtobufCGrpcValidator *o = f->create(f, side != 0, d, &d->methods[0],
						      side == 2 ? PROTOBUF_C_GRPC_VALIDATE_RESPONSE : PROTOBUF_C_GRPC_VALIDATE_REQUEST);
		test_assert(o != NULL);
		o->destroy(o);
	}
	bad.name = "x";
	bad.age = 500;
	good.name = "xyz";
	memset(&fail, 0, sizeof fail);
	test_assert(v->validate(v, &bad.base, &fail) == -1);
	test_assert(fail.status == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	/* max_violations 1: only the first */
	test_assert(fail.message != NULL && contains(fail.message, "name:") && !contains(fail.message, "age:"));
	/* and the BadRequest, as the base64 of a status (one violation: it stops at the first) */
	test_assert(fail.status_details != NULL);
	{
		const char *why = NULL;
		ProtobufCGrpcStatus *st = protobuf_c_grpc_status_unpack_base64(strlen(fail.status_details),
									       fail.status_details, NULL, &why);
		const Google__Rpc__BadRequest *br;

		test_assert(st != NULL && st->code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
		test_assert(strcmp(st->message, fail.message) == 0);
		br = protobuf_c_grpc_status_find_detail_bad_request(st);
		test_assert(br != NULL && br->n_field_violations == 1 && strcmp(br->field_violations[0]->field, "name") == 0);
		protobuf_c_grpc_status_free(st);
	}
	free(fail.status_details);
	free(fail.message);
	test_assert(v->validate(v, &good.base, &fail) == 0);
	v->destroy(v);
	protobuf_c_grpc_protovalidate_factory_free(f);
	/* where is used as it is: none of the bits, nothing is checked */
	vo.where = 0;
	f = protobuf_c_grpc_protovalidate_factory_new(&vo);
	test_assert(f != NULL);
	test_assert(f->create(f, true, d, &d->methods[0], PROTOBUF_C_GRPC_VALIDATE_REQUEST) == NULL);
	protobuf_c_grpc_protovalidate_factory_free(f);
	/* no BadRequest, if it is not wanted */
	vo.where = PROTOBUF_C_GRPC_PROTOVALIDATE_SERVER_REQUESTS;
	vo.bad_request = 0;
	f = protobuf_c_grpc_protovalidate_factory_new(&vo);
	test_assert(f != NULL);
	v = f->create(f, true, d, &d->methods[0], PROTOBUF_C_GRPC_VALIDATE_REQUEST);
	test_assert(v != NULL);
	memset(&fail, 0, sizeof fail);
	test_assert(v->validate(v, &bad.base, &fail) == -1);
	test_assert(fail.status_details == NULL && fail.message != NULL);
	free(fail.message);
	v->destroy(v);
	protobuf_c_grpc_protovalidate_factory_free(f);
}

int
main(void)
{
	ProtobufCAsyncSvc *services[1];
	ProtobufCValidatorTable tables[1] = { { checker__validators, &checker__n_validators } };
	ProtobufCGrpcProtovalidateOptions vo = PROTOBUF_C_GRPC_PROTOVALIDATE_OPTIONS_INIT;
	ProtobufCGrpcValidatorFactory *f, *fb, *fx;
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	unsigned port_b = test_free_port();
	static const char *const refused[] = { "alice", "bob", "al", "carol", NULL };
	static const char *const fine[] = { "alice", "bob", NULL };
	unsigned port = test_free_port();

	test_factory(tables);
	vo.tables = tables;
	vo.n_tables = 1;
	vo.where = PROTOBUF_C_GRPC_PROTOVALIDATE_SERVER_REQUESTS;		/* A: its requests */
	f = protobuf_c_grpc_protovalidate_factory_new(&vo);
	test_assert(f != NULL);
	vo.where = PROTOBUF_C_GRPC_PROTOVALIDATE_SERVER_RESPONSES;		/* B: its own responses */
	fb = protobuf_c_grpc_protovalidate_factory_new(&vo);
	vo.where = PROTOBUF_C_GRPC_PROTOVALIDATE_CLIENT_REQUESTS | PROTOBUF_C_GRPC_PROTOVALIDATE_CLIENT_RESPONSES;
	fx = protobuf_c_grpc_protovalidate_factory_new(&vo);			/* X: a client's both */
	test_assert(fb != NULL && fx != NULL);
	checker = (Validatetest__Checker__Checker__AsyncSvc) VALIDATETEST__CHECKER__CHECKER__ASYNC_SVC_INIT(checker_);
	services[0] = &checker.base;
	loop = test_loop_new();
	so.io = test_loop_new_io(loop);
	so.validator_factory = f;
	so.observers = failed_observers;
	so.n_observers = 1;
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
	svc = protobuf_c_grpc_client_get_service_or_die(client, &validatetest__checker__checker__svc_descriptor);

	/* server B, whose responses are checked, and the two clients that check their own messages */
	so.validator_factory = fb;
	so.io = test_loop_new_io(loop);
	server_b = protobuf_c_grpc_server_new(&so);
	test_assert(server_b != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server_b,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server_b, "127.0.0.1", port_b, NULL) == 0);
	co.validator_factory = fx;
	co.observers = failed_observers;
	co.n_observers = 1;
	co.io = test_loop_new_io(loop);
	client_xa = protobuf_c_grpc_client_new(&co);			/* to A */
	test_assert(client_xa != NULL);
	svc_xa = protobuf_c_grpc_client_get_service_or_die(client_xa, &validatetest__checker__checker__svc_descriptor);
	co.port = port_b;
	co.io = test_loop_new_io(loop);
	client_xb = protobuf_c_grpc_client_new(&co);			/* to B */
	test_assert(client_xb != NULL);
	svc_xb = protobuf_c_grpc_client_get_service_or_die(client_xb, &validatetest__checker__checker__svc_descriptor);
	test_assert(svc_xa != NULL && svc_xb != NULL);
	tio = test_loop_new_io(loop);
	tio->ref(tio);
	tick_timer = tio->timer_new(tio, tick, NULL);
	tio->timer_start(tio, tick_timer, 20);

	check_call(svc, &res[0], "alice", 30);
	check_call(svc, &res[1], "al", 500);
	check_all_call(svc, &res[2], refused);
	check_all_call(svc, &res[3], fine);
	check_call(svc_xb, &res[4], "empty", 1);	/* B refuses its own response */
	check_many_call(svc_xb, &res[5], "empty");
	check_call(svc_xb, &res[6], "al", 5);	/* X refuses the request: it is not sent */
	check_all_call(svc_xb, &res[7], refused);
	check_call(svc_xa, &res[8], "empty", 1);	/* A answers "": X refuses the response */
	check_call(svc_xa, &res[9], "alice", 30);
	test_loop_run(loop);
	test_assert(test_loop_close(loop) == 0);
	test_assert(phase == 1);
	/* A refused two requests, B refused its own responses (two calls), X refused two requests
	 * (one that did not go at all, one in a stream) and one response. Requests are the
	 * caller's doing (warnings), responses a bug (errors). */
	test_assert(n_failed_ev[1][0] == 2 && n_failed_warn[1][0] == 2);
	test_assert(n_failed_ev[1][1] == 2 && n_failed_warn[1][1] == 0);
	test_assert(n_failed_ev[0][0] == 2 && n_failed_warn[0][0] == 2);
	test_assert(n_failed_ev[0][1] == 1 && n_failed_warn[0][1] == 0);
	protobuf_c_grpc_protovalidate_factory_free(f);
	protobuf_c_grpc_protovalidate_factory_free(fb);
	protobuf_c_grpc_protovalidate_factory_free(fx);
	return 0;
}
