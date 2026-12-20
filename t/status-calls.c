/*
 * The richer error model on calls (grpc-status-details-bin): a handler's error that has a
 * ProtobufCGrpcStatus as a detail is sent with it, and the error of a call at the client has the
 * status the server sent, with the details that are of the types of its registry. Unary and
 * streaming methods, a handler that answers from another thread (a thread_safe server), a client
 * with a registry of its own, an error with no status, and a status too long to send.
 */
#include "t/test-assert.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-status.h"
#include "protobuf-c-grpc/google/rpc/error_details.pb-c.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"
#include "stream-helpers.h"

/* ---- the server ---- */

/* an error with a status: BadRequest, ErrorInfo, and RetryInfo with a Duration */
static ProtobufCGrpcStatus *
make_status(int code, const char *text, int with_bad, const char *reason, int retry_s, size_t pad)
{
	ProtobufCGrpcStatus *st = protobuf_c_grpc_status_new(code, text);

	test_assert(st != NULL);
	if (with_bad) {
		Google__Rpc__BadRequest__FieldViolation fv = GOOGLE__RPC__BAD_REQUEST__FIELD_VIOLATION__INIT;
		Google__Rpc__BadRequest__FieldViolation *fvs[1] = { &fv };
		Google__Rpc__BadRequest br = GOOGLE__RPC__BAD_REQUEST__INIT;

		fv.field = "name";
		fv.description = "too short";
		br.n_field_violations = 1;
		br.field_violations = fvs;
		test_assert(protobuf_c_grpc_status_add_detail(st, &br.base) == 0);
	}
	if (reason != NULL) {
		Google__Rpc__ErrorInfo info = GOOGLE__RPC__ERROR_INFO__INIT;
		char *big = NULL;

		if (pad > 0) {
			big = malloc(pad + 1);
			test_assert(big != NULL);
			memset(big, 'x', pad);
			big[pad] = 0;
			info.reason = big;
		} else {
			info.reason = (char *) reason;
		}
		info.domain = "example.com";
		test_assert(protobuf_c_grpc_status_add_detail(st, &info.base) == 0);
		free(big);
	}
	if (retry_s > 0) {
		Google__Protobuf__Duration d = GOOGLE__PROTOBUF__DURATION__INIT;
		Google__Rpc__RetryInfo ri = GOOGLE__RPC__RETRY_INFO__INIT;

		d.seconds = retry_s;
		ri.retry_delay = &d;
		test_assert(protobuf_c_grpc_status_add_detail(st, &ri.base) == 0);
	}
	return st;
}

/* the error that carries it (the status goes with the error, which frees it) */
static void
error_with(ProtobufCError *e, ProtobufCGrpcStatus *st)
{
	protobuf_c_error_init(e);
	e->code = (ProtobufCErrorCode) st->code;
	e->message = st->message;
	protobuf_c_error_add_detail(e, &protobuf_c_grpc_status_key, st);
}

typedef struct {
	ProtobufCGrpcStatus *st;
	Example__HelloReply__AsyncSvcClosure cl;
	void *d;
} ThreadJob;

static void *
answer_from_thread(void *arg)
{
	ThreadJob *j = arg;
	ProtobufCError e;

	error_with(&e, j->st);
	j->cl(NULL, &e, j->d);			/* on this thread: the server is thread_safe */
	protobuf_c_error_clear(&e);
	free(j);
	return NULL;
}

static pthread_t thread_ids[4];
static int n_threads;

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	ProtobufCError e;

	(void) s;
	if (strcmp(req->name, "bad") == 0) {
		error_with(&e, make_status(PROTOBUF_C_ERROR_INVALID_ARGUMENT, "bad request", 1, "STOCKOUT", 0, 0));
		cl(NULL, &e, d);
		protobuf_c_error_clear(&e);
	} else if (strcmp(req->name, "plain") == 0) {
		e = (ProtobufCError) PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_NOT_FOUND, "no status");
		cl(NULL, &e, d);
	} else if (strcmp(req->name, "huge") == 0) {
		/* a status too long to send: the call fails with its code and words alone */
		error_with(&e, make_status(PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "too big", 0, "R", 0, 20000));
		cl(NULL, &e, d);
		protobuf_c_error_clear(&e);
	} else if (strcmp(req->name, "thread") == 0) {
		ThreadJob *j = calloc(1, sizeof *j);

		test_assert(j != NULL && n_threads < 4);
		j->st = make_status(PROTOBUF_C_ERROR_FAILED_PRECONDITION, "from a thread", 1, "THREADED", 0, 0);
		j->cl = cl;
		j->d = d;
		test_assert(pthread_create(&thread_ids[n_threads++], NULL, answer_from_thread, j) == 0);
	} else {
		reply.message = (char *) req->name;
		cl(&reply, NULL, d);
	}
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		       ProtobufCPushStream *responses)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	ProtobufCError e;

	(void) s;
	reply.message = (char *) req->name;
	protobuf_c_push_stream_message(responses, &reply.base);
	error_with(&e, make_status(PROTOBUF_C_ERROR_UNAVAILABLE, "try later", 0, "OVERLOAD", 7, 0));
	protobuf_c_push_stream_error(responses, &e);
	protobuf_c_error_clear(&e);
}

static void
greeter_collect(Example__Greeter__AsyncSvc *s, ProtobufCPushStream *requests,
		Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	(void) s; (void) requests; (void) cl; (void) d;
	test_assert(0);
}

static Example__Greeter__AsyncSvc greeter;

/* ---- the calls: what the client's error had ---- */

typedef struct {
	int done;
	int code;
	char message[64];
	int n_replies;
	int has_status;			/* the error has a status as a detail */
	int status_code;
	char status_message[64];
	size_t n_details;
	int has_bad_request, has_error_info, has_retry_info;
	char bad_field[32], reason[32];
	int retry_seconds;
} Result;

static Result res[7];
static TestLoop *loop;
static ProtobufCGrpcServer *server, *server_b;
static ProtobufCGrpcClient *client, *client_narrow, *client_b;
static ProtobufCRegistry *narrow;
static ProtobufCAsyncSvc *svc, *svc_narrow, *svc_b;
static int ticks;
static ProtobufCGrpcIoSystem *tio;
static void *tick_timer;

static void
finish(Result *r, const ProtobufCError *error)
{
	const ProtobufCGrpcStatus *st;

	r->done = 1;
	r->code = error != NULL ? (int) error->code : 0;
	if (error != NULL && error->message != NULL)
		snprintf(r->message, sizeof r->message, "%s", error->message);
	st = error != NULL ? protobuf_c_error_get_detail(error, &protobuf_c_grpc_status_key) : NULL;
	if (st != NULL) {
		const Google__Rpc__BadRequest *br = protobuf_c_grpc_status_find_detail_bad_request(st);
		const Google__Rpc__ErrorInfo *ei = protobuf_c_grpc_status_find_detail_error_info(st);
		const Google__Rpc__RetryInfo *ri = protobuf_c_grpc_status_find_detail_retry_info(st);

		r->has_status = 1;
		r->status_code = st->code;
		snprintf(r->status_message, sizeof r->status_message, "%s", st->message);
		r->n_details = st->n_details;
		if (br != NULL && br->n_field_violations > 0) {
			r->has_bad_request = 1;
			snprintf(r->bad_field, sizeof r->bad_field, "%s", br->field_violations[0]->field);
		}
		if (ei != NULL) {
			r->has_error_info = 1;
			snprintf(r->reason, sizeof r->reason, "%.31s", ei->reason);
		}
		if (ri != NULL && ri->retry_delay != NULL) {
			r->has_retry_info = 1;
			r->retry_seconds = (int) ri->retry_delay->seconds;
		}
	}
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
call(ProtobufCAsyncSvc *s, Result *r, const char *name, int many)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;

	req.name = (char *) name;
	if (many)
		example__greeter__async_svc__say_hello_many(s, &req,
			test_responses(&example__hello_reply__descriptor, on_stream, r));
	else
		example__greeter__async_svc__say_hello(s, &req, on_reply, r);
}

static void
check(void)
{
	int i;

	/* a unary error with a status: the code and words as always, and the status, with its details */
	test_assert(res[0].code == PROTOBUF_C_ERROR_INVALID_ARGUMENT && strcmp(res[0].message, "bad request") == 0);
	test_assert(res[0].has_status && res[0].status_code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	test_assert(strcmp(res[0].status_message, "bad request") == 0 && res[0].n_details == 2);
	test_assert(res[0].has_bad_request && strcmp(res[0].bad_field, "name") == 0);
	test_assert(res[0].has_error_info && strcmp(res[0].reason, "STOCKOUT") == 0 && !res[0].has_retry_info);
	/* an error with none has none */
	test_assert(res[1].code == PROTOBUF_C_ERROR_NOT_FOUND && strcmp(res[1].message, "no status") == 0);
	test_assert(!res[1].has_status);
	/* a call that works has no error */
	test_assert(res[2].code == 0 && strcmp(res[2].message, "fine") == 0 && !res[2].has_status);
	/* a stream of responses that ends in an error with a status */
	test_assert(res[3].code == PROTOBUF_C_ERROR_UNAVAILABLE && res[3].n_replies == 1);
	test_assert(res[3].has_status && res[3].n_details == 2);
	test_assert(res[3].has_error_info && strcmp(res[3].reason, "OVERLOAD") == 0);
	test_assert(res[3].has_retry_info && res[3].retry_seconds == 7);
	/* a client whose registry has only ErrorInfo: the BadRequest is left out, the status stands */
	test_assert(res[4].code == PROTOBUF_C_ERROR_INVALID_ARGUMENT && res[4].has_status);
	test_assert(res[4].n_details == 1 && res[4].has_error_info && !res[4].has_bad_request);
	/* answered from another thread of a thread_safe server: the same */
	test_assert(res[5].code == PROTOBUF_C_ERROR_FAILED_PRECONDITION && strcmp(res[5].message, "from a thread") == 0);
	test_assert(res[5].has_status && res[5].n_details == 2 && res[5].has_bad_request);
	test_assert(res[5].has_error_info && strcmp(res[5].reason, "THREADED") == 0);
	/* a status too long for a header is not sent: the call fails as it would have */
	test_assert(res[6].code == PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED && strcmp(res[6].message, "too big") == 0);
	test_assert(!res[6].has_status);
	for (i = 0; i < n_threads; i++)
		pthread_join(thread_ids[i], NULL);
	puts("status-calls: ok");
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
	for (i = 0; i < 7; i++)
		all = all && res[i].done;
	if (all) {
		check();
		tio->timer_free(tio, tick_timer);
		tio->destroy(tio);
		protobuf_c_grpc_client_free(client);
		protobuf_c_grpc_client_free(client_narrow);
		protobuf_c_grpc_client_free(client_b);
		protobuf_c_grpc_server_free(server);
		protobuf_c_grpc_server_free(server_b);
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
	unsigned port = test_free_port(), port_b = test_free_port();

	greeter = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	services[0] = &greeter.base;
	loop = test_loop_new();
	so.io = test_loop_new_io(loop);
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	so.io = test_loop_new_io(loop);
	so.thread_safe = true;
	server_b = protobuf_c_grpc_server_new(&so);
	test_assert(server_b != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server_b,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server_b, "127.0.0.1", port_b, NULL) == 0);

	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	client = protobuf_c_grpc_client_new(&co);
	test_assert(client != NULL);
	svc = protobuf_c_grpc_client_get_service_or_die(client, &example__greeter__svc_descriptor);
	/* a registry with ErrorInfo only */
	narrow = protobuf_c_registry_new(NULL);
	test_assert(narrow != NULL);
	test_assert(protobuf_c_registry_add_message_deep(narrow, &google__rpc__error_info__descriptor));
	co.io = test_loop_new_io(loop);
	co.status_registry = narrow;
	client_narrow = protobuf_c_grpc_client_new(&co);
	test_assert(client_narrow != NULL);
	svc_narrow = protobuf_c_grpc_client_get_service_or_die(client_narrow, &example__greeter__svc_descriptor);
	co.io = test_loop_new_io(loop);
	co.status_registry = NULL;
	co.port = port_b;
	client_b = protobuf_c_grpc_client_new(&co);
	test_assert(client_b != NULL);
	svc_b = protobuf_c_grpc_client_get_service_or_die(client_b, &example__greeter__svc_descriptor);

	tio = test_loop_new_io(loop);
	tio->ref(tio);
	tick_timer = tio->timer_new(tio, tick, NULL);
	tio->timer_start(tio, tick_timer, 20);

	call(svc, &res[0], "bad", 0);
	call(svc, &res[1], "plain", 0);
	call(svc, &res[2], "fine", 0);
	call(svc, &res[3], "many", 1);
	call(svc_narrow, &res[4], "bad", 0);
	call(svc_b, &res[5], "thread", 0);
	call(svc, &res[6], "huge", 0);
	test_loop_run(loop);
	test_assert(test_loop_close(loop) == 0);
	protobuf_c_registry_free(narrow);
	return 0;
}
