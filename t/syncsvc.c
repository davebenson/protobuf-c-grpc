/*
 * A service of the generated synchronous kind (ProtobufCSyncSvc): the handlers of a
 * Example__Greeter__SyncSvc called through the generated helpers, with no network
 * between them. What a handler returns, fills in as an error, or leaves out; the three
 * kinds of streaming; a method that is not implemented; a caller that gets the
 * arguments wrong; and how the service and what it returns are released.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-synchronous.h"
#include "greeter.svc.pb-c.h"

/* ---- messages ---- */

static Example__HelloRequest *
new_request(const char *name)
{
	Example__HelloRequest *r = malloc(sizeof *r);

	test_assert(r != NULL);
	example__hello_request__init(r);
	r->name = strdup(name);
	test_assert(r->name != NULL);
	return r;
}

static Example__HelloReply *
new_reply(const char *text)
{
	Example__HelloReply *r = malloc(sizeof *r);

	test_assert(r != NULL);
	example__hello_reply__init(r);
	r->message = strdup(text);
	test_assert(r->message != NULL);
	return r;
}

/* ---- a stream that makes `n` messages, of one kind of message or the other ---- */

typedef struct {
	int next, n;
	int is_reply;
	int *closed;		/* set when the stream is closed (NULL: nobody asks) */
} Source;

static ProtobufCPullResult
source_get(ProtobufCPullStream *s, ProtobufCMessage **out, ProtobufCError *error)
{
	Source *src = s->producer_data;
	char text[32];

	(void) error;
	if (src->next >= src->n)
		return PROTOBUF_C_PULL_END;
	snprintf(text, sizeof text, "m%d", src->next++);
	*out = src->is_reply ? (ProtobufCMessage *) new_reply(text)
			     : (ProtobufCMessage *) new_request(text);
	return PROTOBUF_C_PULL_MESSAGE;
}

static void
source_free_message(ProtobufCPullStream *s, ProtobufCMessage *m)
{
	(void) s;
	protobuf_c_message_free_unpacked(m, NULL);
}

static void
source_destroy(ProtobufCPullStream *s)
{
	Source *src = s->producer_data;

	if (src->closed != NULL)
		(*src->closed)++;
	free(src);
}

static ProtobufCPullStream *
make_stream(int n, int is_reply, int *closed)
{
	ProtobufCPullStream *s = protobuf_c_pull_stream_alloc(
		is_reply ? &example__hello_reply__descriptor : &example__hello_request__descriptor, NULL);
	Source *src = calloc(1, sizeof *src);

	test_assert(s != NULL && src != NULL);
	src->n = n;
	src->is_reply = is_reply;
	src->closed = closed;
	s->get_message = source_get;
	s->free_message = source_free_message;
	s->producer_data = src;
	s->producer_destroy = source_destroy;
	return s;
}

/* ---- the service ---- */

static int n_requests_closed;
static int n_destroyed;

static Example__HelloReply *
greeter_say_hello(Example__Greeter__SyncSvc *s, const Example__HelloRequest *in, ProtobufCError *error)
{
	char text[128];

	(void) s;
	if (strcmp(in->name, "missing") == 0) {
		/* a message that the handler does not own: the caller gets a copy */
		error->code = PROTOBUF_C_ERROR_NOT_FOUND;
		error->message = "no such name";
		return NULL;
	}
	if (strcmp(in->name, "owned") == 0) {
		error->code = PROTOBUF_C_ERROR_FAILED_PRECONDITION;
		error->message = strdup("an owned message");
		error->flags |= PROTOBUF_C_ERROR_FLAG_MESSAGE_OWNED;
		return NULL;
	}
	if (strcmp(in->name, "silent") == 0)
		return NULL;			/* no response and no error */
	snprintf(text, sizeof text, "hello, %s", in->name);
	return new_reply(text);
}

static ProtobufCPullStream *
greeter_say_hello_many(Example__Greeter__SyncSvc *s, const Example__HelloRequest *in)
{
	(void) s;
	if (strcmp(in->name, "nostream") == 0)
		return NULL;
	return make_stream((int) strlen(in->name), 1, NULL);	/* one reply for each letter */
}

static Example__HelloReply *
greeter_collect(Example__Greeter__SyncSvc *s, ProtobufCPullStream *requests, ProtobufCError *error)
{
	ProtobufCMessage *m;
	ProtobufCError e = PROTOBUF_C_ERROR_INIT;
	ProtobufCPullResult r;
	char text[64];
	int n = 0;

	(void) s;
	while ((r = protobuf_c_pull_stream_get_message(requests, &m, &e)) == PROTOBUF_C_PULL_MESSAGE) {
		n++;
		protobuf_c_pull_stream_free_message(requests, m);
	}
	test_assert(r == PROTOBUF_C_PULL_END);
	protobuf_c_pull_stream_close(requests);		/* the callee closes it */
	if (n > 5) {
		error->code = PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
		error->message = "too many";
		return NULL;
	}
	snprintf(text, sizeof text, "got %d", n);
	return new_reply(text);
}

static void
greeter_destroy(Example__Greeter__SyncSvc *s)
{
	(void) s;
	n_destroyed++;
}

/* ---- helpers ---- */

static void
expect_reply(ProtobufCSyncSvc *svc, Example__HelloReply *reply, const char *text)
{
	test_assert(reply != NULL);
	test_assert(strcmp(reply->message, text) == 0);
	protobuf_c_sync_svc_free_message(svc, &reply->base);
}

/* ---- the tests ---- */

static void
test_unary(Example__Greeter__SyncSvc *g)
{
	ProtobufCSyncSvc *svc = &g->base;
	Example__HelloRequest *req;
	Example__HelloReply *reply;
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;

	req = new_request("world");
	reply = example__greeter__sync_svc__say_hello(svc, req, &error);
	test_assert(error.code == PROTOBUF_C_ERROR_OK);
	expect_reply(svc, reply, "hello, world");
	protobuf_c_message_free_unpacked(&req->base, NULL);

	/* an error with a message that the handler does not own: it is copied */
	req = new_request("missing");
	reply = example__greeter__sync_svc__say_hello(svc, req, &error);
	test_assert(reply == NULL && error.code == PROTOBUF_C_ERROR_NOT_FOUND);
	test_assert(error.message != NULL && strcmp(error.message, "no such name") == 0);
	test_assert(error.flags & PROTOBUF_C_ERROR_FLAG_MESSAGE_OWNED);
	protobuf_c_error_clear(&error);
	protobuf_c_message_free_unpacked(&req->base, NULL);

	/* and one that it does */
	req = new_request("owned");
	reply = example__greeter__sync_svc__say_hello(svc, req, &error);
	test_assert(reply == NULL && error.code == PROTOBUF_C_ERROR_FAILED_PRECONDITION);
	test_assert(strcmp(error.message, "an owned message") == 0);
	protobuf_c_error_clear(&error);
	protobuf_c_message_free_unpacked(&req->base, NULL);

	/* neither a response nor an error: the service's mistake */
	req = new_request("silent");
	reply = example__greeter__sync_svc__say_hello(svc, req, &error);
	test_assert(reply == NULL && error.code == PROTOBUF_C_ERROR_INTERNAL);
	protobuf_c_error_clear(&error);
	protobuf_c_message_free_unpacked(&req->base, NULL);
}

static void
test_server_streaming(Example__Greeter__SyncSvc *g)
{
	ProtobufCSyncSvc *svc = &g->base;
	Example__HelloRequest *req = new_request("abc");
	ProtobufCPullStream *s;
	ProtobufCMessage *m;
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	int n = 0;

	s = example__greeter__sync_svc__say_hello_many(svc, req);
	test_assert(s != NULL);
	while (protobuf_c_pull_stream_get_message(s, &m, &error) == PROTOBUF_C_PULL_MESSAGE) {
		n++;
		protobuf_c_pull_stream_free_message(s, m);
	}
	test_assert(n == 3);
	protobuf_c_pull_stream_close(s);

	/* the caller may stop early: closing is all it takes */
	s = example__greeter__sync_svc__say_hello_many(svc, req);
	test_assert(protobuf_c_pull_stream_get_message(s, &m, &error) == PROTOBUF_C_PULL_MESSAGE);
	protobuf_c_pull_stream_free_message(s, m);
	protobuf_c_pull_stream_close(s);
	protobuf_c_message_free_unpacked(&req->base, NULL);

	/* a handler with no stream to give: the stream fails at once */
	req = new_request("nostream");
	s = example__greeter__sync_svc__say_hello_many(svc, req);
	test_assert(s != NULL);
	test_assert(protobuf_c_pull_stream_get_message(s, &m, &error) == PROTOBUF_C_PULL_ERROR);
	test_assert(error.code == PROTOBUF_C_ERROR_INTERNAL);
	protobuf_c_pull_stream_close(s);
	protobuf_c_message_free_unpacked(&req->base, NULL);
}

static void
test_client_streaming(Example__Greeter__SyncSvc *g)
{
	ProtobufCSyncSvc *svc = &g->base;
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	Example__HelloReply *reply;

	n_requests_closed = 0;
	reply = example__greeter__sync_svc__collect(svc, make_stream(3, 0, &n_requests_closed), &error);
	test_assert(error.code == PROTOBUF_C_ERROR_OK);
	expect_reply(svc, reply, "got 3");
	test_assert(n_requests_closed == 1);		/* closed by the handler, once */

	reply = example__greeter__sync_svc__collect(svc, make_stream(9, 0, &n_requests_closed), &error);
	test_assert(reply == NULL && error.code == PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED);
	protobuf_c_error_clear(&error);
	test_assert(n_requests_closed == 2);
}

/* a service with only one method: the others say so, and still close what they were given */
static void
test_unimplemented(void)
{
	Example__Greeter__SyncSvc part;
	ProtobufCSyncSvc *svc = &part.base;
	Example__HelloRequest *req = new_request("x");
	ProtobufCPullStream *s;
	ProtobufCMessage *m;
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	Example__HelloReply *reply;

	/* the generated init leaves the methods empty: nothing is implemented */
	example__greeter__sync_svc_init(&part, greeter_destroy);
	reply = example__greeter__sync_svc__say_hello(svc, req, &error);
	test_assert(reply == NULL && error.code == PROTOBUF_C_ERROR_UNIMPLEMENTED);
	protobuf_c_error_clear(&error);
	s = example__greeter__sync_svc__say_hello_many(svc, req);
	test_assert(s != NULL);
	test_assert(protobuf_c_pull_stream_get_message(s, &m, &error) == PROTOBUF_C_PULL_ERROR);
	test_assert(error.code == PROTOBUF_C_ERROR_UNIMPLEMENTED);
	protobuf_c_pull_stream_close(s);
	n_requests_closed = 0;
	reply = example__greeter__sync_svc__collect(svc, make_stream(2, 0, &n_requests_closed), &error);
	test_assert(reply == NULL && error.code == PROTOBUF_C_ERROR_UNIMPLEMENTED);
	protobuf_c_error_clear(&error);
	test_assert(n_requests_closed == 1);
	protobuf_c_message_free_unpacked(&req->base, NULL);
}

/* a caller that gets it wrong is told, and nothing leaks */
static void
test_bad_calls(Example__Greeter__SyncSvc *g)
{
	ProtobufCSyncSvc *svc = &g->base;
	Example__HelloRequest *req = new_request("x");
	Example__HelloReply *wrong = new_reply("not a request");
	ProtobufCSvcDescriptor other = example__greeter__svc_descriptor;	/* a copy: another address */
	ProtobufCSyncCallResult result = { PROTOBUF_C_ERROR_INIT, NULL };
	ProtobufCSyncInvokeData data = { sizeof(ProtobufCSyncInvokeData), 0, &req->base, NULL, &result, NULL };
	ProtobufCPullStream *responses = NULL;

	/* a service of another kind */
	protobuf_c_sync_svc_invoke(svc, &other, &data);
	test_assert(result.error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT && result.response == NULL);
	protobuf_c_error_clear(&result.error);

	/* a method that is not there */
	data.method_index = 99;
	protobuf_c_sync_svc_invoke(svc, &example__greeter__svc_descriptor, &data);
	test_assert(result.error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	protobuf_c_error_clear(&result.error);

	/* an input of the wrong type */
	data.method_index = 0;
	data.input = &wrong->base;
	protobuf_c_sync_svc_invoke(svc, &example__greeter__svc_descriptor, &data);
	test_assert(result.error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	protobuf_c_error_clear(&result.error);

	/* nowhere to put the outcome: refused, and no crash */
	data.input = &req->base;
	data.result = NULL;
	protobuf_c_sync_svc_invoke(svc, &example__greeter__svc_descriptor, &data);

	/* a server-streaming method with the wrong input, which reports by a failed stream */
	data.method_index = 1;
	data.input = &wrong->base;
	data.responses = &responses;
	protobuf_c_sync_svc_invoke(svc, &example__greeter__svc_descriptor, &data);
	test_assert(responses != NULL);
	{
		ProtobufCMessage *m;
		ProtobufCError error = PROTOBUF_C_ERROR_INIT;

		test_assert(protobuf_c_pull_stream_get_message(responses, &m, &error) == PROTOBUF_C_PULL_ERROR);
		test_assert(error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
		protobuf_c_pull_stream_close(responses);
	}
	protobuf_c_message_free_unpacked(&wrong->base, NULL);
	protobuf_c_message_free_unpacked(&req->base, NULL);
}

static void
async_destroyed(Example__Greeter__AsyncSvc *s)
{
	(void) s;
	n_destroyed += 10;
}

int
main(void)
{
	Example__Greeter__SyncSvc greeter = EXAMPLE__GREETER__SYNC_SVC_INIT(greeter_);
	Example__Greeter__AsyncSvc async;

	greeter.base.destroy = (void (*)(ProtobufCSyncSvc *)) greeter_destroy;
	test_unary(&greeter);
	test_server_streaming(&greeter);
	test_client_streaming(&greeter);
	test_unimplemented();
	test_bad_calls(&greeter);

	/* the services are destroyed through their base */
	test_assert(n_destroyed == 0);
	protobuf_c_sync_svc_destroy(&greeter.base);
	test_assert(n_destroyed == 1);
	example__greeter__async_svc_init(&async, async_destroyed);
	protobuf_c_async_svc_destroy(&async.base);
	test_assert(n_destroyed == 11);
	puts("syncsvc: ok");
	return 0;
}
