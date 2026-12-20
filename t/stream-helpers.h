/*
 * The caller's side of streams, for tests.
 *
 * test_responses() makes a stream of responses that reports to a function of
 * the shape of ProtobufCAsyncSvcClosure: each message as (message, NULL), end() as
 * (NULL, NULL), and error() as (NULL, error).
 *
 * A TestUp holds a stream of requests, to be made before the call, and notes
 * whether the call has said that it wants no more.
 */
#ifndef STREAM_HELPERS_H
#define STREAM_HELPERS_H

#include <protobuf-c-grpc/protobuf-c-grpc-svc.h>

#include "t/test-assert.h"

typedef struct {
	ProtobufCAsyncSvcClosure func;
	void *data;
} TestResponses;

static inline void
test_responses_message(ProtobufCPushStream *s, const ProtobufCMessage *m)
{
	TestResponses *r = s->consumer_data;

	r->func(m, NULL, r->data);
}

static inline void
test_responses_end(ProtobufCPushStream *s)
{
	TestResponses *r = s->consumer_data;

	r->func(NULL, NULL, r->data);
}

static inline void
test_responses_error(ProtobufCPushStream *s, const ProtobufCError *error)
{
	TestResponses *r = s->consumer_data;

	r->func(NULL, error, r->data);
}

static inline void
test_responses_destroy(ProtobufCPushStream *s)
{
	free(s->consumer_data);
}

static inline ProtobufCPushStream *
test_responses(const ProtobufCMessageDescriptor *desc, ProtobufCAsyncSvcClosure func,
	       void *data)
{
	ProtobufCPushStream *s = protobuf_c_push_stream_alloc(desc, NULL);
	TestResponses *r = malloc(sizeof(*r));

	test_assert(s != NULL && r != NULL);
	r->func = func;
	r->data = data;
	s->message = test_responses_message;
	s->end = test_responses_end;
	s->error = test_responses_error;
	s->consumer_data = r;
	s->consumer_destroy = test_responses_destroy;
	return s;
}

typedef struct {
	ProtobufCPushStream *stream;
	int over;			/* its cancel() has been called */
} TestUp;

static inline void
test_up_cancel(ProtobufCPushStream *s)
{
	((TestUp *) s->producer_data)->over = 1;
}

static inline TestUp *
test_up(const ProtobufCMessageDescriptor *desc)
{
	TestUp *up = calloc(1, sizeof(*up));

	test_assert(up != NULL);
	up->stream = protobuf_c_push_stream_alloc(desc, NULL);
	test_assert(up->stream != NULL);
	up->stream->cancel = test_up_cancel;
	up->stream->producer_data = up;
	return up;
}

/* Write a message; false if the call has said it wants no more. */
static inline int
test_send(TestUp *up, const ProtobufCMessage *m)
{
	test_assert(protobuf_c_push_stream_message(up->stream, m));
	return !up->over;
}

/* Finish normally, and release; false if the call had stopped listening. */
static inline int
test_end(TestUp *up)
{
	int ok;

	protobuf_c_push_stream_end(up->stream);
	ok = !up->over;
	free(up);
	return ok;
}

/* Give up on the call, and release. */
static inline void
test_abort(TestUp *up)
{
	ProtobufCError error =
		PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_CANCELLED,
				      "given up");

	protobuf_c_push_stream_error(up->stream, &error);
	free(up);
}

#endif
