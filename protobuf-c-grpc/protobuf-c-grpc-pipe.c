/* See protobuf-c-grpc-pipe.h. */
#include <stdbool.h>
#include <stdlib.h>

#include "protobuf-c-grpc-pipe.h"

/* how many messages to move before letting the loop do other things */
#define BATCH 32

typedef struct {
	ProtobufCPullStream *source;
	ProtobufCPushStream *sink;
	ProtobufCGrpcScheduleFunc schedule;
	void *data;
	bool paused;		/* by the sink's consumer */
	bool cancelled;		/* by the same */
	bool blocked;		/* the source: wait for ready() */
	bool scheduled;		/* a call of pipe_run() is on its way */
	bool running;		/* inside pipe_run() */
} Pipe;

static void pipe_run(void *arg);

static void
pipe_schedule(Pipe *p)
{
	if (p->scheduled || p->running)
		return;			/* it looks again by itself */
	p->scheduled = true;
	if (p->schedule(p->data, pipe_run, p) != 0)
		p->scheduled = false;
}

/* ---- as the producer of the sink: nothing is written from in here ---- */

static void
pipe_pause(ProtobufCPushStream *sink, protobuf_c_boolean paused)
{
	Pipe *p = sink->producer_data;

	p->paused = paused != 0;
	if (!paused)
		pipe_schedule(p);
}

static void
pipe_cancel(ProtobufCPushStream *sink)
{
	Pipe *p = sink->producer_data;

	p->cancelled = true;
	pipe_schedule(p);
}

/* ---- as the consumer of the source ---- */

static void
pipe_ready(ProtobufCPullStream *source)
{
	Pipe *p = source->consumer_data;

	p->blocked = false;
	pipe_schedule(p);
}

/* The sink is finished (error NULL: end()), the source closed, and all freed.
 * The error may be the source's, so the sink hears it first. */
static void
pipe_finish(Pipe *p, const ProtobufCError *error)
{
	if (error == NULL)
		protobuf_c_push_stream_end(p->sink);
	else
		protobuf_c_push_stream_error(p->sink, error);
	protobuf_c_pull_stream_close(p->source);
	free(p);
}

static void
pipe_run(void *arg)
{
	static const ProtobufCError cancelled =
		PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_CANCELLED,
				      "cancelled");
	static const ProtobufCError wrong_type =
		PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_INTERNAL,
				      "wrong message type");
	Pipe *p = arg;
	int n;

	p->scheduled = false;
	p->running = true;	/* pause() and cancel() only note things */
	for (n = 0; ; n++) {
		ProtobufCMessage *message;
		ProtobufCError error;
		bool sent;

		if (p->cancelled) {
			pipe_finish(p, &cancelled);
			return;
		}
		if (p->paused || p->blocked)
			break;
		if (n == BATCH) {
			p->running = false;
			pipe_schedule(p);
			return;
		}
		switch (protobuf_c_pull_stream_get_message(p->source, &message,
							   &error)) {
		case PROTOBUF_C_PULL_MESSAGE:
			sent = protobuf_c_push_stream_message(p->sink, message);
			protobuf_c_pull_stream_free_message(p->source, message);
			if (!sent) {
				pipe_finish(p, &wrong_type);
				return;
			}
			break;
		case PROTOBUF_C_PULL_BLOCKED:
			p->blocked = true;
			break;
		case PROTOBUF_C_PULL_END:
			pipe_finish(p, NULL);
			return;
		case PROTOBUF_C_PULL_ERROR:
			pipe_finish(p, &error);
			return;
		}
	}
	p->running = false;
}

int
protobuf_c_grpc_schedule_post(void *data, void (*func)(void *), void *arg)
{
	ProtobufCGrpcIoSystem *io = data;

	return io->post != NULL ? io->post(io, func, arg) : -1;
}

int
protobuf_c_grpc_pipe(ProtobufCPullStream *source, ProtobufCPushStream *sink,
		      ProtobufCGrpcScheduleFunc schedule, void *data)
{
	Pipe *p;

	if (source == NULL || sink == NULL || schedule == NULL ||
	    source->descriptor != sink->descriptor)
		return -1;
	p = calloc(1, sizeof(*p));
	if (p == NULL)
		return -1;
	p->source = source;
	p->sink = sink;
	p->schedule = schedule;
	p->data = data;
	p->scheduled = true;
	if (schedule(data, pipe_run, p) != 0) {
		free(p);
		return -1;
	}
	source->ready = pipe_ready;
	source->consumer_data = p;
	sink->pause = pipe_pause;
	sink->cancel = pipe_cancel;
	sink->producer_data = p;
	return 0;
}

/* ------------------------------------------------------------------ */
/* all at once */

static void
copy_cancel(ProtobufCPushStream *sink)
{
	*(bool *) sink->producer_data = true;
}

void
protobuf_c_grpc_copy(ProtobufCPullStream *source, ProtobufCPushStream *sink)
{
	ProtobufCError error =
		PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_CANCELLED,
				      "cancelled");
	ProtobufCError failure;
	bool cancelled = false;
	bool ended = false;

	sink->cancel = copy_cancel;
	sink->producer_data = &cancelled;
	while (!cancelled && !ended) {
		ProtobufCMessage *message;
		ProtobufCPullResult r = protobuf_c_pull_stream_get_message(
			source, &message, &failure);

		if (r == PROTOBUF_C_PULL_MESSAGE) {
			bool sent = protobuf_c_push_stream_message(sink,
								   message);

			protobuf_c_pull_stream_free_message(source, message);
			if (sent)
				continue;
			error.code = PROTOBUF_C_ERROR_INTERNAL;
			error.message = "wrong message type";
		} else if (r == PROTOBUF_C_PULL_END) {
			ended = true;
			continue;
		} else if (r == PROTOBUF_C_PULL_ERROR) {
			error = failure;
		} else {
			error.code = PROTOBUF_C_ERROR_FAILED_PRECONDITION;
			error.message = "the source would block";
		}
		break;
	}
	/* the error may be the source's, so the sink hears it first */
	if (ended)
		protobuf_c_push_stream_end(sink);
	else
		protobuf_c_push_stream_error(sink, &error);
	protobuf_c_pull_stream_close(source);
}
