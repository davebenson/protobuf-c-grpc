/*
 * Load for measuring a server: Stress.Lookup calls over many connections,
 * from one process and thread.
 *
 *   load PORT BOOK CONNECTIONS PENDING CALLS RATE
 *
 * It connects (one call on each connection, a few connections at a time),
 * writes "ready" and waits for a line "go". Then it makes CALLS calls, round
 * the connections: with RATE 0, keeping PENDING in flight on each; otherwise
 * starting RATE calls per second. It writes
 *   done completed=N errors=N seconds=F
 * and keeps the connections until its standard input ends.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <protobuf-c-grpc/protobuf-c-grpc.h>
#include <protobuf-c-grpc/protobuf-c-grpc-epoll.h>

#include "common.h"
#include "stress.svc.pb-c.h"

typedef struct {
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *service;
	int pending;
} Conn;

static ProtobufCGrpcEpollLoop *loop;
static ProtobufCGrpcIoSystem *io;
static Conn *conns;
static int n_conns, per_conn, n_warm, warming = 1, next_conn;
static long calls, issued, completed, errors;
static double rate;
static int64_t t_start;
static void *tick_timer;

static void
on_address(ProtobufCPushStream *responses, const ProtobufCMessage *message)
{
	(void) responses;
	(void) message;
}

/* The records arrive on a stream: how it finishes is for on_done(). */
static void
on_address_end(ProtobufCPushStream *responses)
{
	(void) responses;
}

static void
on_address_error(ProtobufCPushStream *responses, const ProtobufCError *error)
{
	(void) responses; (void) error;
}

static ProtobufCPushStream *
address_stream(void *data)
{
	ProtobufCPushStream *s = protobuf_c_push_stream_alloc(
		&stress__address__descriptor, NULL);

	if (s == NULL)
		abort();
	s->message = on_address;
	s->end = on_address_end;
	s->error = on_address_error;
	s->consumer_data = data;
	return s;
}

static void
call(Conn *c)
{
	Stress__Query q = STRESS__QUERY__INIT;
	const char *first, *last;

	query_for(++issued, &first, &last);
	q.id = issued;
	q.first_name = (char *) first;
	q.last_name = (char *) last;
	c->pending++;
	stress__stress__async_svc__lookup(c->service, &q, address_stream(c));
}

static void
on_done(const ProtobufCSvcMethodDescriptor *method,
	const ProtobufCGrpcCallStatus *call_status, void *user_data)
{
	ProtobufCErrorCode status = call_status->code;
	const char *message = call_status->message;

	Conn *c = user_data;

	(void) method;
	c->pending--;
	if (status != PROTOBUF_C_ERROR_OK && errors++ == 0)
		fprintf(stderr, "load: a call failed: %s\n", message ? message : "?");
	if (warming) {
		n_warm++;
		protobuf_c_grpc_epoll_loop_stop(loop);
		return;
	}
	if (++completed == calls)
		protobuf_c_grpc_epoll_loop_stop(loop);
	else if (rate == 0 && issued < calls)
		call(c);
}

/* the fixed rate: start the calls that are due */
static void
tick(void *arg)
{
	long due = (long) ((double) (now_ns() - t_start) / 1e9 * rate);

	(void) arg;
	if (due > calls)
		due = calls;
	/* no more than PENDING in flight on a connection (calls beyond what
	 * the server allows would fail): the rest wait for the next tick */
	while (issued < due && conns[next_conn].pending < per_conn) {
		call(&conns[next_conn]);
		next_conn = (next_conn + 1) % n_conns;
	}
	if (issued < calls)
		io->timer_start(io, tick_timer, 1);
}

int
main(int argc, char **argv)
{
	ProtobufCGrpcEpollOptions po = PROTOBUF_C_GRPC_EPOLL_OPTIONS_INIT;
	char line[16];
	int i, k;

	if (argc != 7 || load_book(argv[2]) != 0)
		return 2;
	n_conns = atoi(argv[3]);
	per_conn = atoi(argv[4]);
	calls = atol(argv[5]);
	rate = atof(argv[6]);
	loop = protobuf_c_grpc_epoll_loop_new();
	po.loop = loop;
	io = protobuf_c_grpc_io_system_new_epoll(&po);
	conns = calloc((size_t) n_conns, sizeof *conns);
	for (i = 0; i < n_conns; i++) {
		ProtobufCGrpcClientOptions o = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;

		o.host = "127.0.0.1";
		o.port = (unsigned) atoi(argv[1]);
		o.io = io;
		o.on_call_done = on_done;
		o.user_data = &conns[i];
		conns[i].client = protobuf_c_grpc_client_new(&o);
		if (conns[i].client == NULL)
			return 1;
		conns[i].service = protobuf_c_grpc_client_get_service(
			conns[i].client, &stress__stress__svc_descriptor);
		call(&conns[i]);
		/* not all at once: the server's listen queue is short */
		while (i + 1 - n_warm >= 32 || (i == n_conns - 1 && n_warm < n_conns))
			protobuf_c_grpc_epoll_loop_run(loop);
	}
	if (errors != 0)
		return 1;
	printf("ready\n");
	fflush(stdout);
	if (fgets(line, sizeof line, stdin) == NULL)
		return 1;

	warming = 0;
	issued = 0;
	t_start = now_ns();
	if (rate == 0) {
		for (k = 0; k < per_conn; k++)
			for (i = 0; i < n_conns && issued < calls; i++)
				call(&conns[i]);
	} else {
		tick_timer = io->timer_new(io, tick, NULL);
		io->timer_start(io, tick_timer, 1);
	}
	while (completed < calls)
		protobuf_c_grpc_epoll_loop_run(loop);
	printf("done completed=%ld errors=%ld seconds=%.6f\n", completed, errors,
	       (double) (now_ns() - t_start) / 1e9);
	fflush(stdout);
	while (fgets(line, sizeof line, stdin) != NULL)
		;
	return errors != 0;	/* the exit closes the connections */
}
