/*
 * Message compression: gzip, deflate (the zlib plugin) and the others between a
 * client and a server, in both directions: which algorithm is chosen (the best,
 * as the sender ranks them, of those the other side accepts), when a client has
 * learned what the server accepts, force and none (for a client, a caller, a
 * server and a handler), and the limit on what a message expands to. Runs on
 * every I/O backend.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-zlib.h"
#ifdef HAVE_ZSTD
#include "protobuf-c-grpc/protobuf-c-grpc-zstd.h"
#endif
#ifdef HAVE_SNAPPY
#include "protobuf-c-grpc/protobuf-c-grpc-snappy.h"
#endif
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"

#define M_DEF PROTOBUF_C_GRPC_COMPRESSION_DEFAULT
#define M_AUTO PROTOBUF_C_GRPC_COMPRESSION_AUTO
#define M_FORCE_FIRST PROTOBUF_C_GRPC_COMPRESSION_FORCE_FIRST
#define M_FORCE PROTOBUF_C_GRPC_COMPRESSION_FORCE
#define M_NONE PROTOBUF_C_GRPC_COMPRESSION_NONE
#define OK PROTOBUF_C_ERROR_OK

/* ---- compressors that count what they do ---- */

typedef struct Algo {
	ProtobufCGrpcCompressor k;
	const ProtobufCGrpcCompressor *real;
	int compressed, decompressed;
} Algo;

static int
count_compress(void *data, const uint8_t *in, size_t n, uint8_t **out, size_t *out_len)
{
	Algo *a = data;

	a->compressed++;
	return a->real->compress(a->real->data, in, n, out, out_len);
}

static int
count_decompress(void *data, const uint8_t *in, size_t n, size_t max,
		 uint8_t **out, size_t *out_len)
{
	Algo *a = data;

	a->decompressed++;
	return a->real->decompress(a->real->data, in, n, max, out, out_len);
}

static void
algo_init(Algo *a, const ProtobufCGrpcCompressor *real)
{
	memset(a, 0, sizeof *a);
	a->real = real;
	a->k.name = real->name;
	a->k.data = a;
	a->k.compress = count_compress;
	a->k.decompress = count_decompress;
}

/* ---- the Greeter: replies with the name, so a big request is a big reply ---- */

static int handler_set_none;		/* the handler asks for no compression */
static int handler_set_rv = -1;

static void
greeter_say_hello(Example__Greeter_AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply_AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	char *text = malloc(strlen(req->name) + 16);

	(void) s;
	if (handler_set_none)
		handler_set_rv = protobuf_c_grpc_server_call_set_compression(
			protobuf_c_grpc_current_call(&req->base),
			PROTOBUF_C_GRPC_COMPRESSION_NONE);
	sprintf(text, "Hello, %s!", req->name);
	reply.message = text;
	cl(&reply, NULL, d);
	free(text);
}

static void
greeter_say_hello_many(Example__Greeter_AsyncSvc *s, const Example__HelloRequest *req,
		       ProtobufCPushStream *responses)
{
	(void) s; (void) req;
	protobuf_c_push_stream_end(responses);
}

static void
greeter_collect(Example__Greeter_AsyncSvc *s, ProtobufCPushStream *requests,
		Example__HelloReply_AsyncSvcClosure cl, void *d)
{
	(void) s;
	protobuf_c_push_stream_discard(requests);
	cl(NULL, NULL, d);
}

static Example__Greeter_AsyncSvc greeter;

/* ---- calls, one after another on one client ---- */

#define MAX_ALGOS 4
#define MAX_CALLS 6

typedef struct Side {
	Algo algo[MAX_ALGOS];			/* in priority order: best first */
	size_t n;
	const ProtobufCGrpcCompressor *list[MAX_ALGOS];
	ProtobufCGrpcCompressionMode mode;	/* of the options */
	size_t max_message_size;		/* of a server */
} Side;

typedef struct Spec {
	size_t name_len;			/* 'a's: compresses very well */
	ProtobufCGrpcCompressionMode mode;	/* of the caller */
} Spec;

/* the counters after a call: c is the client's, s the server's, by place in
 * their lists */
typedef struct Snap {
	int cc[MAX_ALGOS], cd[MAX_ALGOS], sc[MAX_ALGOS], sd[MAX_ALGOS];
	int status;
	bool replied;
	size_t reply_len;
} Snap;

typedef struct Run {
	TestLoop *loop;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *svc;
	ProtobufCGrpcIoSystem *tio;
	void *timer;
	Side *cs, *ss;
	const Spec *specs;
	size_t n_specs, next;
	Snap snap[MAX_CALLS];
	bool replied;
	size_t reply_len;
} Run;

static void
side_init(Side *s, size_t n, const ProtobufCGrpcCompressor *const *real,
	  ProtobufCGrpcCompressionMode mode)
{
	size_t i;

	memset(s, 0, sizeof *s);
	s->n = n;
	for (i = 0; i < n; i++) {
		algo_init(&s->algo[i], real[i]);
		s->list[i] = &s->algo[i].k;
	}
	s->mode = mode;
}

static void
on_reply(const Example__HelloReply *reply, const ProtobufCError *error, void *d)
{
	Run *r = d;

	(void) error;
	if (reply != NULL) {
		r->replied = true;
		r->reply_len = strlen(reply->message);
	}
}

/* the last thing of a call: what the counters say, and then the next call */
static void
on_status(const ProtobufCGrpcCallStatus *st, void *d)
{
	Run *r = d;
	Snap *sn = &r->snap[r->next];
	size_t i;

	for (i = 0; i < MAX_ALGOS; i++) {
		sn->cc[i] = r->cs->algo[i].compressed;
		sn->cd[i] = r->cs->algo[i].decompressed;
		sn->sc[i] = r->ss->algo[i].compressed;
		sn->sd[i] = r->ss->algo[i].decompressed;
	}
	sn->status = st->code;
	sn->replied = r->replied;
	sn->reply_len = r->reply_len;
	r->next++;
	r->tio->timer_start(r->tio, r->timer, 0);
}

static void
issue(Run *r)
{
	const Spec *sp = &r->specs[r->next];
	ProtobufCGrpcClientCaller caller;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	char *name = malloc(sp->name_len + 1);

	memset(name, 'a', sp->name_len);
	name[sp->name_len] = 0;
	req.name = name;
	r->replied = false;
	r->reply_len = 0;
	test_assert(protobuf_c_grpc_client_caller_init(&caller, r->svc) == 0);
	caller.compression = sp->mode;
	caller.status = on_status;
	caller.data = r;
	example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, r);
	free(name);
}

static void
step_cb(void *d)
{
	Run *r = d;

	if (r->next < r->n_specs) {
		issue(r);
		return;
	}
	protobuf_c_grpc_client_free(r->client);
	protobuf_c_grpc_server_free(r->server);
	r->tio->timer_free(r->tio, r->timer);
	r->tio->destroy(r->tio);
}

static void
run_calls(Run *r, Side *cs, Side *ss, const Spec *specs, size_t n)
{
	ProtobufCAsyncSvc *services[] = { &greeter.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	unsigned port = test_free_port();

	memset(r, 0, sizeof *r);
	r->cs = cs;
	r->ss = ss;
	r->specs = specs;
	r->n_specs = n;
	r->loop = test_loop_new();
	so.services = services;
	so.n_services = 1;
	so.io = test_loop_new_io(r->loop);
	so.compressors = ss->list;
	so.n_compressors = ss->n;
	so.compression = ss->mode;
	so.max_message_size = ss->max_message_size;
	r->server = protobuf_c_grpc_server_new(&so);
	test_assert(r->server != NULL);
	test_assert(protobuf_c_grpc_server_listen(r->server, "127.0.0.1", port) == 0);

	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(r->loop);
	co.compressors = cs->list;
	co.n_compressors = cs->n;
	co.compression = cs->mode;
	r->client = protobuf_c_grpc_client_new(&co);
	test_assert(r->client != NULL);
	r->svc = protobuf_c_grpc_client_get_service(r->client,
						     &example__greeter__svc_descriptor);

	r->tio = test_loop_new_io(r->loop);
	r->tio->ref(r->tio);
	r->timer = r->tio->timer_new(r->tio, step_cb, r);
	issue(r);
	test_loop_run(r->loop);
	test_assert(test_loop_close(r->loop) == 0);
	test_assert(r->next == n);
}

/* what a call added to a counter */
#define DELTA(r, call, field, alg) \
	((r)->snap[call].field[alg] - ((call) > 0 ? (r)->snap[(call) - 1].field[alg] : 0))

int
main(void)
{
	const ProtobufCGrpcCompressor *G = &protobuf_c_grpc_zlib_gzip;
	const ProtobufCGrpcCompressor *D = &protobuf_c_grpc_zlib_deflate;
	const ProtobufCGrpcCompressor *gd[2], *dg[2], *only_g[1], *only_d[1];
	Side cs, ss;
	Run r;

	gd[0] = G; gd[1] = D;
	dg[0] = D; dg[1] = G;
	only_g[0] = G;
	only_d[0] = D;
	greeter = (Example__Greeter_AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);

	/* the plugin by itself: a round trip, the limit, and corrupt data */
	{
		uint8_t *z = NULL, *back = NULL;
		size_t zlen = 0, backlen = 0;
		uint8_t text[5000];
		const ProtobufCGrpcCompressor *const all[] = {
			&protobuf_c_grpc_zlib_gzip, &protobuf_c_grpc_zlib_deflate,
#ifdef HAVE_ZSTD
			&protobuf_c_grpc_zstd,
#endif
#ifdef HAVE_SNAPPY
			&protobuf_c_grpc_snappy,
#endif
		};
		size_t k;

		memset(text, 'x', sizeof text);
		for (k = 0; k < sizeof all / sizeof all[0]; k++) {
			const ProtobufCGrpcCompressor *c = all[k];

			test_assert(c->compress(c->data, text, sizeof text, &z, &zlen) == 0);
			test_assert(zlen < sizeof text / 4);	/* snappy is the weakest, at about 1/20 */
			test_assert(c->decompress(c->data, z, zlen, sizeof text, &back, &backlen) == 0);
			test_assert(backlen == sizeof text && memcmp(back, text, backlen) == 0);
			free(back);
			/* exactly the limit passes, one less does not */
			test_assert(c->decompress(c->data, z, zlen, sizeof text - 1, &back, &backlen)
				    == PROTOBUF_C_GRPC_COMPRESS_TOO_LARGE);
			test_assert(c->decompress(c->data, z, zlen - 3, sizeof text, &back, &backlen)
				    == PROTOBUF_C_GRPC_COMPRESS_ERROR);	/* cut short */
			z[zlen / 2] ^= 0x55;
			if (c->decompress(c->data, z, zlen, sizeof text, &back, &backlen) == 0)
				free(back);	/* a flipped byte may still be valid data */
			free(z);
			/* nothing at all */
			test_assert(c->compress(c->data, text, 0, &z, &zlen) == 0);
			test_assert(c->decompress(c->data, z, zlen, 10, &back, &backlen) == 0 && backlen == 0);
			free(z);
			free(back);
		}
	}

	/* The first call goes as it is (the server's list is not known); then both
	 * ways are compressed, in the best that the other accepts: gzip, as both
	 * rank it first. A short message is not compressed. */
	{
		static const Spec specs[] = { { 10000, M_DEF }, { 10000, M_DEF }, { 10, M_DEF } };

		side_init(&cs, 2, gd, M_DEF);
		side_init(&ss, 2, gd, M_DEF);
		run_calls(&r, &cs, &ss, specs, 3);
		test_assert(r.snap[0].status == OK && r.snap[0].replied && r.snap[0].reply_len == 10008);
		test_assert(DELTA(&r, 0, cc, 0) == 0 && DELTA(&r, 0, sd, 0) == 0);	/* request: not yet */
		test_assert(DELTA(&r, 0, sc, 0) == 1 && DELTA(&r, 0, cd, 0) == 1);	/* response: gzip */
		test_assert(r.snap[1].status == OK && r.snap[1].reply_len == 10008);
		test_assert(DELTA(&r, 1, cc, 0) == 1 && DELTA(&r, 1, sd, 0) == 1);	/* request: gzip */
		test_assert(DELTA(&r, 1, sc, 0) == 1 && DELTA(&r, 1, cd, 0) == 1);
		test_assert(r.snap[2].status == OK && r.snap[2].reply_len == 18);
		test_assert(DELTA(&r, 2, cc, 0) + DELTA(&r, 2, sc, 0) == 0);	/* too short */
		puts("compress: negotiation ok");
	}

	/* Each sender's own priority: the client ranks deflate first, the server
	 * gzip: requests go in deflate, responses in gzip. */
	{
		static const Spec specs[] = { { 10000, M_DEF }, { 10000, M_DEF } };

		side_init(&cs, 2, dg, M_DEF);
		side_init(&ss, 2, gd, M_DEF);
		run_calls(&r, &cs, &ss, specs, 2);
		test_assert(DELTA(&r, 1, cc, 0) == 1 && DELTA(&r, 1, cc, 1) == 0);	/* deflate */
		test_assert(DELTA(&r, 1, sd, 1) == 1 && DELTA(&r, 1, sd, 0) == 0);
		test_assert(DELTA(&r, 1, sc, 0) == 1 && DELTA(&r, 1, sc, 1) == 0);	/* gzip */
		test_assert(DELTA(&r, 1, cd, 1) == 1 && DELTA(&r, 1, cd, 0) == 0);
		puts("compress: priority ok");
	}

	/* Only what both have: the server reads deflate alone. */
	{
		static const Spec specs[] = { { 10000, M_DEF }, { 10000, M_DEF } };

		side_init(&cs, 2, gd, M_DEF);
		side_init(&ss, 1, only_d, M_DEF);
		run_calls(&r, &cs, &ss, specs, 2);
		test_assert(DELTA(&r, 0, sc, 0) == 1 && DELTA(&r, 0, cd, 1) == 1);	/* deflate back */
		test_assert(DELTA(&r, 1, cc, 1) == 1 && DELTA(&r, 1, cc, 0) == 0);
		test_assert(DELTA(&r, 1, sd, 0) == 1 && r.snap[1].status == OK);
		puts("compress: common algorithms ok");
	}

	/* Forced for the first call: it is compressed, though the server is not known yet. */
	{
		static const Spec specs[] = { { 10000, M_DEF } };

		side_init(&cs, 2, gd, M_FORCE_FIRST);
		side_init(&ss, 2, gd, M_DEF);
		run_calls(&r, &cs, &ss, specs, 1);
		test_assert(r.snap[0].status == OK && r.snap[0].replied);
		test_assert(DELTA(&r, 0, cc, 0) == 1 && DELTA(&r, 0, sd, 0) == 1);
		test_assert(DELTA(&r, 0, sc, 0) == 1 && DELTA(&r, 0, cd, 0) == 1);
		puts("compress: force first ok");
	}

	/* Forced for the first, and the server does not read it: UNIMPLEMENTED, with
	 * what the server does read, so the next call is sent as it is (nothing in common). */
	{
		static const Spec specs[] = { { 10000, M_DEF }, { 10000, M_DEF } };

		side_init(&cs, 1, only_g, M_FORCE_FIRST);
		side_init(&ss, 1, only_d, M_DEF);
		run_calls(&r, &cs, &ss, specs, 2);
		test_assert(r.snap[0].status == PROTOBUF_C_ERROR_UNIMPLEMENTED && !r.snap[0].replied);
		test_assert(DELTA(&r, 0, cc, 0) == 1 && DELTA(&r, 0, sd, 0) == 0);
		test_assert(r.snap[1].status == OK && r.snap[1].replied);
		test_assert(DELTA(&r, 1, cc, 0) == 0);			/* learned: nothing in common */
		test_assert(DELTA(&r, 1, sc, 0) == 0);			/* the client reads no deflate */
		puts("compress: unknown encoding, then what the server reads ok");
	}

	/* A server with no compressors refuses with "identity": it reads none. */
	{
		static const Spec specs[] = { { 10000, M_DEF }, { 10000, M_DEF } };

		side_init(&cs, 1, only_g, M_FORCE_FIRST);
		side_init(&ss, 0, NULL, M_DEF);
		run_calls(&r, &cs, &ss, specs, 2);
		test_assert(r.snap[0].status == PROTOBUF_C_ERROR_UNIMPLEMENTED);
		test_assert(r.snap[1].status == OK && DELTA(&r, 1, cc, 0) == 0);
		puts("compress: a server without compressors ok");
	}

	/* A call can send as it is, and the next goes on as before. */
	{
		static const Spec specs[] = { { 10000, M_DEF }, { 10000, M_NONE }, { 10000, M_DEF } };

		side_init(&cs, 2, gd, M_DEF);
		side_init(&ss, 2, gd, M_DEF);
		run_calls(&r, &cs, &ss, specs, 3);
		test_assert(r.snap[1].status == OK && r.snap[1].reply_len == 10008);
		test_assert(DELTA(&r, 1, cc, 0) == 0 && DELTA(&r, 1, sd, 0) == 0);	/* as it is */
		test_assert(DELTA(&r, 1, sc, 0) == 1 && DELTA(&r, 1, cd, 0) == 1);	/* the answer is not */
		test_assert(DELTA(&r, 2, cc, 0) == 1 && DELTA(&r, 2, sd, 0) == 1);
		puts("compress: a call that sends as it is ok");
	}

	/* Forced for good: the first compressor on every call, though the server
	 * says that it reads another (and each call is refused). */
	{
		static const Spec specs[] = { { 10000, M_DEF }, { 10000, M_DEF } };

		side_init(&cs, 1, only_g, M_FORCE);
		side_init(&ss, 1, only_d, M_DEF);
		run_calls(&r, &cs, &ss, specs, 2);
		test_assert(r.snap[0].status == PROTOBUF_C_ERROR_UNIMPLEMENTED);
		test_assert(r.snap[1].status == PROTOBUF_C_ERROR_UNIMPLEMENTED);
		test_assert(DELTA(&r, 0, cc, 0) == 1 && DELTA(&r, 1, cc, 0) == 1);
		puts("compress: force ok");
	}

	/* A server that is forced: the first compressor, unless the client listed
	 * what it accepts and left it out (then, as gRPC requires, as it is). */
	{
		static const Spec specs[] = { { 10000, M_DEF }, { 10000, M_DEF } };

		side_init(&cs, 1, only_d, M_DEF);
		side_init(&ss, 2, gd, M_FORCE);
		run_calls(&r, &cs, &ss, specs, 2);
		test_assert(r.snap[0].status == OK && DELTA(&r, 0, sc, 0) + DELTA(&r, 0, sc, 1) == 0);
		side_init(&cs, 2, gd, M_DEF);
		side_init(&ss, 2, gd, M_FORCE);
		run_calls(&r, &cs, &ss, specs, 1);
		test_assert(r.snap[0].status == OK && DELTA(&r, 0, sc, 0) == 1);
	}

	/* A client that sends as it is, by default, and a call that does not. */
	{
		static const Spec specs[] = { { 10000, M_DEF }, { 10000, M_AUTO }, { 10000, M_DEF } };

		side_init(&cs, 2, gd, M_NONE);
		side_init(&ss, 2, gd, M_DEF);
		run_calls(&r, &cs, &ss, specs, 3);
		test_assert(DELTA(&r, 0, cc, 0) == 0 && DELTA(&r, 0, cd, 0) == 1);	/* still reads them */
		test_assert(DELTA(&r, 1, cc, 0) == 1 && DELTA(&r, 1, sd, 0) == 1);	/* this call does */
		test_assert(DELTA(&r, 2, cc, 0) == 0);
		puts("compress: a client that sends as it is ok");
	}
	{
		static const Spec specs[] = { { 10000, M_FORCE } };

		side_init(&cs, 2, gd, M_NONE);
		side_init(&ss, 2, gd, M_DEF);
		run_calls(&r, &cs, &ss, specs, 1);
		test_assert(DELTA(&r, 0, cc, 0) == 1 && r.snap[0].status == OK);	/* forced for the call */
	}

	/* A server that sends as it is, and a handler that does for a call. */
	{
		static const Spec specs[] = { { 10000, M_DEF }, { 10000, M_DEF } };

		side_init(&cs, 2, gd, M_DEF);
		side_init(&ss, 2, gd, M_NONE);
		run_calls(&r, &cs, &ss, specs, 2);
		test_assert(DELTA(&r, 0, sc, 0) == 0 && DELTA(&r, 0, cd, 0) == 0);
		test_assert(DELTA(&r, 1, cc, 0) == 1 && DELTA(&r, 1, sd, 0) == 1);	/* it reads them */
		test_assert(DELTA(&r, 1, sc, 0) == 0);
	}
	{
		static const Spec specs[] = { { 10000, M_DEF } };

		handler_set_none = 1;
		handler_set_rv = -1;
		side_init(&cs, 2, gd, M_DEF);
		side_init(&ss, 2, gd, M_DEF);
		run_calls(&r, &cs, &ss, specs, 1);
		handler_set_none = 0;
		test_assert(handler_set_rv == 0 && r.snap[0].status == OK);
		test_assert(DELTA(&r, 0, sc, 0) == 0 && DELTA(&r, 0, cd, 0) == 0);	/* the handler said no */
		puts("compress: a server and a handler that send as they are ok");
	}

	/* A message that expands past the server's limit is refused when it is
	 * decompressed, not before: 1 MiB of 'a' is about 1 KiB of gzip. */
	{
		static const Spec specs[] = { { 1024 * 1024, M_DEF } };

		side_init(&cs, 1, only_g, M_FORCE);
		side_init(&ss, 1, only_g, M_DEF);
		ss.max_message_size = 64 * 1024;
		run_calls(&r, &cs, &ss, specs, 1);
		test_assert(r.snap[0].status == PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED && !r.snap[0].replied);
		test_assert(DELTA(&r, 0, sd, 0) == 1);
		puts("compress: expansion past the limit is refused ok");
	}

	/* the other plugins, forced, over a call both ways, and the limit too */
	{
		const ProtobufCGrpcCompressor *others[] = {
#ifdef HAVE_ZSTD
			&protobuf_c_grpc_zstd,
#endif
#ifdef HAVE_SNAPPY
			&protobuf_c_grpc_snappy,
#endif
			NULL
		};
		size_t k;

		for (k = 0; others[k] != NULL; k++) {
			static const Spec one[] = { { 10000, M_DEF } };
			static const Spec big[] = { { 1024 * 1024, M_DEF } };
			const ProtobufCGrpcCompressor *only[1];

			only[0] = others[k];
			side_init(&cs, 1, only, M_FORCE);
			side_init(&ss, 1, only, M_DEF);
			run_calls(&r, &cs, &ss, one, 1);
			test_assert(r.snap[0].status == OK && DELTA(&r, 0, cc, 0) == 1 &&
				    DELTA(&r, 0, sd, 0) == 1 && DELTA(&r, 0, sc, 0) == 1 &&
				    DELTA(&r, 0, cd, 0) == 1);
			printf("compress: %s ok\n", others[k]->name);
			side_init(&cs, 1, only, M_FORCE);
			side_init(&ss, 1, only, M_DEF);
			ss.max_message_size = 64 * 1024;
			run_calls(&r, &cs, &ss, big, 1);
			test_assert(r.snap[0].status == PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED);
			printf("compress: %s limit ok\n", others[k]->name);
		}
	}

	printf("compress[%s]: ok\n", test_backend_name());
	return 0;
}
