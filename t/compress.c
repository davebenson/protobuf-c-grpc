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
#include "stream-helpers.h"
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
	ProtobufCGrpcCompressor *real;
	int compressed, decompressed;
} Algo;

static int
count_compress(ProtobufCGrpcCompressor *self, size_t n, const uint8_t *in, size_t *out_len, uint8_t **out)
{
	Algo *a = (Algo *) self;

	a->compressed++;
	return a->real->compress(a->real, n, in, out_len, out);
}

static int
count_decompress(ProtobufCGrpcCompressor *self, size_t n, const uint8_t *in, size_t max,
		 size_t *out_len, uint8_t **out)
{
	Algo *a = (Algo *) self;

	a->decompressed++;
	return a->real->decompress(a->real, n, in, max, out_len, out);
}

static void
algo_init(Algo *a, ProtobufCGrpcCompressor *real)
{
	memset(a, 0, sizeof *a);
	a->real = real;
	a->k.name = real->name;
	a->k.compress = count_compress;
	a->k.decompress = count_decompress;
}

/* ---- the Greeter: replies with the name, so a big request is a big reply ---- */

static int handler_set_none;		/* the handler asks for no compression */
static int handler_set_rv = -1;

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	char *text = malloc(strlen(req->name) + 16);

	(void) s;
	if (handler_set_none)
		handler_set_rv = protobuf_c_grpc_invocation_set_compression(
			protobuf_c_grpc_current_invocation(),
			PROTOBUF_C_GRPC_COMPRESSION_NONE);
	sprintf(text, "Hello, %s!", req->name);
	reply.message = text;
	cl(&reply, NULL, d);
	free(text);
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		       ProtobufCPushStream *responses)
{
	(void) s;
	if (req->count == 4) {
		/* the flags of messages: big, big sent as it is, tiny compressed, tiny */
		Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
		char big[10001];
		static const unsigned fl[4] = {
			PROTOBUF_C_GRPC_WRITE_DEFAULT, PROTOBUF_C_GRPC_WRITE_NO_COMPRESS,
			PROTOBUF_C_GRPC_WRITE_COMPRESS, PROTOBUF_C_GRPC_WRITE_DEFAULT };
		int i;

		memset(big, 'a', 10000);
		for (i = 0; i < 4; i++) {
			big[i < 2 ? 10000 : 1] = 0;
			reply.message = big;
			test_assert(protobuf_c_grpc_stream_write(responses, &reply.base, fl[i]));
		}
	}
	protobuf_c_push_stream_end(responses);
}

typedef struct {
	Example__HelloReply__AsyncSvcClosure cl;
	void *d;
} Collecting;

static void
collecting_message(ProtobufCPushStream *s, const ProtobufCMessage *m)
{
	(void) s; (void) m;
}

static void
collecting_end(ProtobufCPushStream *s)
{
	Collecting *c = s->consumer_data;
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

	reply.message = "collected";
	c->cl(&reply, NULL, c->d);
}

static void
collecting_error(ProtobufCPushStream *s, const ProtobufCError *error)
{
	Collecting *c = s->consumer_data;

	c->cl(NULL, error, c->d);
}

static void
collecting_destroy(ProtobufCPushStream *s)
{
	free(s->consumer_data);
}

static void
greeter_collect(Example__Greeter__AsyncSvc *s, ProtobufCPushStream *requests,
		Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Collecting *c = malloc(sizeof *c);

	(void) s;
	c->cl = cl;
	c->d = d;
	requests->message = collecting_message;
	requests->end = collecting_end;
	requests->error = collecting_error;
	requests->consumer_data = c;
	requests->consumer_destroy = collecting_destroy;
}

static Example__Greeter__AsyncSvc greeter;

/* ---- calls, one after another on one client ---- */

#define MAX_ALGOS 4
#define MAX_CALLS 6

typedef struct Side {
	size_t n;
	Algo algo[MAX_ALGOS];			/* in priority order: best first */
	ProtobufCGrpcCompressor *list[MAX_ALGOS];
	ProtobufCGrpcCompressionMode mode;	/* of the options */
	size_t max_message_size;		/* of a server */
} Side;

typedef struct Spec {
	size_t name_len;			/* 'a's: compresses very well */
	ProtobufCGrpcCompressionMode mode;	/* of the caller */
	int method;				/* 0 SayHello, 1 SayHelloMany of the flags, 2 Collect of the flags */
	bool restart;				/* a new server (and so a new connection) first */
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
	unsigned port;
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
side_init(Side *s, size_t n, ProtobufCGrpcCompressor *const *real,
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

static void start_server(Run *r);

static void
on_stream_reply(const ProtobufCMessage *m, const ProtobufCError *error, void *d)
{
	(void) m; (void) error; (void) d;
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
	if (r->next < r->n_specs && r->specs[r->next].restart) {
		/* the connection goes, and the client makes another: give it time */
		protobuf_c_grpc_server_free(r->server);
		start_server(r);
		r->tio->timer_start(r->tio, r->timer, 1500);
		return;
	}
	r->tio->timer_start(r->tio, r->timer, 0);
}

static void
start_server(Run *r)
{
	ProtobufCAsyncSvc *services[] = { &greeter.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;

	so.io = test_loop_new_io(r->loop);
	so.compressors = r->ss->list;
	so.n_compressors = r->ss->n;
	so.compression = r->ss->mode;
	so.max_message_size = r->ss->max_message_size;
	r->server = protobuf_c_grpc_server_new(&so);
	test_assert(r->server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(r->server,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(r->server, "127.0.0.1", r->port, NULL) == 0);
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
	if (sp->method == 1) {
		req.count = 4;
		example__greeter__async_svc__say_hello_many(&caller.service, &req,
			test_responses(&example__hello_reply__descriptor, on_stream_reply, r));
	} else if (sp->method == 2) {
		TestUp *up = test_up(&example__hello_request__descriptor);
		Example__HelloRequest m = EXAMPLE__HELLO_REQUEST__INIT;
		char *big = malloc(10001);
		static const unsigned fl[4] = {
			PROTOBUF_C_GRPC_WRITE_DEFAULT, PROTOBUF_C_GRPC_WRITE_NO_COMPRESS,
			PROTOBUF_C_GRPC_WRITE_COMPRESS, PROTOBUF_C_GRPC_WRITE_DEFAULT };
		int i;

		example__greeter__async_svc__collect(&caller.service, up->stream, on_reply, r);
		memset(big, 'a', 10000);
		for (i = 0; i < 4; i++) {
			big[i < 2 ? 10000 : 1] = 0;
			m.name = big;
			test_assert(protobuf_c_grpc_stream_write(up->stream, &m.base, fl[i]));
		}
		free(big);
		test_end(up);
	} else {
		example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, r);
	}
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
run_calls(Run *r, Side *cs, Side *ss, size_t n, const Spec *specs)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	unsigned port = test_free_port();

	memset(r, 0, sizeof *r);
	r->cs = cs;
	r->ss = ss;
	r->specs = specs;
	r->n_specs = n;
	r->loop = test_loop_new();
	r->port = port;
	start_server(r);

	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(r->loop);
	co.compressors = cs->list;
	co.n_compressors = cs->n;
	co.compression = cs->mode;
	r->client = protobuf_c_grpc_client_new(&co);
	test_assert(r->client != NULL);
	r->svc = protobuf_c_grpc_client_add_service(r->client,
						     &example__greeter__svc_descriptor, NULL);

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

/* ---- the constructors: levels, windows, and what is refused ---- */

static size_t
packed_size(ProtobufCGrpcCompressor *c, size_t n, const uint8_t *text)
{
	uint8_t *z = NULL, *back = NULL;
	size_t zlen = 0, backlen = 0;

	test_assert(c->compress(c, n, text, &zlen, &z) == 0);
	test_assert(c->decompress(c, zlen, z, n, &backlen, &back) == 0);
	test_assert(backlen == n && memcmp(back, text, n) == 0);
	free(z);
	free(back);
	return zlen;
}

static void
test_constructors(void)
{
	static uint8_t text[20000];
	ProtobufCGrpcZlibOptions zo;
	ProtobufCGrpcCompressor *fast, *best, *stored, *small_window, *gz, *df;
	uint8_t *z = NULL, *back = NULL;
	size_t i, zlen = 0, backlen = 0;

	/* text that compresses by degrees: words from a small vocabulary, with some noise */
	for (i = 0; i < sizeof text; i++)
		text[i] = (uint8_t) ("abcdefghij"[(i * i / 7 + i / 13) % 10] ^ ((i % 97) == 0 ? 1 : 0));
	fast = protobuf_c_grpc_compressor_zlib_gzip_new(1);
	best = protobuf_c_grpc_compressor_zlib_gzip_new(9);
	test_assert(fast != NULL && best != NULL);
	test_assert(strcmp(fast->name, "gzip") == 0 && fast->destroy != NULL);
	test_assert(packed_size(best, sizeof text, text) <= packed_size(fast, sizeof text, text));
	/* level 0 stores: bigger than the text; -1 is the default one */
	stored = protobuf_c_grpc_compressor_zlib_gzip_new(0);
	test_assert(stored != NULL && packed_size(stored, sizeof text, text) > sizeof text);
	/* a small window compresses less, and still reads back */
	memset(&zo, 0, sizeof zo);
	zo.struct_size = sizeof zo;
	zo.window_bits = 9;
	zo.mem_level = 1;
	small_window = protobuf_c_grpc_compressor_zlib_new(&zo);
	test_assert(small_window != NULL);
	test_assert(packed_size(small_window, sizeof text, text) >= packed_size(best, sizeof text, text));
	/* gzip reads gzip and not the zlib format, and the other way round */
	gz = protobuf_c_grpc_compressor_zlib_gzip_new(-1);
	df = protobuf_c_grpc_compressor_zlib_deflate_new(6);
	test_assert(gz != NULL && df != NULL && strcmp(df->name, "deflate") == 0);
	test_assert(gz->compress(gz, 100, text, &zlen, &z) == 0);
	test_assert(df->decompress(df, zlen, z, 100, &backlen, &back) != 0);
	test_assert(gz->decompress(gz, zlen, z, 100, &backlen, &back) == 0 && backlen == 100);
	free(z);
	free(back);
	packed_size(df, sizeof text, text);
	/* what zlib does not have: refused */
	test_assert(protobuf_c_grpc_compressor_zlib_gzip_try_new(10, NULL) == NULL);
	test_assert(protobuf_c_grpc_compressor_zlib_gzip_try_new(-2, NULL) == NULL);
	zo.window_bits = 8;
	test_assert(protobuf_c_grpc_compressor_zlib_try_new(&zo, NULL) == NULL);
	zo.window_bits = 16;
	test_assert(protobuf_c_grpc_compressor_zlib_try_new(&zo, NULL) == NULL);
	zo.window_bits = 0;
	zo.format = (ProtobufCGrpcZlibFormat) 7;
	test_assert(protobuf_c_grpc_compressor_zlib_try_new(&zo, NULL) == NULL);
	/* the static ones have nothing to free */
	test_assert(protobuf_c_grpc_zlib_gzip.destroy == NULL && protobuf_c_grpc_zlib_deflate.destroy == NULL);
	fast->destroy(fast);
	best->destroy(best);
	stored->destroy(stored);
	small_window->destroy(small_window);
	gz->destroy(gz);
	df->destroy(df);
#ifdef HAVE_ZSTD
	{
		ProtobufCGrpcCompressor *z1 = protobuf_c_grpc_compressor_zstd_new(1);
		ProtobufCGrpcCompressor *z19 = protobuf_c_grpc_compressor_zstd_new(19);
		ProtobufCGrpcCompressor *neg = protobuf_c_grpc_compressor_zstd_new(-5);

		test_assert(z1 != NULL && z19 != NULL && neg != NULL);
		packed_size(z19, sizeof text, text);
		packed_size(z1, sizeof text, text);
		packed_size(neg, sizeof text, text);
		test_assert(protobuf_c_grpc_compressor_zstd_try_new(1000, NULL) == NULL);
		z1->destroy(z1);
		z19->destroy(z19);
		neg->destroy(neg);
	}
#endif
#ifdef HAVE_SNAPPY
	{
		ProtobufCGrpcCompressor *sn = protobuf_c_grpc_compressor_snappy_new();

		test_assert(sn != NULL && strcmp(sn->name, "snappy") == 0);
		packed_size(sn, sizeof text, text);
		sn->destroy(sn);
	}
#endif
	puts("compress: constructors ok");
}

/* ---- ownership: a server or client frees its compressors; none that it refuses ---- */

typedef struct {
	ProtobufCGrpcCompressor k;		/* must be first */
	int *destroyed;
} Owned;

static int
owned_compress(ProtobufCGrpcCompressor *self, size_t n, const uint8_t *in, size_t *len, uint8_t **out)
{
	(void) self; (void) in; (void) n; (void) out; (void) len;
	return PROTOBUF_C_GRPC_COMPRESS_ERROR;
}

static int
owned_decompress(ProtobufCGrpcCompressor *self, size_t n, const uint8_t *in, size_t max,
		 size_t *len, uint8_t **out)
{
	(void) self; (void) in; (void) n; (void) max; (void) out; (void) len;
	return PROTOBUF_C_GRPC_COMPRESS_ERROR;
}

static void
owned_destroy(ProtobufCGrpcCompressor *self)
{
	Owned *o = (Owned *) self;

	(*o->destroyed)++;
	free(o);
}

static ProtobufCGrpcCompressor *
owned_new(const char *name, int *destroyed)
{
	Owned *o = calloc(1, sizeof *o);

	test_assert(o != NULL);
	o->k.name = name;
	o->k.compress = owned_compress;
	o->k.decompress = owned_decompress;
	o->k.destroy = owned_destroy;
	o->destroyed = destroyed;
	return &o->k;
}

static void
test_ownership(void)
{
	int d = 0;
	ProtobufCGrpcCompressor *list[3];
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client;
	TestLoop *loop = test_loop_new();
	Owned bad_name = { { "identity", owned_compress, owned_decompress, NULL }, &d };
	Owned no_name = { { NULL, owned_compress, owned_decompress, NULL }, &d };
	Owned comma = { { "a,b", owned_compress, owned_decompress, NULL }, &d };
	ProtobufCGrpcCompressor *refused[1];

	/* a server frees what it was given, once, when it is freed */
	list[0] = owned_new("one", &d);
	list[1] = owned_new("two", &d);
	so.compressors = list;
	so.n_compressors = 2;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL && d == 0);
	protobuf_c_grpc_server_free(server);
	test_assert(d == 2);
	/* two with one name: refused, and nothing was taken */
	d = 0;
	list[0] = owned_new("same", &d);
	list[1] = owned_new("same", &d);
	so.compressors = list;
	so.n_compressors = 2;
	test_assert(protobuf_c_grpc_server_try_new(&so, NULL) == NULL);
	test_assert(d == 0);
	list[0]->destroy(list[0]);
	list[1]->destroy(list[1]);
	test_assert(d == 2);
	/* a different failure: nothing was taken either */
	d = 0;
	list[0] = owned_new("one", &d);
	so.compressors = list;
	so.n_compressors = 1;
	so.struct_size = 0;
	test_assert(protobuf_c_grpc_server_try_new(&so, NULL) == NULL && d == 0);
	so.struct_size = sizeof so;
	list[0]->destroy(list[0]);
	/* what is not a compressor: no name, "identity", a comma, no list */
	refused[0] = &bad_name.k;
	so.compressors = refused;
	so.n_compressors = 1;
	test_assert(protobuf_c_grpc_server_try_new(&so, NULL) == NULL);
	refused[0] = &no_name.k;
	test_assert(protobuf_c_grpc_server_try_new(&so, NULL) == NULL);
	refused[0] = &comma.k;
	test_assert(protobuf_c_grpc_server_try_new(&so, NULL) == NULL);
	so.compressors = NULL;
	test_assert(protobuf_c_grpc_server_try_new(&so, NULL) == NULL);
	/* the static ones may be given to any number of servers */
	refused[0] = &protobuf_c_grpc_zlib_gzip;
	so.compressors = refused;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	protobuf_c_grpc_server_free(server);
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	protobuf_c_grpc_server_free(server);

	/* a client likewise */
	d = 0;
	list[0] = owned_new("one", &d);
	list[1] = owned_new("two", &d);
	co.host = "127.0.0.1";
	co.port = 1;
	co.io = test_loop_new_io(loop);
	co.compressors = list;
	co.n_compressors = 2;
	client = protobuf_c_grpc_client_new(&co);
	test_assert(client != NULL && d == 0);
	protobuf_c_grpc_client_free(client);
	test_assert(d == 2);
	d = 0;
	list[0] = owned_new("same", &d);
	list[1] = owned_new("same", &d);
	co.io = test_loop_new_io(loop);
	test_assert(protobuf_c_grpc_client_try_new(&co, NULL) == NULL && d == 0);
	list[0]->destroy(list[0]);
	list[1]->destroy(list[1]);
	test_assert(d == 2);
	{
		ProtobufCGrpcIoSystem *io = co.io;

		if (io->destroy != NULL)
			io->destroy(io);
	}
	test_loop_run(loop);
	test_assert(test_loop_close(loop) == 0);
	puts("compress: ownership ok");
}

int
main(void)
{
	ProtobufCGrpcCompressor *G = &protobuf_c_grpc_zlib_gzip;
	ProtobufCGrpcCompressor *D = &protobuf_c_grpc_zlib_deflate;
	ProtobufCGrpcCompressor *gd[2], *dg[2], *only_g[1], *only_d[1];
	Side cs, ss;
	Run r;

	gd[0] = G; gd[1] = D;
	dg[0] = D; dg[1] = G;
	only_g[0] = G;
	only_d[0] = D;
	greeter = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	test_constructors();
	test_ownership();

	/* the plugin by itself: a round trip, the limit, and corrupt data */
	{
		uint8_t *z = NULL, *back = NULL;
		size_t zlen = 0, backlen = 0;
		uint8_t text[5000];
		ProtobufCGrpcCompressor *const all[] = {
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
			ProtobufCGrpcCompressor *c = all[k];

			test_assert(c->compress(c, sizeof text, text, &zlen, &z) == 0);
			test_assert(zlen < sizeof text / 4);	/* snappy is the weakest, at about 1/20 */
			test_assert(c->decompress(c, zlen, z, sizeof text, &backlen, &back) == 0);
			test_assert(backlen == sizeof text && memcmp(back, text, backlen) == 0);
			free(back);
			/* exactly the limit passes, one less does not */
			test_assert(c->decompress(c, zlen, z, sizeof text - 1, &backlen, &back)
				    == PROTOBUF_C_GRPC_COMPRESS_TOO_LARGE);
			test_assert(c->decompress(c, zlen - 3, z, sizeof text, &backlen, &back)
				    == PROTOBUF_C_GRPC_COMPRESS_ERROR);	/* cut short */
			z[zlen / 2] ^= 0x55;
			if (c->decompress(c, zlen, z, sizeof text, &backlen, &back) == 0)
				free(back);	/* a flipped byte may still be valid data */
			free(z);
			/* nothing at all */
			test_assert(c->compress(c, 0, text, &zlen, &z) == 0);
			test_assert(c->decompress(c, zlen, z, 10, &backlen, &back) == 0 && backlen == 0);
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
		run_calls(&r, &cs, &ss, 3, specs);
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
		run_calls(&r, &cs, &ss, 2, specs);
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
		run_calls(&r, &cs, &ss, 2, specs);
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
		run_calls(&r, &cs, &ss, 1, specs);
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
		run_calls(&r, &cs, &ss, 2, specs);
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
		run_calls(&r, &cs, &ss, 2, specs);
		test_assert(r.snap[0].status == PROTOBUF_C_ERROR_UNIMPLEMENTED);
		test_assert(r.snap[1].status == OK && DELTA(&r, 1, cc, 0) == 0);
		puts("compress: a server without compressors ok");
	}

	/* A call can send as it is, and the next goes on as before. */
	{
		static const Spec specs[] = { { 10000, M_DEF }, { 10000, M_NONE }, { 10000, M_DEF } };

		side_init(&cs, 2, gd, M_DEF);
		side_init(&ss, 2, gd, M_DEF);
		run_calls(&r, &cs, &ss, 3, specs);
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
		run_calls(&r, &cs, &ss, 2, specs);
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
		run_calls(&r, &cs, &ss, 2, specs);
		test_assert(r.snap[0].status == OK && DELTA(&r, 0, sc, 0) + DELTA(&r, 0, sc, 1) == 0);
		side_init(&cs, 2, gd, M_DEF);
		side_init(&ss, 2, gd, M_FORCE);
		run_calls(&r, &cs, &ss, 1, specs);
		test_assert(r.snap[0].status == OK && DELTA(&r, 0, sc, 0) == 1);
	}

	/* The flags of one message of a stream, both ways: with a compressing call, a
	 * message is compressed if it is long, or is asked to be, and not if it is
	 * asked not to be. */
	{
		static const Spec specs[] = { { 10, M_DEF, 1 }, { 10, M_FORCE, 2 }, { 10, M_DEF, 0 } };

		side_init(&cs, 1, only_g, M_DEF);
		side_init(&ss, 1, only_g, M_DEF);
		run_calls(&r, &cs, &ss, 3, specs);
		test_assert(r.snap[0].status == OK && r.snap[1].status == OK);
		/* server stream: long, long as it is, short asked for, short: two compressed */
		test_assert(DELTA(&r, 0, sc, 0) == 2 && DELTA(&r, 0, cd, 0) == 2);
		/* client stream, forced: the same, the other way */
		test_assert(DELTA(&r, 1, cc, 0) == 2 && DELTA(&r, 1, sd, 0) == 2);
		puts("compress: flags of messages of streams ok");
	}

	/* What a client learned of the server stays when its connection is remade:
	 * the call after the restart is compressed, though no response on the new
	 * connection has said that the server reads it. */
	{
		static const Spec specs[] = { { 10000, M_AUTO }, { 10000, M_AUTO, 0, true } };

		side_init(&cs, 1, only_g, M_DEF);
		side_init(&ss, 1, only_g, M_DEF);
		run_calls(&r, &cs, &ss, 2, specs);
		test_assert(r.snap[0].status == OK && r.snap[1].status == OK);
		test_assert(DELTA(&r, 0, cc, 0) == 0);		/* nothing known yet */
		test_assert(DELTA(&r, 1, cc, 0) == 1);
		puts("compress: what was learned stays across connections ok");
	}

	/* A client that sends as it is, by default, and a call that does not. */
	{
		static const Spec specs[] = { { 10000, M_DEF }, { 10000, M_AUTO }, { 10000, M_DEF } };

		side_init(&cs, 2, gd, M_NONE);
		side_init(&ss, 2, gd, M_DEF);
		run_calls(&r, &cs, &ss, 3, specs);
		test_assert(DELTA(&r, 0, cc, 0) == 0 && DELTA(&r, 0, cd, 0) == 1);	/* still reads them */
		test_assert(DELTA(&r, 1, cc, 0) == 1 && DELTA(&r, 1, sd, 0) == 1);	/* this call does */
		test_assert(DELTA(&r, 2, cc, 0) == 0);
		puts("compress: a client that sends as it is ok");
	}
	{
		static const Spec specs[] = { { 10000, M_FORCE } };

		side_init(&cs, 2, gd, M_NONE);
		side_init(&ss, 2, gd, M_DEF);
		run_calls(&r, &cs, &ss, 1, specs);
		test_assert(DELTA(&r, 0, cc, 0) == 1 && r.snap[0].status == OK);	/* forced for the call */
	}

	/* A server that sends as it is, and a handler that does for a call. */
	{
		static const Spec specs[] = { { 10000, M_DEF }, { 10000, M_DEF } };

		side_init(&cs, 2, gd, M_DEF);
		side_init(&ss, 2, gd, M_NONE);
		run_calls(&r, &cs, &ss, 2, specs);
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
		run_calls(&r, &cs, &ss, 1, specs);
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
		run_calls(&r, &cs, &ss, 1, specs);
		test_assert(r.snap[0].status == PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED && !r.snap[0].replied);
		test_assert(DELTA(&r, 0, sd, 0) == 1);
		puts("compress: expansion past the limit is refused ok");
	}

	/* the other plugins, forced, over a call both ways, and the limit too */
	{
		ProtobufCGrpcCompressor *others[] = {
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
			ProtobufCGrpcCompressor *only[1];

			only[0] = others[k];
			side_init(&cs, 1, only, M_FORCE);
			side_init(&ss, 1, only, M_DEF);
			run_calls(&r, &cs, &ss, 1, one);
			test_assert(r.snap[0].status == OK && DELTA(&r, 0, cc, 0) == 1 &&
				    DELTA(&r, 0, sd, 0) == 1 && DELTA(&r, 0, sc, 0) == 1 &&
				    DELTA(&r, 0, cd, 0) == 1);
			printf("compress: %s ok\n", others[k]->name);
			side_init(&cs, 1, only, M_FORCE);
			side_init(&ss, 1, only, M_DEF);
			ss.max_message_size = 64 * 1024;
			run_calls(&r, &cs, &ss, 1, big);
			test_assert(r.snap[0].status == PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED);
			printf("compress: %s limit ok\n", others[k]->name);
		}
	}

	printf("compress[%s]: ok\n", test_backend_name());
	return 0;
}
