/*
 * Authentication: one server with a bearer authenticator, and eleven clients
 * with different credentials making one call each at the same time. Covers
 * answers that come at once (the fast path) and later, rejection, request data
 * that arrives while the verdict is pending, failing credentials, and
 * credentials that answer only after the call's deadline.
 */
#include "t/test-assert.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"
#include "stream-helpers.h"

/* ---- timers for "later" ---- */

static TestLoop *loop;
static ProtobufCGrpcIoSystem *tio;		/* only for the timers */

typedef struct Later {
	void *timer;
	void (*func)(void *);
	void *arg;
} Later;

static void
later_fire(void *p)
{
	Later *l = p;
	void (*func)(void *) = l->func;
	void *arg = l->arg;

	tio->timer_free(tio, l->timer);
	free(l);
	func(arg);
}

static void
later(unsigned ms, void (*func)(void *), void *arg)
{
	Later *l = calloc(1, sizeof(*l));

	l->func = func;
	l->arg = arg;
	l->timer = tio->timer_new(tio, later_fire, l);
	tio->timer_start(tio, l->timer, ms);
}

/* ---- the service: answers with the caller's principal ---- */

static int handler_calls;
static int hello_calls, peer_ok;	/* say_hello calls, and those that knew a 127.0.0.1 peer */

/* the call's peer address: the loopback client, as text and as a sockaddr */
static void
check_peer(ProtobufCGrpcInvocation *call)
{
	struct sockaddr_storage addr;
	socklen_t len = 0;
	const char *text = protobuf_c_grpc_invocation_peer_address_string(call);
	const struct sockaddr_in *in = (const struct sockaddr_in *) &addr;

	hello_calls++;
	if (text == NULL || strncmp(text, "127.0.0.1:", 10) != 0)
		return;
	if (!protobuf_c_grpc_invocation_peer_address(call, &addr, &len) ||
	    addr.ss_family != AF_INET || len != sizeof *in || in->sin_port == 0 ||
	    in->sin_addr.s_addr != htonl(INADDR_LOOPBACK))
		return;
	peer_ok++;
}

static const char *
principal_or_dash(ProtobufCGrpcInvocation *call)
{
	const char *p = protobuf_c_grpc_invocation_principal(call);

	return p != NULL ? p : "-";
}

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	char text[128];
	(void) s;
	handler_calls++;
	check_peer(protobuf_c_grpc_current_invocation());
	snprintf(text, sizeof text, "Hello, %s as %s", req->name,
		 principal_or_dash(protobuf_c_grpc_current_invocation()));
	reply.message = text;
	cl(&reply, NULL, d);
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s,
		       const Example__HelloRequest *req,
		       ProtobufCPushStream *responses)
{
	(void) s; (void) req;
	protobuf_c_push_stream_end(responses);
}

typedef struct {
	int total;
	char who[32];
	Example__HelloReply__AsyncSvcClosure cl;
	void *d;
} SumStream;

static void
sum_message(ProtobufCPushStream *st, const ProtobufCMessage *m)
{
	SumStream *ss = st->consumer_data;

	ss->total += ((const Example__HelloRequest *) m)->count;
}

static void
sum_end(ProtobufCPushStream *st)
{
	SumStream *ss = st->consumer_data;
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	char text[96];

	snprintf(text, sizeof text, "total=%d as %s", ss->total, ss->who);
	reply.message = text;
	ss->cl(&reply, NULL, ss->d);
}

static void
sum_error(ProtobufCPushStream *st, const ProtobufCError *error)
{
	SumStream *ss = st->consumer_data;

	ss->cl(NULL, error, ss->d);
}

static void
sum_destroy(ProtobufCPushStream *st)
{
	free(st->consumer_data);
}

static void
greeter_collect(Example__Greeter__AsyncSvc *s, ProtobufCPushStream *requests,
		Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	SumStream *ss = calloc(1, sizeof(*ss));
	(void) s;
	test_assert(ss != NULL);
	handler_calls++;
	snprintf(ss->who, sizeof ss->who, "%s",
		 principal_or_dash(protobuf_c_grpc_current_invocation()));
	ss->cl = cl;
	ss->d = d;
	requests->message = sum_message;
	requests->end = sum_end;
	requests->error = sum_error;
	requests->consumer_data = ss;
	requests->consumer_destroy = sum_destroy;
}

/* ---- the server's side: a bearer verifier ---- */

typedef struct {
	ProtobufCGrpcAuthDone done;
	void *done_data;
	int status;
	const char *principal;
} Verdict;

static void
verdict_fire(void *p)
{
	Verdict *v = p;

	v->done(v->done_data, v->status, v->status ? "no" : NULL, v->principal);
	free(v);
}

static int verify_calls;

static void
verify(void *ud, const char *token, const ProtobufCGrpcAuthCallInfo *info,
       ProtobufCGrpcAuthDone done, void *done_data)
{
	Verdict *v;
	(void) ud;
	verify_calls++;
	test_assert(info->method != NULL && info->service != NULL);
	if (strcmp(token, "fast") == 0) {			/* at once */
		done(done_data, PROTOBUF_C_ERROR_OK, NULL, "alice");
		return;
	}
	if (strcmp(token, "bad") == 0) {			/* at once */
		done(done_data, PROTOBUF_C_ERROR_UNAUTHENTICATED, "bad token", NULL);
		return;
	}
	/* "slow" and "slowbad": later, so that the request data that follows
	 * the headers has to be held */
	v = calloc(1, sizeof(*v));
	v->done = done;
	v->done_data = done_data;
	if (strcmp(token, "slow") == 0) {
		v->status = PROTOBUF_C_ERROR_OK;
		v->principal = "bob";
	} else {
		v->status = PROTOBUF_C_ERROR_PERMISSION_DENIED;
	}
	later(40, verdict_fire, v);
}

/* ---- a client's side: custom credentials ---- */

enum { CR_FAST, CR_SLOW, CR_FAIL_NOW, CR_FAIL_LATER, CR_LATE,
       CR_BLOCK, CR_STALL };

typedef struct {
	ProtobufCGrpcCallCredentials base;	/* must be first */
	int mode;
} Creds;

typedef struct {
	ProtobufCGrpcCredentialsDone done;
	void *done_data;
	int mode;
} CredAnswer;

static int late_fired;
static void maybe_finish(void);

static void
cred_answer_fire(void *p)
{
	CredAnswer *a = p;
	ProtobufCGrpcHeader h = { "authorization", "Bearer fast" };

	/* hold up the loop until the deadline is past, then answer before the
	 * expiry can be noticed */
	if (a->mode == CR_STALL)
		usleep(150 * 1000);
	if (a->mode == CR_FAIL_LATER)
		a->done(a->done_data, PROTOBUF_C_ERROR_UNAVAILABLE,
			"token service down", 0, NULL);
	else
		a->done(a->done_data, PROTOBUF_C_ERROR_OK, NULL, 1, &h);
	if (a->mode == CR_LATE) {
		late_fired = 1;
		maybe_finish();
	}
	free(a);
}

static void
creds_get(ProtobufCGrpcCallCredentials *self, ProtobufCGrpcIoSystem *io,
	  const ProtobufCGrpcAuthCallInfo *info, ProtobufCGrpcCredentialsDone done,
	  void *done_data)
{
	Creds *cr = (Creds *) self;
	ProtobufCGrpcHeader h = { "authorization", "Bearer fast" };
	CredAnswer *a;

	test_assert(io != NULL && info->method != NULL);
	switch (cr->mode) {
	case CR_FAST:
		done(done_data, PROTOBUF_C_ERROR_OK, NULL, 1, &h);
		return;
	case CR_BLOCK:		/* answers at once, but too late */
		usleep(150 * 1000);
		done(done_data, PROTOBUF_C_ERROR_OK, NULL, 1, &h);
		return;
	case CR_FAIL_NOW:
		done(done_data, PROTOBUF_C_ERROR_UNAVAILABLE, "no token", 0, NULL);
		return;
	}
	a = calloc(1, sizeof(*a));
	a->done = done;
	a->done_data = done_data;
	a->mode = cr->mode;
	if (cr->mode == CR_SLOW) {
		/* "slow" selects the slow verifier answer on the server */
		a->mode = CR_SLOW;
		later(30, cred_answer_fire, a);
	} else if (cr->mode == CR_FAIL_LATER || cr->mode == CR_STALL) {
		later(30, cred_answer_fire, a);
	} else {
		later(400, cred_answer_fire, a);	/* after the deadline */
	}
}

/* ---- the cases ---- */

typedef struct {
	const char *what;
	int use_stock;			/* stock bearer credentials, else custom */
	const char *token;		/* stock: the token; NULL: no credentials */
	int mode;			/* custom: a CR_* */
	int streaming;			/* Collect, else SayHello */
	unsigned timeout_ms;
	int want_status;
	const char *want_reply;		/* NULL: no reply expected */
	/* run-time */
	ProtobufCGrpcClient *client;
	Creds creds;
	int status;
	int done;
	char reply[128];
} Case;

static Case cases[] = {
	{ "fast ok",           1, "fast",    0, 0, 0,   PROTOBUF_C_ERROR_OK, "Hello, c0 as alice" },
	{ "slow ok",           1, "slow",    0, 0, 0,   PROTOBUF_C_ERROR_OK, "Hello, c1 as bob" },
	{ "slow, held data",   1, "slow",    0, 1, 0,   PROTOBUF_C_ERROR_OK, "total=6 as bob" },
	{ "rejected at once",  1, "bad",     0, 0, 0,   PROTOBUF_C_ERROR_UNAUTHENTICATED, NULL },
	{ "rejected later",    1, "slowbad", 0, 1, 0,   PROTOBUF_C_ERROR_PERMISSION_DENIED, NULL },
	{ "no credentials",    1, NULL,      0, 0, 0,   PROTOBUF_C_ERROR_UNAUTHENTICATED, NULL },
	{ "creds: later",      0, NULL,  CR_SLOW, 0, 0, PROTOBUF_C_ERROR_OK, "Hello, c6 as alice" },
	{ "creds: at once",    0, NULL,  CR_FAST, 1, 0, PROTOBUF_C_ERROR_OK, "total=6 as alice" },
	{ "creds fail at once",0, NULL,  CR_FAIL_NOW, 0, 0, PROTOBUF_C_ERROR_UNAVAILABLE, NULL },
	{ "creds fail later",  0, NULL,  CR_FAIL_LATER, 1, 0, PROTOBUF_C_ERROR_UNAVAILABLE, NULL },
	{ "creds after deadline", 0, NULL, CR_LATE, 0, 100, PROTOBUF_C_ERROR_DEADLINE_EXCEEDED, NULL },
	{ "creds block past deadline", 0, NULL, CR_BLOCK, 0, 100, PROTOBUF_C_ERROR_DEADLINE_EXCEEDED, NULL },
	{ "creds stall past deadline", 0, NULL, CR_STALL, 0, 100, PROTOBUF_C_ERROR_DEADLINE_EXCEEDED, NULL },
};
#define N_CASES (sizeof cases / sizeof cases[0])

static ProtobufCGrpcServer *server;
static ProtobufCGrpcServerAuth *server_auth;
static void *finish_timer, *watchdog;
static size_t n_done;
static int finished;

static void
finish_cb(void *unused)
{
	size_t i;
	(void) unused;
	for (i = 0; i < N_CASES; i++)
		protobuf_c_grpc_client_free(cases[i].client);
	protobuf_c_grpc_server_free(server);
	tio->timer_free(tio, watchdog);
	tio->timer_free(tio, finish_timer);
	tio->destroy(tio);
}

static void
maybe_finish(void)
{
	if (!finished && n_done == N_CASES && late_fired) {
		finished = 1;
		tio->timer_start(tio, finish_timer, 0);
	}
}

static void
watchdog_cb(void *unused)
{
	size_t i;
	(void) unused;
	fprintf(stderr, "auth: timed out; done: ");
	for (i = 0; i < N_CASES; i++)
		fprintf(stderr, "%d", cases[i].done);
	fprintf(stderr, "\n");
	abort();
}

static void
on_done(const ProtobufCSvcMethodDescriptor *m,
	const ProtobufCGrpcCallStatus *call_status, void *ud)
{
	ProtobufCErrorCode status = call_status->code;
	const char *msg = call_status->message;

	Case *cs = ud;
	(void) m; (void) msg;
	test_assert(!cs->done);
	cs->done = 1;
	cs->status = status;
	n_done++;
	maybe_finish();
}

static void
on_reply(const Example__HelloReply *r, const ProtobufCError *error, void *ud)
{
	(void) error;
	Case *cs = ud;

	if (r != NULL)
		snprintf(cs->reply, sizeof cs->reply, "%s", r->message);
}

/* ---- stock basic credentials: the header, with the RFC 7617 example ---- */

static char basic_seen[256];

static void
basic_done(void *data, ProtobufCErrorCode status, const char *message,
	   size_t n, const ProtobufCGrpcHeader *headers)
{
	(void) data; (void) message;
	test_assert(status == PROTOBUF_C_ERROR_OK && n == 1);
	test_assert(strcmp(headers[0].name, "authorization") == 0);
	snprintf(basic_seen, sizeof basic_seen, "%s", headers[0].value);
}

static void
basic_expect(const char *user, const char *pass, const char *expected)
{
	ProtobufCGrpcBasicCredentialsOptions o =
		PROTOBUF_C_GRPC_BASIC_CREDENTIALS_OPTIONS_INIT;
	ProtobufCGrpcCallCredentials *c;

	o.username = user;
	o.password = pass;
	c = protobuf_c_grpc_call_credentials_new_basic(&o);
	test_assert(c != NULL);
	c->get(c, NULL, NULL, basic_done, NULL);
	test_assert(strcmp(basic_seen, expected) == 0);
	c->ref(c);		/* claim the floating reference */
	c->destroy(c);
}

static void
check_basic(void)
{
	ProtobufCGrpcBasicCredentialsOptions o =
		PROTOBUF_C_GRPC_BASIC_CREDENTIALS_OPTIONS_INIT;

	basic_expect("Aladdin", "open sesame", "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
	/* every padding length */
	basic_expect("a", "", "Basic YTo=");
	basic_expect("a", "b", "Basic YTpi");
	basic_expect("ab", "c", "Basic YWI6Yw==");
	basic_expect("", "", "Basic Og==");
	/* colons are fine in the password, not in the user name */
	basic_expect("u", "p:q", "Basic dTpwOnE=");
	o.username = "a:b";
	o.password = "c";
	test_assert(protobuf_c_grpc_call_credentials_try_new_basic(&o, NULL) == NULL);
	o.username = "a";
	o.password = NULL;
	test_assert(protobuf_c_grpc_call_credentials_try_new_basic(&o, NULL) == NULL);
}

int
main(void)
{
	ProtobufCAsyncSvc *services[] = { NULL };
	Example__Greeter__AsyncSvc greeter = EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcBearerAuthOptions bo = PROTOBUF_C_GRPC_BEARER_AUTH_OPTIONS_INIT;
	unsigned port = test_free_port();
	size_t i;

	/* no handler is running */
	test_assert(protobuf_c_grpc_current_invocation() == NULL);

	services[0] = &greeter.base;
	loop = test_loop_new();
	test_assert(loop != NULL);
	tio = test_loop_new_io(loop);
	tio->ref(tio);
	finish_timer = tio->timer_new(tio, finish_cb, NULL);
	watchdog = tio->timer_new(tio, watchdog_cb, NULL);
	tio->timer_start(tio, watchdog, 30000);

	/* a bad option set is refused */
	{
		ProtobufCGrpcBearerAuthOptions none = PROTOBUF_C_GRPC_BEARER_AUTH_OPTIONS_INIT;
		ProtobufCGrpcBearerCredentialsOptions cnone =
			PROTOBUF_C_GRPC_BEARER_CREDENTIALS_OPTIONS_INIT;

		test_assert(protobuf_c_grpc_server_auth_try_new_bearer(&none, NULL) == NULL);
		test_assert(protobuf_c_grpc_call_credentials_try_new_bearer(&cnone, NULL) == NULL);
		check_basic();
	}

	bo.verify = verify;
	server_auth = protobuf_c_grpc_server_auth_new_bearer(&bo);
	test_assert(server_auth != NULL);
	so.io = test_loop_new_io(loop);
	so.auth = server_auth;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);

	for (i = 0; i < N_CASES; i++) {
		Case *cs = &cases[i];
		ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
		ProtobufCAsyncSvc *svc;
		Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
		char name[16];

		co.host = "127.0.0.1";
		co.port = port;
		co.io = test_loop_new_io(loop);
		co.on_call_done = on_done;
		co.user_data = cs;
		/* no TLS here: say so */
		co.allow_insecure_credentials = true;
		if (cs->use_stock && cs->token != NULL) {
			ProtobufCGrpcBearerCredentialsOptions bc =
				PROTOBUF_C_GRPC_BEARER_CREDENTIALS_OPTIONS_INIT;

			bc.token = cs->token;
			co.credentials = protobuf_c_grpc_call_credentials_new_bearer(&bc);
			test_assert(co.credentials != NULL);
		} else if (!cs->use_stock) {
			cs->creds.base.get = creds_get;
			cs->creds.mode = cs->mode;
			co.credentials = &cs->creds.base;
		}
		cs->client = protobuf_c_grpc_client_new(&co);
		test_assert(cs->client != NULL);
		svc = protobuf_c_grpc_client_add_service(cs->client,
							  &example__greeter__svc_descriptor, NULL);
		if (cs->timeout_ms)
			protobuf_c_grpc_client_service_set_timeout_ms(svc, cs->timeout_ms);

		snprintf(name, sizeof name, "c%zu", i);
		req.name = name;
		if (!cs->streaming) {
			example__greeter__async_svc__say_hello(svc, &req, on_reply, cs);
		} else {
			TestUp *in = test_up(&example__hello_request__descriptor);
			int k;

			example__greeter__async_svc__collect(svc, in->stream, on_reply, cs);
			/* sent before any credentials or verdict can have come */
			for (k = 1; k <= 3; k++) {
				req.count = k;
				test_send(in, &req.base);
			}
			test_end(in);
		}
	}

	/* credentials without TLS are refused, unless said to be fine */
	{
		ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
		ProtobufCGrpcIoSystem *io = test_loop_new_io(loop);

		co.host = "127.0.0.1";
		co.port = port;
		co.io = io;
		co.credentials = &cases[6].creds.base;
		test_assert(protobuf_c_grpc_client_try_new(&co, NULL) == NULL);
		io->ref(io);		/* nothing was taken: claim and drop it */
		io->destroy(io);
	}

	test_loop_run(loop);

	for (i = 0; i < N_CASES; i++) {
		Case *cs = &cases[i];

		if (cs->status != cs->want_status ||
		    (cs->want_reply != NULL
			     ? strcmp(cs->reply, cs->want_reply) != 0
			     : cs->reply[0] != 0))
			fprintf(stderr, "auth: case '%s': status %s (want %s), reply '%s'\n",
				cs->what, protobuf_c_grpc_status_name(cs->status),
				protobuf_c_grpc_status_name(cs->want_status), cs->reply);
		test_assert(cs->done);
		test_assert(cs->status == cs->want_status);
		if (cs->want_reply != NULL)
			test_assert(strcmp(cs->reply, cs->want_reply) == 0);
		else
			test_assert(cs->reply[0] == 0);
	}
	/* rejected calls never reached a handler */
	test_assert(handler_calls == 5);
	test_assert(hello_calls > 0 && peer_ok == hello_calls);
	test_assert(test_loop_close(loop) == 0);
	printf("auth (%s): ok\n", test_backend_name());
	return 0;
}
