/*
 * Mutual TLS end to end: servers that ask clients for certificates, an
 * authenticator that sees the verified identity of the client (CallInfo.peer)
 * and hands it on as the principal, and clients with and without
 * certificates. Runs on every loop backend and TLS library (tls-backend.h).
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"
#include "tls-backend.h"
#include "tls-test-certs.h"

/* ---- the call's ID, as the events of both ends and `begin_call` have it ---- */

static int64_t server_event_id;		/* of the last CALL_STARTED */

static void
server_event(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	(void) self;
	test_assert(ev->call_id > 0);
	server_event_id = ev->call_id;
}

static ProtobufCGrpcObserver server_observer = {
	.interest = PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_STARTED),
	.event = server_event,
};

/* ---- the service: says who is calling ---- */

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	ProtobufCGrpcInvocation *call = protobuf_c_grpc_current_invocation();
	const char *p = protobuf_c_grpc_invocation_principal(call);
	char text[160];

	test_assert(call->struct_size == sizeof *call);
	test_assert(call->svc == &s->base);
	test_assert(strcmp(call->svc->descriptor->methods[call->method_index].name,
			   "SayHello") == 0);
	test_assert(call->call_id == server_event_id);
	/* the authenticator here makes the TLS identity the principal */
	test_assert(call->peer_identity != NULL && p != NULL &&
		    strcmp(call->peer_identity, p) == 0);

	snprintf(text, sizeof text, "Hello, %s as %s", req->name, p ? p : "-");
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

static void
greeter_collect(Example__Greeter__AsyncSvc *s, ProtobufCPushStream *requests,
		Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	(void) s;
	protobuf_c_push_stream_discard(requests);
	cl(NULL, NULL, d);
}

/* ---- the authenticator: the TLS identity is the principal ---- */

static void
check(ProtobufCGrpcServerAuth *self, const ProtobufCGrpcAuthCallInfo *info,
      size_t n, const ProtobufCGrpcHeader *headers,
      ProtobufCGrpcAuthDone done, void *done_data)
{
	(void) self; (void) headers; (void) n;
	if (info->peer == NULL)
		done(done_data, PROTOBUF_C_ERROR_UNAUTHENTICATED,
		     "no client certificate", NULL);
	else
		done(done_data, PROTOBUF_C_ERROR_OK, NULL, info->peer);
}

static ProtobufCGrpcServerAuth peer_auth = { 0, NULL, check, NULL, NULL };

/* ---- the cases ---- */

typedef struct {
	const char *what;
	int server;		/* 0: certificate required, 1: optional */
	int cert;		/* the client's: 0 none, 1 A, 2 B, 3 C */
	int want_status;
	int want_tls_failure;	/* the call's error says the TLS session failed */
	const char *want_reply;
	ProtobufCGrpcClient *client;
	int status, done;
	bool tls_failure;	/* what the call's error said */
	char reply[160];
	unsigned port;
	int64_t begun_id;		/* the client's */
	int heard_headers;
} Case;

static Case cases[] = {
	{ "required, certificate A",  0, 1, PROTOBUF_C_ERROR_OK, 0,
	  "Hello, c0 as " TEST_CLIENT_A_IDENTITY },
	{ "required, certificate B",  0, 2, PROTOBUF_C_ERROR_OK, 0,
	  "Hello, c1 as " TEST_CLIENT_B_IDENTITY },
	{ "required, none",           0, 0, PROTOBUF_C_ERROR_UNAVAILABLE, 1, NULL },
	{ "required, untrusted",      0, 3, PROTOBUF_C_ERROR_UNAVAILABLE, 1, NULL },
	{ "optional, certificate A",  1, 1, PROTOBUF_C_ERROR_OK, 0,
	  "Hello, c4 as " TEST_CLIENT_A_IDENTITY },
	{ "optional, none: auth says no", 1, 0, PROTOBUF_C_ERROR_UNAUTHENTICATED, 0, NULL },
};
#define N_CASES (sizeof cases / sizeof cases[0])

static TestLoop *loop;
static ProtobufCGrpcServer *servers[2];
static ProtobufCGrpcIoSystem *tio;
static void *finish_timer, *watchdog;
static size_t n_done;

static void
finish_cb(void *unused)
{
	size_t i;
	(void) unused;
	for (i = 0; i < N_CASES; i++)
		protobuf_c_grpc_client_free(cases[i].client);
	protobuf_c_grpc_server_free(servers[0]);
	protobuf_c_grpc_server_free(servers[1]);
	tio->timer_free(tio, watchdog);
	tio->timer_free(tio, finish_timer);
	tio->destroy(tio);
}

static void
watchdog_cb(void *unused)
{
	(void) unused;
	fprintf(stderr, "mtls: timed out (%zu of %zu calls done)\n", n_done,
		N_CASES);
	abort();
}

static void
client_event(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	(void) self;
	test_assert(ev->call_id > 0);
}

static ProtobufCGrpcObserver client_observer = {
	.interest = PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_STARTED) |
		    PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_ENDED),
	.event = client_event,
};

static void
on_begin(const ProtobufCGrpcBeginCallInfo *info, void *data)
{
	Case *cs = data;

	cs->begun_id = info->call_id;
}

static void
on_headers(const ProtobufCGrpcHeadersInfo *info, void *data)
{
	Case *cs = data;
	char address[32];

	snprintf(address, sizeof address, "127.0.0.1:%u", cs->port);
	test_assert(info->call_id == cs->begun_id);
	test_assert(info->peer_address != NULL &&
		    strcmp(info->peer_address, address) == 0);
	test_assert(info->peer_sockaddr != NULL && info->peer_sockaddr_len > 0);
	test_assert(info->peer_identity != NULL && info->peer_identity[0] != 0);
	cs->heard_headers = 1;
}

static void
on_done(const ProtobufCSvcMethodDescriptor *m,
	const ProtobufCGrpcCallStatus *call_status, void *ud)
{
	ProtobufCErrorCode status = call_status->code;
	const char *msg = call_status->message;

	Case *cs = ud;
	(void) m; (void) msg;
	cs->done = 1;
	cs->status = status;
	{
		const ProtobufCGrpcTlsFailure *f = call_status->error == NULL ? NULL :
			protobuf_c_error_get_detail(call_status->error,
						    &protobuf_c_grpc_tls_failure_key);

		cs->tls_failure = f != NULL;
		if (f != NULL) {
			test_assert(strcmp(f->library, test_tls_name()) == 0);
			test_assert(f->message != NULL && f->message[0] != '\0');
			test_assert(f->library_code != 0);
			/* what the server sent for turning us away, if it did */
			printf("mtls: %s: %s: %s (code %ld, alert %d)\n", cs->what,
			       f->library, f->message, f->library_code, f->alert);
		}
	}
	if (++n_done == N_CASES)
		tio->timer_start(tio, finish_timer, 0);
}

static void
on_reply(const Example__HelloReply *r, const ProtobufCError *error, void *ud)
{
	(void) error;
	Case *cs = ud;

	if (r != NULL)
		snprintf(cs->reply, sizeof cs->reply, "%s", r->message);
}

int
main(void)
{
	ProtobufCAsyncSvc *services[] = { NULL };
	ProtobufCGrpcObserver *server_observers[] = { &server_observer };
	ProtobufCGrpcObserver *client_observers[] = { &client_observer };
	Example__Greeter__AsyncSvc greeter = EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	unsigned ports[2];
	size_t i;

	services[0] = &greeter.base;
	loop = test_loop_new();
	test_assert(loop != NULL);
	tio = test_loop_new_io(loop);
	tio->ref(tio);
	finish_timer = tio->timer_new(tio, finish_cb, NULL);
	watchdog = tio->timer_new(tio, watchdog_cb, NULL);
	tio->timer_start(tio, watchdog, 30000);

	for (i = 0; i < 2; i++) {
		ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;

		ports[i] = test_free_port();
		so.io = test_loop_new_io(loop);
		so.secure_transport = test_tls_new_mtls_server(
			i == 0 ? PROTOBUF_C_GRPC_CLIENT_AUTH_REQUIRED
			       : PROTOBUF_C_GRPC_CLIENT_AUTH_OPTIONAL,
			PROTOBUF_C_GRPC_PEER_IDENTITY_AUTO);
		so.auth = &peer_auth;
		so.n_observers = 1;
		so.observers = server_observers;
		servers[i] = protobuf_c_grpc_server_new(&so);
		test_assert(servers[i] != NULL);
		test_assert(protobuf_c_grpc_server_try_add_service(servers[i],
				services[0], NULL, NULL) == 0);
		test_assert(protobuf_c_grpc_server_try_listen(servers[i], "127.0.0.1",
						      ports[i], NULL) == 0);
	}

	for (i = 0; i < N_CASES; i++) {
		Case *cs = &cases[i];
		ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
		Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
		ProtobufCAsyncSvc *svc;
		char name[16];

		co.host = "127.0.0.1";
		co.server_name = "localhost";
		co.port = ports[cs->server];
		co.io = test_loop_new_io(loop);
		co.secure_transport = test_tls_new_mtls_client(cs->cert);
		co.on_call_done = on_done;
		co.n_observers = 1;
		co.observers = client_observers;
		co.user_data = cs;
		cs->client = protobuf_c_grpc_client_new(&co);
		test_assert(cs->client != NULL);
		svc = protobuf_c_grpc_client_add_service(
			cs->client, &example__greeter__svc_descriptor, NULL);
		snprintf(name, sizeof name, "c%zu", i);
		req.name = name;
		{
			ProtobufCGrpcClientCaller caller;

			test_assert(protobuf_c_grpc_client_caller_init(&caller, svc) == 0);
			caller.begin_call = on_begin;
			caller.headers = on_headers;
			caller.data = cs;
			cs->port = co.port;
			example__greeter__async_svc__say_hello(&caller.service, &req,
							       on_reply, cs);
		}
	}

	test_loop_run(loop);

	for (i = 0; i < N_CASES; i++) {
		Case *cs = &cases[i];

		if (cs->status != cs->want_status ||
		    (cs->want_reply != NULL
			     ? strcmp(cs->reply, cs->want_reply) != 0
			     : cs->reply[0] != 0))
			fprintf(stderr, "mtls: case '%s': status %s, reply '%s'\n",
				cs->what, protobuf_c_grpc_status_name(cs->status),
				cs->reply);
		test_assert(cs->done && cs->status == cs->want_status);
		if (cs->tls_failure != (cs->want_tls_failure != 0))
			fprintf(stderr, "mtls: case '%s': tls_failure %d, wanted %d\n", cs->what, cs->tls_failure, cs->want_tls_failure);
		test_assert(cs->tls_failure == (cs->want_tls_failure != 0));
		if (cs->want_reply != NULL)
			test_assert(strcmp(cs->reply, cs->want_reply) == 0 &&
				    cs->heard_headers);
		else
			test_assert(cs->reply[0] == 0);
	}
	test_assert(test_loop_close(loop) == 0);
	printf("mtls (%s, %s): ok\n", test_backend_name(), test_tls_name());
	return 0;
}
