/*
 * The health service as a table (protobuf-c-grpc-health.h): Check and Watch for what the program set, a name that is not in the
 * table, the shutdown of the server (NOT_SERVING first, before the end), and the streams that are left when the table or the
 * client goes.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-health.h"
#include "health.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"
#include "stream-helpers.h"

#define SERVING PROTOBUF_C_GRPC_HEALTH_SERVING
#define NOT_SERVING PROTOBUF_C_GRPC_HEALTH_NOT_SERVING
#define UNKNOWN_SERVICE PROTOBUF_C_GRPC_HEALTH_SERVICE_UNKNOWN

static TestLoop *loop;

static void
wait_done(void *data)
{
	test_loop_stop(data);
}

static void
spin(unsigned ms)
{
	unsigned t;

	for (t = 0; t < ms; t += 5) {
		ProtobufCGrpcIoSystem *io = test_loop_new_io(loop);
		void *timer;

		io->ref(io);
		timer = io->timer_new(io, wait_done, loop);
		io->timer_start(io, timer, 5);
		test_loop_run(loop);
		io->timer_free(io, timer);
		io->destroy(io);
	}
}

#define WAIT_FOR(cond, ms) do { \
		unsigned waited_ = 0; \
		while (!(cond) && waited_ < (ms)) { spin(5); waited_ += 5; } \
		test_assert(cond); \
	} while (0)

/* ---- what the table tells the program ---- */

typedef struct {
	unsigned n;
	char service[8][32];
	int old_status[8], new_status[8];
	char reason[8][32];
} Changes;

static void
on_changed(ProtobufCGrpcHealth *health, const char *service, ProtobufCGrpcHealthStatus old_status,
	   ProtobufCGrpcHealthStatus new_status, const char *reason, void *data)
{
	Changes *c = data;

	(void) health;
	if (c->n < 8) {
		snprintf(c->service[c->n], sizeof c->service[0], "%s", service);
		c->old_status[c->n] = (int) old_status;
		c->new_status[c->n] = (int) new_status;
		snprintf(c->reason[c->n], sizeof c->reason[0], "%s", reason);
	}
	c->n++;
}

/* ---- the server, and a client of it ---- */

static ProtobufCGrpcServer *
start(ProtobufCGrpcHealth *health, unsigned port)
{
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcServer *server;
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;

	so.io = test_loop_new_io(loop);
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_health_attach(health, server, &error) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	return server;
}

static ProtobufCGrpcClient *
new_client(unsigned port)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;

	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	return protobuf_c_grpc_client_new(&co);
}

typedef struct {
	int code;			/* of the call: -1 until it ends */
	int status;			/* of the answer: -1 if none */
} CheckResult;

static void
on_check(const Grpc__Health__V1__HealthCheckResponse *r, const ProtobufCError *e, void *data)
{
	CheckResult *c = data;

	c->status = r != NULL ? (int) r->status : -1;
	c->code = e != NULL ? (int) e->code : 0;
}

/* Check(service): the status, or -code if the call failed */
static int
check(ProtobufCAsyncSvc *svc, const char *service)
{
	Grpc__Health__V1__HealthCheckRequest req = GRPC__HEALTH__V1__HEALTH_CHECK_REQUEST__INIT;
	CheckResult c = { -1, -1 };

	req.service = (char *) service;
	grpc__health__v1__health__async_svc__check(svc, &req, on_check, &c);
	WAIT_FOR(c.code != -1, 3000);
	return c.code != 0 ? -c.code : c.status;
}

/* what a Watch was told, in order */
typedef struct {
	unsigned n;
	int status[16];
	bool ended;
} Watched;

static void
on_watch(const Grpc__Health__V1__HealthCheckResponse *r, const ProtobufCError *e, void *data)
{
	Watched *w = data;

	(void) e;
	if (r == NULL) {
		w->ended = true;
		return;
	}
	if (w->n < 16)
		w->status[w->n] = (int) r->status;
	w->n++;
}

static void
watch(ProtobufCAsyncSvc *svc, const char *service, Watched *w)
{
	Grpc__Health__V1__HealthCheckRequest req = GRPC__HEALTH__V1__HEALTH_CHECK_REQUEST__INIT;

	memset(w, 0, sizeof *w);
	req.service = (char *) service;
	grpc__health__v1__health__async_svc__watch(svc, &req,
		test_responses(&grpc__health__v1__health_check_response__descriptor, (ProtobufCAsyncSvcClosure) on_watch, w));
}

/* ---- the cases ---- */

static void
test_check(void)
{
	Changes changes;
	ProtobufCGrpcHealthOptions o = PROTOBUF_C_GRPC_HEALTH_OPTIONS_INIT;
	ProtobufCGrpcHealth *health;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *svc;
	unsigned port = test_free_port();

	memset(&changes, 0, sizeof changes);
	o.changed = on_changed;
	o.changed_data = &changes;
	health = protobuf_c_grpc_health_new(&o);
	server = start(health, port);
	client = new_client(port);
	svc = protobuf_c_grpc_client_add_service(client, &grpc__health__v1__health__svc_descriptor, NULL);

	/* a server that has not said it works does not say so: the whole server starts as NOT_SERVING */
	test_assert(check(svc, "") == NOT_SERVING);
	test_assert(protobuf_c_grpc_health_get_status(health, "") == NOT_SERVING);
	test_assert(check(svc, "example.Greeter") == -PROTOBUF_C_ERROR_NOT_FOUND);
	test_assert(protobuf_c_grpc_health_get_status(health, "example.Greeter") == UNKNOWN_SERVICE);

	test_assert(protobuf_c_grpc_health_set_status(health, "", SERVING) == 0);
	test_assert(check(svc, "") == SERVING);
	test_assert(protobuf_c_grpc_health_set_status(health, "example.Greeter", NOT_SERVING) == 0);
	test_assert(check(svc, "example.Greeter") == NOT_SERVING);
	test_assert(protobuf_c_grpc_health_set_status(health, "example.Greeter", SERVING) == 0);
	test_assert(check(svc, "example.Greeter") == SERVING && check(svc, "") == SERVING);

	/* a name that was taken out is unknown again; the server as a whole cannot be taken out */
	protobuf_c_grpc_health_remove(health, "example.Greeter");
	test_assert(check(svc, "example.Greeter") == -PROTOBUF_C_ERROR_NOT_FOUND);
	protobuf_c_grpc_health_remove(health, "");
	test_assert(check(svc, "") == SERVING);

	/* only SERVING and NOT_SERVING are for a program to say */
	test_assert(protobuf_c_grpc_health_set_status(health, "x", PROTOBUF_C_GRPC_HEALTH_UNKNOWN) == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	test_assert(protobuf_c_grpc_health_set_status(health, "x", UNKNOWN_SERVICE) == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	test_assert(check(svc, "x") == -PROTOBUF_C_ERROR_NOT_FOUND);

	/* what the program was told: each change of what a Check says, with who and why, and none for a repeat */
	test_assert(changes.n == 4);
	test_assert(strcmp(changes.service[0], "") == 0 && changes.old_status[0] == NOT_SERVING && changes.new_status[0] == SERVING);
	test_assert(strcmp(changes.service[1], "example.Greeter") == 0 && changes.old_status[1] == UNKNOWN_SERVICE &&
		    changes.new_status[1] == NOT_SERVING && strcmp(changes.reason[1], "set by the program") == 0);
	test_assert(changes.old_status[2] == NOT_SERVING && changes.new_status[2] == SERVING);
	test_assert(changes.old_status[3] == SERVING && changes.new_status[3] == UNKNOWN_SERVICE && strcmp(changes.reason[3], "removed") == 0);

	protobuf_c_grpc_client_free(client);
	spin(50);
	protobuf_c_grpc_server_free(server);
	spin(50);
	protobuf_c_grpc_health_free(health);
	puts("health: Check answers from the table, NOT_FOUND for a name that is not in it, and the program is told of changes ok");
}

static void
test_watch(void)
{
	ProtobufCGrpcHealth *health = protobuf_c_grpc_health_new(NULL);
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *svc;
	Watched all, part;
	unsigned port = test_free_port();

	server = start(health, port);
	client = new_client(port);
	svc = protobuf_c_grpc_client_add_service(client, &grpc__health__v1__health__svc_descriptor, NULL);

	watch(svc, "", &all);
	watch(svc, "example.Part", &part);
	WAIT_FOR(all.n == 1 && part.n == 1, 3000);
	test_assert(all.status[0] == NOT_SERVING);		/* at once, what it is */
	test_assert(part.status[0] == UNKNOWN_SERVICE);		/* a name that is not there: said so, and the call goes on */
	test_assert(protobuf_c_grpc_health_n_watchers(health) == 2);

	test_assert(protobuf_c_grpc_health_set_status(health, "", SERVING) == 0);
	test_assert(protobuf_c_grpc_health_set_status(health, "", SERVING) == 0);	/* the same again: nothing to tell */
	WAIT_FOR(all.n == 2, 3000);
	spin(100);
	test_assert(all.n == 2 && all.status[1] == SERVING && part.n == 1);

	test_assert(protobuf_c_grpc_health_set_status(health, "example.Part", SERVING) == 0);
	WAIT_FOR(part.n == 2, 3000);
	test_assert(part.status[1] == SERVING);
	test_assert(protobuf_c_grpc_health_set_status(health, "example.Part", NOT_SERVING) == 0);
	protobuf_c_grpc_health_remove(health, "example.Part");
	WAIT_FOR(part.n == 4, 3000);
	test_assert(part.status[2] == NOT_SERVING && part.status[3] == UNKNOWN_SERVICE);
	test_assert(check(svc, "example.Part") == -PROTOBUF_C_ERROR_NOT_FOUND);	/* (a name that is watched is kept: it is still not there) */
	test_assert(!part.ended && !all.ended);

	/* the client goes: the streams are over, and the table has none */
	protobuf_c_grpc_client_free(client);
	WAIT_FOR(protobuf_c_grpc_health_n_watchers(health) == 0, 3000);
	spin(50);
	protobuf_c_grpc_server_free(server);
	spin(50);
	protobuf_c_grpc_health_free(health);
	puts("health: Watch says what it is at once and every change after, SERVICE_UNKNOWN for a name that is not there, and ends with the client ok");
}

static void
test_shutdown(void)
{
	ProtobufCGrpcHealthOptions o = PROTOBUF_C_GRPC_HEALTH_OPTIONS_INIT;
	ProtobufCGrpcHealth *health;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *svc;
	Watched all, part;
	Changes changes;
	unsigned port = test_free_port();

	memset(&changes, 0, sizeof changes);
	o.initial_status = SERVING;
	o.changed = on_changed;
	o.changed_data = &changes;
	health = protobuf_c_grpc_health_new(&o);
	server = start(health, port);
	client = new_client(port);
	svc = protobuf_c_grpc_client_add_service(client, &grpc__health__v1__health__svc_descriptor, NULL);
	test_assert(check(svc, "") == SERVING);			/* initial_status */
	test_assert(protobuf_c_grpc_health_set_status(health, "example.Part", SERVING) == 0);
	watch(svc, "", &all);
	watch(svc, "example.Part", &part);
	WAIT_FOR(all.n == 1 && part.n == 1, 3000);
	test_assert(all.status[0] == SERVING && part.status[0] == SERVING);
	changes.n = 0;

	/* the server begins to shut down: everything says NOT_SERVING now, before the first GOAWAY, and stays so */
	protobuf_c_grpc_server_shutdown(server, 800, NULL, NULL);
	test_assert(protobuf_c_grpc_health_get_status(health, "") == NOT_SERVING);
	test_assert(protobuf_c_grpc_health_get_status(health, "example.Part") == NOT_SERVING);
	WAIT_FOR(all.n == 2 && part.n == 2, 3000);
	test_assert(all.status[1] == NOT_SERVING && part.status[1] == NOT_SERVING);
	test_assert(changes.n == 2 && strcmp(changes.reason[0], "shutting down") == 0 && changes.new_status[0] == NOT_SERVING);
	test_assert(protobuf_c_grpc_health_set_status(health, "", SERVING) == 0);	/* too late to say otherwise */
	test_assert(protobuf_c_grpc_health_get_status(health, "") == NOT_SERVING);
	spin(100);
	test_assert(all.n == 2);

	protobuf_c_grpc_client_free(client);
	spin(100);
	protobuf_c_grpc_server_free(server);
	spin(50);
	protobuf_c_grpc_health_free(health);
	puts("health: a shutdown of the server says NOT_SERVING for everything, to the watchers too, and it stays so ok");
}

static void
test_table_freed_first(void)
{
	ProtobufCGrpcHealth *health = protobuf_c_grpc_health_new(NULL);
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *svc;
	Watched w;
	unsigned port = test_free_port();

	server = start(health, port);
	client = new_client(port);
	svc = protobuf_c_grpc_client_add_service(client, &grpc__health__v1__health__svc_descriptor, NULL);
	watch(svc, "", &w);
	WAIT_FOR(w.n == 1, 3000);

	/* the server is freed while a stream is open, and the table at once after it, before the server is destroyed (which waits
	 * for the connection): the server's service goes on until it is, and what is left finishes itself (a sanitizer checks) */
	protobuf_c_grpc_server_free(server);
	protobuf_c_grpc_health_free(health);
	spin(300);
	protobuf_c_grpc_client_free(client);
	spin(100);
	puts("health: freeing the server and then the table with a stream open is clean ok");
}

int
main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	loop = test_loop_new();
	test_assert(loop != NULL);
	test_check();
	test_watch();
	test_shutdown();
	test_table_freed_first();
	return 0;
}
