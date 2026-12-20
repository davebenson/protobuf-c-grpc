/*
 * The configuration service (examples/config-server) in a real server, called by a real
 * client: a Watch stays open, hears of a Set made by another call, and goes away with a
 * cancel (the client's RST_STREAM, which the server turns into the stream's cancel()),
 * and with the client's connection; the service is then destroyed after the server.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config-service.h"
#include "services.output.svc.pb-c.h"
#include "stream-helpers.h"
#include "free-port.h"
#include "loop-backend.h"

static TestLoop *loop;

static void
stop_cb(void *data)
{
	test_loop_stop(data);
}

/* run the loop for a while (the server keeps it busy by itself) */
static void
run_ms(unsigned ms)
{
	ProtobufCGrpcIoSystem *io = test_loop_new_io(loop);
	void *t;

	io->ref(io);
	t = io->timer_new(io, stop_cb, loop);
	io->timer_start(io, t, ms);
	test_loop_run(loop);
	io->timer_free(io, t);
	io->destroy(io);
}

#define RUN_UNTIL(cond)							\
	do {								\
		int tries__;						\
		for (tries__ = 0; tries__ < 300 && !(cond); tries__++)	\
			run_ms(10);					\
		test_assert(cond);					\
	} while (0)

typedef struct {
	int n;
	char text[8][32];
	int ended;
	int code;
} Watch;

static void
on_watch(const ProtobufCMessage *m, const ProtobufCError *e, void *d)
{
	Watch *w = d;

	if (m != NULL) {
		const Cfgtest__SettingsEntry *entry = (const Cfgtest__SettingsEntry *) m;

		test_assert(w->n < 8);
		snprintf(w->text[w->n++], 32, "%s", entry->value != NULL && entry->value->text != NULL ? entry->value->text : "");
	} else {
		w->ended++;
		w->code = e != NULL ? e->code : 0;
	}
}

typedef struct {
	int done;
	int code;
} SetDone;

static void
on_set(const Cfgtest__SettingsSetReply *reply, const ProtobufCError *e, void *d)
{
	SetDone *s = d;

	(void) reply;
	s->done++;
	s->code = e != NULL ? e->code : 0;
}

static void
do_set(ProtobufCAsyncSvc *client_svc, const char *name, const char *text, SetDone *done)
{
	Cfgtest__Key k = CFGTEST__KEY__INIT;
	Cfgtest__Value v = CFGTEST__VALUE__INIT;
	Cfgtest__SettingsSetRequest req = CFGTEST__SETTINGS__SET_REQUEST__INIT;

	k.name = (char *) name;
	v.text = (char *) text;
	req.key = &k;
	req.value = &v;
	cfgtest__settings__async_svc__set(client_svc, &req, on_set, done);
}

static ProtobufCPushStream *
do_watch(ProtobufCAsyncSvc *client_svc, const char *name, Watch *w)
{
	Cfgtest__Key k = CFGTEST__KEY__INIT;
	ProtobufCPushStream *s = test_responses(&cfgtest__settings__entry__descriptor, on_watch, w);

	k.name = (char *) name;
	cfgtest__settings__async_svc__watch(client_svc, &k, s);
	return s;
}

int
main(void)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCAsyncSvc *config = config_service_implement(&cfgtest__settings__svc_descriptor, NULL, &error);
	ProtobufCAsyncSvc *services[1];
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client, *client2;
	ProtobufCAsyncSvc *svc, *svc2;
	unsigned port = test_free_port();
	Watch w1, w2, w3;
	ProtobufCPushStream *s1, *s2, *s3;
	SetDone set1, set2;

	test_assert(config != NULL);
	loop = test_loop_new();
	services[0] = config;
	so.io = test_loop_new_io(loop);
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);

	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	client = protobuf_c_grpc_client_new(&co);
	co.io = test_loop_new_io(loop);
	client2 = protobuf_c_grpc_client_new(&co);	/* a second connection, which will go away */
	test_assert(client != NULL && client2 != NULL);
	svc = protobuf_c_grpc_client_get_service_or_die(client, &cfgtest__settings__svc_descriptor);
	svc2 = protobuf_c_grpc_client_get_service_or_die(client2, &cfgtest__settings__svc_descriptor);

	/* two watchers of a key that has no value, on two connections; one of another key */
	memset(&w1, 0, sizeof w1);
	memset(&w2, 0, sizeof w2);
	memset(&w3, 0, sizeof w3);
	s1 = do_watch(svc, "motd", &w1);
	s2 = do_watch(svc2, "motd", &w2);
	s3 = do_watch(svc, "other", &w3);
	RUN_UNTIL(config_service_n_watchers(config) == 3);
	test_assert(w1.n == 0 && w2.n == 0);

	/* a Set, from another call, is heard by each watcher of its key */
	memset(&set1, 0, sizeof set1);
	do_set(svc, "motd", "hello", &set1);
	RUN_UNTIL(set1.done == 1 && w1.n == 1 && w2.n == 1);
	test_assert(set1.code == 0 && strcmp(w1.text[0], "hello") == 0 && strcmp(w2.text[0], "hello") == 0);
	test_assert(w3.n == 0);

	/* a watcher that is begun now is told the value at once */
	{
		Watch late;
		ProtobufCPushStream *sl;

		memset(&late, 0, sizeof late);
		sl = do_watch(svc, "motd", &late);
		RUN_UNTIL(late.n == 1);
		test_assert(strcmp(late.text[0], "hello") == 0);
		protobuf_c_push_stream_cancel(sl);
		RUN_UNTIL(late.ended == 1);
		test_assert(late.code == PROTOBUF_C_ERROR_CANCELLED);
	}

	/* the caller cancels: the stream ends for it, and the server's watcher goes (and is finished at the next call) */
	protobuf_c_push_stream_cancel(s1);
	RUN_UNTIL(w1.ended == 1);
	test_assert(w1.code == PROTOBUF_C_ERROR_CANCELLED);
	RUN_UNTIL(config_service_n_watchers(config) == 2);

	memset(&set2, 0, sizeof set2);
	do_set(svc, "motd", "bye", &set2);
	RUN_UNTIL(set2.done == 1 && w2.n == 2);
	test_assert(strcmp(w2.text[1], "bye") == 0);
	test_assert(w1.n == 1);					/* the cancelled one was not told */

	/* a client goes away with its watch open */
	protobuf_c_grpc_client_free(client2);
	RUN_UNTIL(config_service_n_watchers(config) == 1);
	(void) s2;
	(void) s3;

	/* the server is freed, and then the service, which finishes what is left (here, w3's stream is
	 * of a connection that the server has closed) */
	protobuf_c_grpc_client_free(client);
	protobuf_c_grpc_server_free(server);
	test_loop_run(loop);
	protobuf_c_async_svc_destroy(config);
	test_loop_run(loop);
	test_assert(test_loop_close(loop) == 0);
	puts("config-service-net: ok");
	return 0;
}
