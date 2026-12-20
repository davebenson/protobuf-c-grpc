/*
 * A registry filled by reflection: a server (the Greeter, with and without the
 * reflection service) and a client on the same event loop. The client fetches
 * the server's services into a registry and calls one with nothing but what was
 * fetched, the descriptors of which were made at run time.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <protobuf-c-grpc/protobuf-c-grpc.h>
#include <protobuf-c-grpc/protobuf-c-registry-reflection.h>

#include "t/registry/greet.svc.pb-c.h"
#include "t/test-assert.h"
#include "free-port.h"
#include "loop-backend.h"

static void
greeter_say(Greet__Greeter__AsyncSvc *s, const Greet__Hello *in,
	    Greet__Reply__AsyncSvcClosure closure, void *data)
{
	Greet__Reply reply = GREET__REPLY__INIT;
	char buf[64];

	(void) s;
	snprintf(buf, sizeof buf, "hello %s", in->name);
	reply.text = buf;
	closure(&reply, NULL, data);
}

typedef struct {
	TestLoop *loop;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client;
	ProtobufCRegistry *registry;
	ProtobufCGrpcIoSystem *tio;
	void *finish_timer;
	int with_reflection;
	int calls, last_ok;
	size_t last_n_services;
	char reply_text[64];
	int second_fetch_done;
} State;

static void
finish(void *p)
{
	State *st = p;

	protobuf_c_grpc_client_free(st->client);
	protobuf_c_grpc_server_free(st->server);
	st->tio->timer_free(st->tio, st->finish_timer);
	st->tio->destroy(st->tio);
}

static void fetched(const ProtobufCRegistryReflectionResult *r, void *data);

static void
on_reply(const ProtobufCMessage *m, const ProtobufCError *error, void *data)
{
	State *st = data;
	const ProtobufCFieldDescriptor *f;

	test_assert(m != NULL && error == NULL);
	f = protobuf_c_message_descriptor_get_field_by_name(m->descriptor, "text");
	snprintf(st->reply_text, sizeof st->reply_text, "%s",
		 *(char *const *) ((const char *) m + f->offset));
	/* again, into the same registry: the same definitions */
	protobuf_c_registry_reflection_fetch(st->registry, st->client, 0, fetched, st);
}

static void
fetched(const ProtobufCRegistryReflectionResult *r, void *data)
{
	State *st = data;

	st->calls++;
	st->last_ok = r->ok;
	st->last_n_services = r->n_services;
	if (!r->ok)
		printf("  (fetch: %s)\n", r->message);
	if (st->with_reflection && r->ok && !st->second_fetch_done) {
		const ProtobufCSvcDescriptor *d;
		const ProtobufCFieldDescriptor *f;
		const ProtobufCMessageDescriptor *hello;
		ProtobufCAsyncSvc *svc;
		ProtobufCAsyncInvokeData inv;
		ProtobufCMessage *m;
		char *name = "registry";

		st->second_fetch_done = 1;
		test_assert(r->n_services == 3);
		d = protobuf_c_registry_find_service(st->registry, "greet.Greeter");
		test_assert(d != NULL && d != &greet__greeter__svc_descriptor);

		/* call it with nothing but what was fetched */
		svc = protobuf_c_grpc_client_get_service_or_die(st->client, d);
		hello = d->methods[0].input;
		m = malloc(hello->sizeof_message);
		protobuf_c_registry_message_init(hello, m);
		f = protobuf_c_message_descriptor_get_field_by_name(hello, "name");
		*(char **) ((char *) m + f->offset) = name;
		memset(&inv, 0, sizeof inv);
		inv.struct_size = sizeof inv;
		inv.method_index = 0;
		inv.input = m;
		inv.closure = on_reply;
		inv.closure_data = st;
		svc->invoke(svc, &inv);
		free(m);
		return;
	}
	st->tio->timer_start(st->tio, st->finish_timer, 0);
}

static void
test(int with_reflection)
{
	ProtobufCAsyncSvc *services[1];
	Greet__Greeter__AsyncSvc greeter = GREET__GREETER__ASYNC_SVC_INIT(greeter_);
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	unsigned port = test_free_port();
	State st;

	memset(&st, 0, sizeof st);
	st.with_reflection = with_reflection;
	st.registry = protobuf_c_registry_new(NULL);
	st.loop = test_loop_new();
	services[0] = &greeter.base;
	so.io = test_loop_new_io(st.loop);
	so.reflection = with_reflection != 0;
	st.server = protobuf_c_grpc_server_new(&so);
	test_assert(st.server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(st.server,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(st.server, "127.0.0.1", port, NULL) == 0);
	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(st.loop);
	st.client = protobuf_c_grpc_client_new(&co);
	test_assert(st.client != NULL);
	st.tio = test_loop_new_io(st.loop);
	st.tio->ref(st.tio);
	st.finish_timer = st.tio->timer_new(st.tio, finish, &st);

	protobuf_c_registry_reflection_fetch(st.registry, st.client, 5000, fetched, &st);
	test_loop_run(st.loop);

	if (with_reflection) {
		test_assert(st.calls == 2 && st.last_ok);	/* the fetch, and the fetch again */
		test_assert(strcmp(st.reply_text, "hello registry") == 0);
	} else {
		/* a server without reflection: both names are unimplemented */
		test_assert(st.calls == 1 && !st.last_ok);
	}
	test_assert(test_loop_close(st.loop) == 0);
	protobuf_c_registry_free(st.registry);
}

int
main(void)
{
	test(1);
	puts("fetch and call ok");
	test(0);
	puts("no reflection ok");
	printf("registry-reflection[%s]: ok\n", test_backend_name());
	return 0;
}
