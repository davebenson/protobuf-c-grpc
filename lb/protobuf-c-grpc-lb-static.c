/* The resolver of a list of addresses that is given, and that the program may change. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc/protobuf-c-grpc-lb.h"

typedef struct {
	ProtobufCGrpcLbResolver base;		/* first */
	ProtobufCGrpcLbWatcher *watcher;
	size_t n;
	ProtobufCGrpcLbAddress *addrs;		/* deep copies */
	char *target;
} Static;

static void
list_free(size_t n, ProtobufCGrpcLbAddress *a)
{
	size_t i;

	for (i = 0; i < n; i++) {
		free((char *) a[i].host);
		free((char *) a[i].server_name);
	}
	free(a);
}

static ProtobufCGrpcLbAddress *
list_copy(size_t n, const ProtobufCGrpcLbAddress *a)
{
	ProtobufCGrpcLbAddress *c = calloc(n ? n : 1, sizeof *c);
	size_t i;

	if (c == NULL)
		return NULL;
	for (i = 0; i < n; i++) {
		c[i] = a[i];
		c[i].host = a[i].host != NULL ? strdup(a[i].host) : NULL;
		c[i].server_name = a[i].server_name != NULL ? strdup(a[i].server_name) : NULL;
		if ((a[i].host != NULL && c[i].host == NULL) || (a[i].server_name != NULL && c[i].server_name == NULL)) {
			list_free(i + 1, c);
			return NULL;
		}
	}
	return c;
}

static int
static_start(ProtobufCGrpcLbResolver *self, ProtobufCGrpcIoSystem *io, ProtobufCGrpcLbWatcher *watcher)
{
	Static *s = (Static *) self;

	(void) io;
	s->watcher = watcher;
	protobuf_c_grpc_lb_watcher_update(watcher, s->n, s->addrs);
	return 0;
}

static void
static_destroy(ProtobufCGrpcLbResolver *self)
{
	Static *s = (Static *) self;

	list_free(s->n, s->addrs);
	free(s->target);
	free(s);
}

static void
make_target(Static *s)
{
	size_t i, cap = 16;
	char *t;

	for (i = 0; i < s->n; i++)
		cap += strlen(s->addrs[i].host) + 8;
	t = malloc(cap);
	if (t == NULL)
		return;
	strcpy(t, "static:");
	for (i = 0; i < s->n; i++) {
		size_t len = strlen(t);

		snprintf(t + len, cap - len, "%s%s:%u", i > 0 ? "," : "", s->addrs[i].host, s->addrs[i].port);
	}
	free(s->target);
	s->target = t;
	s->base.target = t;
}

ProtobufCGrpcLbResolver *
protobuf_c_grpc_lb_resolver_static_try_new(size_t n, const ProtobufCGrpcLbAddress *addresses,
			ProtobufCError *error)
{
	Static *s = calloc(1, sizeof *s);

	if (s == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	s->addrs = list_copy(n, addresses);
	if (s->addrs == NULL) {
		free(s);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	s->n = n;
	s->base.start = static_start;
	s->base.destroy = static_destroy;
	make_target(s);
	return &s->base;
}

ProtobufCGrpcLbResolver *
protobuf_c_grpc_lb_resolver_static_new(size_t n, const ProtobufCGrpcLbAddress *addresses)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcLbResolver *made =
		protobuf_c_grpc_lb_resolver_static_try_new(n, addresses, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("lb_resolver_static_new", &error);
	return made;
}

int
protobuf_c_grpc_lb_resolver_static_set(ProtobufCGrpcLbResolver *resolver, size_t n, const ProtobufCGrpcLbAddress *addresses)
{
	Static *s = (Static *) resolver;
	ProtobufCGrpcLbAddress *copy = list_copy(n, addresses);

	if (copy == NULL)
		return -1;
	list_free(s->n, s->addrs);
	s->addrs = copy;
	s->n = n;
	if (s->watcher != NULL)
		protobuf_c_grpc_lb_watcher_update(s->watcher, s->n, s->addrs);
	return 0;
}
