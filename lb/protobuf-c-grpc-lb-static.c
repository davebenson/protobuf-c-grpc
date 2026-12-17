/* The resolver of a list of addresses that is given, and that the program may change. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc-lb.h"

typedef struct {
	ProtobufCGrpcLbResolver base;		/* first */
	ProtobufCGrpcLbWatcher *watcher;
	ProtobufCGrpcLbAddress *addrs;		/* deep copies */
	size_t n;
	char *target;
} Static;

static void
list_free(ProtobufCGrpcLbAddress *a, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++) {
		free((char *) a[i].host);
		free((char *) a[i].server_name);
	}
	free(a);
}

static ProtobufCGrpcLbAddress *
list_copy(const ProtobufCGrpcLbAddress *a, size_t n)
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
			list_free(c, i + 1);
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
	protobuf_c_grpc_lb_watcher_update(watcher, s->addrs, s->n);
	return 0;
}

static void
static_destroy(ProtobufCGrpcLbResolver *self)
{
	Static *s = (Static *) self;

	list_free(s->addrs, s->n);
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
protobuf_c_grpc_lb_resolver_static_new(const ProtobufCGrpcLbAddress *addresses, size_t n)
{
	Static *s = calloc(1, sizeof *s);

	if (s == NULL)
		return NULL;
	s->addrs = list_copy(addresses, n);
	if (s->addrs == NULL) {
		free(s);
		return NULL;
	}
	s->n = n;
	s->base.start = static_start;
	s->base.destroy = static_destroy;
	make_target(s);
	return &s->base;
}

int
protobuf_c_grpc_lb_resolver_static_set(ProtobufCGrpcLbResolver *resolver, const ProtobufCGrpcLbAddress *addresses, size_t n)
{
	Static *s = (Static *) resolver;
	ProtobufCGrpcLbAddress *copy = list_copy(addresses, n);

	if (copy == NULL)
		return -1;
	list_free(s->addrs, s->n);
	s->addrs = copy;
	s->n = n;
	if (s->watcher != NULL)
		protobuf_c_grpc_lb_watcher_update(s->watcher, s->addrs, s->n);
	return 0;
}
