/*
 * Load balancing: a client whose connections are those of several subchannels, kept as a resolver says
 * (protobuf-c-grpc-lb.h). The client is an ordinary one (protobuf-c-grpc-client.c); this is its provider of connections.
 */
#include <arpa/inet.h>
#include <ctype.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc/protobuf-c-grpc-main.h"
#include "protobuf-c-grpc/protobuf-c-grpc-lb.h"
#include "protobuf-c-grpc-subchannel.h"

typedef struct LbSub LbSub;

struct LbSub {
	Subchannel sub;			/* first */
	ProtobufCGrpcLbAddress addr;	/* its strings are the subchannel's and the next three */
	char *key;
	char *server_name_copy;
	unsigned weight;
	bool listed;			/* in the resolver's list now (else retired) */
	bool was_listed;		/* in the list before the update that is under way */
	LbSub *next;			/* all of them */
};

/* what the library has of it: the subchannel is the first member */
struct ProtobufCGrpcLbSubchannel {
	LbSub s;
};

typedef struct Lb {
	SubchannelEnv *env;
	ProtobufCGrpcClient *client;
	ProtobufCGrpcLbResolver *resolver;	/* NULL once stopped */
	ProtobufCGrpcLbPolicy *policy;
	LbSub *all;				/* listed and retired */
	size_t n_order;
	LbSub **order;				/* the listed ones, in the resolver's order */
	bool shut_down;
	ProtobufCErrorCode error_code;		/* what the resolver last failed of */
	char *error_message;			/* the resolver's last failure, until a list comes */
	bool have_list;				/* the resolver has given a list (it may be empty) */
	char reason[512];			/* what lb_unavailable_reason() returns */
} Lb;

/* the watcher is the balancer itself */
struct ProtobufCGrpcLbWatcher {
	Lb lb;
};

#define LB_OF_WATCHER(w) (&(w)->lb)
#define WATCHER_OF_LB(lb) ((ProtobufCGrpcLbWatcher *) (lb))

/* ---- addresses ---- */

/* The identity of an address: its host (an IP address in its canonical text), its port and the TLS name. */
static char *
address_key(const ProtobufCGrpcLbAddress *a)
{
	char canon[INET6_ADDRSTRLEN + 8];
	struct in_addr v4;
	struct in6_addr v6;
	const char *host = a->host;
	size_t n;
	char *key;

	if (inet_pton(AF_INET, host, &v4) == 1 && inet_ntop(AF_INET, &v4, canon, sizeof canon) != NULL) {
		host = canon;
	} else if (inet_pton(AF_INET6, host, &v6) == 1 && inet_ntop(AF_INET6, &v6, canon, sizeof canon) != NULL) {
		host = canon;
	}
	n = strlen(host) + 1 + 12 + 1 + (a->server_name != NULL ? strlen(a->server_name) : 0) + 1;
	key = malloc(n);
	if (key != NULL) {
		size_t i;

		snprintf(key, n, "%s|%u|%s", host, a->port, a->server_name != NULL ? a->server_name : "");
		if (host == a->host)		/* a name: not case sensitive */
			for (i = 0; key[i] != '|'; i++)
				key[i] = (char) tolower((unsigned char) key[i]);
	}
	return key;
}

/* a subchannel failed to connect, or lost its connection: the addresses may be out of date */
static void
lb_trouble(void *arg)
{
	Lb *lb = arg;

	if (lb->resolver != NULL && lb->resolver->resolve_now != NULL)
		lb->resolver->resolve_now(lb->resolver);
}

static LbSub *
sub_new(Lb *lb, const ProtobufCGrpcLbAddress *a, char *key)
{
	LbSub *s = calloc(1, sizeof *s);
	char *host;

	if (s == NULL)
		return NULL;
	host = strdup(a->host);
	if (host == NULL || (a->server_name != NULL && (s->server_name_copy = strdup(a->server_name)) == NULL)) {
		free(host);
		free(s->server_name_copy);
		free(s);
		return NULL;
	}
	protobuf_c_grpc__subchannel_init(&s->sub, lb->env, host, a->port);
	s->sub.server_name = s->server_name_copy;
	protobuf_c_grpc__subchannel_announce(&s->sub);
	s->sub.trouble = lb_trouble;
	s->sub.trouble_arg = lb;
	s->addr.host = s->sub.host;
	s->addr.port = a->port;
	s->addr.server_name = s->server_name_copy;
	s->addr.weight = a->weight;
	s->key = key;
	return s;
}

static void
sub_free(LbSub *s)
{
	protobuf_c_grpc__subchannel_release(&s->sub);	/* the timers and the host */
	free(s->key);
	free(s->server_name_copy);
	free(s);
}

/* the retired ones that have nothing left */
static void
sweep(Lb *lb)
{
	LbSub **p = &lb->all;

	while (*p != NULL) {
		LbSub *s = *p;

		if (!s->listed && protobuf_c_grpc__subchannel_gone(&s->sub)) {
			*p = s->next;
			sub_free(s);
		} else {
			p = &s->next;
		}
	}
}

static void
lb_update(Lb *lb, size_t n, const ProtobufCGrpcLbAddress *addrs)
{
	LbSub **order = NULL, *s;
	char **keys = NULL;
	size_t i, j, m = 0, n_new = 0, n_removed = 0;

	if (lb->shut_down)
		return;
	keys = calloc(n ? n : 1, sizeof *keys);
	order = calloc(n ? n : 1, sizeof *order);
	if (keys == NULL || order == NULL)
		goto done;			/* out of memory: what there was stays */
	for (s = lb->all; s != NULL; s = s->next) {
		s->was_listed = s->listed;
		s->listed = false;
	}
	for (i = 0; i < n; i++) {
		char *key;
		LbSub *found = NULL;

		if (addrs[i].host == NULL)
			continue;
		key = address_key(&addrs[i]);
		if (key == NULL)
			goto oom;
		for (j = 0; j < m; j++)		/* twice in the list: once */
			if (strcmp(keys[j], key) == 0)
				break;
		if (j < m) {
			free(key);
			continue;
		}
		for (s = lb->all; s != NULL; s = s->next)
			if (s->listed ? false : (strcmp(s->key, key) == 0 && !s->sub.retired)) {
				found = s;
				break;
			}
		if (found == NULL) {
			found = sub_new(lb, &addrs[i], key);
			if (found == NULL) {
				free(key);
				goto oom;
			}
			found->next = lb->all;
			lb->all = found;
			n_new++;
		} else {
			free(key);			/* the subchannel has its own */
			key = found->key;
		}
		found->listed = true;
		found->addr.weight = addrs[i].weight;
		keys[m] = key;
		order[m++] = found;
	}
	/* what is not listed any more is retired */
	for (s = lb->all; s != NULL; s = s->next)
		if (!s->listed) {
			if (s->was_listed)
				n_removed++;
			protobuf_c_grpc__subchannel_retire(&s->sub);
		}
	if (OBS_WANTS(lb->env->obs, PROTOBUF_C_GRPC_EVENT_LB_ADDRESSES)) {
		ProtobufCGrpcEvent ev = EVENT_INIT(PROTOBUF_C_GRPC_EVENT_LB_ADDRESSES, PROTOBUF_C_GRPC_LOG_INFO);

		ev.n_addresses = m;
		ev.n_added = n_new;
		ev.n_removed = n_removed;
		protobuf_c_grpc__obs_emit(lb->env->obs, &ev, NULL);
	}
	free(lb->order);
	lb->order = order;
	lb->n_order = m;
	lb->have_list = true;
	free(lb->error_message);	/* the resolver has found out: what it failed of before is over */
	lb->error_message = NULL;
	order = NULL;
	if (lb->policy != NULL)
		lb->policy->update(lb->policy, lb->n_order, (ProtobufCGrpcLbSubchannel *const *) lb->order);
	sweep(lb);
	goto done;
oom:
	/* the subchannels made for this list stay (unlisted ones are retired next time) */
	for (s = lb->all; s != NULL; s = s->next)
		s->listed = false;
	for (i = 0; i < lb->n_order; i++)
		lb->order[i]->listed = true;
	for (s = lb->all; s != NULL; s = s->next)
		if (!s->listed)
			protobuf_c_grpc__subchannel_retire(&s->sub);	/* made for the list that failed */
done:
	/* `keys` hold the subchannels' keys (and those of the keys that are not kept): only the array is ours */
	free(keys);
	free(order);
}

void
protobuf_c_grpc_lb_watcher_update(ProtobufCGrpcLbWatcher *watcher, size_t n, const ProtobufCGrpcLbAddress *addresses)
{
	lb_update(LB_OF_WATCHER(watcher), n, addresses);
}

void
protobuf_c_grpc_lb_watcher_error(ProtobufCGrpcLbWatcher *watcher, ProtobufCErrorCode code, const char *message)
{
	Lb *lb = LB_OF_WATCHER(watcher);
	char *copy = message != NULL ? strdup(message) : NULL;

	if (lb->shut_down) {
		free(copy);
		return;
	}
	free(lb->error_message);
	lb->error_message = copy;
	lb->error_code = code;
	if (OBS_WANTS(lb->env->obs, PROTOBUF_C_GRPC_EVENT_LB_RESOLVE_FAILED)) {
		ProtobufCGrpcEvent ev = EVENT_INIT(PROTOBUF_C_GRPC_EVENT_LB_RESOLVE_FAILED, PROTOBUF_C_GRPC_LOG_WARN);

		ev.status = code;
		ev.message = message;
		protobuf_c_grpc__obs_emit(lb->env->obs, &ev, NULL);
	}
}

/* ---- the provider ---- */

static ProtobufCGrpcConn *
lb_acquire(void *self)
{
	Lb *lb = self;
	ProtobufCGrpcLbSubchannel *picked;

	if (lb->shut_down || lb->policy == NULL)
		return NULL;
	picked = lb->policy->pick(lb->policy);
	if (picked == NULL)
		return NULL;
	return protobuf_c_grpc__subchannel_acquire(&picked->s.sub);
}

static void
lb_flush(void *self)
{
	Lb *lb = self;
	LbSub *s;

	for (s = lb->all; s != NULL; s = s->next)
		protobuf_c_grpc__subchannel_flush(&s->sub);
	sweep(lb);
}

static void
lb_shutdown(void *self)
{
	Lb *lb = self;
	LbSub *s;

	lb->shut_down = true;
	if (lb->resolver != NULL) {		/* no more addresses */
		lb->resolver->destroy(lb->resolver);
		lb->resolver = NULL;
	}
	for (s = lb->all; s != NULL; s = s->next)
		protobuf_c_grpc__subchannel_shutdown(&s->sub);
}

static bool
lb_busy(const void *self)
{
	const Lb *lb = self;
	const LbSub *s;

	for (s = lb->all; s != NULL; s = s->next)
		if (protobuf_c_grpc__subchannel_busy(&s->sub))
			return true;
	return false;
}

static const ProtobufCGrpc__Failure *
lb_last_failure(const void *self)
{
	const Lb *lb = self;
	size_t i;

	for (i = 0; i < lb->n_order; i++) {
		const ProtobufCGrpc__Failure *f = protobuf_c_grpc__subchannel_last_failure(&lb->order[i]->sub);

		if (f != NULL)
			return f;
	}
	return NULL;
}

static const char *
lb_unavailable_reason(const void *self)
{
	Lb *lb = (Lb *) self;

	if (lb->n_order > 0)
		return NULL;			/* there are addresses: they are only backing off */
	if (!lb->have_list) {
		if (lb->error_message != NULL)
			snprintf(lb->reason, sizeof lb->reason, "name resolution failed: %s", lb->error_message);
		else
			snprintf(lb->reason, sizeof lb->reason, "name resolution has not finished: no addresses yet");
	} else {
		snprintf(lb->reason, sizeof lb->reason, "name resolution found no addresses");
	}
	return lb->reason;
}

static void
lb_destroy(void *self)
{
	Lb *lb = self;

	if (lb->resolver != NULL)
		lb->resolver->destroy(lb->resolver);
	if (lb->policy != NULL)
		lb->policy->destroy(lb->policy);
	while (lb->all != NULL) {
		LbSub *s = lb->all;

		lb->all = s->next;
		sub_free(s);
	}
	free(lb->order);
	free(lb->error_message);
	free(lb);
}

/* ---- the client ---- */

ProtobufCGrpcClient *
protobuf_c_grpc_lb_client_try_new(const ProtobufCGrpcLbOptions *options,
				ProtobufCError *error)
{
	ClientProvider vt;
	ProtobufCGrpcLbWatcher *w;
	Lb *lb;
	ProtobufCGrpcClient *client;
	ProtobufCGrpcLbResolver *resolver;
	ProtobufCGrpcLbPolicy *policy;
	SubchannelEnv *env = NULL;
	ProtobufCGrpcClientOptions co;
	const char *target;

	if (options == NULL || options->struct_size < sizeof *options || options->client == NULL ||
	    options->resolver == NULL || options->resolver->start == NULL ||
	    options->resolver->destroy == NULL || options->client->host == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad options: they need struct_size, a resolver, and client options with a host");
		return NULL;
	}
	memset(&co, 0, sizeof co);
	memcpy(&co, options->client, options->client->struct_size < sizeof co ? options->client->struct_size : sizeof co);
	co.struct_size = sizeof co;
	if (co.io == NULL && (co.io = protobuf_c_grpc_main_get_io()) == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_UNAVAILABLE,
			"cannot make the default I/O system");
		return NULL;
	}
	resolver = options->resolver;
	policy = options->policy != NULL ? options->policy : protobuf_c_grpc_lb_policy_pick_first_try_new(NULL);
	if (policy == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	w = calloc(1, sizeof *w);
	if (w == NULL) {
		if (options->policy == NULL)
			policy->destroy(policy);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	lb = LB_OF_WATCHER(w);
	memset(&vt, 0, sizeof vt);
	vt.self = lb;
	vt.acquire = lb_acquire;
	vt.flush = lb_flush;
	vt.shutdown = lb_shutdown;
	vt.busy = lb_busy;
	vt.last_failure = lb_last_failure;
	vt.unavailable_reason = lb_unavailable_reason;
	vt.destroy = lb_destroy;
	target = options->target != NULL ? options->target : resolver->target != NULL ? resolver->target : "lb:";
	client = protobuf_c_grpc__client_new_with_provider(&co, target, &vt, &env, error);
	if (client == NULL) {
		free(w);
		if (options->policy == NULL)
			policy->destroy(policy);
		return NULL;
	}
	lb->env = env;
	lb->client = client;
	lb->resolver = resolver;
	lb->policy = policy;
	if (resolver->start(resolver, co.io, w) != 0) {
		/* nothing was taken: the client goes without them */
		lb->resolver = NULL;
		if (options->policy != NULL)
			lb->policy = NULL;
		protobuf_c_grpc_client_free(client);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_UNAVAILABLE,
			"the resolver did not start");
		return NULL;
	}
	return client;
}

ProtobufCGrpcClient *
protobuf_c_grpc_lb_client_new(const ProtobufCGrpcLbOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcClient *client =
		protobuf_c_grpc_lb_client_try_new(options, &error);

	if (client == NULL)
		protobuf_c_grpc__fatal("lb_client_new", &error);
	return client;
}

static const Lb *
lb_of(const ProtobufCGrpcClient *client)
{
	const ClientProvider *p;

	if (client == NULL)
		return NULL;
	p = protobuf_c_grpc__client_provider(client);
	return p->acquire == lb_acquire ? p->self : NULL;
}

size_t
protobuf_c_grpc_lb_client_n_subchannels(const ProtobufCGrpcClient *client)
{
	const Lb *lb = lb_of(client);

	return lb != NULL ? lb->n_order : 0;
}

const ProtobufCGrpcLbSubchannel *
protobuf_c_grpc_lb_client_subchannel(const ProtobufCGrpcClient *client, size_t index)
{
	const Lb *lb = lb_of(client);

	return lb != NULL && index < lb->n_order ? (const ProtobufCGrpcLbSubchannel *) lb->order[index] : NULL;
}

/* ---- what a policy sees ---- */

ProtobufCGrpcLbState
protobuf_c_grpc_lb_subchannel_state(const ProtobufCGrpcLbSubchannel *sc)
{
	switch (sc->s.sub.state) {
	case SUBCHANNEL_CONNECTING: return PROTOBUF_C_GRPC_LB_CONNECTING;
	case SUBCHANNEL_READY: return PROTOBUF_C_GRPC_LB_READY;
	case SUBCHANNEL_BACKOFF: return PROTOBUF_C_GRPC_LB_BACKOFF;
	default: return PROTOBUF_C_GRPC_LB_IDLE;
	}
}

const ProtobufCGrpcLbAddress *
protobuf_c_grpc_lb_subchannel_address(const ProtobufCGrpcLbSubchannel *sc)
{
	return &sc->s.addr;
}

/* ---- pick_first ---- */

typedef struct {
	ProtobufCGrpcLbPolicy base;		/* first */
	size_t n;
	ProtobufCGrpcLbSubchannel *const *subs;
	const ProtobufCGrpcLbSubchannel *current;
} PickFirst;

static void
pf_update(ProtobufCGrpcLbPolicy *self, size_t n, ProtobufCGrpcLbSubchannel *const *subs)
{
	PickFirst *p = (PickFirst *) self;
	size_t i;

	p->subs = subs;
	p->n = n;
	for (i = 0; i < n; i++)			/* the one in use stays, if it is still listed */
		if (subs[i] == p->current)
			return;
	p->current = NULL;
}

static ProtobufCGrpcLbSubchannel *
pf_pick(ProtobufCGrpcLbPolicy *self)
{
	PickFirst *p = (PickFirst *) self;
	size_t i;

	if (p->current != NULL &&
	    protobuf_c_grpc_lb_subchannel_state(p->current) != PROTOBUF_C_GRPC_LB_BACKOFF)
		return (ProtobufCGrpcLbSubchannel *) p->current;
	for (i = 0; i < p->n; i++)
		if (protobuf_c_grpc_lb_subchannel_state(p->subs[i]) != PROTOBUF_C_GRPC_LB_BACKOFF) {
			p->current = p->subs[i];
			return p->subs[i];
		}
	p->current = NULL;
	return NULL;
}

static void
pf_destroy(ProtobufCGrpcLbPolicy *self)
{
	free(self);
}

ProtobufCGrpcLbPolicy *
protobuf_c_grpc_lb_policy_pick_first_try_new(ProtobufCError *error)
{
	PickFirst *p = calloc(1, sizeof *p);

	if (p == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	p->base.name = "pick_first";
	p->base.update = pf_update;
	p->base.pick = pf_pick;
	p->base.destroy = pf_destroy;
	return &p->base;
}

ProtobufCGrpcLbPolicy *
protobuf_c_grpc_lb_policy_pick_first_new(void)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcLbPolicy *made =
		protobuf_c_grpc_lb_policy_pick_first_try_new(&error);

	if (made == NULL)
		protobuf_c_grpc__fatal("lb_policy_pick_first_new", &error);
	return made;
}

void
protobuf_c_grpc_lb_subchannel_connect(ProtobufCGrpcLbSubchannel *sc)
{
	if (sc->s.sub.state == SUBCHANNEL_IDLE)
		(void) protobuf_c_grpc__subchannel_acquire(&sc->s.sub);
}

/* ---- round_robin ---- */

typedef struct {
	ProtobufCGrpcLbPolicy base;		/* first */
	size_t n;
	ProtobufCGrpcLbSubchannel *const *subs;
	size_t next;				/* where the next search begins */
} RoundRobin;

static void
rr_update(ProtobufCGrpcLbPolicy *self, size_t n, ProtobufCGrpcLbSubchannel *const *subs)
{
	RoundRobin *p = (RoundRobin *) self;

	p->subs = subs;
	p->n = n;
	if (p->next >= n)
		p->next = 0;
}

static ProtobufCGrpcLbSubchannel *
rr_pick(ProtobufCGrpcLbPolicy *self)
{
	RoundRobin *p = (RoundRobin *) self;
	ProtobufCGrpcLbSubchannel *connecting = NULL;
	size_t i;

	for (i = 0; i < p->n; i++)
		protobuf_c_grpc_lb_subchannel_connect(p->subs[i]);
	for (i = 0; i < p->n; i++) {
		size_t at = (p->next + i) % p->n;
		ProtobufCGrpcLbSubchannel *sc = p->subs[at];
		ProtobufCGrpcLbState st = protobuf_c_grpc_lb_subchannel_state(sc);

		if (st == PROTOBUF_C_GRPC_LB_READY) {
			p->next = (at + 1) % p->n;
			return sc;
		}
		if (connecting == NULL && st == PROTOBUF_C_GRPC_LB_CONNECTING)
			connecting = sc;
	}
	return connecting;			/* the call waits for it; NULL: all are backing off */
}

static void
rr_destroy(ProtobufCGrpcLbPolicy *self)
{
	free(self);
}

ProtobufCGrpcLbPolicy *
protobuf_c_grpc_lb_policy_round_robin_try_new(ProtobufCError *error)
{
	RoundRobin *p = calloc(1, sizeof *p);

	if (p == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	p->base.name = "round_robin";
	p->base.update = rr_update;
	p->base.pick = rr_pick;
	p->base.destroy = rr_destroy;
	return &p->base;
}

ProtobufCGrpcLbPolicy *
protobuf_c_grpc_lb_policy_round_robin_new(void)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcLbPolicy *made =
		protobuf_c_grpc_lb_policy_round_robin_try_new(&error);

	if (made == NULL)
		protobuf_c_grpc__fatal("lb_policy_round_robin_new", &error);
	return made;
}
