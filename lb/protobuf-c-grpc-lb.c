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
#include "protobuf-c-grpc/protobuf-c-grpc-features.h"
#include "protobuf-c-grpc-subchannel.h"
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
#include "xds/data/orca/v3/orca_load_report.pb-c.h"
#include "xds/service/orca/v3/orca.pb-c.h"
#include "xds/service/orca/v3/orca.svc.pb-c.h"
#endif

typedef struct LbSub LbSub;
typedef struct Lb Lb;
typedef struct LbOob LbOob;

struct LbSub {
	Subchannel sub;			/* first */
	ProtobufCGrpcLbAddress addr;	/* its strings are the subchannel's and the next three */
	char *key;
	char *server_name_copy;
	unsigned weight;
	bool listed;			/* in the resolver's list now (else retired) */
	bool was_listed;		/* in the list before the update that is under way */
	LbSub *next;			/* all of them */
	size_t n_calls;			/* under way on its connections (not the out-of-band stream) */
	/* the out-of-band ORCA stream (see oob_sync()) */
	LbOob *oob;			/* under way, or NULL */
	uint64_t oob_interval_ms;	/* what it was started with */
	void *oob_timer;		/* the wait before the next try (made when needed) */
	bool oob_wait;			/* waiting for it */
	uint64_t oob_backoff_ms;	/* the last wait; 0 after a report arrived */
	uint64_t oob_conn_id;		/* the connection it runs on, or last ran on: the id of its attempt (a new connection may be at
					 * the address of an old one, so the address says nothing) */
	ProtobufCAsyncSvc *oob_svc;	/* its service of that connection (the connection's) */
	uint64_t oob_off_conn_id;	/* the connection that said UNIMPLEMENTED: not asked again on it */
	Lb *lb;
};

/* what the library has of it: the subchannel is the first member */
struct ProtobufCGrpcLbSubchannel {
	LbSub s;
};

struct Lb {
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
};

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

/* ---- the calls of the subchannels, and the policy's notice of them ---- */

static bool
is_oob_service(const ProtobufCSvcDescriptor *service)
{
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
	return service == &xds__service__orca__v3__open_rca_service__svc_descriptor;
#else
	(void) service;
	return false;
#endif
}

static void
lb_call_started(void *arg, Subchannel *sub, const ProtobufCSvcDescriptor *service)
{
	(void) arg;
	if (!is_oob_service(service))
		((LbSub *) sub)->n_calls++;
}

static void
lb_call_ended(void *arg, Subchannel *sub, const ProtobufCSvcDescriptor *service, ProtobufCErrorCode status,
	      const char *orca_b64)
{
	Lb *lb = arg;
	LbSub *s = (LbSub *) sub;

	if (is_oob_service(service))
		return;
	if (s->n_calls > 0)
		s->n_calls--;
	if (lb->policy != NULL && lb->policy->call_finished != NULL) {
		struct Xds__Data__Orca__V3__OrcaLoadReport *report = protobuf_c_grpc__orca_parse_trailer(orca_b64);

		lb->policy->call_finished(lb->policy, (ProtobufCGrpcLbSubchannel *) s, status, report);
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
		if (report != NULL)
			protobuf_c_message_free_unpacked(&report->base, NULL);
#endif
	}
}

size_t
protobuf_c_grpc_lb_subchannel_n_calls(const ProtobufCGrpcLbSubchannel *subchannel)
{
	return subchannel->s.n_calls;
}

/* ---- the out-of-band stream of ORCA reports ---- */

#if PROTOBUF_C_GRPC_HAVE_REGISTRY

#define OOB_BACKOFF_FIRST_MS 1000
#define OOB_BACKOFF_MAX_MS 120000

/* One stream's consumer: lives as long as the stream (`sub` is NULL once the subchannel is gone). */
struct LbOob {
	LbSub *sub;
	int64_t call_id;
	bool cancelled_by_us;
};

static void
oob_message(ProtobufCPushStream *st, const ProtobufCMessage *m)
{
	LbOob *o = st->consumer_data;
	LbSub *s = o->sub;

	if (s == NULL)
		return;
	s->oob_backoff_ms = 0;		/* heard from: a failure later starts the waits again */
	if (s->lb->policy != NULL && s->lb->policy->oob_report != NULL)
		s->lb->policy->oob_report(s->lb->policy, (ProtobufCGrpcLbSubchannel *) s,
					  (const struct Xds__Data__Orca__V3__OrcaLoadReport *) m);
}

static void
oob_retry_fire(void *arg)
{
	LbSub *s = arg;

	s->oob_wait = false;		/* the next iteration of the loop starts it (oob_sync) */
}

/* The stream is over: ended by the server, failed, or cancelled by us. */
static void
oob_over(ProtobufCPushStream *st, const ProtobufCError *error)
{
	LbOob *o = st->consumer_data;
	LbSub *s = o->sub;
	ProtobufCGrpcIoSystem *io;

	if (s == NULL)
		return;
	s->oob = NULL;
	if (s->lb->shut_down || o->cancelled_by_us)
		return;			/* (a stream that we ended starts again at once, with the new interval) */
	if (error != NULL && error->code == PROTOBUF_C_ERROR_UNIMPLEMENTED) {
		s->oob_off_conn_id = s->oob_conn_id;	/* the backend does not offer it: not on this connection again */
		return;
	}
	s->oob_backoff_ms = s->oob_backoff_ms == 0 ? OOB_BACKOFF_FIRST_MS
		: s->oob_backoff_ms * 2 > OOB_BACKOFF_MAX_MS ? OOB_BACKOFF_MAX_MS : s->oob_backoff_ms * 2;
	io = s->lb->env->io;
	if (s->oob_timer == NULL)
		s->oob_timer = io->timer_new(io, oob_retry_fire, s);
	if (s->oob_timer != NULL) {
		s->oob_wait = true;
		io->timer_start(io, s->oob_timer, s->oob_backoff_ms);
	}
}

static void
oob_end(ProtobufCPushStream *st)
{
	oob_over(st, NULL);
}

static void
oob_error(ProtobufCPushStream *st, const ProtobufCError *error)
{
	oob_over(st, error);
}

static void
oob_destroy(ProtobufCPushStream *st)
{
	free(st->consumer_data);
}

/* Start the stream on the subchannel's connection. */
static void
oob_start(LbSub *s, uint64_t interval_ms)
{
	ProtobufCGrpcConn *conn = s->sub.conn;
	Xds__Service__Orca__V3__OrcaLoadReportRequest req = XDS__SERVICE__ORCA__V3__ORCA_LOAD_REPORT_REQUEST__INIT;
	Google__Protobuf__Duration dur = GOOGLE__PROTOBUF__DURATION__INIT;
	ProtobufCPushStream *st;
	LbOob *o;

	if (s->oob_conn_id != s->sub.attempt_id || s->oob_svc == NULL) {
		s->oob_svc = protobuf_c_grpc_conn_client_service(conn, &xds__service__orca__v3__open_rca_service__svc_descriptor);
		s->oob_conn_id = s->sub.attempt_id;
		if (s->oob_svc == NULL)
			return;
		protobuf_c_grpc_client_service_set_timeout_ms(s->oob_svc, 0);	/* a stream with no end */
	}
	st = protobuf_c_push_stream_alloc(&xds__data__orca__v3__orca_load_report__descriptor, NULL);
	o = calloc(1, sizeof *o);
	if (st == NULL || o == NULL) {
		free(o);
		if (st != NULL)
			protobuf_c_push_stream_cancel(st);
		return;
	}
	o->sub = s;
	o->call_id = protobuf_c_grpc__conn_reserve_call_id(conn, s->lb->client);
	st->message = oob_message;
	st->end = oob_end;
	st->error = oob_error;
	st->consumer_destroy = oob_destroy;
	st->consumer_data = o;
	dur.seconds = (int64_t) (interval_ms / 1000);
	dur.nanos = (int32_t) (interval_ms % 1000) * 1000000;
	req.report_interval = &dur;
	s->oob = o;			/* before the call: it may fail at once */
	s->oob_interval_ms = interval_ms;
	xds__service__orca__v3__open_rca_service__async_svc__stream_core_metrics(s->oob_svc, &req, st);
}

/* Make the stream of a subchannel what the policy wants: one while the subchannel is ready and the policy asks for
 * reports, none otherwise. Once an iteration of the loop. */
static void
oob_sync(Lb *lb, LbSub *s)
{
	uint64_t want = lb->policy != NULL ? lb->policy->oob_interval_ms : 0;
	bool ready = !lb->shut_down && s->listed && s->sub.state == SUBCHANNEL_READY && s->sub.conn != NULL;

	if (s->oob != NULL) {
		if (!ready || want == 0 || want != s->oob_interval_ms) {
			s->oob->cancelled_by_us = true;		/* it ends, and a new one starts if it is wanted */
			if (s->oob_conn_id == s->sub.attempt_id)	/* (else the connection is gone, and the stream with it) */
				protobuf_c_grpc_conn_call_cancel(s->sub.conn, s->oob->call_id);
		}
		return;
	}
	if (!ready || want == 0 || s->oob_wait ||
	    (s->oob_off_conn_id != 0 && s->oob_off_conn_id == s->sub.attempt_id))
		return;
	oob_start(s, want);
}

/* The subchannel is going: the streams' consumers forget it. */
static void
oob_forget(LbSub *s, ProtobufCGrpcIoSystem *io)
{
	if (s->oob != NULL)
		s->oob->sub = NULL;
	s->oob = NULL;
	if (s->oob_timer != NULL)
		io->timer_free(io, s->oob_timer);
	s->oob_timer = NULL;
}

#else
static void oob_sync(Lb *lb, LbSub *s) { (void) lb; (void) s; }
static void oob_forget(LbSub *s, ProtobufCGrpcIoSystem *io) { (void) s; (void) io; }
#endif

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
	s->sub.call_started = lb_call_started;
	s->sub.call_ended = lb_call_ended;
	s->sub.call_arg = lb;
	s->lb = lb;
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
	oob_forget(s, s->lb->env->io);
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

	for (s = lb->all; s != NULL; s = s->next) {
		protobuf_c_grpc__subchannel_flush(&s->sub);
		oob_sync(lb, s);
	}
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
