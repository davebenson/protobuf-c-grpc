/*
 * The DNS resolver: getaddrinfo() on a thread of its own for each lookup (it blocks, and it is what the
 * system's own programs ask: /etc/hosts, search domains, mDNS), the result posted to the loop. All of the
 * resolver's state is the loop's; the thread has only its request.
 */
#include <arpa/inet.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc/protobuf-c-grpc-lb.h"

#define DEFAULT_REFRESH_MS 30000
#define RETRY_INITIAL_MS 1000

typedef struct Dns Dns;

typedef struct Req {
	pthread_mutex_t mu;		/* for `done` and `waiter`, between the thread and the loop */
	pthread_cond_t cv;
	bool done;			/* the thread has the answer */
	bool waiter;			/* the loop waits for it (start): it takes the answer, and the thread does not post */
	Dns *owner;			/* the loop's: NULL once the resolver is gone */
	ProtobufCGrpcIoSystem *io;	/* a reference of ours, dropped by deliver() */
	char *host;
	unsigned port;
	int gai_error;			/* 0, or the getaddrinfo() error */
	size_t n_ips;
	char **ips;			/* numeric, in the order given, without repeats */
} Req;

struct Dns {
	ProtobufCGrpcLbResolver base;	/* first */
	ProtobufCGrpcIoSystem *io;
	ProtobufCGrpcLbWatcher *watcher;
	char *host;
	char *target;
	unsigned port;
	unsigned refresh_ms;
	unsigned first_wait_ms;
	unsigned resolve_now_interval_ms;
	bool host_is_ip;
	void *timer;
	Req *inflight;
	uint64_t last_start_ms;
	uint64_t retry_ms;		/* of the failures in a row */
};

static uint64_t
now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t) ts.tv_sec * 1000 + (uint64_t) ts.tv_nsec / 1000000;
}

static void
req_free(Req *r)
{
	size_t i;

	for (i = 0; i < r->n_ips; i++)
		free(r->ips[i]);
	free(r->ips);
	free(r->host);
	pthread_mutex_destroy(&r->mu);
	pthread_cond_destroy(&r->cv);
	free(r);
}

/* ---- the thread ---- */

static void deliver(void *arg);

static void *
lookup_thread(void *arg)
{
	Req *r = arg;
	struct addrinfo hints, *res = NULL, *ai;
	char service[16];

	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	snprintf(service, sizeof service, "%u", r->port);
	r->gai_error = getaddrinfo(r->host, service, &hints, &res);
	if (r->gai_error == 0) {
		size_t n = 0;

		for (ai = res; ai != NULL; ai = ai->ai_next)
			n++;
		r->ips = calloc(n ? n : 1, sizeof *r->ips);
		for (ai = res; r->ips != NULL && ai != NULL; ai = ai->ai_next) {
			char text[NI_MAXHOST];
			size_t i;

			if (getnameinfo(ai->ai_addr, ai->ai_addrlen, text, sizeof text, NULL, 0, NI_NUMERICHOST) != 0)
				continue;
			for (i = 0; i < r->n_ips; i++)
				if (strcmp(r->ips[i], text) == 0)
					break;
			if (i < r->n_ips)
				continue;
			r->ips[r->n_ips] = strdup(text);
			if (r->ips[r->n_ips] != NULL)
				r->n_ips++;
		}
		if (r->n_ips == 0)
			r->gai_error = EAI_NONAME;
		freeaddrinfo(res);
	}
	pthread_mutex_lock(&r->mu);
	r->done = true;
	if (r->waiter) {		/* start() has the request from here */
		pthread_cond_signal(&r->cv);
		pthread_mutex_unlock(&r->mu);
		return NULL;
	}
	pthread_mutex_unlock(&r->mu);
	/* if the loop cannot be told, the request and our reference on the I/O system stay: nothing
	 * can safely release them from here */
	(void) r->io->post(r->io, deliver, r);
	return NULL;
}

/* ---- the loop's side ---- */

static void start_lookup(void *arg);

static void
schedule(Dns *d, uint64_t ms)
{
	d->io->timer_start(d->io, d->timer, ms);
}

/* what the loop does with an answer: tell the watcher, and set the next lookup */
static void
apply(Dns *d, Req *r)
{
	if (d != NULL) {
		d->inflight = NULL;
		if (r->gai_error == 0) {
			ProtobufCGrpcLbAddress *a = calloc(r->n_ips, sizeof *a);
			size_t i;

			if (a != NULL) {
				for (i = 0; i < r->n_ips; i++) {
					a[i].host = r->ips[i];
					a[i].port = d->port;
					a[i].server_name = d->host_is_ip ? NULL : d->host;
				}
				protobuf_c_grpc_lb_watcher_update(d->watcher, r->n_ips, a);
				free(a);
			}
			d->retry_ms = 0;
			schedule(d, d->refresh_ms);
		} else {
			char text[300];

			snprintf(text, sizeof text, "looking up %s: %s", d->host, gai_strerror(r->gai_error));
			protobuf_c_grpc_lb_watcher_error(d->watcher, PROTOBUF_C_ERROR_UNAVAILABLE, text);
			d->retry_ms = d->retry_ms == 0 ? RETRY_INITIAL_MS : d->retry_ms * 2;
			if (d->retry_ms > d->refresh_ms)
				d->retry_ms = d->refresh_ms;
			schedule(d, d->retry_ms);
		}
	}
}

static void
deliver(void *arg)
{
	Req *r = arg;
	ProtobufCGrpcIoSystem *io = r->io;

	apply(r->owner, r);
	req_free(r);
	io->destroy(io);		/* the reference that the lookup held */
}

/* Begin a lookup. With `wait`, the request is for start() to take the answer of. */
static Req *
launch(Dns *d, bool wait)
{
	Req *r;
	pthread_t th;
	pthread_attr_t attr;
	int rc;

	if (d->inflight != NULL)
		return NULL;
	r = calloc(1, sizeof *r);
	if (r == NULL || (r->host = strdup(d->host)) == NULL) {
		free(r);
		schedule(d, d->retry_ms = d->refresh_ms);
		return NULL;
	}
	pthread_mutex_init(&r->mu, NULL);
	pthread_cond_init(&r->cv, NULL);
	r->waiter = wait;
	r->owner = d;
	r->io = d->io;
	r->port = d->port;
	d->io->ref(d->io);
	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	rc = pthread_create(&th, &attr, lookup_thread, r);
	pthread_attr_destroy(&attr);
	if (rc != 0) {
		d->io->destroy(d->io);
		req_free(r);
		protobuf_c_grpc_lb_watcher_error(d->watcher, PROTOBUF_C_ERROR_UNAVAILABLE, "cannot start a lookup thread");
		schedule(d, d->retry_ms = d->refresh_ms);
		return NULL;
	}
	d->inflight = r;
	d->last_start_ms = now_ms();
	return r;
}

static void
start_lookup(void *arg)
{
	(void) launch(arg, false);
}

static int
dns_start(ProtobufCGrpcLbResolver *self, ProtobufCGrpcIoSystem *io, ProtobufCGrpcLbWatcher *watcher)
{
	Dns *d = (Dns *) self;
	Req *r;

	if (io->post == NULL || io->ref == NULL || io->destroy == NULL)
		return -1;		/* no way back from the thread */
	d->io = io;
	d->watcher = watcher;
	d->timer = io->timer_new(io, start_lookup, d);
	if (d->timer == NULL)
		return -1;
	r = launch(d, d->first_wait_ms != 0);
	if (r == NULL)
		return -1;
	if (d->first_wait_ms != 0) {
		/* the first list is wanted before the client's first call: wait for it, a while */
		struct timespec until;
		bool done;

		clock_gettime(CLOCK_REALTIME, &until);
		until.tv_sec += d->first_wait_ms / 1000;
		until.tv_nsec += (long) (d->first_wait_ms % 1000) * 1000000L;
		if (until.tv_nsec >= 1000000000L) {
			until.tv_sec++;
			until.tv_nsec -= 1000000000L;
		}
		pthread_mutex_lock(&r->mu);
		while (!r->done && pthread_cond_timedwait(&r->cv, &r->mu, &until) == 0)
			;
		done = r->done;
		r->waiter = false;	/* if it is not done, the thread posts */
		pthread_mutex_unlock(&r->mu);
		if (done) {
			d->inflight = NULL;
			apply(d, r);
			req_free(r);
			io->destroy(io);
		}
	}
	return 0;
}

static void
dns_resolve_now(ProtobufCGrpcLbResolver *self)
{
	Dns *d = (Dns *) self;
	uint64_t since;

	if (d->io == NULL || d->inflight != NULL)
		return;
	since = now_ms() - d->last_start_ms;
	if (since >= d->resolve_now_interval_ms) {
		d->io->timer_stop(d->io, d->timer);
		start_lookup(d);
	}
}

static void
dns_destroy(ProtobufCGrpcLbResolver *self)
{
	Dns *d = (Dns *) self;

	if (d->inflight != NULL)
		d->inflight->owner = NULL;	/* its result is dropped when it comes */
	if (d->timer != NULL) {
		d->io->timer_stop(d->io, d->timer);
		d->io->timer_free(d->io, d->timer);
	}
	free(d->host);
	free(d->target);
	free(d);
}

ProtobufCGrpcLbResolver *
protobuf_c_grpc_lb_resolver_dns_try_new(const ProtobufCGrpcLbResolverDnsOptions *options,
			ProtobufCError *error)
{
	ProtobufCGrpcLbResolverDnsOptions o = PROTOBUF_C_GRPC_LB_RESOLVER_DNS_OPTIONS_INIT;
	const char *host;
	unsigned port;
	Dns *d;
	struct in_addr v4;
	struct in6_addr v6;
	size_t n;

	if (options == NULL || options->struct_size < sizeof(size_t)) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad options: none, or struct_size is not set");
		return NULL;
	}
	memcpy(&o, options, options->struct_size < sizeof o ? options->struct_size : sizeof o);
	if (options->struct_size < sizeof o) {		/* what the caller's version does not have: the defaults */
		ProtobufCGrpcLbResolverDnsOptions init = PROTOBUF_C_GRPC_LB_RESOLVER_DNS_OPTIONS_INIT;

		memcpy((char *) &o + options->struct_size, (char *) &init + options->struct_size,
		       sizeof o - options->struct_size);
	}
	host = o.host;
	port = o.port;
	if (host == NULL || *host == '\0') {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the options need a host");
		return NULL;
	}
	d = calloc(1, sizeof *d);
	if (d == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	n = strlen(host) + 24;
	d->host = strdup(host);
	d->target = malloc(n);
	if (d->host == NULL || d->target == NULL) {
		free(d->host);
		free(d->target);
		free(d);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	snprintf(d->target, n, "dns:///%s:%u", host, port);
	d->port = port;
	d->refresh_ms = o.refresh_ms != 0 ? o.refresh_ms : DEFAULT_REFRESH_MS;
	d->first_wait_ms = o.first_wait_ms;
	d->resolve_now_interval_ms = o.resolve_now_interval_ms;
	d->host_is_ip = inet_pton(AF_INET, host, &v4) == 1 || inet_pton(AF_INET6, host, &v6) == 1;
	d->base.target = d->target;
	d->base.start = dns_start;
	d->base.resolve_now = dns_resolve_now;
	d->base.destroy = dns_destroy;
	return &d->base;
}

ProtobufCGrpcLbResolver *
protobuf_c_grpc_lb_resolver_dns_new(const ProtobufCGrpcLbResolverDnsOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcLbResolver *made =
		protobuf_c_grpc_lb_resolver_dns_try_new(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("lb_resolver_dns_new", &error);
	return made;
}
