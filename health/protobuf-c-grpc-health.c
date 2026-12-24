/*
 * The gRPC health service as a table (protobuf-c-grpc-health.h, docs/HEALTH.md): what the program says of each service, what its
 * probe says, and the shutdown of the server, and who watches it.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc/protobuf-c-grpc-health.h"
#include "health.pb-c.h"
#include "health.svc.pb-c.h"

typedef struct Watcher Watcher;
typedef struct Entry Entry;
typedef struct Probe Probe;
typedef struct Stats Stats;

/* The service that the server has: it is the server's, and is there until the server is destroyed, which is some time after
 * the program frees the server; so it is not the table's, which the program may free at once. `health` is NULL once it has. */
typedef struct HealthSvc {
	Grpc__Health__V1__Health__AsyncSvc svc;	/* first */
	ProtobufCGrpcHealth *health;
	int refs;			/* the table's, and the server's */
} HealthSvc;

/* One run of a probe: the library has it while it is the probe's current one, the program until it says how it went. */
struct ProtobufCGrpcHealthProbeRun {
	Probe *probe;			/* NULL once it is over (or the probe is gone): its outcome is then ignored */
	int refs;
	bool program_done;
	uint64_t start_ns;
};

/* The probe of a service: runs, one at a time, with a wait between them. */
struct Probe {
	ProtobufCGrpcHealth *health;
	Entry *entry;
	ProtobufCGrpcHealthProbeOptions o;
	ProtobufCGrpcIoSystem *io;	/* once started: kept (the table may outlive the server) */
	void *timer;			/* the wait before a run, or the time that a run has */
	enum { PROBE_STOPPED, PROBE_WAITING, PROBE_RUNNING } phase;
	ProtobufCGrpcHealthProbeRun *current;
	bool healthy;			/* what the probe says: it is working */
	bool ever_healthy;		/* it has been working once: until then the first success is enough */
	unsigned long passes;		/* runs that passed, in all */
	unsigned n_fail, n_ok;		/* in a row */
	char reason[96];		/* of the last failure */
};

/* The recent calls of the server, as a source of a service's answer: looked at every interval. */
struct Stats {
	ProtobufCGrpcHealth *health;
	Entry *entry;
	ProtobufCGrpcHealthStatsOptions o;
	ProtobufCGrpcIoSystem *io;	/* once started */
	void *timer;
	bool running;
	bool tripped;			/* what the calls say: the service is not to be trusted */
	uint64_t quiet_since_ns;	/* since when the calls have been fine, after a trip; 0: not */
	unsigned long passes_at_trip;	/* of the probe, when it tripped */
	char reason[96];
};

/* A service that is in the table, or that someone watches that is not (`present` false: it says SERVICE_UNKNOWN). */
struct Entry {
	char *name;
	bool present;
	ProtobufCGrpcHealthStatus status;	/* what the program said (SERVING until it does, for a service that has a probe) */
	Probe *probe;
	Stats *stats;
	ProtobufCGrpcHealthStatus shown;	/* what it last said, to the program and the watchers */
	char reason[96];		/* why it says NOT_SERVING, when it does */
	Watcher *watchers;
	Entry *next;
};

/* One call of Watch. It outlives the table (it is the server's until its connection is closed), so it keeps its I/O system, and
 * the table lets go of it (`health` NULL) when it is freed. */
struct Watcher {
	ProtobufCGrpcHealth *health;
	Entry *entry;
	ProtobufCPushStream *responses;
	ProtobufCGrpcIoSystem *io;
	void *timer;			/* only to finish a cancelled stream from the loop, and not from inside the cancel */
	int last_sent;			/* the status that the client was last told; -1: none yet */
	bool cancelled;
	Watcher *next, **pprev;		/* those of the entry */
};

struct ProtobufCGrpcHealth {
	ProtobufCGrpcHealthOptions options;
	HealthSvc *hs;				/* registered with the server, if it is attached */
	ProtobufCGrpcServer *server;		/* NULL until attached */
	Entry *entries;
	bool shutting_down;
	size_t n_watchers;
};

/* ---- what a service says ---- */

static uint64_t
clock_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t) ts.tv_sec * 1000000000u + (uint64_t) ts.tv_nsec;
}

static ProtobufCGrpcHealthStatus
effective(const ProtobufCGrpcHealth *h, const Entry *e)
{
	if (!e->present)
		return PROTOBUF_C_GRPC_HEALTH_SERVICE_UNKNOWN;
	if (h->shutting_down || e->status == PROTOBUF_C_GRPC_HEALTH_NOT_SERVING ||
	    (e->probe != NULL && !e->probe->healthy) || (e->stats != NULL && e->stats->tripped))
		return PROTOBUF_C_GRPC_HEALTH_NOT_SERVING;
	return PROTOBUF_C_GRPC_HEALTH_SERVING;
}

/* The first source that says NOT_SERVING. */
static const char *
not_serving_reason(const ProtobufCGrpcHealth *h, const Entry *e)
{
	if (h->shutting_down)
		return "shutting down";
	if (e->status == PROTOBUF_C_GRPC_HEALTH_NOT_SERVING)
		return "set by the program";
	if (e->probe != NULL && !e->probe->healthy)
		return e->probe->reason[0] != '\0' ? e->probe->reason : "waiting for the first probe";
	if (e->stats != NULL && e->stats->tripped)
		return e->stats->reason;
	return "";
}

static void
watchers_tell(ProtobufCGrpcHealth *h, Entry *e);

/* Tell the server's observers (if there is a server, and one wants it). */
static void
emit_changed(const ProtobufCGrpcHealth *h, const Entry *e, ProtobufCGrpcHealthStatus old_status,
	     ProtobufCGrpcHealthStatus now, const char *reason)
{
	ProtobufCGrpcEvent ev;

	if (h->server == NULL || !OBS_WANTS(&h->server->obs, PROTOBUF_C_GRPC_EVENT_HEALTH_CHANGED))
		return;
	ev = (ProtobufCGrpcEvent) EVENT_INIT(PROTOBUF_C_GRPC_EVENT_HEALTH_CHANGED,
					     now == PROTOBUF_C_GRPC_HEALTH_NOT_SERVING ? PROTOBUF_C_GRPC_LOG_WARN
										      : PROTOBUF_C_GRPC_LOG_INFO);
	ev.is_server = 1;
	ev.health_service = e->name;
	ev.health_old_status = (int) old_status;
	ev.health_new_status = (int) now;
	ev.message = reason;
	protobuf_c_grpc__obs_emit(&h->server->obs, &ev, NULL);
}

static void
emit_probe(const Probe *p, int result, uint64_t duration_ns, const char *reason);

/* Something that a service's answer depends on has changed: if the answer did, tell the program and the watchers. `why` is
 * what changed it, for a change to SERVING or to unknown; a change to NOT_SERVING says which source disagrees. */
static void
refresh(ProtobufCGrpcHealth *h, Entry *e, const char *why)
{
	ProtobufCGrpcHealthStatus old_status = e->shown, now = effective(h, e);
	const char *reason;

	if (now == old_status)
		return;
	e->shown = now;
	reason = now == PROTOBUF_C_GRPC_HEALTH_NOT_SERVING ? not_serving_reason(h, e) : why;
	snprintf(e->reason, sizeof e->reason, "%s", now == PROTOBUF_C_GRPC_HEALTH_NOT_SERVING ? reason : "");
	emit_changed(h, e, old_status, now, reason);
	if (h->options.changed != NULL)
		h->options.changed(h, e->name, old_status, now, reason, h->options.changed_data);
	watchers_tell(h, e);
}

static Entry *
find(const ProtobufCGrpcHealth *h, const char *name)
{
	Entry *e;

	for (e = h->entries; e != NULL; e = e->next)
		if (strcmp(e->name, name) == 0)
			return e;
	return NULL;
}

static Entry *
find_or_make(ProtobufCGrpcHealth *h, const char *name)
{
	Entry *e = find(h, name);

	if (e != NULL)
		return e;
	e = calloc(1, sizeof *e);
	if (e == NULL)
		return NULL;
	e->name = strdup(name);
	if (e->name == NULL) {
		free(e);
		return NULL;
	}
	e->shown = PROTOBUF_C_GRPC_HEALTH_SERVICE_UNKNOWN;
	e->next = h->entries;
	h->entries = e;
	return e;
}

/* A name that is not in the table and that nobody watches is not kept. */
static void
entry_maybe_free(ProtobufCGrpcHealth *h, Entry *e)
{
	Entry **p;

	if (e->present || e->watchers != NULL || e->name[0] == '\0')
		return;
	for (p = &h->entries; *p != NULL; p = &(*p)->next)
		if (*p == e) {
			*p = e->next;
			free(e->name);
			free(e);
			return;
		}
}

/* ---- probes ---- */

static void
emit_probe(const Probe *p, int result, uint64_t duration_ns, const char *reason)
{
	ProtobufCGrpcEvent ev;

	if (p->health->server == NULL || !OBS_WANTS(&p->health->server->obs, PROTOBUF_C_GRPC_EVENT_HEALTH_PROBE))
		return;
	ev = (ProtobufCGrpcEvent) EVENT_INIT(PROTOBUF_C_GRPC_EVENT_HEALTH_PROBE,
					     result == 0 ? PROTOBUF_C_GRPC_LOG_DEBUG : PROTOBUF_C_GRPC_LOG_WARN);
	ev.is_server = 1;
	ev.health_service = p->entry->name;
	ev.probe_result = result;
	ev.duration_ns = duration_ns;
	ev.message = result == 0 ? NULL : reason;
	protobuf_c_grpc__obs_emit(&p->health->server->obs, &ev, NULL);
}

static void
run_unref(ProtobufCGrpcHealthProbeRun *run)
{
	if (--run->refs == 0)
		free(run);
}

/* The probe is not to run any more: its timer is stopped, and the run that is under way is given up. */
static void
probe_stop(Probe *p)
{
	ProtobufCGrpcHealthProbeRun *run = p->current;

	if (p->phase == PROBE_STOPPED)
		return;
	p->phase = PROBE_STOPPED;
	if (p->timer != NULL)
		p->io->timer_stop(p->io, p->timer);
	if (run != NULL) {
		p->current = NULL;
		run->probe = NULL;		/* its outcome, when it comes, is ignored */
		run_unref(run);			/* the library's */
		if (p->o.abandoned != NULL)
			p->o.abandoned(p->health, p->entry->name, p->o.probe_data);
	}
}

static void
probe_free(Probe *p)
{
	probe_stop(p);
	if (p->timer != NULL)
		p->io->timer_free(p->io, p->timer);
	if (p->io != NULL && p->io->ref != NULL && p->io->destroy != NULL)
		p->io->destroy(p->io);		/* our reference */
	free(p);
}

/* What a run found: counted, and the probe says it works or not by the rule of the flap control. */
static void
probe_record(Probe *p, bool ok, const char *reason)
{
	if (ok) {
		p->n_ok++;
		p->passes++;
		p->n_fail = 0;
		if (!p->healthy && (!p->ever_healthy || p->n_ok >= p->o.successes_to_healthy)) {
			p->healthy = true;
			p->ever_healthy = true;
			p->reason[0] = '\0';
			refresh(p->health, p->entry, "probe passed");
		}
	} else {
		p->n_fail++;
		p->n_ok = 0;
		snprintf(p->reason, sizeof p->reason, "%s", reason != NULL && reason[0] != '\0' ? reason : "probe failed");
		if (p->healthy && p->n_fail >= p->o.failures_to_unhealthy) {
			p->healthy = false;
			refresh(p->health, p->entry, p->reason);
		}
	}
	/* what it says now is why it is NOT_SERVING, if it is: a failure of the probe changes the reason without changing the answer */
	if (p->entry->shown == PROTOBUF_C_GRPC_HEALTH_NOT_SERVING)
		snprintf(p->entry->reason, sizeof p->entry->reason, "%s", not_serving_reason(p->health, p->entry));
}

static void
probe_wait(Probe *p)
{
	p->phase = PROBE_WAITING;
	p->io->timer_start(p->io, p->timer, p->o.interval_ms);
}

static void
probe_fire(void *arg)
{
	Probe *p = arg;

	if (p->phase == PROBE_WAITING) {
		ProtobufCGrpcHealthProbeRun *run = calloc(1, sizeof *run);

		if (run == NULL) {		/* no memory for a run: it is a failure, and again later */
			probe_record(p, false, "out of memory");
			probe_wait(p);
			return;
		}
		run->probe = p;
		run->refs = 2;			/* the library's, and the program's */
		run->start_ns = clock_ns();
		p->current = run;
		p->phase = PROBE_RUNNING;
		p->io->timer_start(p->io, p->timer, p->o.timeout_ms);
		p->o.probe(p->health, p->entry->name, run, p->o.probe_data);	/* (it may have said how it went already) */
	} else if (p->phase == PROBE_RUNNING) {
		ProtobufCGrpcHealthProbeRun *run = p->current;

		/* too long: given up, and counted as a failure; if its outcome comes it is ignored */
		uint64_t run_start = run->start_ns;

		p->current = NULL;
		run->probe = NULL;
		run_unref(run);
		if (p->o.abandoned != NULL)
			p->o.abandoned(p->health, p->entry->name, p->o.probe_data);
		emit_probe(p, 2, clock_ns() - run_start, "probe timed out");
		probe_record(p, false, "probe timed out");
		probe_wait(p);
	}
}

void
protobuf_c_grpc_health_probe_done(ProtobufCGrpcHealthProbeRun *run, bool ok, const char *reason)
{
	Probe *p;

	if (run == NULL || run->program_done)
		return;
	run->program_done = true;
	p = run->probe;
	if (p != NULL && p->current == run) {
		p->current = NULL;
		run->probe = NULL;
		p->io->timer_stop(p->io, p->timer);	/* its time is over */
		emit_probe(p, ok ? 0 : 1, clock_ns() - run->start_ns, reason);
		probe_record(p, ok, reason);
		probe_wait(p);
		run_unref(run);			/* the library's */
	}
	run_unref(run);				/* the program's */
}

/* Begin to run (the server's I/O system is there): the first run is at once, from the loop. */
static void
probe_start(Probe *p, ProtobufCGrpcIoSystem *io)
{
	if (p->phase != PROBE_STOPPED || p->health->shutting_down || p->timer != NULL)
		return;
	p->io = io;
	if (io->ref != NULL)
		io->ref(io);			/* the table may outlive the server */
	p->timer = io->timer_new(io, probe_fire, p);
	if (p->timer == NULL)
		return;
	p->phase = PROBE_WAITING;
	io->timer_start(io, p->timer, 0);
}

ProtobufCErrorCode
protobuf_c_grpc_health_set_probe(ProtobufCGrpcHealth *health, const char *service,
				 const ProtobufCGrpcHealthProbeOptions *options)
{
	Entry *e;
	Probe *p;

	if (health == NULL || service == NULL)
		return PROTOBUF_C_ERROR_INVALID_ARGUMENT;
	if (options == NULL) {			/* none: it is taken away */
		e = find(health, service);
		if (e != NULL && e->probe != NULL) {
			probe_free(e->probe);
			e->probe = NULL;
			refresh(health, e, "probe removed");
		}
		return PROTOBUF_C_ERROR_OK;
	}
	if (options->struct_size < sizeof *options || options->probe == NULL || options->interval_ms == 0 ||
	    options->timeout_ms == 0 || options->failures_to_unhealthy == 0 || options->successes_to_healthy == 0)
		return PROTOBUF_C_ERROR_INVALID_ARGUMENT;
	e = find_or_make(health, service);
	if (e == NULL)
		return PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
	p = calloc(1, sizeof *p);
	if (p == NULL) {
		entry_maybe_free(health, e);
		return PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
	}
	p->health = health;
	p->entry = e;
	p->o = *options;
	if (e->probe != NULL)
		probe_free(e->probe);		/* replaced */
	e->probe = p;
	if (!e->present) {			/* the probe decides: the program has said nothing */
		e->present = true;
		e->status = PROTOBUF_C_GRPC_HEALTH_SERVING;
	}
	if (health->server != NULL)
		probe_start(p, protobuf_c_grpc_server_io(health->server));
	refresh(health, e, "probe set");
	return PROTOBUF_C_ERROR_OK;
}

const char *
protobuf_c_grpc_health_get_reason(const ProtobufCGrpcHealth *health, const char *service)
{
	const Entry *e = health != NULL && service != NULL ? find(health, service) : NULL;

	return e != NULL && e->present ? e->reason : "";
}

/* ---- the recent calls ---- */

static void
stats_stop(Stats *s)
{
	if (s->running && s->timer != NULL)
		s->io->timer_stop(s->io, s->timer);
	s->running = false;
}

static void
stats_free(Stats *s)
{
	stats_stop(s);
	if (s->timer != NULL)
		s->io->timer_free(s->io, s->timer);
	if (s->io != NULL && s->io->ref != NULL && s->io->destroy != NULL)
		s->io->destroy(s->io);		/* our reference */
	free(s);
}

/* Look at the server's load figures, and decide. */
static void
stats_look(void *arg)
{
	Stats *s = arg;
	ProtobufCGrpcHealth *h = s->health;
	ProtobufCGrpcLoad ld;
	bool bad_errors, bad_age, bad_stuck, good;
	char why[96] = "";
	bool was_tripped = s->tripped;
	uint64_t now;

	if (!s->running || h->shutting_down || h->server == NULL)
		return;
	s->io->timer_start(s->io, s->timer, s->o.interval_ms);
	if (protobuf_c_grpc_server_get_load(h->server, &ld) != 0)
		return;			/* (the server does not keep the figures) */
	bad_errors = ld.calls >= s->o.min_calls && ld.errors * 100 >= (uint64_t) s->o.max_error_percent * ld.calls;
	bad_age = s->o.max_call_age_ms > 0 && ld.oldest_call_age_ms > s->o.max_call_age_ms;
	bad_stuck = s->o.min_pending > 0 && ld.calls == 0 && ld.pending_unary >= s->o.min_pending;
	if (bad_errors)
		snprintf(why, sizeof why, "error rate %.0f%% (%llu of %llu calls)", 100.0 * (double) ld.errors / (double) ld.calls,
			 (unsigned long long) ld.errors, (unsigned long long) ld.calls);
	else if (bad_age)
		snprintf(why, sizeof why, "a call has been running for %llu s", (unsigned long long) (ld.oldest_call_age_ms / 1000));
	else if (bad_stuck)
		snprintf(why, sizeof why, "no call ended in %.0f s while %llu are running", ld.window_s,
			 (unsigned long long) ld.pending_unary);
	now = clock_ns();
	if (!s->tripped) {
		if (bad_errors || bad_age || bad_stuck) {
			s->tripped = true;
			s->quiet_since_ns = 0;
			s->passes_at_trip = s->entry->probe != NULL ? s->entry->probe->passes : 0;
			snprintf(s->reason, sizeof s->reason, "%s", why);
		}
	} else {
		/* back only after the calls have been fine, with the error share under half of the limit, for a while */
		good = !bad_age && !bad_stuck && !(ld.calls >= s->o.min_calls &&
						   ld.errors * 200 >= (uint64_t) s->o.max_error_percent * ld.calls) &&
		       (!s->o.recover_needs_probe || s->entry->probe == NULL || s->entry->probe->passes > s->passes_at_trip);
		if (!good) {
			s->quiet_since_ns = 0;
			if (why[0] != '\0')
				snprintf(s->reason, sizeof s->reason, "%s", why);
		} else if (s->quiet_since_ns == 0) {
			s->quiet_since_ns = now;
		} else if (now - s->quiet_since_ns >= s->o.recover_ms * 1000000u) {
			s->tripped = false;
		}
	}
	if (s->tripped != was_tripped)
		refresh(h, s->entry, "the recent calls are fine");
	if (s->entry->shown == PROTOBUF_C_GRPC_HEALTH_NOT_SERVING)	/* (the reason may be another, the answer being the same) */
		snprintf(s->entry->reason, sizeof s->entry->reason, "%s", not_serving_reason(h, s->entry));
}

static void
stats_start(Stats *s, ProtobufCGrpcIoSystem *io)
{
	if (s->running || s->health->shutting_down || s->timer != NULL)
		return;
	s->io = io;
	if (io->ref != NULL)
		io->ref(io);			/* the table may outlive the server */
	s->timer = io->timer_new(io, stats_look, s);
	if (s->timer == NULL)
		return;
	s->running = true;
	io->timer_start(io, s->timer, s->o.interval_ms);
}

ProtobufCErrorCode
protobuf_c_grpc_health_set_stats(ProtobufCGrpcHealth *health, const char *service,
				 const ProtobufCGrpcHealthStatsOptions *options)
{
	Entry *e;
	Stats *s;
	ProtobufCGrpcLoad ld;

	if (health == NULL || service == NULL)
		return PROTOBUF_C_ERROR_INVALID_ARGUMENT;
	if (options == NULL) {			/* none: it is taken away */
		e = find(health, service);
		if (e != NULL && e->stats != NULL) {
			stats_free(e->stats);
			e->stats = NULL;
			refresh(health, e, "recent calls no longer looked at");
		}
		return PROTOBUF_C_ERROR_OK;
	}
	if (options->struct_size < sizeof *options || options->max_error_percent == 0 || options->max_error_percent > 100 ||
	    options->interval_ms == 0)
		return PROTOBUF_C_ERROR_INVALID_ARGUMENT;
	if (health->server == NULL || protobuf_c_grpc_server_get_load(health->server, &ld) != 0)
		return PROTOBUF_C_ERROR_FAILED_PRECONDITION;	/* it is the server's figures: it has to be attached to one that keeps them */
	e = find_or_make(health, service);
	if (e == NULL)
		return PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
	s = calloc(1, sizeof *s);
	if (s == NULL) {
		entry_maybe_free(health, e);
		return PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
	}
	s->health = health;
	s->entry = e;
	s->o = *options;
	if (e->stats != NULL)
		stats_free(e->stats);		/* replaced */
	e->stats = s;
	if (!e->present) {			/* the calls decide: the program has said nothing */
		e->present = true;
		e->status = PROTOBUF_C_GRPC_HEALTH_SERVING;
	}
	stats_start(s, protobuf_c_grpc_server_io(health->server));
	refresh(health, e, "recent calls looked at");
	return PROTOBUF_C_ERROR_OK;
}

/* ---- Watch ---- */

static void
watcher_send(Watcher *w, ProtobufCGrpcHealthStatus status)
{
	Grpc__Health__V1__HealthCheckResponse r = GRPC__HEALTH__V1__HEALTH_CHECK_RESPONSE__INIT;

	if ((int) status == w->last_sent)
		return;			/* nothing to tell: it is what the client has */
	w->last_sent = (int) status;
	r.status = (Grpc__Health__V1__HealthCheckResponse__ServingStatus) status;
	protobuf_c_push_stream_message(w->responses, &r.base);
}

static void
watchers_tell(ProtobufCGrpcHealth *h, Entry *e)
{
	Watcher *w;
	ProtobufCGrpcHealthStatus now = effective(h, e);

	for (w = e->watchers; w != NULL; w = w->next)
		if (!w->cancelled)
			watcher_send(w, now);
}

static void
watcher_tick(void *arg)
{
	Watcher *w = arg;
	ProtobufCError error = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_CANCELLED, NULL);

	if (w->cancelled)
		protobuf_c_push_stream_error(w->responses, &error);	/* finishes the stream, which destroys the watcher */
}

static void
watcher_cancel(ProtobufCPushStream *responses)
{
	Watcher *w = responses->producer_data;

	/* the stream is to be finished, but not from in here: at once, from the loop */
	w->cancelled = true;
	w->io->timer_start(w->io, w->timer, 0);
}

static void
watcher_destroy(ProtobufCPushStream *responses)
{
	Watcher *w = responses->producer_data;
	ProtobufCGrpcIoSystem *io = w->io;

	if (w->health != NULL) {		/* the table is still there to forget it */
		*w->pprev = w->next;
		if (w->next != NULL)
			w->next->pprev = w->pprev;
		w->health->n_watchers--;
		entry_maybe_free(w->health, w->entry);
	}
	if (w->timer != NULL)
		io->timer_free(io, w->timer);
	free(w);
	if (io->ref != NULL && io->destroy != NULL)
		io->destroy(io);		/* our reference */
}

static void
health_watch(Grpc__Health__V1__Health__AsyncSvc *svc, const Grpc__Health__V1__HealthCheckRequest *req,
	     ProtobufCPushStream *responses)
{
	ProtobufCGrpcHealth *h = ((HealthSvc *) svc)->health;
	ProtobufCGrpcIoSystem *io;
	Entry *e;
	Watcher *w;
	ProtobufCError error = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");

	if (h == NULL) {			/* the table was freed: the server still has the service */
		ProtobufCError gone = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_UNAVAILABLE, "the health table is gone");

		protobuf_c_push_stream_error(responses, &gone);
		return;
	}
	io = h->server != NULL ? protobuf_c_grpc_server_io(h->server) : NULL;
	e = find_or_make(h, req->service != NULL ? req->service : "");
	w = calloc(1, sizeof *w);
	if (e == NULL || w == NULL || io == NULL) {
		free(w);
		protobuf_c_push_stream_error(responses, &error);
		return;
	}
	w->timer = io->timer_new(io, watcher_tick, w);
	if (w->timer == NULL) {
		free(w);
		protobuf_c_push_stream_error(responses, &error);
		return;
	}
	w->health = h;
	w->entry = e;
	w->responses = responses;
	w->io = io;
	w->last_sent = -1;
	if (io->ref != NULL)
		io->ref(io);			/* the stream may outlive the server */
	w->next = e->watchers;
	w->pprev = &e->watchers;
	if (e->watchers != NULL)
		e->watchers->pprev = &w->next;
	e->watchers = w;
	h->n_watchers++;
	responses->producer_data = w;
	responses->cancel = watcher_cancel;
	responses->producer_destroy = watcher_destroy;
	watcher_send(w, effective(h, e));	/* at once, and then at every change */
}

/* ---- Check ---- */

static void
health_check(Grpc__Health__V1__Health__AsyncSvc *svc, const Grpc__Health__V1__HealthCheckRequest *req,
	     Grpc__Health__V1__HealthCheckResponse__AsyncSvcClosure closure, void *closure_data)
{
	ProtobufCGrpcHealth *h = ((HealthSvc *) svc)->health;
	const Entry *e = h != NULL ? find(h, req->service != NULL ? req->service : "") : NULL;

	if (h == NULL) {
		ProtobufCError gone = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_UNAVAILABLE, "the health table is gone");

		closure(NULL, &gone, closure_data);
	} else if (e == NULL || !e->present) {
		ProtobufCError error = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_NOT_FOUND, "unknown service");

		closure(NULL, &error, closure_data);
	} else {
		Grpc__Health__V1__HealthCheckResponse r = GRPC__HEALTH__V1__HEALTH_CHECK_RESPONSE__INIT;

		r.status = (Grpc__Health__V1__HealthCheckResponse__ServingStatus) effective(h, e);
		closure(&r, NULL, closure_data);
	}
}

/* ---- the table ---- */

ProtobufCErrorCode
protobuf_c_grpc_health_set_status(ProtobufCGrpcHealth *health, const char *service, ProtobufCGrpcHealthStatus status)
{
	Entry *e;

	if (health == NULL || service == NULL)
		return PROTOBUF_C_ERROR_INVALID_ARGUMENT;
	if (status != PROTOBUF_C_GRPC_HEALTH_SERVING && status != PROTOBUF_C_GRPC_HEALTH_NOT_SERVING)
		return PROTOBUF_C_ERROR_INVALID_ARGUMENT;
	e = find_or_make(health, service);
	if (e == NULL)
		return PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
	e->present = true;
	e->status = status;
	refresh(health, e, "set by the program");
	return PROTOBUF_C_ERROR_OK;
}

void
protobuf_c_grpc_health_remove(ProtobufCGrpcHealth *health, const char *service)
{
	Entry *e;

	if (health == NULL || service == NULL || service[0] == '\0')
		return;
	e = find(health, service);
	if (e == NULL || !e->present)
		return;
	if (e->probe != NULL) {
		probe_free(e->probe);
		e->probe = NULL;
	}
	if (e->stats != NULL) {
		stats_free(e->stats);
		e->stats = NULL;
	}
	e->present = false;
	refresh(health, e, "removed");
	entry_maybe_free(health, e);
}

ProtobufCGrpcHealthStatus
protobuf_c_grpc_health_get_status(const ProtobufCGrpcHealth *health, const char *service)
{
	const Entry *e = health != NULL && service != NULL ? find(health, service) : NULL;

	return e != NULL ? effective(health, e) : PROTOBUF_C_GRPC_HEALTH_SERVICE_UNKNOWN;
}

void
protobuf_c_grpc_health_shutdown(ProtobufCGrpcHealth *health)
{
	Entry *e;

	if (health == NULL || health->shutting_down)
		return;
	health->shutting_down = true;
	/* every service says NOT_SERVING from here on, and no probe is run: those that said SERVING are told of it, and so are
	 * their watchers */
	for (e = health->entries; e != NULL; e = e->next) {
		if (e->probe != NULL)
			probe_stop(e->probe);
		if (e->stats != NULL)
			stats_stop(e->stats);
		refresh(health, e, "shutting down");
	}
}

size_t
protobuf_c_grpc_health_n_watchers(const ProtobufCGrpcHealth *health)
{
	return health != NULL ? health->n_watchers : 0;
}

static void
hs_unref(HealthSvc *hs)
{
	if (--hs->refs == 0)
		free(hs);
}

/* the server destroys the service it took over: it is gone, and the table (which may live on) must not use it again, nor go on
 * with its probes, which tell the server's observers */
static void
hs_destroy(ProtobufCAsyncSvc *svc)
{
	HealthSvc *hs = (HealthSvc *) svc;
	ProtobufCGrpcHealth *h = hs->health;

	if (h != NULL) {
		Entry *e;

		h->server = NULL;
		for (e = h->entries; e != NULL; e = e->next) {
			if (e->probe != NULL)
				probe_stop(e->probe);
			if (e->stats != NULL)
				stats_stop(e->stats);
		}
	}
	hs_unref(hs);
}

static void
server_shutdown_hook(ProtobufCGrpcServer *server, void *data)
{
	HealthSvc *hs = data;

	(void) server;
	protobuf_c_grpc_health_shutdown(hs->health);	/* (NULL if the table is gone) */
}

int
protobuf_c_grpc_health_attach(ProtobufCGrpcHealth *health, ProtobufCGrpcServer *server, ProtobufCError *error)
{
	HealthSvc *hs;
	Entry *e;

	if (health == NULL || server == NULL || health->server != NULL || protobuf_c_grpc_server_io(server) == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"a health table is attached once, to a server that has an I/O system");
		return -1;
	}
	hs = calloc(1, sizeof *hs);
	if (hs == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return -1;
	}
	hs->svc = (Grpc__Health__V1__Health__AsyncSvc) GRPC__HEALTH__V1__HEALTH__ASYNC_SVC_INIT(health_);
	hs->health = health;
	hs->svc.base.destroy = hs_destroy;
	hs->refs = 2;			/* the table's, and the server's: it is destroyed when the server is */
	{
		ProtobufCGrpcAddServiceOptions ao = PROTOBUF_C_GRPC_ADD_SERVICE_OPTIONS_INIT;

		ao.take_ownership = true;
		if (protobuf_c_grpc_server_try_add_service(server, &hs->svc.base, &ao, error) != 0) {
			free(hs);		/* the server did not take it */
			return -1;
		}
	}
	health->hs = hs;
	health->server = server;
	for (e = health->entries; e != NULL; e = e->next) {
		/* what each service says is told to the observers now that there is a server: they have not heard of it */
		if (e->present) {
			ProtobufCGrpcHealthStatus now = effective(health, e);

			emit_changed(health, e, PROTOBUF_C_GRPC_HEALTH_SERVICE_UNKNOWN, now,
				     now == PROTOBUF_C_GRPC_HEALTH_NOT_SERVING ? not_serving_reason(health, e) : "attached");
		}
		if (e->probe != NULL)		/* the probes that were set before: now they can run */
			probe_start(e->probe, protobuf_c_grpc_server_io(server));
	}
	if (protobuf_c_grpc_server_add_shutdown_hook(server, server_shutdown_hook, hs) != 0) {
		/* (the service is there, and the table is attached; only the shutdown is not told of by itself) */
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory: the shutdown of the server will not be told to the health table");
		return -1;
	}
	return 0;
}

ProtobufCGrpcHealth *
protobuf_c_grpc_health_try_new(const ProtobufCGrpcHealthOptions *options, ProtobufCError *error)
{
	ProtobufCGrpcHealthOptions defaults = PROTOBUF_C_GRPC_HEALTH_OPTIONS_INIT;
	ProtobufCGrpcHealth *h;
	Entry *e;

	if (options == NULL)
		options = &defaults;
	if (options->struct_size < sizeof *options ||
	    (options->initial_status != PROTOBUF_C_GRPC_HEALTH_SERVING &&
	     options->initial_status != PROTOBUF_C_GRPC_HEALTH_NOT_SERVING)) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad health options: they need struct_size and an initial status of SERVING or NOT_SERVING");
		return NULL;
	}
	h = calloc(1, sizeof *h);
	if (h == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return NULL;
	}
	h->options = *options;
	e = find_or_make(h, "");
	if (e == NULL) {
		free(h);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return NULL;
	}
	e->present = true;
	e->status = options->initial_status;
	e->shown = effective(h, e);		/* (nobody to tell yet) */
	snprintf(e->reason, sizeof e->reason, "%s", e->shown == PROTOBUF_C_GRPC_HEALTH_NOT_SERVING ? "set by the program" : "");
	return h;
}

ProtobufCGrpcHealth *
protobuf_c_grpc_health_new(const ProtobufCGrpcHealthOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcHealth *h = protobuf_c_grpc_health_try_new(options, &error);

	if (h == NULL)
		protobuf_c_grpc__fatal("health_new", &error);
	return h;
}

void
protobuf_c_grpc_health_free(ProtobufCGrpcHealth *health)
{
	Entry *e;

	if (health == NULL)
		return;
	/* the streams that are left finish themselves, from the loop (their consumers are the server's) */
	for (e = health->entries; e != NULL; e = e->next) {
		Watcher *w;

		if (e->probe != NULL) {
			probe_free(e->probe);
			e->probe = NULL;
		}
		if (e->stats != NULL) {
			stats_free(e->stats);
			e->stats = NULL;
		}
		for (w = e->watchers; w != NULL; w = w->next) {
			w->health = NULL;
			w->entry = NULL;
			w->cancelled = true;
			w->io->timer_start(w->io, w->timer, 0);
		}
	}
	while (health->entries != NULL) {
		e = health->entries;
		health->entries = e->next;
		free(e->name);
		free(e);
	}
	if (health->hs != NULL) {		/* the server's service stays, answering that the table is gone */
		health->hs->health = NULL;
		hs_unref(health->hs);
	}
	free(health);
}
