/*
 * ORCA (protobuf-c-grpc-orca.h): the recorders, the report that goes with a call's trailers, and the out-of-band
 * service.
 */
#define PROTOBUF_C__NO_DEPRECATED
#include <math.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc-orca.h"
#include "protobuf-c-grpc-status.h"
#include "xds/data/orca/v3/orca_load_report.pb-c.h"
#include "xds/service/orca/v3/orca.pb-c.h"
#include "xds/service/orca/v3/orca.svc.pb-c.h"

#define N_METRICS 5
#define N_MAPS 3
#define MAX_NAME_LEN 128		/* a name of a map entry is not a place for a document */
#define MAX_ENTRIES 256			/* per map */

typedef struct {
	char *name;
	double value;
} Entry;

typedef struct {
	size_t n;
	Entry *entries;
} Map;

/* What a program has said: a recorder of the server, or of a call. */
typedef struct OrcaRec {
	bool has[N_METRICS];
	double value[N_METRICS];
	Map maps[N_MAPS];
} OrcaRec;

typedef struct Oob Oob;

struct ProtobufCGrpcOrca {
	ProtobufCGrpcServer *server;
	ProtobufCGrpcOrcaOptions options;
	pthread_mutex_t mu;		/* the recorder: handlers' threads may write it */
	OrcaRec rec;
	Xds__Service__Orca__V3__OpenRcaService__AsyncSvc oob_svc;	/* registered if the options ask */
	bool oob_registered;
	Oob *oobs;			/* the streams under way */
};

/* ---- the recorder ---- */

static bool
value_ok(bool is_map, int which, double v)
{
	if (!isfinite(v) || v < 0)
		return false;
	if (is_map) {
		if (which == PROTOBUF_C_GRPC_ORCA_UTILIZATION && v > 1.0)
			return false;
		return true;
	}
	return !(which == PROTOBUF_C_GRPC_ORCA_MEM_UTILIZATION && v > 1.0);
}

static void
rec_free_contents(OrcaRec *r)
{
	size_t m, i;

	for (m = 0; m < N_MAPS; m++) {
		for (i = 0; i < r->maps[m].n; i++)
			free(r->maps[m].entries[i].name);
		free(r->maps[m].entries);
	}
	memset(r, 0, sizeof *r);
}

static ProtobufCErrorCode
rec_set(OrcaRec *r, ProtobufCGrpcOrcaMetric metric, double v)
{
	if ((unsigned) metric >= N_METRICS || !value_ok(false, (int) metric, v))
		return PROTOBUF_C_ERROR_INVALID_ARGUMENT;
	r->has[metric] = true;
	r->value[metric] = v;
	return PROTOBUF_C_ERROR_OK;
}

static ProtobufCErrorCode
rec_set_in(OrcaRec *r, ProtobufCGrpcOrcaMap map, const char *name, double v)
{
	Map *m;
	size_t i;
	char *copy;
	Entry *e;

	if ((unsigned) map >= N_MAPS || name == NULL || name[0] == '\0' || strlen(name) > MAX_NAME_LEN ||
	    !value_ok(true, (int) map, v))
		return PROTOBUF_C_ERROR_INVALID_ARGUMENT;
	m = &r->maps[map];
	for (i = 0; i < m->n; i++)
		if (strcmp(m->entries[i].name, name) == 0) {
			m->entries[i].value = v;
			return PROTOBUF_C_ERROR_OK;
		}
	if (m->n >= MAX_ENTRIES)
		return PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
	copy = strdup(name);
	e = realloc(m->entries, (m->n + 1) * sizeof *e);
	if (copy == NULL || e == NULL) {
		free(copy);
		if (e != NULL)
			m->entries = e;
		return PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
	}
	m->entries = e;
	e[m->n].name = copy;
	e[m->n].value = v;
	m->n++;
	return PROTOBUF_C_ERROR_OK;
}

static void
rec_remove(OrcaRec *r, ProtobufCGrpcOrcaMap map, const char *name)
{
	Map *m;
	size_t i;

	if ((unsigned) map >= N_MAPS || name == NULL)
		return;
	m = &r->maps[map];
	for (i = 0; i < m->n; i++)
		if (strcmp(m->entries[i].name, name) == 0) {
			free(m->entries[i].name);
			memmove(&m->entries[i], &m->entries[i + 1], (m->n - i - 1) * sizeof *m->entries);
			m->n--;
			return;
		}
}

void *
protobuf_c_grpc__orca_rec_new(void)
{
	return calloc(1, sizeof(OrcaRec));
}

void
protobuf_c_grpc__orca_rec_free(void *rec)
{
	if (rec != NULL) {
		rec_free_contents(rec);
		free(rec);
	}
}

ProtobufCErrorCode
protobuf_c_grpc__orca_rec_set(void *rec, int metric, double v)
{
	return rec_set(rec, (ProtobufCGrpcOrcaMetric) metric, v);
}

ProtobufCErrorCode
protobuf_c_grpc__orca_rec_set_in(void *rec, int map, const char *name, double v)
{
	if (map < 0 || map >= N_MAPS)
		return PROTOBUF_C_ERROR_INVALID_ARGUMENT;
	return rec_set_in(rec, (ProtobufCGrpcOrcaMap) map, name, v);
}

/* ---- the server's recorder ---- */

ProtobufCGrpcOrca *
protobuf_c_grpc_server_orca(ProtobufCGrpcServer *server)
{
	return server != NULL ? server->orca : NULL;
}

ProtobufCErrorCode
protobuf_c_grpc_orca_set(ProtobufCGrpcOrca *orca, ProtobufCGrpcOrcaMetric metric, double value)
{
	ProtobufCErrorCode rv;

	if (orca == NULL)
		return PROTOBUF_C_ERROR_FAILED_PRECONDITION;
	pthread_mutex_lock(&orca->mu);
	rv = rec_set(&orca->rec, metric, value);
	pthread_mutex_unlock(&orca->mu);
	return rv;
}

ProtobufCErrorCode
protobuf_c_grpc_orca_clear(ProtobufCGrpcOrca *orca, ProtobufCGrpcOrcaMetric metric)
{
	if (orca == NULL)
		return PROTOBUF_C_ERROR_FAILED_PRECONDITION;
	if ((unsigned) metric >= N_METRICS)
		return PROTOBUF_C_ERROR_INVALID_ARGUMENT;
	pthread_mutex_lock(&orca->mu);
	orca->rec.has[metric] = false;
	pthread_mutex_unlock(&orca->mu);
	return PROTOBUF_C_ERROR_OK;
}

ProtobufCErrorCode
protobuf_c_grpc_orca_set_in(ProtobufCGrpcOrca *orca, ProtobufCGrpcOrcaMap map, const char *name, double value)
{
	ProtobufCErrorCode rv;

	if (orca == NULL)
		return PROTOBUF_C_ERROR_FAILED_PRECONDITION;
	if (map == PROTOBUF_C_GRPC_ORCA_REQUEST_COST)
		return PROTOBUF_C_ERROR_INVALID_ARGUMENT;
	pthread_mutex_lock(&orca->mu);
	rv = rec_set_in(&orca->rec, map, name, value);
	pthread_mutex_unlock(&orca->mu);
	return rv;
}

ProtobufCErrorCode
protobuf_c_grpc_orca_remove(ProtobufCGrpcOrca *orca, ProtobufCGrpcOrcaMap map, const char *name)
{
	if (orca == NULL)
		return PROTOBUF_C_ERROR_FAILED_PRECONDITION;
	pthread_mutex_lock(&orca->mu);
	rec_remove(&orca->rec, map, name);
	pthread_mutex_unlock(&orca->mu);
	return PROTOBUF_C_ERROR_OK;
}

/* ---- the report ---- */

/* The figure that goes in the report: the call's, else the server's, else what the library measured (`have`). */
static bool
pick(const OrcaRec *call, const OrcaRec *server, int metric, bool have, double measured, double *out)
{
	if (call != NULL && call->has[metric]) {
		*out = call->value[metric];
		return true;
	}
	if (server->has[metric]) {
		*out = server->value[metric];
		return true;
	}
	if (have) {
		*out = measured;
		return true;
	}
	return false;
}

/* The entries of a map as protobuf-c wants them: the server's, then the call's (a name that is in both is
 * then read twice by a parser, which keeps the last: the call's). */
#define BUILD_ENTRIES(TYPE, INIT, n_field, field, which, with_call) do { \
		size_t k_ = server_rec->maps[which].n + ((with_call) && call != NULL ? call->maps[which].n : 0); \
		if (k_ > 0) { \
			TYPE *items_ = malloc(k_ * sizeof *items_); \
			TYPE **ptrs_ = malloc(k_ * sizeof *ptrs_); \
			size_t j_ = 0, i_; \
			if (items_ == NULL || ptrs_ == NULL) { free(items_); free(ptrs_); goto fail; } \
			for (i_ = 0; i_ < server_rec->maps[which].n; i_++, j_++) { \
				TYPE t_ = INIT; \
				items_[j_] = t_; \
				items_[j_].key = server_rec->maps[which].entries[i_].name; \
				items_[j_].value = server_rec->maps[which].entries[i_].value; \
				ptrs_[j_] = &items_[j_]; \
			} \
			for (i_ = 0; (with_call) && call != NULL && i_ < call->maps[which].n; i_++, j_++) { \
				TYPE t_ = INIT; \
				items_[j_] = t_; \
				items_[j_].key = call->maps[which].entries[i_].name; \
				items_[j_].value = call->maps[which].entries[i_].value; \
				ptrs_[j_] = &items_[j_]; \
			} \
			rpt.n_field = k_; \
			rpt.field = ptrs_; \
			a_##field = items_; \
		} \
	} while (0)

/* Pack the report of the server (with what `call` adds, if there is one) to a buffer: for a call's trailers, or the
 * out-of-band stream. Returns its size, or 0 if there is nothing to say or no memory; free *buf. */
static size_t
report_pack(ProtobufCGrpcOrca *orca, const OrcaRec *call, uint8_t **buf)
{
	Xds__Data__Orca__V3__OrcaLoadReport rpt = XDS__DATA__ORCA__V3__ORCA_LOAD_REPORT__INIT;
	const OrcaRec *server_rec = &orca->rec;
	void *a_request_cost = NULL, *a_utilization = NULL, *a_named_metrics = NULL;
	ProtobufCGrpcLoad ld;
	bool have_load = false;
	double v;
	size_t size = 0;

	*buf = NULL;
	if (orca->options.builtin_utilization && orca->server->load != NULL &&
	    protobuf_c_grpc__load_get(orca->server->load, &ld) == 0)
		have_load = true;
	pthread_mutex_lock(&orca->mu);
	if (pick(call, server_rec, PROTOBUF_C_GRPC_ORCA_CPU_UTILIZATION, false, 0, &v))
		rpt.cpu_utilization = v;
	if (pick(call, server_rec, PROTOBUF_C_GRPC_ORCA_MEM_UTILIZATION, false, 0, &v))
		rpt.mem_utilization = v;
	if (pick(call, server_rec, PROTOBUF_C_GRPC_ORCA_APPLICATION_UTILIZATION, have_load,
		 have_load ? ld.utilization : 0, &v))
		rpt.application_utilization = v;
	if (pick(call, server_rec, PROTOBUF_C_GRPC_ORCA_RPS, have_load, have_load ? ld.rps : 0, &v))
		rpt.rps_fractional = v;
	if (pick(call, server_rec, PROTOBUF_C_GRPC_ORCA_EPS, have_load, have_load ? ld.eps : 0, &v))
		rpt.eps = v;
	BUILD_ENTRIES(Xds__Data__Orca__V3__OrcaLoadReport__UtilizationEntry,
		      XDS__DATA__ORCA__V3__ORCA_LOAD_REPORT__UTILIZATION_ENTRY__INIT,
		      n_utilization, utilization, PROTOBUF_C_GRPC_ORCA_UTILIZATION, true);
	BUILD_ENTRIES(Xds__Data__Orca__V3__OrcaLoadReport__NamedMetricsEntry,
		      XDS__DATA__ORCA__V3__ORCA_LOAD_REPORT__NAMED_METRICS_ENTRY__INIT,
		      n_named_metrics, named_metrics, PROTOBUF_C_GRPC_ORCA_NAMED, true);
	/* costs are those of a call (the server has none) */
	{
		const OrcaRec *saved = server_rec;
		OrcaRec none;

		memset(&none, 0, sizeof none);
		server_rec = &none;
		BUILD_ENTRIES(Xds__Data__Orca__V3__OrcaLoadReport__RequestCostEntry,
			      XDS__DATA__ORCA__V3__ORCA_LOAD_REPORT__REQUEST_COST_ENTRY__INIT,
			      n_request_cost, request_cost, PROTOBUF_C_GRPC_ORCA_REQUEST_COST, true);
		server_rec = saved;
	}
	size = protobuf_c_message_get_packed_size(&rpt.base);
	if (size > 0) {
		*buf = malloc(size);
		if (*buf != NULL)
			protobuf_c_message_pack(&rpt.base, *buf);
		else
			size = 0;
	}
	pthread_mutex_unlock(&orca->mu);
	free(a_request_cost);
	free(rpt.request_cost);
	free(a_utilization);
	free(rpt.utilization);
	free(a_named_metrics);
	free(rpt.named_metrics);
	return size;
fail:
	pthread_mutex_unlock(&orca->mu);
	free(a_request_cost);
	free(rpt.request_cost);
	free(a_utilization);
	free(rpt.utilization);
	free(a_named_metrics);
	free(rpt.named_metrics);
	return 0;
}

char *
protobuf_c_grpc__orca_call_trailer(ProtobufCGrpcServer *server, const void *call_rec)
{
	ProtobufCGrpcOrca *orca = server != NULL ? server->orca : NULL;
	uint8_t *buf;
	size_t size;
	char *text;

	if (orca == NULL || !orca->options.per_call_reports)
		return NULL;
	size = report_pack(orca, call_rec, &buf);
	if (size == 0)
		return NULL;
	text = protobuf_c_grpc_bin_header_encode(size, buf);
	free(buf);
	return text;
}

Xds__Data__Orca__V3__OrcaLoadReport *
protobuf_c_grpc__orca_parse_trailer(const char *b64)
{
	Xds__Data__Orca__V3__OrcaLoadReport *rpt;
	size_t len;
	uint8_t *bin;

	if (b64 == NULL)
		return NULL;
	bin = protobuf_c_grpc_bin_header_decode(strlen(b64), b64, &len);
	if (bin == NULL)
		return NULL;
	rpt = xds__data__orca__v3__orca_load_report__unpack(NULL, len, bin);
	free(bin);
	return rpt;
}

/* ---- the out-of-band stream ---- */

/* A stream under way. It can outlive the server (a cancelled stream is finished by the producer, from the loop, when it
 * gets to it), so it keeps its I/O system, and the server lets go of it (`orca` NULL) when it is freed. */
struct Oob {
	ProtobufCGrpcOrca *orca;
	ProtobufCGrpcIoSystem *io;
	Oob *next, **pprev;
	ProtobufCPushStream *responses;
	void *timer;
	uint64_t interval_ms;
	bool cancelled;
};

size_t
protobuf_c_grpc_orca_n_streams(const ProtobufCGrpcOrca *orca)
{
	const Oob *o;
	size_t n = 0;

	for (o = orca != NULL ? orca->oobs : NULL; o != NULL; o = o->next)
		n++;
	return n;
}

static void
oob_send(Oob *o)
{
	Xds__Data__Orca__V3__OrcaLoadReport *rpt;
	uint8_t *buf;
	size_t size = report_pack(o->orca, NULL, &buf);

	/* what is sent is parsed back: the stream takes a message, not bytes */
	rpt = size > 0 ? xds__data__orca__v3__orca_load_report__unpack(NULL, size, buf) : NULL;
	free(buf);
	if (rpt != NULL) {
		protobuf_c_push_stream_message(o->responses, &rpt->base);
		xds__data__orca__v3__orca_load_report__free_unpacked(rpt, NULL);
	} else {
		/* nothing to report: still a message, an empty one (the stream is how a client sees we are here) */
		Xds__Data__Orca__V3__OrcaLoadReport empty = XDS__DATA__ORCA__V3__ORCA_LOAD_REPORT__INIT;

		protobuf_c_push_stream_message(o->responses, &empty.base);
	}
}

static void
oob_tick(void *arg)
{
	Oob *o = arg;
	ProtobufCGrpcIoSystem *io = o->io;

	if (o->cancelled || o->orca == NULL) {
		ProtobufCError error = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_CANCELLED, NULL);

		protobuf_c_push_stream_error(o->responses, &error);	/* destroys the stream, and so `o` */
		return;
	}
	oob_send(o);
	io->timer_start(io, o->timer, o->interval_ms);
}

static void
oob_cancel(ProtobufCPushStream *responses)
{
	Oob *o = responses->producer_data;

	/* finish it, but not from in here: at once, from the loop */
	o->cancelled = true;
	o->io->timer_start(o->io, o->timer, 0);
}

static void
oob_destroy(ProtobufCPushStream *responses)
{
	Oob *o = responses->producer_data;
	ProtobufCGrpcIoSystem *io = o->io;

	if (o->orca != NULL) {		/* the server is still there to forget it */
		*o->pprev = o->next;
		if (o->next != NULL)
			o->next->pprev = o->pprev;
	}
	if (o->timer != NULL)
		io->timer_free(io, o->timer);
	free(o);
	if (io->ref != NULL && io->destroy != NULL)
		io->destroy(io);	/* our reference */
}

static void
oob_stream_core_metrics(Xds__Service__Orca__V3__OpenRcaService__AsyncSvc *svc,
			const Xds__Service__Orca__V3__OrcaLoadReportRequest *req,
			ProtobufCPushStream *responses)
{
	ProtobufCGrpcOrca *orca = (ProtobufCGrpcOrca *) ((char *) svc - offsetof(ProtobufCGrpcOrca, oob_svc));
	ProtobufCGrpcIoSystem *io = orca->server->io;
	uint64_t min_ms = orca->options.oob_min_interval_ms ? orca->options.oob_min_interval_ms
		: PROTOBUF_C_GRPC_ORCA_DEFAULT_OOB_MIN_INTERVAL_MS, ms = 0;
	Oob *o = calloc(1, sizeof *o);

	if (o == NULL || io == NULL) {
		ProtobufCError error = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");

		free(o);
		protobuf_c_push_stream_error(responses, &error);
		return;
	}
	if (req->report_interval != NULL && req->report_interval->seconds >= 0 &&
	    req->report_interval->seconds < (int64_t) (UINT32_MAX))
		ms = (uint64_t) req->report_interval->seconds * 1000 + (uint64_t) (req->report_interval->nanos / 1000000);
	o->orca = orca;
	o->io = io;
	if (io->ref != NULL)
		io->ref(io);		/* the stream may outlive the server */
	o->responses = responses;
	o->interval_ms = ms < min_ms ? min_ms : ms;
	o->timer = io->timer_new(io, oob_tick, o);
	if (o->timer == NULL) {
		ProtobufCError error = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");

		if (io->ref != NULL && io->destroy != NULL)
			io->destroy(io);
		free(o);
		protobuf_c_push_stream_error(responses, &error);
		return;
	}
	o->next = orca->oobs;
	o->pprev = &orca->oobs;
	if (orca->oobs != NULL)
		orca->oobs->pprev = &o->next;
	orca->oobs = o;
	responses->producer_data = o;
	responses->cancel = oob_cancel;
	responses->producer_destroy = oob_destroy;
	oob_send(o);			/* at the start, and then every interval */
	io->timer_start(io, o->timer, o->interval_ms);
}

/* ---- the server ---- */

int
protobuf_c_grpc__server_add_orca(ProtobufCGrpcServer *server, const ProtobufCGrpcOrcaOptions *options,
				 ProtobufCError *error)
{
	ProtobufCGrpcOrca *orca;

	if (options->struct_size < offsetof(ProtobufCGrpcOrcaOptions, builtin_utilization) +
				   sizeof options->builtin_utilization) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad ORCA options: struct_size is not set");
		return -1;
	}
	orca = calloc(1, sizeof *orca);
	if (orca == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return -1;
	}
	orca->server = server;
	orca->options = *options;
	pthread_mutex_init(&orca->mu, NULL);
	if (options->oob_service) {
		orca->oob_svc = (Xds__Service__Orca__V3__OpenRcaService__AsyncSvc)
			XDS__SERVICE__ORCA__V3__OPEN_RCA_SERVICE__ASYNC_SVC_INIT(oob_);
		if (protobuf_c_grpc_server_try_add_service(server, &orca->oob_svc.base, NULL, error) != 0) {
			pthread_mutex_destroy(&orca->mu);
			free(orca);
			return -1;
		}
		orca->oob_registered = true;
	}
	server->orca = orca;
	return 0;
}

void
protobuf_c_grpc__server_free_orca(ProtobufCGrpcServer *server)
{
	ProtobufCGrpcOrca *orca = server->orca;

	Oob *o;

	if (orca == NULL)
		return;
	for (o = orca->oobs; o != NULL; o = o->next)
		o->orca = NULL;		/* it ends itself, from the loop */
	rec_free_contents(&orca->rec);
	pthread_mutex_destroy(&orca->mu);
	free(orca);
	server->orca = NULL;
}
