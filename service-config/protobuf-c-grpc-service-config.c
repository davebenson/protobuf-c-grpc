/* Reading a gRPC service config: see protobuf-c-grpc-service-config.h and docs/SERVICE_CONFIG.md. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc/protobuf-c-grpc-service-config.h"
#include "protobuf-c-grpc/protobuf-c-json.h"
#include "service_config.pb-c.h"

typedef ProtobufCGrpc__ServiceConfig__ServiceConfig ServiceConfigMsg;
typedef ProtobufCGrpc__ServiceConfig__MethodConfig MethodConfigMsg;
typedef ProtobufCGrpc__ServiceConfig__LoadBalancingConfig LbConfigMsg;

/* what a methodConfig says of one name of it: "" and "" is every method of every service */
typedef struct {
	char *service;
	char *method;		/* "" for every method of the service */
	ProtobufCGrpcRetryPolicy *policy;	/* may be NULL: it has none, which is not the same as no entry */
	uint64_t timeout_ms;		/* 0: none */
	ProtobufCGrpcWaitForReady wait_for_ready;	/* DEFAULT: it does not say */
} Entry;

typedef enum { LB_NONE, LB_PICK_FIRST, LB_ROUND_ROBIN, LB_WEIGHTED_ROUND_ROBIN, LB_LEAST_REQUEST } LbKind;

struct ProtobufCGrpcServiceConfig {
	Entry *entries;
	size_t n_entries;
	size_t cap_entries;
	LbKind lb;
	ProtobufCGrpcLbWeightedRoundRobinOptions wrr;	/* if lb is LB_WEIGHTED_ROUND_ROBIN */
	ProtobufCGrpcLbLeastRequestOptions lr;		/* if it is LB_LEAST_REQUEST */
	unsigned max_tokens;		/* 0: no throttling */
	double token_ratio;
};

/* reading */
typedef struct {
	ProtobufCGrpcServiceConfig *config;
	ProtobufCGrpcServiceConfigOptions options;
	ProtobufCError *error;
	bool failed;
	bool got_message;
} Parse;

#define FAIL(p, ...) \
	(protobuf_c_grpc__error_set((p)->error, PROTOBUF_C_ERROR_INVALID_ARGUMENT, \
				    "service config: " __VA_ARGS__), (p)->failed = true, false)

static void
unsupported(const Parse *p, const char *setting)
{
	if (p->options.on_unsupported != NULL)
		p->options.on_unsupported(p->options.user_data, setting);
}

void
protobuf_c_grpc_service_config_free(ProtobufCGrpcServiceConfig *config)
{
	if (config == NULL)
		return;
	for (size_t i = 0; i < config->n_entries; i++) {
		free(config->entries[i].service);
		free(config->entries[i].method);
		protobuf_c_grpc_retry_policy_unref(config->entries[i].policy);
	}
	free(config->entries);
	free(config);
}

static bool
add_entry(Parse *p, const char *service, const char *method, ProtobufCGrpcRetryPolicy *policy,
	  uint64_t timeout_ms, ProtobufCGrpcWaitForReady wait_for_ready)
{
	ProtobufCGrpcServiceConfig *c = p->config;

	if (service[0] == '\0' && method[0] != '\0')
		return FAIL(p, "a method name without a service name");
	for (size_t i = 0; i < c->n_entries; i++)
		if (strcmp(c->entries[i].service, service) == 0 &&
		    strcmp(c->entries[i].method, method) == 0)
			return FAIL(p, "\"%s%s%s\" is named by two entries of methodConfig",
				    service, method[0] != '\0' ? "/" : "", method);
	if (c->n_entries == c->cap_entries) {
		size_t ncap = c->cap_entries != 0 ? c->cap_entries * 2 : 8;
		Entry *n = realloc(c->entries, ncap * sizeof *n);

		if (n == NULL)
			return FAIL(p, "out of memory");
		c->entries = n;
		c->cap_entries = ncap;
	}
	Entry *e = &c->entries[c->n_entries];

	e->service = strdup(service);
	e->method = strdup(method);
	if (e->service == NULL || e->method == NULL) {
		free(e->service);
		free(e->method);
		return FAIL(p, "out of memory");
	}
	e->policy = protobuf_c_grpc_retry_policy_ref(policy);
	e->timeout_ms = timeout_ms;
	e->wait_for_ready = wait_for_ready;
	c->n_entries++;
	return true;
}

/* a duration of the config, in milliseconds, rounded up so that a nonzero one stays so */
static bool
duration_ms(const Google__Protobuf__Duration *d, uint64_t *ms)
{
	if (d->seconds < 0 || d->nanos < 0 || d->seconds > INT64_C(31536000000))
		return false;
	*ms = (uint64_t) d->seconds * 1000 + ((uint64_t) d->nanos + 999999) / 1000000;
	return true;
}

/* the status codes of the config are gRPC's numbers, as ours are; OK is not one that is retried */
static bool
codes_to_bits(Parse *p, size_t n, const ProtobufCGrpc__ServiceConfig__Code *codes, size_t index,
	      const char *what, uint32_t *bits)
{
	*bits = 0;
	for (size_t i = 0; i < n; i++) {
		if (codes[i] == PROTOBUF_C_GRPC__SERVICE_CONFIG__CODE__OK)
			return FAIL(p, "methodConfig[%zu]: OK is not a status code to try again on (%s)",
				    index, what);
		*bits |= PROTOBUF_C_GRPC_RETRY_CODE((unsigned) codes[i]);
	}
	return true;
}

/* make the policy of a methodConfig, or none (*policy NULL) */
static bool
make_policy(Parse *p, size_t index, const MethodConfigMsg *mc, ProtobufCGrpcRetryPolicy **policy)
{
	ProtobufCGrpcRetryPolicyOptions po;
	ProtobufCError e = PROTOBUF_C_ERROR_INIT;

	memset(&po, 0, sizeof po);
	po.struct_size = sizeof po;
	*policy = NULL;
	switch (mc->retry_or_hedging_policy_case) {
	case PROTOBUF_C_GRPC__SERVICE_CONFIG__METHOD_CONFIG__RETRY_OR_HEDGING_POLICY__NOT_SET:
		return true;
	case PROTOBUF_C_GRPC__SERVICE_CONFIG__METHOD_CONFIG__RETRY_OR_HEDGING_POLICY_RETRY_POLICY: {
		const ProtobufCGrpc__ServiceConfig__MethodConfig__RetryPolicy *r = mc->retry_policy;

		if (r->max_attempts < 2)
			return FAIL(p, "methodConfig[%zu]: retryPolicy.maxAttempts must be at least 2", index);
		if (r->initial_backoff == NULL || !duration_ms(r->initial_backoff, &po.initial_backoff_ms) ||
		    po.initial_backoff_ms == 0)
			return FAIL(p, "methodConfig[%zu]: retryPolicy.initialBackoff must be positive", index);
		if (r->max_backoff == NULL || !duration_ms(r->max_backoff, &po.max_backoff_ms) ||
		    po.max_backoff_ms == 0)
			return FAIL(p, "methodConfig[%zu]: retryPolicy.maxBackoff must be positive", index);
		if (!(r->backoff_multiplier > 0))
			return FAIL(p, "methodConfig[%zu]: retryPolicy.backoffMultiplier must be positive", index);
		if (r->n_retryable_status_codes == 0)
			return FAIL(p, "methodConfig[%zu]: retryPolicy.retryableStatusCodes is empty", index);
		po.max_attempts = r->max_attempts;
		po.backoff_multiplier = r->backoff_multiplier;
		if (!codes_to_bits(p, r->n_retryable_status_codes, r->retryable_status_codes, index,
				   "retryableStatusCodes", &po.retryable_codes))
			return false;
		break;
	}
	case PROTOBUF_C_GRPC__SERVICE_CONFIG__METHOD_CONFIG__RETRY_OR_HEDGING_POLICY_HEDGING_POLICY: {
		const ProtobufCGrpc__ServiceConfig__MethodConfig__HedgingPolicy *h = mc->hedging_policy;

		if (h->max_attempts < 2)
			return FAIL(p, "methodConfig[%zu]: hedgingPolicy.maxAttempts must be at least 2", index);
		if (h->hedging_delay != NULL && !duration_ms(h->hedging_delay, &po.hedging_delay_ms))
			return FAIL(p, "methodConfig[%zu]: hedgingPolicy.hedgingDelay is not a duration of 0 or more",
				    index);
		po.max_attempts = h->max_attempts;
		po.allow_hedging = true;
		if (!codes_to_bits(p, h->n_non_fatal_status_codes, h->non_fatal_status_codes, index,
				   "nonFatalStatusCodes", &po.retryable_codes))
			return false;
		break;
	}
	default:
		return FAIL(p, "methodConfig[%zu]: a policy that is not known", index);
	}
	*policy = protobuf_c_grpc_retry_policy_try_new(&po, &e);
	if (*policy == NULL) {
		FAIL(p, "methodConfig[%zu]: %s", index, e.message != NULL ? e.message : "bad policy");
		protobuf_c_error_clear(&e);
		return false;
	}
	return true;
}

static bool
read_method_configs(Parse *p, const ServiceConfigMsg *m)
{
	for (size_t i = 0; i < m->n_method_config; i++) {
		const MethodConfigMsg *mc = m->method_config[i];
		ProtobufCGrpcRetryPolicy *policy;
		uint64_t timeout_ms = 0;
		ProtobufCGrpcWaitForReady wfr = mc->wait_for_ready == NULL ? PROTOBUF_C_GRPC_WAIT_FOR_READY_DEFAULT
			: mc->wait_for_ready->value ? PROTOBUF_C_GRPC_WAIT_FOR_READY_YES : PROTOBUF_C_GRPC_WAIT_FOR_READY_NO;

		if (mc->n_name == 0)
			return FAIL(p, "methodConfig[%zu] has no name", i);
		if (mc->timeout != NULL && (!duration_ms(mc->timeout, &timeout_ms) || timeout_ms == 0))
			return FAIL(p, "methodConfig[%zu]: timeout must be positive", i);
		if (!make_policy(p, i, mc, &policy))
			return false;
		for (size_t j = 0; j < mc->n_name; j++)
			if (!add_entry(p, mc->name[j]->service, mc->name[j]->method, policy, timeout_ms, wfr)) {
				protobuf_c_grpc_retry_policy_unref(policy);
				return false;
			}
		protobuf_c_grpc_retry_policy_unref(policy);
		if (mc->max_request_message_bytes != NULL)
			unsupported(p, "methodConfig.maxRequestMessageBytes");
		if (mc->max_response_message_bytes != NULL)
			unsupported(p, "methodConfig.maxResponseMessageBytes");
	}
	return true;
}

/* "10s", "0.5s": a duration as the JSON of a service config writes it (a string of seconds), in milliseconds */
static bool
duration_text_ms(const char *text, uint64_t *ms)
{
	char *end;
	double seconds;

	if (text == NULL || text[0] == '\0' || text[0] == '-')
		return false;
	seconds = strtod(text, &end);
	if (end == text || strcmp(end, "s") != 0 || !(seconds >= 0) || seconds > 31536000.0)
		return false;
	*ms = (uint64_t) (seconds * 1000.0 + 0.999999);
	return true;
}

/* the settings of weighted_round_robin (gRFC A58), from the struct that carries them; the defaults are those of the policy */
static bool
read_wrr(Parse *p, const Google__Protobuf__Struct *st, ProtobufCGrpcLbWeightedRoundRobinOptions *o)
{
	for (size_t i = 0; st != NULL && i < st->n_fields; i++) {
		const char *key = st->fields[i]->key;
		const Google__Protobuf__Value *v = st->fields[i]->value;
		uint64_t *period = NULL;

		if (v == NULL)
			continue;
		if (strcmp(key, "enableOobLoadReport") == 0) {
			if (v->kind_case != GOOGLE__PROTOBUF__VALUE__KIND_BOOL_VALUE)
				return FAIL(p, "weighted_round_robin.enableOobLoadReport must be true or false");
			o->enable_oob_load_report = v->bool_value;
		} else if (strcmp(key, "errorUtilizationPenalty") == 0) {
			if (v->kind_case != GOOGLE__PROTOBUF__VALUE__KIND_NUMBER_VALUE || !(v->number_value >= 0))
				return FAIL(p, "weighted_round_robin.errorUtilizationPenalty must be a number, not negative");
			o->error_utilization_penalty = v->number_value;
		} else if (strcmp(key, "oobReportingPeriod") == 0) {
			period = &o->oob_reporting_period_ms;
		} else if (strcmp(key, "blackoutPeriod") == 0) {
			period = &o->blackout_period_ms;
		} else if (strcmp(key, "weightExpirationPeriod") == 0) {
			period = &o->weight_expiration_period_ms;
		} else if (strcmp(key, "weightUpdatePeriod") == 0) {
			period = &o->weight_update_period_ms;
		} else if (!p->options.ignore_unknown) {
			return FAIL(p, "weighted_round_robin has no setting \"%s\"", key);
		}
		if (period != NULL &&
		    (v->kind_case != GOOGLE__PROTOBUF__VALUE__KIND_STRING_VALUE || !duration_text_ms(v->string_value, period)))
			return FAIL(p, "weighted_round_robin.%s must be a duration, such as \"10s\"", key);
	}
	return true;
}

/* the settings of least_request (gRFC A48): `choiceCount`, a whole number from 2 (more than 10 is 10) */
static bool
read_least_request(Parse *p, const Google__Protobuf__Struct *st, ProtobufCGrpcLbLeastRequestOptions *o)
{
	for (size_t i = 0; st != NULL && i < st->n_fields; i++) {
		const char *key = st->fields[i]->key;
		const Google__Protobuf__Value *v = st->fields[i]->value;

		if (v == NULL)
			continue;
		if (strcmp(key, "choiceCount") == 0) {
			if (v->kind_case != GOOGLE__PROTOBUF__VALUE__KIND_NUMBER_VALUE || !(v->number_value >= 2) ||
			    v->number_value != (double) (uint64_t) v->number_value)
				return FAIL(p, "least_request.choiceCount must be a whole number, 2 or more");
			o->choice_count = v->number_value > 10 ? 10 : (unsigned) v->number_value;
		} else if (!p->options.ignore_unknown) {
			return FAIL(p, "least_request has no setting \"%s\"", key);
		}
	}
	return true;
}

/* the first policy of the list that we have; the old single-policy field if there is no list */
static bool
read_lb(Parse *p, const ServiceConfigMsg *m)
{
	ProtobufCGrpcServiceConfig *c = p->config;

	for (size_t i = 0; i < m->n_load_balancing_config && c->lb == LB_NONE; i++) {
		const LbConfigMsg *l = m->load_balancing_config[i];

		switch (l->policy_case) {
		case PROTOBUF_C_GRPC__SERVICE_CONFIG__LOAD_BALANCING_CONFIG__POLICY__NOT_SET:
			/* with ignore_unknown, a policy that the schema has never heard of reads as this */
			if (!p->options.ignore_unknown)
				return FAIL(p, "loadBalancingConfig[%zu] names no policy", i);
			break;
		case PROTOBUF_C_GRPC__SERVICE_CONFIG__LOAD_BALANCING_CONFIG__POLICY_PICK_FIRST:
			c->lb = LB_PICK_FIRST;
			if (l->pick_first->shuffle_address_list)
				unsupported(p, "loadBalancingConfig.pick_first.shuffleAddressList");
			break;
		case PROTOBUF_C_GRPC__SERVICE_CONFIG__LOAD_BALANCING_CONFIG__POLICY_ROUND_ROBIN:
			c->lb = LB_ROUND_ROBIN;
			break;
		case PROTOBUF_C_GRPC__SERVICE_CONFIG__LOAD_BALANCING_CONFIG__POLICY_LEAST_REQUEST_EXPERIMENTAL: {
			ProtobufCGrpcLbLeastRequestOptions o = PROTOBUF_C_GRPC_LB_LEAST_REQUEST_OPTIONS_INIT;

			if (!read_least_request(p, l->least_request_experimental, &o))
				return false;
			c->lr = o;
			c->lb = LB_LEAST_REQUEST;
			break;
		}
		case PROTOBUF_C_GRPC__SERVICE_CONFIG__LOAD_BALANCING_CONFIG__POLICY_WEIGHTED_ROUND_ROBIN: {
			ProtobufCGrpcLbWeightedRoundRobinOptions o = PROTOBUF_C_GRPC_LB_WEIGHTED_ROUND_ROBIN_OPTIONS_INIT;

			if (!read_wrr(p, l->weighted_round_robin, &o))
				return false;
			c->wrr = o;
			c->lb = LB_WEIGHTED_ROUND_ROBIN;
			break;
		}
		default:
			break;		/* a policy of gRPC's that we do not have: the next one */
		}
	}
	if (m->n_load_balancing_config > 0) {
		if (c->lb == LB_NONE)
			return FAIL(p, "loadBalancingConfig has no policy that we have (pick_first, round_robin, weighted_round_robin, least_request)");
		return true;
	}
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
	switch (m->load_balancing_policy) {
	case PROTOBUF_C_GRPC__SERVICE_CONFIG__SERVICE_CONFIG__LOAD_BALANCING_POLICY__ROUND_ROBIN:
		c->lb = LB_ROUND_ROBIN;
		break;
	default:
		break;
	}
#pragma GCC diagnostic pop
	return true;
}

static bool
read_throttling(Parse *p, const ServiceConfigMsg *m)
{
	const ProtobufCGrpc__ServiceConfig__ServiceConfig__RetryThrottlingPolicy *t = m->retry_throttling;

	if (t == NULL)
		return true;
	if (t->max_tokens < 1 || t->max_tokens > 1000)
		return FAIL(p, "retryThrottling.maxTokens must be from 1 to 1000");
	if (!(t->token_ratio > 0))
		return FAIL(p, "retryThrottling.tokenRatio must be positive");
	p->config->max_tokens = t->max_tokens;
	p->config->token_ratio = t->token_ratio;
	return true;
}

static protobuf_c_boolean
on_message(const ProtobufCMessage *message, void *user_data)
{
	Parse *p = user_data;
	const ServiceConfigMsg *m = (const ServiceConfigMsg *) message;

	p->got_message = true;
	if (!read_lb(p, m) || !read_method_configs(p, m) || !read_throttling(p, m))
		return false;
	if (m->health_check_config != NULL)
		unsupported(p, "healthCheckConfig");
	if (m->connection_scaling != NULL)
		unsupported(p, "connectionScaling");
	return true;
}

ProtobufCGrpcServiceConfig *
protobuf_c_grpc_service_config_try_new(size_t len, const char *json,
				       const ProtobufCGrpcServiceConfigOptions *options,
				       ProtobufCError *error)
{
	Parse p;
	ProtobufCJsonParserOptions jo;
	ProtobufCJsonParser *parser;

	memset(&p, 0, sizeof p);
	memset(&jo, 0, sizeof jo);
	jo.struct_size = sizeof jo;
	p.error = error;
	if (options != NULL && options->struct_size >= sizeof *options)
		p.options = *options;
	else if (options != NULL) {
		FAIL(&p, "the options struct is too small");
		return NULL;
	}
	p.config = calloc(1, sizeof *p.config);
	if (p.config == NULL) {
		FAIL(&p, "out of memory");
		return NULL;
	}
	jo.descriptor = &protobuf_c_grpc__service_config__service_config__descriptor;
	jo.on_message = on_message;
	jo.user_data = &p;
	jo.flags = PROTOBUF_C_JSON_PARSER_SINGLE_VALUE |
		   (p.options.ignore_unknown ? PROTOBUF_C_JSON_PARSER_IGNORE_UNKNOWN_FIELDS |
					       PROTOBUF_C_JSON_PARSER_IGNORE_UNKNOWN_ENUM_VALUES : 0);
	parser = protobuf_c_json_parser_new(&jo);
	if (parser == NULL) {
		FAIL(&p, "out of memory");
		protobuf_c_grpc_service_config_free(p.config);
		return NULL;
	}
	if (!protobuf_c_json_parser_feed(parser, len, json) || !protobuf_c_json_parser_finish(parser)) {
		if (!p.failed) {
			const ProtobufCJsonError *je = protobuf_c_json_parser_error(parser);

			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
						   "service config: %s", je->message);
		}
		protobuf_c_json_parser_free(parser);
		protobuf_c_grpc_service_config_free(p.config);
		return NULL;
	}
	protobuf_c_json_parser_free(parser);
	return p.config;
}

ProtobufCGrpcServiceConfig *
protobuf_c_grpc_service_config_new(size_t len, const char *json)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcServiceConfig *c = protobuf_c_grpc_service_config_try_new(len, json, NULL, &error);

	if (c == NULL)
		protobuf_c_grpc__fatal("protobuf_c_grpc_service_config_new", &error);
	return c;
}

/* using it */

ProtobufCGrpcLbPolicy *
protobuf_c_grpc_service_config_new_lb_policy(const ProtobufCGrpcServiceConfig *config)
{
	switch (config->lb) {
	case LB_PICK_FIRST:
		return protobuf_c_grpc_lb_policy_pick_first_new();
	case LB_ROUND_ROBIN:
		return protobuf_c_grpc_lb_policy_round_robin_new();
	case LB_WEIGHTED_ROUND_ROBIN:
		return protobuf_c_grpc_lb_policy_weighted_round_robin_new(&config->wrr);
	case LB_LEAST_REQUEST:
		return protobuf_c_grpc_lb_policy_least_request_new(&config->lr);
	default:
		return NULL;
	}
}

void
protobuf_c_grpc_service_config_client_options(const ProtobufCGrpcServiceConfig *config,
					      ProtobufCGrpcClientOptions *options)
{
	if (config->max_tokens == 0)
		return;
	options->retry_max_tokens = config->max_tokens;
	options->retry_token_ratio = config->token_ratio;
}

/* the entry that gRPC picks: service and method, else service, else neither */
static const Entry *
find_entry(const ProtobufCGrpcServiceConfig *c, const char *service, const char *method)
{
	const Entry *best = NULL;
	int best_rank = 0;

	for (size_t i = 0; i < c->n_entries; i++) {
		const Entry *e = &c->entries[i];
		int rank;

		if (e->service[0] == '\0')
			rank = 1;
		else if (strcmp(e->service, service) != 0)
			continue;
		else if (e->method[0] == '\0')
			rank = 2;
		else if (strcmp(e->method, method) != 0)
			continue;
		else
			rank = 3;
		if (rank > best_rank) {
			best = e;
			best_rank = rank;
		}
	}
	return best;
}

ProtobufCGrpcRetryPolicy *
protobuf_c_grpc_service_config_retry_policy(const ProtobufCGrpcServiceConfig *config,
					    const char *service, const char *method)
{
	const Entry *e = find_entry(config, service, method);

	return e != NULL ? e->policy : NULL;
}

ProtobufCGrpcWaitForReady
protobuf_c_grpc_service_config_wait_for_ready(const ProtobufCGrpcServiceConfig *config,
					      const char *service, const char *method)
{
	const Entry *e = find_entry(config, service, method);

	return e != NULL ? e->wait_for_ready : PROTOBUF_C_GRPC_WAIT_FOR_READY_DEFAULT;
}

uint64_t
protobuf_c_grpc_service_config_timeout_ms(const ProtobufCGrpcServiceConfig *config,
					  const char *service, const char *method)
{
	const Entry *e = find_entry(config, service, method);

	return e != NULL ? e->timeout_ms : 0;
}

ProtobufCAsyncSvc *
protobuf_c_grpc_service_config_try_add_service(const ProtobufCGrpcServiceConfig *config,
					       ProtobufCGrpcClient *client,
					       const ProtobufCSvcDescriptor *descriptor,
					       const ProtobufCGrpcClientAddServiceOptions *options,
					       ProtobufCError *error)
{
	ProtobufCGrpcClientAddServiceOptions o;
	ProtobufCGrpcRetryPolicy **policies = NULL;
	uint64_t *timeouts = NULL;
	ProtobufCGrpcWaitForReady *waits = NULL;
	ProtobufCAsyncSvc *svc;

	/* a copy of what we were given, however much of it there is; the rest is zero */
	memset(&o, 0, sizeof o);
	if (options != NULL)
		memcpy(&o, options, options->struct_size < sizeof o ? options->struct_size : sizeof o);
	o.struct_size = sizeof o;
	if (descriptor->name != NULL && descriptor->n_methods > 0 &&
	    ((o.retry == NULL && o.method_retries == NULL) || o.method_timeouts_ms == NULL ||
	     (o.method_wait_for_ready == NULL && o.wait_for_ready == PROTOBUF_C_GRPC_WAIT_FOR_READY_DEFAULT))) {
		bool any_retry = false, any_timeout = false, any_wait = false;

		policies = calloc(descriptor->n_methods, sizeof *policies);
		timeouts = calloc(descriptor->n_methods, sizeof *timeouts);
		waits = calloc(descriptor->n_methods, sizeof *waits);
		if (policies == NULL || timeouts == NULL || waits == NULL) {
			free(policies);
			free(timeouts);
			free(waits);
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
			return NULL;
		}
		for (unsigned i = 0; i < descriptor->n_methods; i++) {
			policies[i] = protobuf_c_grpc_service_config_retry_policy(
				config, descriptor->name, descriptor->methods[i].name);
			timeouts[i] = protobuf_c_grpc_service_config_timeout_ms(
				config, descriptor->name, descriptor->methods[i].name);
			waits[i] = protobuf_c_grpc_service_config_wait_for_ready(
				config, descriptor->name, descriptor->methods[i].name);
			any_retry = any_retry || policies[i] != NULL;
			any_timeout = any_timeout || timeouts[i] != 0;
			any_wait = any_wait || waits[i] != PROTOBUF_C_GRPC_WAIT_FOR_READY_DEFAULT;
		}
		/* what the program gave is used instead of the config's */
		if (any_retry && o.retry == NULL && o.method_retries == NULL) {
			o.method_retries = policies;
			o.n_method_retries = descriptor->n_methods;
		}
		if (any_timeout && o.method_timeouts_ms == NULL) {
			o.method_timeouts_ms = timeouts;
			o.n_method_timeouts_ms = descriptor->n_methods;
		}
		if (any_wait && o.method_wait_for_ready == NULL && o.wait_for_ready == PROTOBUF_C_GRPC_WAIT_FOR_READY_DEFAULT) {
			o.method_wait_for_ready = waits;
			o.n_method_wait_for_ready = descriptor->n_methods;
		}
	}
	svc = protobuf_c_grpc_client_try_add_service(client, descriptor, &o, error);
	free(policies);
	free(timeouts);
	free(waits);
	return svc;
}

ProtobufCAsyncSvc *
protobuf_c_grpc_service_config_add_service(const ProtobufCGrpcServiceConfig *config,
					   ProtobufCGrpcClient *client,
					   const ProtobufCSvcDescriptor *descriptor,
					   const ProtobufCGrpcClientAddServiceOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCAsyncSvc *svc =
		protobuf_c_grpc_service_config_try_add_service(config, client, descriptor, options, &error);

	if (svc == NULL)
		protobuf_c_grpc__fatal("protobuf_c_grpc_service_config_add_service", &error);
	return svc;
}
