/* Reading a gRPC service config: see protobuf-c-grpc-service-config.h. */
#include "t/test-assert.h"
#include <stdio.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-poll.h"
#include "protobuf-c-grpc/protobuf-c-grpc-service-config.h"
#include "greeter.svc.pb-c.h"

/* the config of the design note */
#define DEMO \
	"{" \
	"  \"loadBalancingConfig\": [ { \"outlier_detection_experimental\": {} }, { \"round_robin\": {} } ]," \
	"  \"methodConfig\": [ {" \
	"    \"name\": [ { \"service\": \"example.Greeter\" } ]," \
	"    \"timeout\": \"1s\"," \
	"    \"retryPolicy\": {" \
	"      \"maxAttempts\": 4, \"initialBackoff\": \"0.1s\", \"maxBackoff\": \"1s\"," \
	"      \"backoffMultiplier\": 2, \"retryableStatusCodes\": [ \"UNAVAILABLE\", \"ABORTED\" ]" \
	"    }" \
	"  } ]" \
	"}"

static ProtobufCGrpcServiceConfig *
parse(const char *json)
{
	return protobuf_c_grpc_service_config_new(strlen(json), json);
}

/* the message that refuses `json`, which the caller clears */
static void
refused(const char *json, const char *expected, const ProtobufCGrpcServiceConfigOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcServiceConfig *c = protobuf_c_grpc_service_config_try_new(strlen(json), json, options, &error);

	if (c != NULL || error.message == NULL || strstr(error.message, expected) == NULL) {
		fprintf(stderr, "wanted a refusal with \"%s\" of %s, got %s: %s\n", expected, json,
			c != NULL ? "a config" : "an error", error.message != NULL ? error.message : "(none)");
		test_assert(false);
	}
	test_assert(error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	protobuf_c_error_clear(&error);
}

static void
test_demo(void)
{
	ProtobufCGrpcServiceConfig *c = parse(DEMO);
	ProtobufCGrpcRetryPolicy *p = protobuf_c_grpc_service_config_retry_policy(c, "example.Greeter", "SayHello");
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcLbPolicy *lb;

	test_assert(p != NULL);
	const ProtobufCGrpcRetryPolicyOptions *o = protobuf_c_grpc_retry_policy_get_options(p);
	test_assert(o->max_attempts == 4 && !o->allow_hedging && !o->transparent_only);
	test_assert(o->initial_backoff_ms == 100 && o->max_backoff_ms == 1000 && o->backoff_multiplier == 2);
	test_assert(o->retryable_codes == (PROTOBUF_C_GRPC_RETRY_CODE(PROTOBUF_C_ERROR_UNAVAILABLE) |
					   PROTOBUF_C_GRPC_RETRY_CODE(PROTOBUF_C_ERROR_ABORTED)));
	/* another service has none; nothing is made of the service's name */
	test_assert(protobuf_c_grpc_service_config_retry_policy(c, "example.Other", "SayHello") == NULL);
	test_assert(protobuf_c_grpc_service_config_timeout_ms(c, "example.Greeter", "SayHello") == 1000);
	test_assert(protobuf_c_grpc_service_config_timeout_ms(c, "example.Other", "SayHello") == 0);

	/* the first policy that we have: the one before it is gRPC's, and not ours */
	lb = protobuf_c_grpc_service_config_new_lb_policy(c);
	test_assert(lb != NULL && lb->pick != NULL);
	lb->destroy(lb);

	/* no throttling in the config: the options are as they were */
	co.retry_max_tokens = 7;
	protobuf_c_grpc_service_config_client_options(c, &co);
	test_assert(co.retry_max_tokens == 7);
	protobuf_c_grpc_service_config_free(c);
	protobuf_c_grpc_service_config_free(NULL);
	puts("service config: the design note's config ok");
}

static void
test_lb(void)
{
	ProtobufCGrpcServiceConfig *c;
	ProtobufCGrpcLbPolicy *lb;

	/* none named: the balancer's default */
	c = parse("{}");
	test_assert(protobuf_c_grpc_service_config_new_lb_policy(c) == NULL);
	protobuf_c_grpc_service_config_free(c);

	c = parse("{\"loadBalancingConfig\": [{\"pick_first\": {}}]}");
	lb = protobuf_c_grpc_service_config_new_lb_policy(c);
	test_assert(lb != NULL);
	lb->destroy(lb);
	protobuf_c_grpc_service_config_free(c);

	/* the old single policy, when there is no list */
	c = parse("{\"loadBalancingPolicy\": \"ROUND_ROBIN\"}");
	lb = protobuf_c_grpc_service_config_new_lb_policy(c);
	test_assert(lb != NULL);
	lb->destroy(lb);
	protobuf_c_grpc_service_config_free(c);

	/* weighted_round_robin, with its defaults, and with its settings (one stream, asked for every 5 s) */
	c = parse("{\"loadBalancingConfig\": [{\"weighted_round_robin\": {}}]}");
	lb = protobuf_c_grpc_service_config_new_lb_policy(c);
	test_assert(lb != NULL && strcmp(lb->name, "weighted_round_robin") == 0 && lb->oob_interval_ms == 0);
	lb->destroy(lb);
	protobuf_c_grpc_service_config_free(c);
	c = parse("{\"loadBalancingConfig\": [{\"weighted_round_robin\": {\"enableOobLoadReport\": true, "
		  "\"oobReportingPeriod\": \"5s\", \"blackoutPeriod\": \"0.5s\", \"weightExpirationPeriod\": \"60s\", "
		  "\"weightUpdatePeriod\": \"0.2s\", \"errorUtilizationPenalty\": 2.5}}]}");
	lb = protobuf_c_grpc_service_config_new_lb_policy(c);
	test_assert(lb != NULL && strcmp(lb->name, "weighted_round_robin") == 0 && lb->oob_interval_ms == 5000);
	lb->destroy(lb);
	protobuf_c_grpc_service_config_free(c);
	refused("{\"loadBalancingConfig\": [{\"weighted_round_robin\": {\"blackoutPeriod\": 10}}]}", "blackoutPeriod", NULL);
	refused("{\"loadBalancingConfig\": [{\"weighted_round_robin\": {\"blackoutPeriod\": \"ten seconds\"}}]}", "blackoutPeriod", NULL);
	refused("{\"loadBalancingConfig\": [{\"weighted_round_robin\": {\"enableOobLoadReport\": \"yes\"}}]}", "enableOobLoadReport", NULL);
	refused("{\"loadBalancingConfig\": [{\"weighted_round_robin\": {\"errorUtilizationPenalty\": -1}}]}", "errorUtilizationPenalty", NULL);
	refused("{\"loadBalancingConfig\": [{\"weighted_round_robin\": {\"blackout\": \"1s\"}}]}", "no setting", NULL);

	/* least_request, with its default and with a choice count */
	c = parse("{\"loadBalancingConfig\": [{\"least_request_experimental\": {}}]}");
	lb = protobuf_c_grpc_service_config_new_lb_policy(c);
	test_assert(lb != NULL && strcmp(lb->name, "least_request") == 0);
	lb->destroy(lb);
	protobuf_c_grpc_service_config_free(c);
	c = parse("{\"loadBalancingConfig\": [{\"least_request_experimental\": {\"choiceCount\": 4}}]}");
	lb = protobuf_c_grpc_service_config_new_lb_policy(c);
	test_assert(lb != NULL && strcmp(lb->name, "least_request") == 0);
	lb->destroy(lb);
	protobuf_c_grpc_service_config_free(c);
	c = parse("{\"loadBalancingConfig\": [{\"least_request_experimental\": {\"choiceCount\": 50}}]}");	/* 10 */
	lb = protobuf_c_grpc_service_config_new_lb_policy(c);
	test_assert(lb != NULL);
	lb->destroy(lb);
	protobuf_c_grpc_service_config_free(c);
	refused("{\"loadBalancingConfig\": [{\"least_request_experimental\": {\"choiceCount\": 1}}]}", "choiceCount", NULL);
	refused("{\"loadBalancingConfig\": [{\"least_request_experimental\": {\"choiceCount\": 2.5}}]}", "choiceCount", NULL);
	refused("{\"loadBalancingConfig\": [{\"least_request_experimental\": {\"choiceCount\": \"2\"}}]}", "choiceCount", NULL);
	refused("{\"loadBalancingConfig\": [{\"least_request_experimental\": {\"choices\": 2}}]}", "no setting", NULL);

	refused("{\"loadBalancingConfig\": [{\"xds\": {}}]}", "no policy that we have", NULL);
	refused("{\"loadBalancingConfig\": [{}]}", "names no policy", NULL);
	refused("{\"loadBalancingConfig\": [{\"roundrobin\": {}}]}", "roundrobin", NULL);
	puts("service config: balancing policies ok");
}

static void
test_lookup(void)
{
	/* the entry that is the most specific wins, and one that has no policy is still an entry */
	ProtobufCGrpcServiceConfig *c = parse(
		"{\"methodConfig\": ["
		"  {\"name\": [{}], \"retryPolicy\": {\"maxAttempts\": 2, \"initialBackoff\": \"1s\","
		"     \"maxBackoff\": \"1s\", \"backoffMultiplier\": 1, \"retryableStatusCodes\": [\"UNAVAILABLE\"]}},"
		"  {\"name\": [{\"service\": \"a.S\"}], \"retryPolicy\": {\"maxAttempts\": 3, \"initialBackoff\": \"1s\","
		"     \"maxBackoff\": \"1s\", \"backoffMultiplier\": 1, \"retryableStatusCodes\": [\"UNAVAILABLE\"]}},"
		"  {\"name\": [{\"service\": \"a.S\", \"method\": \"M\"}, {\"service\": \"b.S\", \"method\": \"N\"}],"
		"     \"timeout\": \"5s\"}"
		"]}");
	ProtobufCGrpcRetryPolicy *def = protobuf_c_grpc_service_config_retry_policy(c, "z.S", "M");
	ProtobufCGrpcRetryPolicy *svc = protobuf_c_grpc_service_config_retry_policy(c, "a.S", "Other");

	test_assert(def != NULL && protobuf_c_grpc_retry_policy_get_options(def)->max_attempts == 2);
	test_assert(svc != NULL && protobuf_c_grpc_retry_policy_get_options(svc)->max_attempts == 3);
	/* a.S/M has an entry with no policy: none, not the service's */
	test_assert(protobuf_c_grpc_service_config_retry_policy(c, "a.S", "M") == NULL);
	test_assert(protobuf_c_grpc_service_config_retry_policy(c, "b.S", "N") == NULL);
	/* b.S has no entry of its own for its other methods: the default */
	test_assert(protobuf_c_grpc_service_config_retry_policy(c, "b.S", "M") == def);
	/* the timeout is chosen as the policy is: the entry that has it, and not another's */
	test_assert(protobuf_c_grpc_service_config_timeout_ms(c, "a.S", "M") == 5000);
	test_assert(protobuf_c_grpc_service_config_timeout_ms(c, "b.S", "N") == 5000);
	test_assert(protobuf_c_grpc_service_config_timeout_ms(c, "a.S", "Other") == 0);
	test_assert(protobuf_c_grpc_service_config_timeout_ms(c, "z.S", "M") == 0);
	protobuf_c_grpc_service_config_free(c);

	/* none matches: none */
	c = parse("{\"methodConfig\": [{\"name\": [{\"service\": \"a.S\"}], \"retryPolicy\": {\"maxAttempts\": 2,"
		  " \"initialBackoff\": \"1s\", \"maxBackoff\": \"1s\", \"backoffMultiplier\": 1,"
		  " \"retryableStatusCodes\": [\"UNAVAILABLE\"]}}]}");
	test_assert(protobuf_c_grpc_service_config_retry_policy(c, "b.S", "M") == NULL);
	protobuf_c_grpc_service_config_free(c);

	refused("{\"methodConfig\": [{\"name\": [{\"service\": \"a.S\"}]}, {\"name\": [{\"service\": \"a.S\"}]}]}",
		"named by two entries", NULL);
	refused("{\"methodConfig\": [{\"name\": [{\"method\": \"M\"}]}]}", "without a service", NULL);
	refused("{\"methodConfig\": [{\"timeout\": \"1s\"}]}", "has no name", NULL);
	refused("{\"methodConfig\": [{\"name\": [{}], \"timeout\": \"0s\"}]}", "timeout must be positive", NULL);
	refused("{\"methodConfig\": [{\"name\": [{}], \"timeout\": \"-1s\"}]}", "timeout", NULL);
	puts("service config: lookup ok");
}

static void
test_policies(void)
{
	ProtobufCGrpcServiceConfig *c = parse(
		"{\"methodConfig\": [{\"name\": [{\"service\": \"a.S\"}], \"hedgingPolicy\": {\"maxAttempts\": 3,"
		" \"hedgingDelay\": \"0.05s\", \"nonFatalStatusCodes\": [\"UNAVAILABLE\", \"INTERNAL\"]}}]}");
	ProtobufCGrpcRetryPolicy *p = protobuf_c_grpc_service_config_retry_policy(c, "a.S", "M");
	const ProtobufCGrpcRetryPolicyOptions *o;

	test_assert(p != NULL);
	o = protobuf_c_grpc_retry_policy_get_options(p);
	test_assert(o->allow_hedging && o->max_attempts == 3 && o->hedging_delay_ms == 50);
	test_assert(o->retryable_codes == (PROTOBUF_C_GRPC_RETRY_CODE(PROTOBUF_C_ERROR_UNAVAILABLE) |
					   PROTOBUF_C_GRPC_RETRY_CODE(PROTOBUF_C_ERROR_INTERNAL)));
	protobuf_c_grpc_service_config_free(c);

	/* what gRPC refuses */
#define RETRY(fields) "{\"methodConfig\": [{\"name\": [{}], \"retryPolicy\": {" fields "}}]}"
#define GOOD "\"maxAttempts\": 2, \"initialBackoff\": \"1s\", \"maxBackoff\": \"2s\", \"backoffMultiplier\": 2, "
	refused(RETRY("\"maxAttempts\": 1, \"initialBackoff\": \"1s\", \"maxBackoff\": \"2s\", \"backoffMultiplier\": 2,"
		      "\"retryableStatusCodes\": [\"UNAVAILABLE\"]"), "maxAttempts must be at least 2", NULL);
	refused(RETRY(GOOD "\"retryableStatusCodes\": []"), "retryableStatusCodes is empty", NULL);
	refused(RETRY(GOOD "\"retryableStatusCodes\": [\"OK\"]"), "OK is not a status code", NULL);
	refused(RETRY("\"maxAttempts\": 2, \"maxBackoff\": \"2s\", \"backoffMultiplier\": 2,"
		      "\"retryableStatusCodes\": [\"UNAVAILABLE\"]"), "initialBackoff must be positive", NULL);
	refused(RETRY("\"maxAttempts\": 2, \"initialBackoff\": \"0s\", \"maxBackoff\": \"2s\", \"backoffMultiplier\": 2,"
		      "\"retryableStatusCodes\": [\"UNAVAILABLE\"]"), "initialBackoff must be positive", NULL);
	refused(RETRY("\"maxAttempts\": 2, \"initialBackoff\": \"1s\", \"maxBackoff\": \"2s\", \"backoffMultiplier\": 0,"
		      "\"retryableStatusCodes\": [\"UNAVAILABLE\"]"), "backoffMultiplier must be positive", NULL);
	/* a maximum below the first wait is the policy's to refuse, and the entry is named */
	refused(RETRY("\"maxAttempts\": 2, \"initialBackoff\": \"2s\", \"maxBackoff\": \"1s\", \"backoffMultiplier\": 2,"
		      "\"retryableStatusCodes\": [\"UNAVAILABLE\"]"), "methodConfig[0]: retry policy: max_backoff_ms", NULL);
	refused("{\"methodConfig\": [{\"name\": [{}], \"hedgingPolicy\": {\"maxAttempts\": 1}}]}",
		"hedgingPolicy.maxAttempts must be at least 2", NULL);
	/* one of the two */
	refused("{\"methodConfig\": [{\"name\": [{}], \"retryPolicy\": {" GOOD "\"retryableStatusCodes\": [\"ABORTED\"]},"
		" \"hedgingPolicy\": {\"maxAttempts\": 2}}]}", "oneof", NULL);

	refused("{\"retryThrottling\": {\"maxTokens\": 0, \"tokenRatio\": 0.1}}", "maxTokens must be from 1 to 1000", NULL);
	refused("{\"retryThrottling\": {\"maxTokens\": 1001, \"tokenRatio\": 0.1}}", "maxTokens must be from 1 to 1000", NULL);
	refused("{\"retryThrottling\": {\"maxTokens\": 10, \"tokenRatio\": 0}}", "tokenRatio must be positive", NULL);
	puts("service config: policies ok");
}

static void
test_wait_for_ready(void)
{
	ProtobufCGrpcServiceConfig *c = parse(
		"{\"methodConfig\": ["
		"  {\"name\": [{\"service\": \"a.S\"}], \"waitForReady\": true},"
		"  {\"name\": [{\"service\": \"a.S\", \"method\": \"M\"}], \"waitForReady\": false},"
		"  {\"name\": [{\"service\": \"b.S\"}], \"timeout\": \"1s\"}]}");

	test_assert(protobuf_c_grpc_service_config_wait_for_ready(c, "a.S", "X") == PROTOBUF_C_GRPC_WAIT_FOR_READY_YES);
	test_assert(protobuf_c_grpc_service_config_wait_for_ready(c, "a.S", "M") == PROTOBUF_C_GRPC_WAIT_FOR_READY_NO);
	/* an entry that does not say, and none that matches, leave it to the program */
	test_assert(protobuf_c_grpc_service_config_wait_for_ready(c, "b.S", "X") == PROTOBUF_C_GRPC_WAIT_FOR_READY_DEFAULT);
	test_assert(protobuf_c_grpc_service_config_wait_for_ready(c, "z.S", "X") == PROTOBUF_C_GRPC_WAIT_FOR_READY_DEFAULT);
	protobuf_c_grpc_service_config_free(c);
	puts("service config: waitForReady ok");
}

static void
test_throttling(void)
{
	ProtobufCGrpcServiceConfig *c = parse("{\"retryThrottling\": {\"maxTokens\": 10, \"tokenRatio\": 0.5}}");
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;

	protobuf_c_grpc_service_config_client_options(c, &co);
	test_assert(co.retry_max_tokens == 10 && co.retry_token_ratio == 0.5);
	protobuf_c_grpc_service_config_free(c);
	puts("service config: throttling ok");
}

/* what is told of what is known and not acted on */
typedef struct {
	char seen[512];
} Told;

static void
told(void *user_data, const char *setting)
{
	Told *t = user_data;

	strncat(t->seen, setting, sizeof t->seen - strlen(t->seen) - 2);
	strcat(t->seen, " ");
}

static void
test_unsupported(void)
{
	Told t = { "" };
	ProtobufCGrpcServiceConfigOptions o = PROTOBUF_C_GRPC_SERVICE_CONFIG_OPTIONS_INIT;
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcServiceConfig *c;
	const char *json =
		"{\"methodConfig\": [{\"name\": [{}],"
		" \"maxRequestMessageBytes\": 1000, \"maxResponseMessageBytes\": 1000}],"
		" \"healthCheckConfig\": {\"serviceName\": \"x\"}}";

	o.on_unsupported = told;
	o.user_data = &t;
	c = protobuf_c_grpc_service_config_try_new(strlen(json), json, &o, &error);
	test_assert(c != NULL);
	test_assert(strstr(t.seen, "methodConfig.timeout") == NULL);	/* it is acted on */
	test_assert(strstr(t.seen, "waitForReady") == NULL);	/* it is acted on */
	test_assert(strstr(t.seen, "methodConfig.maxRequestMessageBytes ") != NULL);
	test_assert(strstr(t.seen, "methodConfig.maxResponseMessageBytes ") != NULL);
	test_assert(strstr(t.seen, "healthCheckConfig ") != NULL);
	protobuf_c_grpc_service_config_free(c);

	/* a callback is not needed */
	c = parse(json);
	protobuf_c_grpc_service_config_free(c);

	/* what gRPC does not define is a typo, unless asked */
	refused("{\"timout\": 1}", "timout", NULL);
	refused("{\"methodConfig\": [{\"name\": [{}], \"timout\": \"1s\"}]}", "timout", NULL);
	o.ignore_unknown = true;
	json = "{\"somethingNew\": 1, \"loadBalancingConfig\": [{\"a_new_policy\": {}}, {\"pick_first\": {}}]}";
	c = protobuf_c_grpc_service_config_try_new(strlen(json), json, &o, &error);
	test_assert(c != NULL);
	protobuf_c_grpc_service_config_free(c);

	/* not JSON, and not one value */
	refused("{", "service config", NULL);
	refused("[]", "service config", NULL);
	refused("{} {}", "service config", NULL);
	refused("", "service config", NULL);
	puts("service config: unsupported and unknown settings ok");
}

static ProtobufCGrpcIoSystem *client_io;

static ProtobufCGrpcClient *
new_client(void)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;

	co.host = "localhost";
	co.port = 1;
	co.io = client_io = protobuf_c_grpc_io_system_new_poll(NULL);
	return protobuf_c_grpc_client_new(&co);
}

static void
free_client(ProtobufCGrpcClient *c)
{
	protobuf_c_grpc_client_free(c);
	(void) protobuf_c_grpc_poll_run_once(client_io, 0);
	test_assert(protobuf_c_grpc_poll_close(client_io) == 0);
	client_io = NULL;
}

static void
test_add_service(void)
{
	const ProtobufCSvcDescriptor *d = &example__greeter__svc_descriptor;
	ProtobufCGrpcServiceConfig *c = parse(
		"{\"methodConfig\": ["
		"  {\"name\": [{\"service\": \"example.Greeter\"}], \"retryPolicy\": {\"maxAttempts\": 3,"
		"     \"initialBackoff\": \"1s\", \"maxBackoff\": \"1s\", \"backoffMultiplier\": 1,"
		"     \"retryableStatusCodes\": [\"UNAVAILABLE\"]}},"
		"  {\"name\": [{\"service\": \"example.Greeter\", \"method\": \"Collect\"}]}]}");
	ProtobufCGrpcClientAddServiceOptions so = PROTOBUF_C_GRPC_CLIENT_ADD_SERVICE_OPTIONS_INIT;
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcClient *client = new_client();
	ProtobufCAsyncSvc *svc;
	unsigned i;

	test_assert(d->n_methods == 3);
	svc = protobuf_c_grpc_service_config_add_service(c, client, d, NULL);
	test_assert(svc != NULL);
	/* the service's policy for the methods; Collect has an entry of its own that has none */
	for (i = 0; i < 3; i++) {
		ProtobufCGrpcRetryPolicy *p = protobuf_c_grpc_client_service_retry_policy(svc, i);

		if (strcmp(d->methods[i].name, "Collect") == 0)
			test_assert(p == NULL);
		else
			test_assert(p != NULL && protobuf_c_grpc_retry_policy_get_options(p)->max_attempts == 3);
	}
	/* the config is not needed once the service is added: the client has its own references */
	protobuf_c_grpc_service_config_free(c);
	for (i = 0; i < 3; i++)
		if (strcmp(d->methods[i].name, "Collect") != 0)
			test_assert(protobuf_c_grpc_retry_policy_get_options(
					    protobuf_c_grpc_client_service_retry_policy(svc, i))->max_attempts == 3);
	free_client(client);

	/* timeouts: the config's, by method, and a millisecond is not lost to rounding */
	c = parse("{\"methodConfig\": ["
		  "  {\"name\": [{\"service\": \"example.Greeter\"}], \"timeout\": \"2s\"},"
		  "  {\"name\": [{\"service\": \"example.Greeter\", \"method\": \"Collect\"}], \"timeout\": \"0.0004s\"}]}");
	client = new_client();
	svc = protobuf_c_grpc_service_config_add_service(c, client, d, NULL);
	for (i = 0; i < 3; i++)
		test_assert(protobuf_c_grpc_client_service_method_timeout_ms(svc, i) ==
			    (strcmp(d->methods[i].name, "Collect") == 0 ? 1 : 2000));
	test_assert(protobuf_c_grpc_client_service_method_timeout_ms(svc, 3) == 0);
	free_client(client);

	/* wait for ready, by method, from the config */
	{
	ProtobufCGrpcServiceConfig *wc;

	wc = parse("{\"methodConfig\": ["
		  "  {\"name\": [{\"service\": \"example.Greeter\"}], \"waitForReady\": true},"
		  "  {\"name\": [{\"service\": \"example.Greeter\", \"method\": \"Collect\"}], \"waitForReady\": false}]}");
	client = new_client();
	svc = protobuf_c_grpc_service_config_add_service(wc, client, d, NULL);
	for (i = 0; i < 3; i++)
		test_assert(protobuf_c_grpc_client_service_wait_for_ready(svc, i) ==
			    (strcmp(d->methods[i].name, "Collect") == 0 ? PROTOBUF_C_GRPC_WAIT_FOR_READY_NO
									: PROTOBUF_C_GRPC_WAIT_FOR_READY_YES));
	free_client(client);
	/* the program's own setting for the service is used instead of the config's */
	client = new_client();
	{
		ProtobufCGrpcClientAddServiceOptions wo = PROTOBUF_C_GRPC_CLIENT_ADD_SERVICE_OPTIONS_INIT;

		wo.wait_for_ready = PROTOBUF_C_GRPC_WAIT_FOR_READY_NO;
		svc = protobuf_c_grpc_service_config_add_service(wc, client, d, &wo);
		for (i = 0; i < 3; i++)
			test_assert(protobuf_c_grpc_client_service_wait_for_ready(svc, i) == PROTOBUF_C_GRPC_WAIT_FOR_READY_NO);
	}
	free_client(client);
	protobuf_c_grpc_service_config_free(wc);
	}

	/* the program's own timeouts are used instead, as its policies are */
	{
		const uint64_t own[3] = { 5, 6, 7 };
		ProtobufCGrpcClientAddServiceOptions to = PROTOBUF_C_GRPC_CLIENT_ADD_SERVICE_OPTIONS_INIT;

		to.n_method_timeouts_ms = 3;
		to.method_timeouts_ms = own;
		client = new_client();
		svc = protobuf_c_grpc_service_config_add_service(c, client, d, &to);
		for (i = 0; i < 3; i++)
			test_assert(protobuf_c_grpc_client_service_method_timeout_ms(svc, i) == own[i]);
		free_client(client);
	}
	protobuf_c_grpc_service_config_free(c);

	/* the program's own retry policy, and its other options, are used instead of the config's */
	c = parse(DEMO);
	client = new_client();
	{
		ProtobufCGrpcRetryPolicyOptions po = PROTOBUF_C_GRPC_RETRY_POLICY_OPTIONS_INIT;
		ProtobufCGrpcRetryPolicy *own;

		po.transparent_only = true;
		own = protobuf_c_grpc_retry_policy_new(&po);
		so.retry = own;
		so.path = "/elsewhere";
		svc = protobuf_c_grpc_service_config_add_service(c, client, d, &so);
		for (i = 0; i < 3; i++)
			test_assert(protobuf_c_grpc_client_service_retry_policy(svc, i) == own);
		protobuf_c_grpc_retry_policy_unref(own);
	}
	/* the service is there once, as the client says it is */
	test_assert(protobuf_c_grpc_service_config_try_add_service(c, client, d, NULL, &error) == NULL);
	test_assert(error.code != PROTOBUF_C_ERROR_OK);
	protobuf_c_error_clear(&error);
	free_client(client);
	protobuf_c_grpc_service_config_free(c);
	puts("service config: add_service ok");
}

int
main(void)
{
	test_demo();
	test_lb();
	test_lookup();
	test_policies();
	test_wait_for_ready();
	test_throttling();
	test_unsupported();
	test_add_service();
	return 0;
}
