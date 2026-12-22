/*
 * Retry policies: what protobuf_c_grpc_retry_policy_try_new() accepts and
 * refuses, how it normalizes, and the policies in a service's options.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-poll.h"
#include "protobuf-c-grpc/protobuf-c-grpc-retry.h"
#include "greeter.svc.pb-c.h"

#define UNAVAILABLE PROTOBUF_C_GRPC_RETRY_CODE(PROTOBUF_C_ERROR_UNAVAILABLE)

static ProtobufCGrpcRetryPolicyOptions
good_retry(void)
{
	ProtobufCGrpcRetryPolicyOptions o = PROTOBUF_C_GRPC_RETRY_POLICY_OPTIONS_INIT;

	o.max_attempts = 3;
	o.retryable_codes = UNAVAILABLE;
	o.initial_backoff_ms = 100;
	o.max_backoff_ms = 1000;
	o.backoff_multiplier = 2;
	return o;
}

/* a policy for these options, or NULL, with the reason checked against `why` */
static ProtobufCGrpcRetryPolicy *
make(const ProtobufCGrpcRetryPolicyOptions *o, const char *why)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcRetryPolicy *p = protobuf_c_grpc_retry_policy_try_new(o, &error);

	if (why == NULL) {
		test_assert(p != NULL && error.code == PROTOBUF_C_ERROR_OK);
	} else {
		test_assert(p == NULL && error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
		test_assert(error.message != NULL && strstr(error.message, why) != NULL);
		protobuf_c_error_clear(&error);
	}
	return p;
}

static void
test_accepted(void)
{
	ProtobufCGrpcRetryPolicyOptions o = good_retry();
	ProtobufCGrpcRetryPolicy *p = make(&o, NULL);
	const ProtobufCGrpcRetryPolicyOptions *got = protobuf_c_grpc_retry_policy_get_options(p);

	test_assert(got->max_attempts == 3 && got->retryable_codes == UNAVAILABLE);
	test_assert(got->initial_backoff_ms == 100 && got->max_backoff_ms == 1000);
	test_assert(got->backoff_multiplier == 2 && !got->allow_hedging);
	test_assert(got->buffer_limit == PROTOBUF_C_GRPC_RETRY_DEFAULT_BUFFER_LIMIT);
	protobuf_c_grpc_retry_policy_unref(p);

	o.buffer_limit = 1000;
	o.max_attempts = 1000000;	/* no limit */
	p = make(&o, NULL);
	test_assert(protobuf_c_grpc_retry_policy_get_options(p)->max_attempts == 1000000);
	protobuf_c_grpc_retry_policy_unref(p);
	o.max_attempts = 3;
	p = make(&o, NULL);
	test_assert(protobuf_c_grpc_retry_policy_get_options(p)->buffer_limit == 1000);
	protobuf_c_grpc_retry_policy_unref(p);

	/* one attempt turns retrying off, and needs nothing else */
	{
		ProtobufCGrpcRetryPolicyOptions one = PROTOBUF_C_GRPC_RETRY_POLICY_OPTIONS_INIT;

		one.max_attempts = 1;
		p = make(&one, NULL);
		protobuf_c_grpc_retry_policy_unref(p);
	}
	/* transparent retry only: the rest is not used, even if it is wrong */
	{
		ProtobufCGrpcRetryPolicyOptions t = PROTOBUF_C_GRPC_RETRY_POLICY_OPTIONS_INIT;

		t.transparent_only = true;
		t.max_attempts = 99;
		t.allow_hedging = true;
		p = make(&t, NULL);
		got = protobuf_c_grpc_retry_policy_get_options(p);
		test_assert(got->transparent_only && got->max_attempts == 1 && !got->allow_hedging);
		protobuf_c_grpc_retry_policy_unref(p);
	}
	/* hedging: no backoffs, and no codes is allowed */
	{
		ProtobufCGrpcRetryPolicyOptions h = PROTOBUF_C_GRPC_RETRY_POLICY_OPTIONS_INIT;

		h.max_attempts = 2;
		h.allow_hedging = true;
		h.hedging_delay_ms = 50;
		p = make(&h, NULL);
		test_assert(protobuf_c_grpc_retry_policy_get_options(p)->allow_hedging);
		protobuf_c_grpc_retry_policy_unref(p);
	}
	puts("retry policy: accepted ok");
}

static void
test_refused(void)
{
	ProtobufCGrpcRetryPolicyOptions o;

	test_assert(make(NULL, "no options") == NULL);

	o = good_retry();
	o.struct_size = 8;
	test_assert(make(&o, "too small") == NULL);
	o = good_retry();
	o.max_attempts = 0;
	test_assert(make(&o, "max_attempts") == NULL);
	o = good_retry();
	o.retryable_codes = 0;
	test_assert(make(&o, "retryable_codes") == NULL);
	o.retryable_codes = 1;	/* the bit of OK */
	test_assert(make(&o, "not status codes") == NULL);
	o.retryable_codes = UINT32_C(1) << 17;
	test_assert(make(&o, "not status codes") == NULL);
	o = good_retry();
	o.initial_backoff_ms = 0;
	test_assert(make(&o, "initial_backoff_ms") == NULL);
	o = good_retry();
	o.max_backoff_ms = 50;
	test_assert(make(&o, "max_backoff_ms") == NULL);
	o = good_retry();
	o.backoff_multiplier = 0;
	test_assert(make(&o, "backoff_multiplier") == NULL);
	o.backoff_multiplier = -1;
	test_assert(make(&o, "backoff_multiplier") == NULL);
	o.backoff_multiplier = 0.0 / 0.0;	/* NaN */
	test_assert(make(&o, "backoff_multiplier") == NULL);
	o = good_retry();
	o.max_attempts = 1;
	o.allow_hedging = true;
	test_assert(make(&o, "at least 2") == NULL);
	/* the error may be left out */
	test_assert(protobuf_c_grpc_retry_policy_try_new(NULL, NULL) == NULL);
	puts("retry policy: refused ok");
}

static void
test_refs(void)
{
	ProtobufCGrpcRetryPolicyOptions o = good_retry();
	ProtobufCGrpcRetryPolicy *p = protobuf_c_grpc_retry_policy_new(&o);

	test_assert(protobuf_c_grpc_retry_policy_ref(p) == p);
	protobuf_c_grpc_retry_policy_unref(p);
	/* still there: read it, as the sanitizers and valgrind would object if not */
	test_assert(protobuf_c_grpc_retry_policy_get_options(p)->max_attempts == 3);
	protobuf_c_grpc_retry_policy_unref(p);
	test_assert(protobuf_c_grpc_retry_policy_ref(NULL) == NULL);
	protobuf_c_grpc_retry_policy_unref(NULL);
	puts("retry policy: references ok");
}

static ProtobufCGrpcIoSystem *client_io;	/* the loop of the client that new_client() made last */

static ProtobufCGrpcClient *
new_client(void)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;

	co.host = "localhost";
	co.port = 1;
	co.io = client_io = protobuf_c_grpc_io_system_new_poll(NULL);
	return protobuf_c_grpc_client_new(&co);
}

/* Free the client, and close its loop, which is freed only by that (the client
 * takes the loop's use, not its closing). */
static void
free_client(ProtobufCGrpcClient *c)
{
	protobuf_c_grpc_client_free(c);
	(void) protobuf_c_grpc_poll_run_once(client_io, 0);
	test_assert(protobuf_c_grpc_poll_close(client_io) == 0);
	client_io = NULL;
}

static void
test_service_options(void)
{
	ProtobufCGrpcRetryPolicyOptions o = good_retry();
	ProtobufCGrpcRetryPolicy *a = protobuf_c_grpc_retry_policy_new(&o);
	ProtobufCGrpcRetryPolicy *b;
	const ProtobufCSvcDescriptor *d = &example__greeter__svc_descriptor;
	ProtobufCGrpcClientAddServiceOptions so = PROTOBUF_C_GRPC_CLIENT_ADD_SERVICE_OPTIONS_INIT;
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcRetryPolicy *by_method[3];
	ProtobufCGrpcClient *c = new_client();
	ProtobufCAsyncSvc *svc;
	unsigned i;

	o.max_attempts = 2;
	b = protobuf_c_grpc_retry_policy_new(&o);
	test_assert(c != NULL && d->n_methods == 3);

	/* no policy: none for any method */
	svc = protobuf_c_grpc_client_add_service(c, d, NULL);
	for (i = 0; i < 3; i++)
		test_assert(protobuf_c_grpc_client_service_retry_policy(svc, i) == NULL);
	free_client(c);

	/* one for every method */
	c = new_client();
	so.retry = a;
	svc = protobuf_c_grpc_client_add_service(c, d, &so);
	for (i = 0; i < 3; i++)
		test_assert(protobuf_c_grpc_client_service_retry_policy(svc, i) == a);
	test_assert(protobuf_c_grpc_client_service_retry_policy(svc, 3) == a);	/* out of range: the same */
	free_client(c);

	/* one for each method, with a NULL; the caller's array is copied */
	c = new_client();
	by_method[0] = a;
	by_method[1] = NULL;
	by_method[2] = b;
	so.retry = NULL;
	so.n_method_retries = 3;
	so.method_retries = by_method;
	svc = protobuf_c_grpc_client_add_service(c, d, &so);
	by_method[0] = by_method[2] = NULL;
	test_assert(protobuf_c_grpc_client_service_retry_policy(svc, 0) == a);
	test_assert(protobuf_c_grpc_client_service_retry_policy(svc, 1) == NULL);
	test_assert(protobuf_c_grpc_client_service_retry_policy(svc, 2) == b);
	test_assert(protobuf_c_grpc_client_service_retry_policy(svc, 3) == NULL);
	free_client(c);

	/* refused: both forms, and the wrong number */
	c = new_client();
	by_method[0] = by_method[1] = by_method[2] = a;
	so.retry = a;
	test_assert(protobuf_c_grpc_client_try_add_service(c, d, &so, &error) == NULL);
	test_assert(error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT &&
		    strstr(error.message, "not both") != NULL);
	protobuf_c_error_clear(&error);
	so.retry = NULL;
	so.n_method_retries = 2;
	test_assert(protobuf_c_grpc_client_try_add_service(c, d, &so, &error) == NULL);
	test_assert(error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT &&
		    strstr(error.message, "2 retry policies for 3 methods") != NULL);
	protobuf_c_error_clear(&error);
	/* nothing was added by the refusals, so the service can still be */
	so.n_method_retries = 3;
	test_assert(protobuf_c_grpc_client_try_add_service(c, d, &so, NULL) != NULL);
	free_client(c);

	/* timeouts by method: copied, 0 for none, one for each method */
	{
		uint64_t timeouts[3] = { 100, 0, 300 };
		ProtobufCGrpcClientAddServiceOptions to = PROTOBUF_C_GRPC_CLIENT_ADD_SERVICE_OPTIONS_INIT;

		c = new_client();
		to.n_method_timeouts_ms = 2;
		to.method_timeouts_ms = timeouts;
		test_assert(protobuf_c_grpc_client_try_add_service(c, d, &to, &error) == NULL);
		test_assert(error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT &&
			    strstr(error.message, "2 timeouts for 3 methods") != NULL);
		protobuf_c_error_clear(&error);
		to.n_method_timeouts_ms = 3;
		svc = protobuf_c_grpc_client_add_service(c, d, &to);
		timeouts[0] = timeouts[2] = 0;
		test_assert(protobuf_c_grpc_client_service_method_timeout_ms(svc, 0) == 100);
		test_assert(protobuf_c_grpc_client_service_method_timeout_ms(svc, 1) == 0);
		test_assert(protobuf_c_grpc_client_service_method_timeout_ms(svc, 2) == 300);
		test_assert(protobuf_c_grpc_client_service_method_timeout_ms(svc, 3) == 0);
		free_client(c);

		/* none given, or all zero: none kept */
		c = new_client();
		svc = protobuf_c_grpc_client_add_service(c, d, NULL);
		test_assert(protobuf_c_grpc_client_service_method_timeout_ms(svc, 0) == 0);
		free_client(c);
	}

	/* the references of the services are gone with the clients: ours are the
	 * last, and the sanitizers or valgrind see a leak or a double free */
	protobuf_c_grpc_retry_policy_unref(a);
	protobuf_c_grpc_retry_policy_unref(b);
	puts("retry policy: service options ok");
}

int
main(void)
{
	test_accepted();
	test_refused();
	test_refs();
	test_service_options();
	return 0;
}
