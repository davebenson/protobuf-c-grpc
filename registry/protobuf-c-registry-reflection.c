/*
 * Copyright (c) 2026, The protobuf-c authors.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 *     * Redistributions of source code must retain the above copyright
 *       notice, this list of conditions and the following disclaimer.
 *
 *     * Redistributions in binary form must reproduce the above copyright
 *       notice, this list of conditions and the following disclaimer in the
 *       documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * The reflection client: see protobuf-c-registry-reflection.h.
 *
 * One bidirectional call: list_services, then file_containing_symbol for
 * each service, then file_by_filename for imports that were not sent along.
 * The server is not trusted: the number of files is bounded.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <protobuf-c-grpc/google/protobuf/descriptor.pb-c.h>
#include <protobuf-c-grpc/grpc-reflection.pb-c.h>
#include <protobuf-c-grpc/grpc-reflection.svc.pb-c.h>

#include <protobuf-c-grpc/protobuf-c-registry-reflection.h>

#define MAX_SERVICES 4096
#define MAX_FILES 8192

typedef PbcGrpc__Reflection__ServerReflectionRequest Request;
typedef PbcGrpc__Reflection__ServerReflectionResponse Response;

/* The library's own descriptor of the service is named for its own package;
 * servers have it as grpc.reflection.v1, or (the same messages) v1alpha. */
static ProtobufCSvcDescriptor v1_descriptor, v1alpha_descriptor;
static int descriptors_made;

static void
make_descriptors(void)
{
	if (descriptors_made)
		return;
	v1_descriptor = pbc_grpc__reflection__server_reflection__svc_descriptor;
	v1_descriptor.name = "grpc.reflection.v1.ServerReflection";
	v1alpha_descriptor = v1_descriptor;
	v1alpha_descriptor.name = "grpc.reflection.v1alpha.ServerReflection";
	descriptors_made = 1;
}

typedef struct {
	ProtobufCRegistry *registry;
	ProtobufCGrpcClient *client;
	uint64_t timeout_ms;
	ProtobufCRegistryReflectionFunc done;
	void *data;

	int alpha;			/* trying v1alpha */
	int answered;			/* a response arrived */
	int reported;			/* `done` has been called */
	ProtobufCPushStream *stream;	/* the requests, until it is ended */
	int closed;			/* the call is over */
	int busy;			/* inside invoke or a closure */

	size_t n_services;
	char **services;
	Google__Protobuf__FileDescriptorProto **files;
	size_t n_files, files_alloc;
	char **asked;			/* file names that were asked for */
	size_t n_asked, asked_alloc;
	size_t pending;			/* requests without an answer */
} Fetch;

static void start(Fetch *f);

static char *
copy_string(const char *s)
{
	size_t n = strlen(s) + 1;
	char *rv = malloc(n);

	if (rv != NULL)
		memcpy(rv, s, n);
	return rv;
}

static void
report(Fetch *f, int ok, ProtobufCRegistryErrorCode code, const char *message,
       size_t n, const ProtobufCSvcDescriptor *const *services)
{
	ProtobufCRegistryReflectionResult result;

	if (f->reported)
		return;
	f->reported = 1;
	result.ok = ok;
	result.code = code;
	result.message = message;
	result.n_services = n;
	result.services = services;
	f->done(&result, f->data);
}

static void
fail(Fetch *f, const char *message)
{
	report(f, 0, PROTOBUF_C_REGISTRY_OK, message, 0, NULL);
}

static void
out_of_memory(Fetch *f)
{
	report(f, 0, PROTOBUF_C_REGISTRY_ERROR_NOMEM, "out of memory", 0, NULL);
}

static void
fetch_free(Fetch *f)
{
	size_t i;

	for (i = 0; i < f->n_services; i++)
		free(f->services[i]);
	free(f->services);
	for (i = 0; i < f->n_files; i++)
		google__protobuf__file_descriptor_proto__free_unpacked(f->files[i], NULL);
	free(f->files);
	for (i = 0; i < f->n_asked; i++)
		free(f->asked[i]);
	free(f->asked);
	free(f);
}

/* End the stream once there is nothing more to ask, and free when over. */
static void
settle(Fetch *f)
{
	if (f->busy > 0)
		return;
	if (f->stream != NULL && (f->reported || f->closed)) {
		ProtobufCPushStream *s = f->stream;

		f->stream = NULL;
		f->busy++;	/* it may close the call from in here */
		protobuf_c_push_stream_end(s);
		f->busy--;
	}
	if (f->closed && f->stream == NULL)
		fetch_free(f);
}

static int
ask(Fetch *f, PbcGrpc__Reflection__ServerReflectionRequest__MessageRequestCase which, const char *arg)
{
	Request req = PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__INIT;

	req.message_request_case = which;
	req.file_by_filename = (char *) arg;	/* all of them are strings */
	f->pending++;
	if (f->stream == NULL)
		return 0;
	protobuf_c_push_stream_message(f->stream, &req.base);
	return 1;
}

static int
have_file(const Fetch *f, const char *name)
{
	size_t i;

	for (i = 0; i < f->n_files; i++)
		if (f->files[i]->name != NULL &&
		    strcmp(f->files[i]->name, name) == 0)
			return 1;
	return 0;
}

/* Ask for the imports that did not come along. */
static int
ask_for_imports(Fetch *f)
{
	size_t i, j, k;

	for (i = 0; i < f->n_files; i++) {
		for (j = 0; j < f->files[i]->n_dependency; j++) {
			const char *dep = f->files[i]->dependency[j];
			char **a;

			if (have_file(f, dep))
				continue;
			for (k = 0; k < f->n_asked; k++)
				if (strcmp(f->asked[k], dep) == 0)
					break;
			if (k < f->n_asked)
				continue;
			if (f->n_asked == MAX_FILES)
				return 0;
			if (f->n_asked == f->asked_alloc) {
				size_t n = f->asked_alloc ? f->asked_alloc * 2 : 16;

				a = realloc(f->asked, n * sizeof *a);
				if (a == NULL)
					return 0;
				f->asked = a;
				f->asked_alloc = n;
			}
			f->asked[f->n_asked] = copy_string(dep);
			if (f->asked[f->n_asked] == NULL)
				return 0;
			f->n_asked++;
			if (!ask(f, PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__MESSAGE_REQUEST_FILE_BY_FILENAME,
				 dep))
				return 0;
		}
	}
	return 1;
}

static int
add_files(Fetch *f, const PbcGrpc__Reflection__FileDescriptorResponse *r)
{
	size_t i;

	for (i = 0; i < r->n_file_descriptor_proto; i++) {
		const ProtobufCBinaryData *d = &r->file_descriptor_proto[i];
		Google__Protobuf__FileDescriptorProto *file =
			google__protobuf__file_descriptor_proto__unpack(NULL, d->len,
								 d->data);

		if (file == NULL) {
			fail(f, "the server sent a bad file descriptor");
			return 0;
		}
		if (have_file(f, file->name != NULL ? file->name : "")) {
			google__protobuf__file_descriptor_proto__free_unpacked(file, NULL);
			continue;
		}
		if (f->n_files == f->files_alloc) {
			size_t n = f->files_alloc ? f->files_alloc * 2 : 16;
			Google__Protobuf__FileDescriptorProto **a = n <= MAX_FILES
				? realloc(f->files, n * sizeof *a) : NULL;

			if (a == NULL) {
				google__protobuf__file_descriptor_proto__free_unpacked(file, NULL);
				fail(f, "too many files, or out of memory");
				return 0;
			}
			f->files = a;
			f->files_alloc = n;
		}
		f->files[f->n_files++] = file;
	}
	return 1;
}

/* Everything has arrived: make the descriptors. */
static void
finish(Fetch *f)
{
	Google__Protobuf__FileDescriptorSet set = GOOGLE__PROTOBUF__FILE_DESCRIPTOR_SET__INIT;
	const ProtobufCSvcDescriptor **services;
	ProtobufCRegistryResult result;
	size_t i;

	set.n_file = f->n_files;
	set.file = f->files;
	if (!protobuf_c_registry_add_file_descriptor_set(f->registry, &set,
							 &result)) {
		report(f, 0, result.code, result.message, 0, NULL);
		protobuf_c_registry_result_clear(&result);
		return;
	}
	protobuf_c_registry_result_clear(&result);
	services = malloc((f->n_services ? f->n_services : 1) * sizeof *services);
	if (services == NULL) {
		out_of_memory(f);
		return;
	}
	for (i = 0; i < f->n_services; i++) {
		services[i] = protobuf_c_registry_find_service(f->registry,
							       f->services[i]);
		if (services[i] == NULL) {
			fail(f, "the server did not define a service that it lists");
			free(services);
			return;
		}
	}
	report(f, 1, PROTOBUF_C_REGISTRY_OK, "", f->n_services, services);
	free(services);
}

static void
got_response(Fetch *f, const Response *r)
{
	size_t i;

	if (f->pending > 0)
		f->pending--;
	switch (r->message_response_case) {
	case PBC_GRPC__REFLECTION__SERVER_REFLECTION_RESPONSE__MESSAGE_RESPONSE_LIST_SERVICES_RESPONSE: {
		const PbcGrpc__Reflection__ListServiceResponse *l =
			r->list_services_response;

		if (f->services != NULL || l->n_service > MAX_SERVICES) {
			fail(f, "a bad list of services");
			return;
		}
		f->services = calloc(l->n_service ? l->n_service : 1,
				     sizeof *f->services);
		if (f->services == NULL) {
			out_of_memory(f);
			return;
		}
		for (i = 0; i < l->n_service; i++) {
			f->services[i] = copy_string(l->service[i]->name);
			if (f->services[i] == NULL) {
				out_of_memory(f);
				return;
			}
			f->n_services++;
		}
		for (i = 0; i < f->n_services; i++)
			if (!ask(f, PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__MESSAGE_REQUEST_FILE_CONTAINING_SYMBOL,
				 f->services[i])) {
				fail(f, "the request could not be sent");
				return;
			}
		break;
	}
	case PBC_GRPC__REFLECTION__SERVER_REFLECTION_RESPONSE__MESSAGE_RESPONSE_FILE_DESCRIPTOR_RESPONSE:
		if (!add_files(f, r->file_descriptor_response))
			return;
		break;
	case PBC_GRPC__REFLECTION__SERVER_REFLECTION_RESPONSE__MESSAGE_RESPONSE_ERROR_RESPONSE: {
		/* an import that the server cannot give may be in the
		 * registry already; other errors are fatal */
		const Request *o = r->original_request;

		if (o != NULL && o->message_request_case ==
		    PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__MESSAGE_REQUEST_FILE_BY_FILENAME)
			break;
		fail(f, r->error_response->error_message);
		return;
	}
	default:
		fail(f, "an unexpected response");
		return;
	}
	if (f->pending == 0) {
		if (!ask_for_imports(f)) {
			fail(f, "the imports could not be fetched");
			return;
		}
		if (f->pending == 0)
			finish(f);
	}
}

/* one response of the call, or (message NULL) the call is over */
static void
on_response(const ProtobufCMessage *message, void *data)
{
	Fetch *f = data;

	f->busy++;
	if (message != NULL) {
		f->answered = 1;
		if (!f->reported)
			got_response(f, (const Response *) message);
	} else if (!f->reported && !f->answered && !f->alpha) {
		/* perhaps the server only knows the old name */
		f->closed = 1;
	} else {
		fail(f, "the reflection call failed");
		f->closed = 1;
	}
	f->busy--;
	if (f->closed && !f->reported && f->busy == 0) {
		/* the v1 call is over without an answer */
		if (f->stream != NULL) {
			ProtobufCPushStream *s = f->stream;

			f->stream = NULL;
			f->busy++;
			protobuf_c_push_stream_end(s);
			f->busy--;
		}
		f->alpha = 1;
		f->closed = 0;
		f->pending = 0;
		start(f);
		return;
	}
	settle(f);
}

static void
responses_message(ProtobufCPushStream *s, const ProtobufCMessage *m)
{
	on_response(m, s->consumer_data);
}

static void
responses_end(ProtobufCPushStream *s)
{
	on_response(NULL, s->consumer_data);
}

static void
responses_error(ProtobufCPushStream *s, const ProtobufCError *error)
{
	(void) error;
	on_response(NULL, s->consumer_data);
}

static void
start(Fetch *f)
{
	const ProtobufCSvcDescriptor *d;
	ProtobufCAsyncSvc *service;
	ProtobufCAsyncInvokeData data;
	ProtobufCPushStream *requests, *responses;

	make_descriptors();
	d = f->alpha ? &v1alpha_descriptor : &v1_descriptor;
	/* the client is the program's, and may have been asked before */
	service = protobuf_c_grpc_client_get_service(f->client, d);
	if (service == NULL)
		service = protobuf_c_grpc_client_try_add_service(f->client, d,
								  NULL, NULL);
	requests = protobuf_c_push_stream_alloc(
		&pbc_grpc__reflection__server_reflection_request__descriptor, NULL);
	responses = protobuf_c_push_stream_alloc(
		&pbc_grpc__reflection__server_reflection_response__descriptor, NULL);
	if (service == NULL || requests == NULL || responses == NULL) {
		if (requests != NULL)
			protobuf_c_push_stream_free(requests);
		if (responses != NULL)
			protobuf_c_push_stream_free(responses);
		out_of_memory(f);
		fetch_free(f);
		return;
	}
	if (f->timeout_ms != 0)
		protobuf_c_grpc_client_service_set_timeout_ms(service,
							       f->timeout_ms);
	responses->message = responses_message;
	responses->end = responses_end;
	responses->error = responses_error;
	responses->consumer_data = f;
	memset(&data, 0, sizeof data);
	data.struct_size = sizeof data;
	data.method_index = 0;		/* ServerReflectionInfo */
	data.requests = requests;
	data.responses = responses;
	f->stream = requests;
	/* the response callbacks may run before invoke returns, if the call
	 * cannot start */
	f->busy++;
	service->invoke(service, &data);
	f->busy--;
	if (!f->closed) {
		f->busy++;
		if (!ask(f, PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__MESSAGE_REQUEST_LIST_SERVICES,
			 ""))
			fail(f, "the reflection call could not be started");
		f->busy--;
	} else if (!f->reported) {
		/* it failed at once */
		if (f->stream != NULL) {
			ProtobufCPushStream *s = f->stream;

			f->stream = NULL;
			protobuf_c_push_stream_end(s);
		}
		if (!f->alpha) {
			f->alpha = 1;
			f->closed = 0;
			start(f);
			return;
		}
		fail(f, "the reflection call could not be started");
	}
	settle(f);
}

void
protobuf_c_registry_reflection_fetch(ProtobufCRegistry *registry,
				     ProtobufCGrpcClient *client,
				     uint64_t timeout_ms,
				     ProtobufCRegistryReflectionFunc done,
				     void *data)
{
	Fetch *f = calloc(1, sizeof *f);

	if (f == NULL) {
		ProtobufCRegistryReflectionResult result = {
			0, PROTOBUF_C_REGISTRY_ERROR_NOMEM, "out of memory", 0, NULL
		};

		done(&result, data);
		return;
	}
	f->registry = registry;
	f->client = client;
	f->timeout_ms = timeout_ms;
	f->done = done;
	f->data = data;
	start(f);
}
