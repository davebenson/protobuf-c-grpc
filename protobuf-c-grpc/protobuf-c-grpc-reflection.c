/*
 * protobuf-c-grpc: the gRPC server reflection service, which the `reflection`
 * member of ProtobufCGrpcServerOptions asks for.
 */

#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc-internal.h"
#include <protobuf-c-grpc/google/protobuf/descriptor.pb-c.h>
#include <protobuf-c-grpc/protobuf-c-grpc-describe.h>
#include "grpc-reflection.svc.pb-c.h"

typedef PbcGrpc__Reflection__ServerReflectionRequest Request;
typedef PbcGrpc__Reflection__ServerReflectionResponse Response;

typedef struct ProtobufCGrpcReflection ProtobufCGrpcReflection;

struct ProtobufCGrpcReflection {
	ProtobufCGrpcServer *server;
	ProtobufCAsyncSvc v1;
	ProtobufCAsyncSvc v1alpha;
	/* the same service under its old name */
	ProtobufCSvcDescriptor v1alpha_descriptor;
};

/* One reflection call. */
typedef struct {
	ProtobufCGrpcServer *server;
	ProtobufCPushStream *responses;
	Google__Protobuf__FileDescriptorSet *files;	/* made at the first need */
} Stream;

/* ------------------------------------------------------------------ */
/* Finding things in the files */

/* If `name` begins with `part` followed by '.' or the end: what follows. */
static const char *
match_part(const char *name, const char *part)
{
	size_t n = strlen(part);

	if (strncmp(name, part, n) != 0 || (name[n] != 0 && name[n] != '.'))
		return NULL;
	return name[n] == 0 ? name + n : name + n + 1;
}

static int
enum_has(const Google__Protobuf__EnumDescriptorProto *e, const char *name)
{
	const char *rest = match_part(name, e->name);
	size_t i;

	if (rest != NULL && *rest == 0)
		return 1;
	/* a value is a sibling of its enum, not a member */
	for (i = 0; i < e->n_value; i++)
		if (strcmp(e->value[i]->name, name) == 0)
			return 1;
	return 0;
}

static const Google__Protobuf__DescriptorProto *
find_message(size_t n, Google__Protobuf__DescriptorProto *const *messages,
	     const char *name)
{
	size_t i;

	for (i = 0; i < n; i++) {
		const char *rest = match_part(name, messages[i]->name);

		if (rest == NULL)
			continue;
		if (*rest == 0)
			return messages[i];
		return find_message(messages[i]->n_nested_type,
				    messages[i]->nested_type, rest);
	}
	return NULL;
}

static int
message_has(const Google__Protobuf__DescriptorProto *m, const char *name)
{
	const char *rest = match_part(name, m->name);
	size_t i;

	if (rest == NULL)
		return 0;
	if (*rest == 0)
		return 1;
	for (i = 0; i < m->n_field; i++)
		if (strcmp(m->field[i]->name, rest) == 0)
			return 1;
	for (i = 0; i < m->n_oneof_decl; i++)
		if (strcmp(m->oneof_decl[i]->name, rest) == 0)
			return 1;
	for (i = 0; i < m->n_enum_type; i++)
		if (enum_has(m->enum_type[i], rest))
			return 1;
	for (i = 0; i < m->n_nested_type; i++)
		if (message_has(m->nested_type[i], rest))
			return 1;
	return 0;
}

/* The part of a full name within the file's package, or NULL. */
static const char *
within_package(const Google__Protobuf__FileDescriptorProto *f, const char *name)
{
	const char *rest;

	if (f->package == NULL)
		return name;
	rest = match_part(name, f->package);
	return rest != NULL && *rest != 0 ? rest : NULL;
}

static int
file_defines(const Google__Protobuf__FileDescriptorProto *f, const char *symbol)
{
	const char *name = within_package(f, symbol);
	size_t i, j;

	if (name == NULL)
		return 0;
	for (i = 0; i < f->n_message_type; i++)
		if (message_has(f->message_type[i], name))
			return 1;
	for (i = 0; i < f->n_enum_type; i++)
		if (enum_has(f->enum_type[i], name))
			return 1;
	for (i = 0; i < f->n_service; i++) {
		const char *rest = match_part(name, f->service[i]->name);

		if (rest == NULL)
			continue;
		if (*rest == 0)
			return 1;
		for (j = 0; j < f->service[i]->n_method; j++)
			if (strcmp(f->service[i]->method[j]->name, rest) == 0)
				return 1;
	}
	return 0;
}

static size_t
find_file(const Google__Protobuf__FileDescriptorSet *set, const char *filename)
{
	size_t i;

	for (i = 0; i < set->n_file; i++)
		if (strcmp(set->file[i]->name, filename) == 0)
			break;
	return i;
}

/* ------------------------------------------------------------------ */
/* Answers */

static void
respond(Stream *s, const Request *request, Response *response)
{
	response->valid_host = request->host;
	response->original_request = (Request *) request;
	protobuf_c_push_stream_message(s->responses, &response->base);
}

static void
respond_error(Stream *s, const Request *request, int code, const char *message)
{
	Response response = PBC_GRPC__REFLECTION__SERVER_REFLECTION_RESPONSE__INIT;
	PbcGrpc__Reflection__ErrorResponse error =
		PBC_GRPC__REFLECTION__ERROR_RESPONSE__INIT;

	error.error_code = code;
	error.error_message = (char *) message;
	response.message_response_case =
		PBC_GRPC__REFLECTION__SERVER_REFLECTION_RESPONSE__MESSAGE_RESPONSE_ERROR_RESPONSE;
	response.error_response = &error;
	respond(s, request, &response);
}

static void
list_services(Stream *s, const Request *request)
{
	Response response = PBC_GRPC__REFLECTION__SERVER_REFLECTION_RESPONSE__INIT;
	PbcGrpc__Reflection__ListServiceResponse list =
		PBC_GRPC__REFLECTION__LIST_SERVICE_RESPONSE__INIT;
	size_t n = s->server->n_services, i;
	PbcGrpc__Reflection__ServiceResponse *items;

	items = malloc((n ? n : 1) * sizeof *items);
	list.service = malloc((n ? n : 1) * sizeof *list.service);
	if (items == NULL || list.service == NULL) {
		respond_error(s, request, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			      "out of memory");
	} else {
		for (i = 0; i < n; i++) {
			pbc_grpc__reflection__service_response__init(&items[i]);
			items[i].name = (char *)
				s->server->services[i]->descriptor->name;
			list.service[i] = &items[i];
		}
		list.n_service = n;
		response.message_response_case =
			PBC_GRPC__REFLECTION__SERVER_REFLECTION_RESPONSE__MESSAGE_RESPONSE_LIST_SERVICES_RESPONSE;
		response.list_services_response = &list;
		respond(s, request, &response);
	}
	free(items);
	free(list.service);
}

/* The files of the services of the server. */
static const Google__Protobuf__FileDescriptorSet *
stream_files(Stream *s)
{
	ProtobufCDescriptorList list = { 0 };
	const ProtobufCSvcDescriptor **services;
	size_t n = s->server->n_services, i;

	if (s->files != NULL)
		return s->files;
	services = malloc((n ? n : 1) * sizeof *services);
	if (services == NULL)
		return NULL;
	for (i = 0; i < n; i++)
		services[i] = s->server->services[i]->descriptor;
	list.n_services = n;
	list.services = services;
	s->files = protobuf_c_file_descriptor_set_new(&list, NULL);
	free(services);
	return s->files;
}

/* Mark a file and all that it imports. */
static void
mark_file(const Google__Protobuf__FileDescriptorSet *set, size_t index, char *marked)
{
	const Google__Protobuf__FileDescriptorProto *f;
	size_t i;

	if (index >= set->n_file || marked[index])
		return;
	marked[index] = 1;
	f = set->file[index];
	for (i = 0; i < f->n_dependency; i++)
		mark_file(set, find_file(set, f->dependency[i]), marked);
}

/* Send a file, followed by its imports, direct and indirect. */
static void
send_file(Stream *s, const Request *request, size_t index)
{
	Response response = PBC_GRPC__REFLECTION__SERVER_REFLECTION_RESPONSE__INIT;
	PbcGrpc__Reflection__FileDescriptorResponse files =
		PBC_GRPC__REFLECTION__FILE_DESCRIPTOR_RESPONSE__INIT;
	const Google__Protobuf__FileDescriptorSet *set = s->files;
	char *marked = calloc(set->n_file, 1);
	size_t i, k;
	int failed = 0;

	files.file_descriptor_proto =
		calloc(set->n_file, sizeof *files.file_descriptor_proto);
	if (marked == NULL || files.file_descriptor_proto == NULL) {
		failed = 1;
	} else {
		mark_file(set, index, marked);
		/* the one asked for, then the others */
		for (k = 0; k <= set->n_file && !failed; k++) {
			ProtobufCBinaryData *out;

			i = k == 0 ? index : k - 1;
			if (!marked[i] || (k > 0 && i == index))
				continue;
			out = &files.file_descriptor_proto[files.n_file_descriptor_proto];
			out->len = protobuf_c_message_get_packed_size(
				&set->file[i]->base);
			out->data = malloc(out->len ? out->len : 1);
			if (out->data == NULL) {
				failed = 1;
				break;
			}
			protobuf_c_message_pack(&set->file[i]->base, out->data);
			files.n_file_descriptor_proto++;
		}
	}
	if (failed) {
		respond_error(s, request, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			      "out of memory");
	} else {
		response.message_response_case =
			PBC_GRPC__REFLECTION__SERVER_REFLECTION_RESPONSE__MESSAGE_RESPONSE_FILE_DESCRIPTOR_RESPONSE;
		response.file_descriptor_response = &files;
		respond(s, request, &response);
	}
	for (i = 0; i < files.n_file_descriptor_proto; i++)
		free(files.file_descriptor_proto[i].data);
	free(files.file_descriptor_proto);
	free(marked);
}

static void
answer(Stream *s, const Request *request)
{
	const Google__Protobuf__FileDescriptorSet *set;
	const char *name;
	size_t i;

	switch (request->message_request_case) {
	case PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__MESSAGE_REQUEST_LIST_SERVICES:
		list_services(s, request);
		return;
	case PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__MESSAGE_REQUEST_FILE_BY_FILENAME:
	case PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__MESSAGE_REQUEST_FILE_CONTAINING_SYMBOL:
	case PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__MESSAGE_REQUEST_ALL_EXTENSION_NUMBERS_OF_TYPE:
		break;
	case PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__MESSAGE_REQUEST_FILE_CONTAINING_EXTENSION:
		respond_error(s, request, PROTOBUF_C_ERROR_NOT_FOUND,
			      "extensions are not described");
		return;
	default:
		respond_error(s, request, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			      "empty or unknown request");
		return;
	}

	set = stream_files(s);
	if (set == NULL) {
		respond_error(s, request, PROTOBUF_C_ERROR_INTERNAL,
			      "the services cannot be described");
		return;
	}
	if (request->message_request_case ==
	    PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__MESSAGE_REQUEST_FILE_BY_FILENAME) {
		i = find_file(set, request->file_by_filename);
		if (i < set->n_file)
			send_file(s, request, i);
		else
			respond_error(s, request, PROTOBUF_C_ERROR_NOT_FOUND,
				      "no such file");
		return;
	}
	name = request->message_request_case ==
	       PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__MESSAGE_REQUEST_FILE_CONTAINING_SYMBOL
	       ? request->file_containing_symbol
	       : request->all_extension_numbers_of_type;
	if (*name == '.')
		name++;
	if (request->message_request_case ==
	    PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__MESSAGE_REQUEST_FILE_CONTAINING_SYMBOL) {
		for (i = 0; i < set->n_file; i++) {
			if (file_defines(set->file[i], name)) {
				send_file(s, request, i);
				return;
			}
		}
	} else {
		for (i = 0; i < set->n_file; i++) {
			const char *rest = within_package(set->file[i], name);
			Response response =
				PBC_GRPC__REFLECTION__SERVER_REFLECTION_RESPONSE__INIT;
			PbcGrpc__Reflection__ExtensionNumberResponse numbers =
				PBC_GRPC__REFLECTION__EXTENSION_NUMBER_RESPONSE__INIT;

			if (rest == NULL ||
			    find_message(set->file[i]->n_message_type,
					 set->file[i]->message_type,
					 rest) == NULL)
				continue;
			numbers.base_type_name = (char *) name;
			response.message_response_case =
				PBC_GRPC__REFLECTION__SERVER_REFLECTION_RESPONSE__MESSAGE_RESPONSE_ALL_EXTENSION_NUMBERS_RESPONSE;
			response.all_extension_numbers_response = &numbers;
			respond(s, request, &response);
			return;
		}
	}
	respond_error(s, request, PROTOBUF_C_ERROR_NOT_FOUND, "no such symbol");
}

/* ------------------------------------------------------------------ */
/* The service */

/* One call: the requests are read here, and answered on `responses`. */

static void
stream_message(ProtobufCPushStream *stream, const ProtobufCMessage *message)
{
	answer(stream->consumer_data, (const Request *) message);
}

static void
stream_end(ProtobufCPushStream *stream)
{
	Stream *s = stream->consumer_data;

	protobuf_c_push_stream_end(s->responses);
}

static void
stream_error(ProtobufCPushStream *stream, const ProtobufCError *error)
{
	Stream *s = stream->consumer_data;

	protobuf_c_push_stream_error(s->responses, error);
}

static void
stream_destroy(ProtobufCPushStream *stream)
{
	Stream *s = stream->consumer_data;

	protobuf_c_descriptor_proto_free(s->files);
	free(s);
}

static void
reflection_invoke(const ProtobufCAsyncInvokeData *data, ProtobufCGrpcReflection *r)
{
	Stream *s = calloc(1, sizeof *s);

	if (s == NULL) {
		ProtobufCError error =
			PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
					      "out of memory");

		protobuf_c_push_stream_discard(data->requests);
		protobuf_c_push_stream_error(data->responses, &error);
		return;
	}
	s->server = r->server;
	s->responses = data->responses;
	data->requests->message = stream_message;
	data->requests->end = stream_end;
	data->requests->error = stream_error;
	data->requests->consumer_data = s;
	data->requests->consumer_destroy = stream_destroy;
}

static void
v1_invoke(ProtobufCAsyncSvc *service, const ProtobufCAsyncInvokeData *data)
{
	ProtobufCGrpcReflection *r = (ProtobufCGrpcReflection *)
		((char *) service - offsetof(ProtobufCGrpcReflection, v1));

	reflection_invoke(data, r);
}

static void
v1alpha_invoke(ProtobufCAsyncSvc *service, const ProtobufCAsyncInvokeData *data)
{
	ProtobufCGrpcReflection *r = (ProtobufCGrpcReflection *)
		((char *) service - offsetof(ProtobufCGrpcReflection, v1alpha));

	reflection_invoke(data, r);
}

static void
no_destroy(ProtobufCAsyncSvc *service)
{
	(void) service;
}

int
protobuf_c_grpc__server_add_reflection(ProtobufCGrpcServer *server,
				    ProtobufCError *error)
{
	ProtobufCGrpcReflection *r = calloc(1, sizeof *r);

	if (r == NULL) {
		protobuf_c_grpc__error_set(error,
			PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return -1;
	}
	r->server = server;
	r->v1.descriptor =
		&pbc_grpc__reflection__server_reflection__svc_descriptor;
	r->v1.invoke = v1_invoke;
	r->v1.destroy = no_destroy;
	r->v1alpha_descriptor =
		pbc_grpc__reflection__server_reflection__svc_descriptor;
	r->v1alpha_descriptor.name =
		"grpc.reflection.v1alpha.ServerReflection";
	r->v1alpha_descriptor.package = "grpc.reflection.v1alpha";
	r->v1alpha.descriptor = &r->v1alpha_descriptor;
	r->v1alpha.invoke = v1alpha_invoke;
	r->v1alpha.destroy = no_destroy;
	if (protobuf_c_grpc_server_try_add_service(server, &r->v1, NULL, error) != 0) {
		free(r);
		return -1;
	}
	/* (an application may serve v1alpha itself, in place of this) */
	if (protobuf_c_grpc_server_try_add_service(server, &r->v1alpha, NULL, NULL) == 0)
		server->replaceable = &r->v1alpha;
	server->reflection = r;
	return 0;
}
