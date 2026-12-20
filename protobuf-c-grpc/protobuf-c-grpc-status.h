/**
 * @file
 * google.rpc.Status: the richer error model of gRPC. A server may send, in the
 * trailers of a call, `grpc-status-details-bin`: a google.rpc.Status (a code, a
 * message and any number of details, each a google.protobuf.Any holding a message such
 * as ErrorInfo or BadRequest), which is binary protobuf in base64.
 *
 * ProtobufCGrpcStatus is that message as a C struct. Its details are protobuf-c
 * messages, so a detail that the program knows the type of is read as a struct of that type:
 * the types that are looked for are those of a *registry* (protobuf-c-registry.h), which
 * the parsers take. The one that comes with the library, protobuf_c_grpc_status_standard_registry(),
 * has the standard detail messages of google/rpc/error_details.proto (ErrorInfo, RetryInfo,
 * DebugInfo, QuotaFailure, PreconditionFailure, BadRequest, RequestInfo, ResourceInfo, Help,
 * LocalizedMessage), whose generated structs and descriptors (Google__Rpc__BadRequest,
 * google__rpc__bad_request__descriptor, ...) are in <protobuf-c-grpc/google/rpc/error_details.pb-c.h>:
 * include it to build a detail or to read one.
 * A detail of a type that the registry does not have is not in `details` (nor is one that does
 * not parse as its type): only its type name is kept, in `left_out`.
 *
 *     const char *error;
 *     ProtobufCGrpcStatus *st = protobuf_c_grpc_status_unpack_base64(len, value, NULL, &error);
 *     if (st == NULL)
 *         fprintf(stderr, "bad status details: %s\n", error);
 *     else {
 *         const Google__Rpc__BadRequest *br = protobuf_c_grpc_status_find_detail_bad_request(st);
 *         ...
 *         protobuf_c_grpc_status_free(st);
 *     }
 *
 * A status that is built here (a server's, to send) is packed into binary or into the
 * base64 text of a header. Needs protobuf-c 1.5.3, as the registry does.
 *
 * On calls: a handler's ProtobufCError that has a status as a detail (protobuf_c_error_add_detail()
 * with protobuf_c_grpc_status_key) is sent with it in `grpc-status-details-bin`, and the error that a
 * client's call ends with has the status the server sent (the `status_registry` of the client's options
 * says which types its details are read as: the standard ones if there is none).
 */
#ifndef PROTOBUF_C_GRPC_STATUS_H
#define PROTOBUF_C_GRPC_STATUS_H

#include <stddef.h>
#include <stdint.h>

#include <protobuf-c/protobuf-c.h>
#include <protobuf-c-grpc/protobuf-c-grpc-error.h>
#include <protobuf-c-grpc/protobuf-c-registry.h>

#ifdef __cplusplus
extern "C" {
#endif

/** A google.rpc.Status. The members belong to the struct, which
 *  protobuf_c_grpc_status_free() releases whole. */
typedef struct ProtobufCGrpcStatus {
	/** sizeof(ProtobufCGrpcStatus) in the library that made it: read a member only if
	 *  it covers it. */
	size_t struct_size;
	/** The code (google.rpc.Code, whose numbers are those of gRPC's status codes: see
	 *  ProtobufCErrorCode), or whatever number was sent. */
	int32_t code;
	/** NUL-terminated, valid UTF-8; "" if there was none. Never NULL. */
	char *message;
	/** The details that the registry knew the type of, in the order they came: messages
	 *  of those types (`descriptor->name` says which), owned by the status. */
	size_t n_details;
	ProtobufCMessage **details;
	/** The type names of the details that are not in `details`: the registry did not have
	 *  them, or they did not parse. So that a program can say that there was more. */
	size_t n_left_out;
	char **left_out;
} ProtobufCGrpcStatus;

/** A status with no details (copies `message`, which may be NULL); NULL if out of memory. */
ProtobufCGrpcStatus *protobuf_c_grpc_status_new(int32_t code, const char *message);

void protobuf_c_grpc_status_free(ProtobufCGrpcStatus *status);

/** A copy of `status`, details and all (each detail is serialized and read again); NULL if out of
 *  memory. To free with protobuf_c_grpc_status_free(). */
ProtobufCGrpcStatus *protobuf_c_grpc_status_copy(const ProtobufCGrpcStatus *status);

/** Add a detail: a copy of `message`, which stays the caller's; -1 if out of memory or the
 *  message cannot be serialized. */
int protobuf_c_grpc_status_add_detail(ProtobufCGrpcStatus *status, const ProtobufCMessage *message);

/** The first detail whose type is `descriptor` (by its full name), or NULL if there is none.
 *  The message belongs to the status. */
const ProtobufCMessage *protobuf_c_grpc_status_find_detail(const ProtobufCGrpcStatus *status,
							   const ProtobufCMessageDescriptor *descriptor);

/*
 * The first detail of each of the common error types, as a pointer to its struct (NULL if the status
 * has none): `const Google__Rpc__BadRequest *br = protobuf_c_grpc_status_find_detail_bad_request(st);`.
 * They are macros, and expand to the types and descriptors of the generated code of
 * google/rpc/error_details.proto, so to use one you have to include
 * <protobuf-c-grpc/google/rpc/error_details.pb-c.h> first (this header does not, so that a program
 * that does not read details does not need it).
 */
#define protobuf_c_grpc_status_find_detail_error_info(st) \
	((const Google__Rpc__ErrorInfo *) protobuf_c_grpc_status_find_detail( \
		(st), &google__rpc__error_info__descriptor))
#define protobuf_c_grpc_status_find_detail_retry_info(st) \
	((const Google__Rpc__RetryInfo *) protobuf_c_grpc_status_find_detail( \
		(st), &google__rpc__retry_info__descriptor))
#define protobuf_c_grpc_status_find_detail_debug_info(st) \
	((const Google__Rpc__DebugInfo *) protobuf_c_grpc_status_find_detail( \
		(st), &google__rpc__debug_info__descriptor))
#define protobuf_c_grpc_status_find_detail_quota_failure(st) \
	((const Google__Rpc__QuotaFailure *) protobuf_c_grpc_status_find_detail( \
		(st), &google__rpc__quota_failure__descriptor))
#define protobuf_c_grpc_status_find_detail_precondition_failure(st) \
	((const Google__Rpc__PreconditionFailure *) protobuf_c_grpc_status_find_detail( \
		(st), &google__rpc__precondition_failure__descriptor))
#define protobuf_c_grpc_status_find_detail_bad_request(st) \
	((const Google__Rpc__BadRequest *) protobuf_c_grpc_status_find_detail( \
		(st), &google__rpc__bad_request__descriptor))
#define protobuf_c_grpc_status_find_detail_request_info(st) \
	((const Google__Rpc__RequestInfo *) protobuf_c_grpc_status_find_detail( \
		(st), &google__rpc__request_info__descriptor))
#define protobuf_c_grpc_status_find_detail_resource_info(st) \
	((const Google__Rpc__ResourceInfo *) protobuf_c_grpc_status_find_detail( \
		(st), &google__rpc__resource_info__descriptor))
#define protobuf_c_grpc_status_find_detail_help(st) \
	((const Google__Rpc__Help *) protobuf_c_grpc_status_find_detail( \
		(st), &google__rpc__help__descriptor))
#define protobuf_c_grpc_status_find_detail_localized_message(st) \
	((const Google__Rpc__LocalizedMessage *) protobuf_c_grpc_status_find_detail( \
		(st), &google__rpc__localized_message__descriptor))

/**
 * The registry of the standard detail messages (google/rpc/error_details.proto, and
 * google.protobuf.Duration, which RetryInfo has). One for the whole program, made when first
 * asked for, that is not to be changed or freed. NULL if out of memory.
 */
ProtobufCRegistry *protobuf_c_grpc_status_standard_registry(void);

/** A registry of its own, with the standard messages in it, for the program to add its own detail
 *  types to and to free (protobuf_c_registry_free()). */
ProtobufCRegistry *protobuf_c_grpc_status_registry_new(void);
/** protobuf_c_grpc_status_registry_new(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCRegistry *protobuf_c_grpc_status_registry_try_new(ProtobufCError *error);

/**
 * Read a google.rpc.Status from its binary protobuf form, taking the types of its details from
 * `registry` (NULL: the standard one). Unknown fields are skipped (a known one with the wrong
 * wire type is unknown too), a field that is given twice has the last value and `details`
 * accumulate, as protobuf says; a detail that is of a type that the registry does not have, or
 * that does not parse as it, is left out. NULL, with a static description in `*error` (if `error`
 * is not NULL), if the status is malformed: a truncated or overlong field, a string that is not
 * UTF-8, a group, or more than 1024 details; or if memory is short ("out of memory").
 */
ProtobufCGrpcStatus *protobuf_c_grpc_status_unpack(size_t len, const uint8_t *data,
						   const ProtobufCRegistry *registry, const char **error);

/** As protobuf_c_grpc_status_unpack(), from the text of a `grpc-status-details-bin` header:
 *  base64 (the standard alphabet; padding may be left out, as senders do). */
ProtobufCGrpcStatus *protobuf_c_grpc_status_unpack_base64(size_t len, const char *text,
							  const ProtobufCRegistry *registry,
							  const char **error);

/** The binary protobuf form, to free(); NULL if out of memory. The length is in `*len`. */
uint8_t *protobuf_c_grpc_status_pack(const ProtobufCGrpcStatus *status, size_t *len);

/** The text for a `grpc-status-details-bin` header: base64 with no padding, as gRPC
 *  implementations send it. To free(); NULL if out of memory. */
char *protobuf_c_grpc_status_pack_base64(const ProtobufCGrpcStatus *status);

/** The value of a binary (`-bin`) header, as bytes, from base64 text (standard alphabet,
 *  padding optional): malloc'd (at least one byte), its length in `*out_len`; NULL if it
 *  is not base64 or memory is short. */
uint8_t *protobuf_c_grpc_bin_header_decode(size_t len, const char *text, size_t *out_len);

/** The text of a binary header's value: base64 with no padding, NUL-terminated, to free(). */
char *protobuf_c_grpc_bin_header_encode(size_t len, const uint8_t *data);

/**
 * A detail of a ProtobufCError (protobuf_c_error_add_detail()) that is a
 * ProtobufCGrpcStatus: the data is the status, which the error frees. It can be
 * copied (protobuf_c_error_copy_details()).
 */
extern const ProtobufCErrorDetailKey protobuf_c_grpc_status_key;

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_STATUS_H */
