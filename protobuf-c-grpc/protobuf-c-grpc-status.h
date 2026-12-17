/*
 * google.rpc.Status: the richer error model of gRPC. A server may send, in the
 * trailers of a call, `grpc-status-details-bin`: a google.rpc.Status (a code, a
 * message and any number of details, each a google.protobuf.Any, such as
 * ErrorInfo or BadRequest), which is binary protobuf in base64.
 *
 * ProtobufCGrpcStatus is that message as a C struct, with no generated code behind
 * it: `code` and `message` are the Status's, and each detail is an Any: the
 * `type_url` and the bytes of the message that it names, which stay bytes until you ask
 * for one as a message of a type that you have.
 *
 *     const char *error;
 *     ProtobufCGrpcStatus *st = protobuf_c_grpc_status_unpack_base64(value, len, &error);
 *     if (st == NULL)
 *         fprintf(stderr, "bad status details: %s\n", error);
 *     else {
 *         ErrorInfo *info = (ErrorInfo *) protobuf_c_grpc_status_get_detail(
 *             st, 0, &error_info__descriptor);          // NULL if it is another type
 *         ...
 *         protobuf_c_grpc_status_free(st);
 *     }
 *
 * A status that is built here (a server's, to send) is packed into binary or into the
 * base64 text of a header.
 */
#ifndef PROTOBUF_C_GRPC_STATUS_H
#define PROTOBUF_C_GRPC_STATUS_H

#include <stddef.h>
#include <stdint.h>

#include <protobuf-c/protobuf-c.h>
#include <protobuf-c-grpc/protobuf-c-grpc-error.h>

#ifdef __cplusplus
extern "C" {
#endif

/** One google.protobuf.Any: `value` is the serialized message that `type_url` names
 *  ("type.googleapis.com/google.rpc.ErrorInfo"). */
typedef struct ProtobufCGrpcStatusDetail {
	char *type_url;			/**< NUL-terminated; "" if there was none */
	uint8_t *value;			/**< NULL if `value_len` is 0 */
	size_t value_len;
} ProtobufCGrpcStatusDetail;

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
	size_t n_details;
	ProtobufCGrpcStatusDetail *details;
} ProtobufCGrpcStatus;

/** A status with no details (copies `message`, which may be NULL); NULL if out of memory. */
ProtobufCGrpcStatus *protobuf_c_grpc_status_new(int32_t code, const char *message);

void protobuf_c_grpc_status_free(ProtobufCGrpcStatus *status);

/** Add a detail (copied); -1 if out of memory. */
int protobuf_c_grpc_status_add_detail(ProtobufCGrpcStatus *status, const char *type_url,
				      const uint8_t *value, size_t value_len);

/** Add `message` as a detail, with the type_url of "type.googleapis.com/" and its full name;
 *  -1 if out of memory or it cannot be serialized. */
int protobuf_c_grpc_status_add_message_detail(ProtobufCGrpcStatus *status,
					      const ProtobufCMessage *message);

/**
 * Detail `index` as a message of the type `descriptor`, to free with
 * protobuf_c_message_free_unpacked(): NULL if there is no such detail, its type_url does
 * not name that type (what follows the last "/" is its full name), or it does not parse.
 */
ProtobufCMessage *protobuf_c_grpc_status_get_detail(const ProtobufCGrpcStatus *status, size_t index,
						    const ProtobufCMessageDescriptor *descriptor);

/**
 * Read a google.rpc.Status from its binary protobuf form. Unknown fields are skipped (a known
 * one with the wrong wire type is unknown too), a field that is given twice has the last value
 * and `details` accumulate, as protobuf says. NULL,
 * with a static description in `*error` (if `error` is not NULL), if it is malformed: a
 * truncated or overlong field, a string that is not UTF-8, a group, or more than 1024
 * details; or if memory is short ("out of memory").
 */
ProtobufCGrpcStatus *protobuf_c_grpc_status_unpack(const uint8_t *data, size_t len, const char **error);

/** As protobuf_c_grpc_status_unpack(), from the text of a `grpc-status-details-bin` header:
 *  base64 (the standard alphabet; padding may be left out, as senders do). */
ProtobufCGrpcStatus *protobuf_c_grpc_status_unpack_base64(const char *text, size_t len, const char **error);

/** The binary protobuf form, to free(); NULL if out of memory. The length is in `*len`. */
uint8_t *protobuf_c_grpc_status_pack(const ProtobufCGrpcStatus *status, size_t *len);

/** The text for a `grpc-status-details-bin` header: base64 with no padding, as gRPC
 *  implementations send it. To free(); NULL if out of memory. */
char *protobuf_c_grpc_status_pack_base64(const ProtobufCGrpcStatus *status);

/** The value of a binary (`-bin`) header, as bytes, from base64 text (standard alphabet,
 *  padding optional): malloc'd (at least one byte), its length in `*out_len`; NULL if it
 *  is not base64 or memory is short. */
uint8_t *protobuf_c_grpc_bin_header_decode(const char *text, size_t len, size_t *out_len);

/** The text of a binary header's value: base64 with no padding, NUL-terminated, to free(). */
char *protobuf_c_grpc_bin_header_encode(const uint8_t *data, size_t len);

/**
 * A detail of a ProtobufCError (protobuf_c_error_add_detail()) that is a
 * ProtobufCGrpcStatus: the data is the status, which the error frees.
 */
extern const ProtobufCErrorDetailKey protobuf_c_grpc_status_key;

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_STATUS_H */
