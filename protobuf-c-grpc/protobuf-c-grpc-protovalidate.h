/**
 * @file
 * Validators for a server or a client from the code that protoc-gen-c-protovalidate makes
 * (protobuf-c-protovalidate: protovalidate's rules, CEL included): a factory (protobuf-c-grpc-validator.h) that knows the
 * validators of generated files, and checks the messages of the methods whose types
 * have one.
 *
 *     ProtobufCGrpcProtovalidateOptions vo = PROTOBUF_C_GRPC_PROTOVALIDATE_OPTIONS_INIT;
 *     ProtobufCValidatorTable tables[] = {
 *         { example__person__validators, &example__person__n_validators },   // per file
 *     };
 *     vo.tables = tables;
 *     vo.n_tables = 1;
 *     ProtobufCGrpcValidatorFactory *f = protobuf_c_grpc_protovalidate_factory_new(&vo);
 *     so.validator_factory = f;                            // ProtobufCGrpcServerOptions or ClientOptions
 *     ...
 *     protobuf_c_grpc_protovalidate_factory_free(f);            // after the server is freed
 *
 * A request that breaks a rule is answered with INVALID_ARGUMENT, and the words
 * "field: message (rule_id)" of the violations (the first few, `;` apart). A message
 * that a rule is broken by in a response (when checked) is an INTERNAL error.
 */
#ifndef PROTOBUF_C_GRPC_PROTOVALIDATE_H
#define PROTOBUF_C_GRPC_PROTOVALIDATE_H

#include <stddef.h>

#include <protobuf-c-grpc/protobuf-c-grpc-validator.h>
#include <protobuf-c-protovalidate/protobuf-c-protovalidate.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The validators of one generated file: `<file>__validators` and `&<file>__n_validators`. */
typedef struct ProtobufCValidatorTable {
	const ProtobufCValidatorEntry *entries;
	const size_t *n_entries;
} ProtobufCValidatorTable;

/** Which messages are checked: all of them with the INIT macro. A factory is a server's or a client's,
 *  so only the bits of its side matter. */
typedef enum ProtobufCGrpcProtovalidateWhere {
	PROTOBUF_C_GRPC_PROTOVALIDATE_SERVER_REQUESTS = 1,	/**< the requests a server receives */
	PROTOBUF_C_GRPC_PROTOVALIDATE_SERVER_RESPONSES = 2,	/**< the responses a server sends (a bug if bad) */
	PROTOBUF_C_GRPC_PROTOVALIDATE_CLIENT_REQUESTS = 4,	/**< the requests a client sends (before they go) */
	PROTOBUF_C_GRPC_PROTOVALIDATE_CLIENT_RESPONSES = 8	/**< the responses a client receives */
} ProtobufCGrpcProtovalidateWhere;

typedef struct ProtobufCGrpcProtovalidateOptions {
	size_t struct_size;		/**< sizeof(ProtobufCGrpcProtovalidateOptions) */
	/** The generated validators to use. The array and the tables are copied. */
	size_t n_tables;
	const ProtobufCValidatorTable *tables;
	/** ProtobufCGrpcProtovalidateWhere bits, used as they are (0 checks nothing); the
	 *  INIT macro sets all four. */
	unsigned where;
	/** How many violations the failure's message tells: 0 means 5. 1 also makes the
	 *  validation stop at the first violation (cheaper). */
	size_t max_violations;
	/** Whether a request that is refused is answered with a BadRequest detail
	 *  (google.rpc.BadRequest, in `grpc-status-details-bin`: a FieldViolation for each violation,
	 *  with the field path, the sentence and the rule id as `reason`) as well as the words. The
	 *  INIT macro sets it. Only with protobuf-c 1.5.3 (protobuf-c-grpc-status.h). */
	int bad_request;
} ProtobufCGrpcProtovalidateOptions;

#define PROTOBUF_C_GRPC_PROTOVALIDATE_OPTIONS_INIT \
	{ .struct_size = sizeof(ProtobufCGrpcProtovalidateOptions), .bad_request = 1, \
	  .where = PROTOBUF_C_GRPC_PROTOVALIDATE_SERVER_REQUESTS | PROTOBUF_C_GRPC_PROTOVALIDATE_SERVER_RESPONSES | \
		   PROTOBUF_C_GRPC_PROTOVALIDATE_CLIENT_REQUESTS | PROTOBUF_C_GRPC_PROTOVALIDATE_CLIENT_RESPONSES }

/** A factory for the options' validators. Stops the program if `options` is bad.
 *  Give it to `validator_factory` of the server's or client's options; free it after the servers and clients that
 *  have it are freed. */
ProtobufCGrpcValidatorFactory *protobuf_c_grpc_protovalidate_factory_new(
	const ProtobufCGrpcProtovalidateOptions *options);
/** protobuf_c_grpc_protovalidate_factory_new(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcValidatorFactory *protobuf_c_grpc_protovalidate_factory_try_new(
	const ProtobufCGrpcProtovalidateOptions *options, ProtobufCError *error);
void protobuf_c_grpc_protovalidate_factory_free(ProtobufCGrpcValidatorFactory *factory);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_PROTOVALIDATE_H */
