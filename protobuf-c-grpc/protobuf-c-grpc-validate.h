/*
 * Validators for a server or a client from the code that protoc-gen-c-validate makes
 * (validate/README.md): a factory (protobuf-c-grpc-validator.h) that knows the
 * validators of generated files, and checks the messages of the methods whose types
 * have one.
 *
 *     ProtobufCGrpcValidateOptions vo = PROTOBUF_C_GRPC_VALIDATE_OPTIONS_INIT;
 *     ProtobufCValidatorTable tables[] = {
 *         { example__person__validators, &example__person__n_validators },   // per file
 *     };
 *     vo.tables = tables;
 *     vo.n_tables = 1;
 *     ProtobufCGrpcValidatorFactory *f = protobuf_c_grpc_validate_factory_new(&vo);
 *     ProtobufCGrpcValidatorFactory *factories[] = { f };
 *     so.validator_factories = factories;                  // ProtobufCGrpcServerOptions
 *     so.n_validator_factories = 1;
 *     ...
 *     protobuf_c_grpc_validate_factory_free(f);            // after the server is freed
 *
 * A request that breaks a rule is answered with INVALID_ARGUMENT, and the words
 * "field: message (rule_id)" of the violations (the first few, `;` apart). A message
 * that a rule is broken by in a response (when checked) is an INTERNAL error.
 */
#ifndef PROTOBUF_C_GRPC_VALIDATE_H
#define PROTOBUF_C_GRPC_VALIDATE_H

#include <stddef.h>

#include <protobuf-c-grpc/protobuf-c-grpc-validator.h>
#include <protobuf-c-validate/protobuf-c-validate.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The validators of one generated file: `<file>__validators` and `&<file>__n_validators`. */
typedef struct ProtobufCValidatorTable {
	const ProtobufCValidatorEntry *entries;
	const size_t *n_entries;
} ProtobufCValidatorTable;

/** Which messages are checked: a server's requests are by default. */
typedef enum ProtobufCGrpcValidateWhere {
	PROTOBUF_C_GRPC_VALIDATE_SERVER_REQUESTS = 1,	/**< the requests a server receives */
	PROTOBUF_C_GRPC_VALIDATE_SERVER_RESPONSES = 2,	/**< the responses a server sends (a bug if bad) */
	PROTOBUF_C_GRPC_VALIDATE_CLIENT_REQUESTS = 4,	/**< the requests a client sends (before they go) */
	PROTOBUF_C_GRPC_VALIDATE_CLIENT_RESPONSES = 8	/**< the responses a client receives */
} ProtobufCGrpcValidateWhere;

typedef struct ProtobufCGrpcValidateOptions {
	size_t struct_size;		/**< sizeof(ProtobufCGrpcValidateOptions) */
	/** The generated validators to use. The array and the tables are copied. */
	const ProtobufCValidatorTable *tables;
	size_t n_tables;
	/** ProtobufCGrpcValidateWhere bits; 0 means SERVER_REQUESTS. */
	unsigned where;
	/** How many violations the failure's message tells: 0 means 5. 1 also makes the
	 *  validation stop at the first violation (cheaper). */
	size_t max_violations;
} ProtobufCGrpcValidateOptions;

#define PROTOBUF_C_GRPC_VALIDATE_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcValidateOptions) }

/** A factory for the options' validators, or NULL (no memory, or `options` is bad).
 *  Give it to `validator_factories`; free it after the servers and clients that
 *  have it are freed. */
ProtobufCGrpcValidatorFactory *protobuf_c_grpc_validate_factory_new(
	const ProtobufCGrpcValidateOptions *options);
void protobuf_c_grpc_validate_factory_free(ProtobufCGrpcValidatorFactory *factory);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_VALIDATE_H */
