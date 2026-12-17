/*
 * Validators: checks of the messages of a service, made when the service is added
 * to a server or a client, run on each message that goes through.
 *
 * The library knows nothing of what a validator checks. A *factory* (one, given in the
 * options of a server or a client: a program that wants several writes one that asks them
 * all) is asked once for each method of each service
 * that is added (server: protobuf_c_grpc_server_add_service(); client:
 * protobuf_c_grpc_client_get_service()), once for its requests and once for its
 * responses, and answers with a validator for the message type, or NULL for none.
 * What it makes can be built from anything: the code that protoc-gen-c-protovalidate makes
 * from protovalidate's rules (see protobuf-c-grpc-protovalidate.h), rules read from a file,
 * a table, code written by hand.
 * A message type with no validator costs a test of a NULL pointer.
 *
 * What is checked is up to the factory, which is told whether it is for a server or a
 * client, and for which messages (REQUEST, RESPONSE):
 *
 *  - a server's requests, after the caller is authenticated and before the handler
 *    sees them: a request that fails is answered with the validator's status and
 *    message, and the handler is not called (a stream of requests ends at the first
 *    that fails);
 *  - a server's responses, before they are sent: a response that fails ends the call
 *    with the validator's status (the handler's bug: INTERNAL, say);
 *  - a client's requests, before they are sent: one that fails fails the call at once,
 *    and a stream of requests is cancelled at the first;
 *  - a client's responses: one that fails ends the call with the validator's status.
 *
 * A message that is refused is a VALIDATION_FAILED event (protobuf-c-grpc-events.h) with
 * the validator's status and words, and whether it was a response: WARN for a request that
 * a caller got wrong, ERROR for a response. The statistics count them
 * (`invalid_inbound` and `invalid_outbound`), and so does Prometheus; a traced call
 * hears of them; the log writes them.
 */
#ifndef PROTOBUF_C_GRPC_VALIDATOR_H
#define PROTOBUF_C_GRPC_VALIDATOR_H

#include <stdbool.h>
#include <stddef.h>

#include <protobuf-c/protobuf-c.h>
#include <protobuf-c-grpc/protobuf-c-grpc-error.h>
#include <protobuf-c-grpc/protobuf-c-grpc-svc.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Which messages of a method a validator is for. */
typedef enum ProtobufCGrpcValidatorSide {
	/** The messages that a client sends and a server receives. */
	PROTOBUF_C_GRPC_VALIDATE_REQUEST,
	/** The messages that a server sends and a client receives. */
	PROTOBUF_C_GRPC_VALIDATE_RESPONSE
} ProtobufCGrpcValidatorSide;

/** What a validator says of a message that it rejects. */
typedef struct ProtobufCGrpcValidationFailure {
	/** The status of the call (0 is taken as INVALID_ARGUMENT). */
	ProtobufCErrorCode status;
	/** Why, for the caller of the call: allocated with malloc(), and the library
	 *  frees it. NULL: "invalid message". */
	char *message;
} ProtobufCGrpcValidationFailure;

typedef struct ProtobufCGrpcValidator ProtobufCGrpcValidator;

struct ProtobufCGrpcValidator {
	/**
	 * Check `message` (of the type the validator was made for). Returns 0 if it
	 * is fine; else fills `*failure` and returns -1. Called from the thread of
	 * the event loop, or of whatever thread the message is on: it must be
	 * thread-safe, and not block.
	 */
	int (*validate)(ProtobufCGrpcValidator *self, const ProtobufCMessage *message,
			ProtobufCGrpcValidationFailure *failure);
	/** Free the validator: when the server or the client is freed. May be NULL. */
	void (*destroy)(ProtobufCGrpcValidator *self);
};

typedef struct ProtobufCGrpcValidatorFactory ProtobufCGrpcValidatorFactory;

struct ProtobufCGrpcValidatorFactory {
	/**
	 * A validator for the `side` messages of `method` of `service`, or NULL for
	 * none (also if memory is short: the message is then not checked). `server`
	 * says whether it is for a server (true) or a client. The type of the
	 * messages is `method->input` (REQUEST) or `method->output` (RESPONSE). The
	 * validator is the server's or client's from now on.
	 */
	ProtobufCGrpcValidator *(*create)(ProtobufCGrpcValidatorFactory *self, bool server,
					   const ProtobufCSvcDescriptor *service,
					   const ProtobufCSvcMethodDescriptor *method,
					   ProtobufCGrpcValidatorSide side);
};

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_VALIDATOR_H */
