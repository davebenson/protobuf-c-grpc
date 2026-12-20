/**
 * @file
 * Password checkers for basic authentication
 * (library: protobuf-c-grpc-password).
 *
 * Plugins for ProtobufCGrpcBasicAuthOptions::password_checker (see
 * protobuf-c-grpc-auth.h) that verify real password hashes. Good hashes are
 * slow on purpose, so these checkers run the verification in the background,
 * with the I/O system's run_in_background() (see protobuf-c-grpc-io.h; its
 * thread pool decides how many checks run at once), and answer on the event
 * loop's thread; the loop keeps serving meanwhile. They therefore need an I/O
 * system with `run_in_background` or `post` (all of this library's adapters
 * but the dispatch one have it).
 *
 * The library is built when at least one of its hash libraries is found; a
 * constructor whose library is missing returns NULL, so check for that:
 *
 *   crypt    crypt_r(3) from libcrypt (libxcrypt or the C library): verifies
 *            whatever its crypt supports, in the "modular crypt" format:
 *            bcrypt ("$2b$..."), sha512-crypt ("$6$..."), yescrypt ("$y$...")
 *            and so on. The set depends on the system; bcrypt is not
 *            available on macOS.
 *   sodium   libsodium: argon2id and argon2i ("$argon2id$..."), as made by
 *            crypto_pwhash_str(), and scrypt ("$7$..."), as made by
 *            crypto_pwhash_scryptsalsa208sha256_str(). Portable.
 *
 * A hash the checker does not recognise never matches.
 */
#ifndef PROTOBUF_C_GRPC_PASSWORD_H
#define PROTOBUF_C_GRPC_PASSWORD_H

#include "protobuf-c-grpc-auth.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Options of the threaded checkers. Like the other options structs of this
 * library, set `struct_size` to sizeof the struct (the _INIT macro does) and
 * leave the fields you do not use zeroed.
 */
typedef struct ProtobufCGrpcThreadedCheckerOptions {
	/** sizeof(ProtobufCGrpcThreadedCheckerOptions). */
	size_t struct_size;
	/** Required: the I/O system of the loop the answers are delivered on,
	 *  which must have `run_in_background` or `post`. The checker takes a reference to it (see
	 *  ProtobufCGrpcIoSystem::ref) and releases it when destroyed. */
	ProtobufCGrpcIoSystem *io;
} ProtobufCGrpcThreadedCheckerOptions;

#define PROTOBUF_C_GRPC_THREADED_CHECKER_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcThreadedCheckerOptions) }

/**
 * A checker on crypt_r(3), named "crypt". Stops the program if it cannot, as when
 * the library was built without libcrypt. Like any password checker it belongs to
 * the authenticator it is given to; if you never give it to one, call its
 * `destroy`; it must not be called while a check is running.
 */
ProtobufCGrpcPasswordChecker *
protobuf_c_grpc_password_checker_new_crypt(
	const ProtobufCGrpcThreadedCheckerOptions *options);
/** protobuf_c_grpc_password_checker_new_crypt(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcPasswordChecker *protobuf_c_grpc_password_checker_try_new_crypt(
	const ProtobufCGrpcThreadedCheckerOptions *options, ProtobufCError *error);

/**
 * A checker on libsodium, named "sodium" (see above for the formats). Stops the
 * program if it cannot, as when the library was built without libsodium.
 */
ProtobufCGrpcPasswordChecker *
protobuf_c_grpc_password_checker_new_sodium(
	const ProtobufCGrpcThreadedCheckerOptions *options);
/** protobuf_c_grpc_password_checker_new_sodium(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcPasswordChecker *protobuf_c_grpc_password_checker_try_new_sodium(
	const ProtobufCGrpcThreadedCheckerOptions *options, ProtobufCError *error);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_PASSWORD_H */
