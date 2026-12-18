/*
 * A configuration server: a table from keys to values (messages), with Get, Set, and
 * Watch, which sends the value of a key as it is now and each time that it changes.
 *
 * The service is made from a service descriptor, so that one implementation serves
 * every table. gen-services.py makes the .proto of the service from the line
 *
 *     config_server LocationConfig XY -> LocationMetadata;
 *
 * of a `services` file; protoc, protoc-gen-c and protoc-gen-c-svc make its C code; and
 * config_service_implement() makes the service, to give to a server:
 *
 *     ProtobufCError error = PROTOBUF_C_ERROR_INIT;
 *     ProtobufCAsyncSvc *locations =
 *         config_service_implement(&mygame__location_config__svc_descriptor, NULL, &error);
 *     if (locations == NULL) { fprintf(stderr, "%s\n", error.message); ... }
 *     ProtobufCAsyncSvc *services[] = { locations };
 *     ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
 *     so.services = services;
 *     so.n_services = 1;
 *     ...
 *     protobuf_c_async_svc_destroy(locations);       // after the server is freed
 *
 * What the methods do (the .proto that gen-services.py writes has the same):
 *
 *   Get(key) -> value
 *       The value of the key, or NOT_FOUND.
 *   Set(KeyValue) -> OptionalValue
 *       Stores the value, and answers with the value that it replaced (absent if the
 *       key had none). The watchers of the key are told of the new value, unless it is
 *       the one that was there already.
 *   Watch(key) -> stream of values
 *       Sends the value that the key has now, if it has one, and then every value that
 *       it is given, until the caller cancels (or the service is destroyed, which ends
 *       the stream with UNAVAILABLE). A key that has no value yet may be watched.
 *
 * Keys are told apart by what they serialize to, so two messages that mean the same
 * key are the same key. A key cannot be removed, and a value is not removed by being
 * set to an empty message: it is a value.
 *
 * Persistence: with ConfigServiceOptions::directory, each value is kept in a file of that
 * directory, named for its key, which holds the value as a naked protobuf (what
 * protobuf_c_message_pack() makes of it, and nothing else). A key's file is read when the
 * key is first used, so a restarted service has what the last one set. Set writes the file
 * (to a temporary one, which it syncs and renames) before the table changes, and fails,
 * with nothing changed, if it cannot. There is no locking: one service to a directory.
 *
 * The files are read and written in the handlers, on the loop's thread: that is fine for a
 * table of configuration, which is small and seldom changed, and not for much more.
 *
 * Everything runs on the thread of the server's event loop, in the handlers: the
 * service has no locks. A watcher whose caller has gone away is dropped, and its stream
 * finished (with CANCELLED), the next time that the service is called or destroyed:
 * a producer must not finish a stream from inside its cancel(), and there is no loop here
 * to do it from later.
 */
#ifndef CONFIG_SERVICE_H
#define CONFIG_SERVICE_H

#include <protobuf-c-grpc/protobuf-c-grpc.h>
#include <protobuf-c-grpc/protobuf-c-grpc-svc.h>

#ifdef __cplusplus
extern "C" {
#endif

/** How the service is made. A zeroed struct with `struct_size` (CONFIG_SERVICE_OPTIONS_INIT) is the defaults. */
typedef struct ConfigServiceOptions {
	/** sizeof(ConfigServiceOptions). */
	size_t struct_size;
	/**
	 * Where the values are kept, one file for each key (see the top of this file); NULL: in memory only,
	 * and lost with the service. It is made if it does not exist (but not the directories above it).
	 */
	const char *directory;
	/**
	 * The name of the file of a key, in `directory`: a string from malloc(), which the service frees, or NULL if
	 * there is none (the Set or Get then fails). NULL here: config_service_default_key_to_filename().
	 * A name must be one file name: not empty, no longer than 255 bytes, not "." or "..", with no '/', and not
	 * beginning with '.' (those are the service's temporary files). Different keys must have different names.
	 */
	char *(*key_to_filename)(const ProtobufCMessage *key, void *data);
	void *key_to_filename_data;
} ConfigServiceOptions;

#define CONFIG_SERVICE_OPTIONS_INIT { sizeof(ConfigServiceOptions), NULL, NULL, NULL }

/**
 * The default name of a file: the key as it serializes, in base64 with the alphabet of file
 * names and URLs (`-` and `_` for the 62nd and 63rd characters) and no `=` padding. (A key of
 * more than 191 bytes would make a name that is too long: its Set fails with INVALID_ARGUMENT.)
 */
char *config_service_default_key_to_filename(const ProtobufCMessage *key, void *data);

/**
 * The service of the table that `descriptor` describes (made as `options` says; NULL: the defaults), or NULL if
 * it does not describe one, or the directory cannot be used.
 *
 * A descriptor does if it has these three methods, and no other:
 *
 *     Get(K) returns (V)
 *     Watch(K) returns (stream V)
 *     Set(KV) returns (OV)
 *
 * with K and V messages, KV a message with exactly the fields `required K key = 1;` and
 * `required V value = 2;`, and OV one with exactly `optional V value = 1;` (this is what
 * gen-services.py writes). On failure `*error`, if not NULL, says what is wrong (code
 * INVALID_ARGUMENT, and a message that the caller releases with protobuf_c_error_clear()).
 *
 * The service is the caller's: give it to a server, which does not own it, and free it
 * with protobuf_c_async_svc_destroy() once the server is gone. That ends the streams of
 * the watchers that are left.
 */
ProtobufCAsyncSvc *config_service_implement(const ProtobufCSvcDescriptor *descriptor,
					    const ConfigServiceOptions *options,
					    ProtobufCError *error);

/** The number of keys that have a value in memory (with a directory, those that have been used since the start). */
size_t config_service_n_keys(const ProtobufCAsyncSvc *service);

/** The number of watchers that are watching now (not counting those that have been cancelled). */
size_t config_service_n_watchers(const ProtobufCAsyncSvc *service);

#ifdef __cplusplus
}
#endif

#endif /* CONFIG_SERVICE_H */
