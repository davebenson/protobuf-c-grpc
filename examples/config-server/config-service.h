/*
 * A configuration server: a table from keys to values (messages), with Get, Set, Delete, and
 * Watch, which sends the entry of a key as it is now and each time that it changes.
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
 * The methods (examples/config-server/TODO.md has the reasons):
 *
 *   Get(key) -> Entry              the value, with its metadata; NOT_FOUND if the key has none (never set, or deleted)
 *   GetMeta(key) -> Meta           the metadata only; NOT_FOUND only if the key was never set (a deleted one has a tombstone)
 *   Set(key, value, [version], [expected_version]) -> {meta, [replaced entry]}
 *   Delete(key, [version], [expected_version]) -> {meta, [replaced entry]}
 *   Watch(key) -> stream of Entry  the entry that the key has now (a tombstone, if it was deleted; nothing, if it never had one),
 *                                  and then each change, until the caller cancels (or the service is destroyed: UNAVAILABLE)
 *   GetTime() -> time_us           this node's clock
 *
 * An Entry is the value and its Meta: the version, the size, whether it is deleted, and when this node stored it.
 *
 * VERSIONS. The version of a write is the time of the write in microseconds since the epoch, which the writer may give (a writer
 * that sends its writes to every node of a group does) or the server (`max(now, version of the key + 1)`). Of two entries of a key, the
 * greater is the one with the greater version; then a delete is greater than a value; then the greater serialized value, as unsigned bytes. A node
 * keeps the greatest entry that it has been given, whatever the order in which they come, so nodes that are given the same writes agree.
 * A write that is not greater than the entry that the key has is refused (ALREADY_EXISTS), unless it is that same entry, which succeeds and changes
 * nothing. A version more than `max_clock_skew_ms` ahead of the clock of the server is refused (OUT_OF_RANGE). `expected_version` makes a write
 * conditional on the version that the key has now (0: that it has none); FAILED_PRECONDITION if it is not.
 *
 * Keys are told apart by what they serialize to, so two messages that mean the same key are the same key. A key is deleted, not removed:
 * its tombstone stays (in memory, and in its file), so that a late write with an older version does not bring it back.
 *
 * PERSISTENCE. With ConfigServiceOptions::directory, each entry is kept in a file of that directory, named for its key, which holds
 * the table's Entry message (what protobuf_c_message_pack() makes of it, and nothing else): version, size, whether it is deleted, the time
 * that it was stored, and the value. A key's file is read when the key is first used, so a restarted service has what the last one stored.
 * A write makes the file (a temporary one, which it syncs and renames) before the table changes, and fails, with nothing changed, if it
 * cannot. There is no locking: one service to a directory. The files are read and written in the handlers, on the loop's thread: that is
 * fine for a table of configuration, which is small and seldom changed, and not for much more.
 *
 * THREADS. Everything runs on the thread of the server's event loop, in the handlers: the service has no locks. A watcher whose caller has
 * gone away is dropped, and its stream finished (with CANCELLED), the next time that the service is called or destroyed: a producer must not
 * finish a stream from inside its cancel(), and there is no loop here to do it from later.
 */
#ifndef CONFIG_SERVICE_H
#define CONFIG_SERVICE_H

#include <stdint.h>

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
	 * Where the entries are kept, one file for each key (see the top of this file); NULL: in memory only,
	 * and lost with the service. It is made if it does not exist (but not the directories above it).
	 */
	const char *directory;
	/**
	 * The name of the file of a key, in `directory`: a string from malloc(), which the service frees, or NULL if
	 * there is none (the call then fails). NULL here: config_service_default_key_to_filename().
	 * A name must be one file name: not empty, no longer than 255 bytes, not "." or "..", with no '/', and not
	 * beginning with '.' (those are the service's temporary files). Different keys must have different names.
	 */
	char *(*key_to_filename)(const ProtobufCMessage *key, void *data);
	void *key_to_filename_data;
	/** The clock, in microseconds since the epoch: NULL is the system's. For tests. */
	uint64_t (*now_us)(void *data);
	void *now_us_data;
	/** A version more than this far ahead of the clock is refused, in milliseconds; 0 is 5 minutes. */
	uint64_t max_clock_skew_ms;
} ConfigServiceOptions;

#define CONFIG_SERVICE_OPTIONS_INIT { sizeof(ConfigServiceOptions), NULL, NULL, NULL, NULL, NULL, 0 }

/**
 * The default name of a file: the key as it serializes, in base64 with the alphabet of file
 * names and URLs (`-` and `_` for the 62nd and 63rd characters) and no `=` padding. (A key of
 * more than 191 bytes would make a name that is too long: its write fails with INVALID_ARGUMENT.)
 */
char *config_service_default_key_to_filename(const ProtobufCMessage *key, void *data);

/**
 * The service of the table that `descriptor` describes (made as `options` says; NULL: the defaults), or NULL if
 * it does not describe one, or the directory cannot be used.
 *
 * A descriptor does if it is what gen-services.py writes: exactly the methods Get, GetMeta, Set, Delete, Watch and GetTime, with
 * K the type of the key, V that of the value and E the table's Entry:
 *
 *     Get(K) returns (E)                       E has `required config_server.Meta meta = 1` and `optional V value = 2`
 *     GetMeta(K) returns (config_server.Meta)
 *     Set(S) returns (R)                       S has `required K key = 1`, `required V value = 2`, `optional uint64 version = 3`,
 *                                              `optional uint64 expected_version = 4`; R has `required config_server.Meta meta = 1`
 *                                              and `optional E replaced = 2`
 *     Delete(D) returns (R)                    D has `required K key = 1`, `optional uint64 version = 2`, `optional uint64 expected_version = 3`
 *     Watch(K) returns (stream E)
 *     GetTime(config_server.TimeRequest) returns (config_server.TimeReply)
 *
 * (and no other fields: the service checks them all). On failure `*error`, if not NULL, says what is wrong (code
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
