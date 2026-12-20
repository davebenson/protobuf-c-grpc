/**
 * @file
 * A log of the events of servers, clients and connections
 * (protobuf-c-grpc-events.h): one line for each, as text or as JSON, to a
 * `FILE *` or to a function of yours.
 *
 *     ProtobufCGrpcLogOptions lo = PROTOBUF_C_GRPC_LOG_OPTIONS_INIT;
 *     lo.file = stderr;
 *     ProtobufCGrpcObserver *log = protobuf_c_grpc_log_observer_new(&lo);
 *     so.observers = &log;  so.n_observers = 1;      // a server's options
 *     ...
 *     protobuf_c_grpc_server_free(server);
 *     protobuf_c_grpc_log_observer_free(log);       // after what it was given to
 *
 * Text, one line each:
 *
 *   2026-12-16T14:04:49.655Z INFO call_ended side=server conn=3 stream=5 method=example.Greeter/SayHello status=OK dur=1.2ms msgs_in=1 msgs_out=1 bytes_in=5 bytes_out=5
 *   2026-12-16T14:04:49.700Z WARN goaway side=client conn=1 by=peer h2err=ENHANCE_YOUR_CALM msg="ENHANCE_YOUR_CALM"
 *
 * and as JSON the same fields, with the names of ProtobufCGrpcEvent
 * (`{"time":"...","level":"INFO","event":"call_ended","side":"server",...}`).
 * What is not known is left out. The level of each event is in
 * protobuf-c-grpc-events.h; `min_level` drops those under it, and the library
 * does not even build the events that nothing would write.
 */
#ifndef PROTOBUF_C_GRPC_LOG_H
#define PROTOBUF_C_GRPC_LOG_H

#include <stdio.h>

#include "protobuf-c-grpc-events.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum ProtobufCGrpcLogFormat {
	PROTOBUF_C_GRPC_LOG_TEXT,	/**< key=value (the default) */
	PROTOBUF_C_GRPC_LOG_JSON	/**< one JSON object per line */
} ProtobufCGrpcLogFormat;

/** Options; see the note about options structs in protobuf-c-grpc.h. */
typedef struct ProtobufCGrpcLogOptions {
	/** sizeof(ProtobufCGrpcLogOptions). */
	size_t struct_size;
	/** Where the lines go, if there is no `write`: NULL is stderr. The file stays
	 *  yours. */
	FILE *file;
	/** Optional: gets each line, with its newline, instead of the file. */
	void (*write)(void *data, size_t len, const char *line);
	void *data;
	ProtobufCGrpcLogFormat format;
	/** The lowest level that is written (INFO in the INIT macro; DEBUG, which is
	 *  0, writes every message too). */
	ProtobufCGrpcLogLevel min_level;
	/** Kinds to write, bits of PROTOBUF_C_GRPC_EVENT_BIT(); 0: all. */
	uint32_t kinds;
	/** Flush the file after each line. */
	int flush;
} ProtobufCGrpcLogOptions;

#define PROTOBUF_C_GRPC_LOG_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcLogOptions), NULL, NULL, NULL, PROTOBUF_C_GRPC_LOG_TEXT, \
	  PROTOBUF_C_GRPC_LOG_INFO, 0, 1 }

/** An observer that logs. Give it to the `observers` of
 *  a server's, client's or connection's options. */
ProtobufCGrpcObserver *protobuf_c_grpc_log_observer_new(const ProtobufCGrpcLogOptions *options);
/** protobuf_c_grpc_log_observer_new(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcObserver *protobuf_c_grpc_log_observer_try_new(
	const ProtobufCGrpcLogOptions *options, ProtobufCError *error);

/** Free it, after the server, client or connection that it was given to. */
void protobuf_c_grpc_log_observer_free(ProtobufCGrpcObserver *observer);

/**
 * One event as a line (as the log writes it, with the newline), in `buf` of
 * `size` bytes, cut short if it does not fit; returns the length that it needs,
 * as snprintf() does. For your own observers that want the same format.
 */
size_t protobuf_c_grpc_event_format(const ProtobufCGrpcEvent *event,
				    ProtobufCGrpcLogFormat format, size_t size, char *buf);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_LOG_H */
