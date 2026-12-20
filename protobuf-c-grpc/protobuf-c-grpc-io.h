/**
 * @file
 * Plugin interfaces for protobuf-c-grpc.
 *
 * The core library has no dependency on any event loop or TLS library.
 * Instead it talks to two small interfaces, implemented by adapter libraries
 * (protobuf-c-grpc-uv, protobuf-c-grpc-openssl) or by your own code:
 *
 *   ProtobufCGrpcIoSystem               an event loop and its TCP streams
 *   ProtobufCGrpcSecureTransportSystem  a TLS implementation
 *
 * Both are "derived" in the usual protobuf-c way: embed the base struct as
 * the first member of your own struct, and cast in the vtable functions.
 *
 * Nothing here is thread safe, with the single exception of `post`: every
 * call into the system and every callback is made from the event loop's
 * thread.
 */
#ifndef PROTOBUF_C_GRPC_IO_H
#define PROTOBUF_C_GRPC_IO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/types.h>

#include "protobuf-c-grpc-error.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * For the constructors of adapters, which take an options struct each (see the
 * note about options structs in protobuf-c-grpc.h): copy the caller's struct
 * into a zeroed, current-size one, reading only as many bytes as the caller's
 * `struct_size` (the first member) says it has, so that a program built against
 * an older version keeps working when fields are added. A NULL `src` gives
 * all defaults. Returns -1 if `src` has no usable `struct_size`.
 */
static inline int
protobuf_c_grpc_options_copy(void *dst, size_t dst_size, const void *src)
{
	size_t src_size;

	memset(dst, 0, dst_size);
	*(size_t *) dst = dst_size;
	if (src == NULL)
		return 0;
	src_size = *(const size_t *) src;
	if (src_size < sizeof(size_t))
		return -1;
	memcpy(dst, src, src_size < dst_size ? src_size : dst_size);
	*(size_t *) dst = dst_size;
	return 0;
}

typedef struct ProtobufCGrpcIoSystem ProtobufCGrpcIoSystem;
typedef struct ProtobufCGrpcIoHandler ProtobufCGrpcIoHandler;
typedef struct ProtobufCGrpcSecureTransport ProtobufCGrpcSecureTransport;
typedef struct ProtobufCGrpcSecureTransportSystem
	ProtobufCGrpcSecureTransportSystem;

/* ------------------------------------------------------------------ */
/* IO system */

/** What an I/O failure was in the middle of. */
typedef enum ProtobufCGrpcIoOperation {
	/** Looking up the server's address. */
	PROTOBUF_C_GRPC_IO_RESOLVE = 1,
	/** Connecting to it (or, for a connection attempt that gave up, waiting
	 *  for it: `os_errno` is then ETIMEDOUT). */
	PROTOBUF_C_GRPC_IO_CONNECT = 2,
	/** Reading from a connection that was up: it broke. */
	PROTOBUF_C_GRPC_IO_READ = 3
} ProtobufCGrpcIoOperation;

/**
 * Why a connection could not be made or broke, as the event loop's adapter
 * says. A call that this ended carries it as a detail of its error, under
 * protobuf_c_grpc_io_failure_key (like ProtobufCGrpcTlsFailure), so a
 * program can tell "connection refused" from "no such host" or "connection
 * reset" without parsing a message, whichever adapter it runs on.
 */
typedef struct ProtobufCGrpcIoFailure {
	/** sizeof(ProtobufCGrpcIoFailure). */
	size_t struct_size;
	/** The adapter: "poll", "epoll", "uring", "dispatch", "uv", "glib"; or
	 *  "client" for what the client itself gave up on (a timeout). */
	const char *adapter;
	ProtobufCGrpcIoOperation operation;
	/** The adapter's own code, as passed to `connected` or `eof`. */
	int code;
	/** The errno value (ECONNREFUSED, ECONNRESET, ETIMEDOUT...) if the
	 *  failure was one, else 0: a resolver failure, say. */
	int os_errno;
	/** What the failure was, in words ("Connection refused", "Name or service
	 *  not known"). */
	const char *message;
	/** The server that was being connected to (or was connected to). */
	const char *host;
	unsigned port;
} ProtobufCGrpcIoFailure;

/**
 * Names the ProtobufCGrpcIoFailure detail of a ProtobufCError. The data is
 * valid only during the callback the error is passed to.
 */
extern const ProtobufCErrorDetailKey protobuf_c_grpc_io_failure_key;

/*
 * Unix-domain sockets. The `host` of ProtobufCGrpcIoSystem::connect and
 * ::listen may be "unix:/path/to/socket" (also "unix:///path", and "unix:path"
 * for a relative one) instead of a network address; the port is then ignored.
 * A server removes a socket file that an earlier run left (only a socket) and
 * its own when it stops listening. The functions here are for the adapters.
 */

/** The path of a "unix:" host, or NULL if `host` is not one. */
const char *protobuf_c_grpc_io_unix_path(const char *host);
/** A sockaddr_un for `path` in `addr`, and its length; -1 if it is too long. */
int protobuf_c_grpc_io_unix_sockaddr(const char *path, struct sockaddr_storage *addr,
				      socklen_t *len);
/** Remove `path` if it is a socket, so that a server can bind to it again. */
void protobuf_c_grpc_io_unix_unlink_stale(const char *path);
/** Unlink `path` and free it: for a listener that stops (NULL is fine). */
void protobuf_c_grpc_io_unix_remove(char *path);
/** getaddrinfo() that also resolves a "unix:" host, to one AF_UNIX address.
 *  Free the result with protobuf_c_grpc_io_freeaddrinfo(). */
int protobuf_c_grpc_io_getaddrinfo(const char *host, const char *service,
				    const struct addrinfo *hints, struct addrinfo **res);
void protobuf_c_grpc_io_freeaddrinfo(struct addrinfo *ai);

/**
 * For adapters whose error codes are errnos (positive) and, for resolver
 * errors, -1000 - (the magnitude of the getaddrinfo() error): fills `out`
 * (adapter, operation if it is a resolver error else 0, code, os_errno and
 * message, in `buf` of `size` bytes) for `describe_error` below.
 */
void protobuf_c_grpc_io_describe_posix_error(const char *adapter, int error,
					      ProtobufCGrpcIoFailure *out,
					      size_t size, char *buf);

/**
 * Events the core wants from one TCP stream. The core fills this in and
 * passes it to `stream_start`; the adapter copies it.
 */
struct ProtobufCGrpcIoHandler {
	/** Bytes arrived. Only valid for the duration of the call. */
	void (*received)(void *data, size_t len, const uint8_t *bytes);
	/** The peer closed the stream, or it failed (`error` != 0). No more
	 *  `received` calls follow. The core will then call `stream_close`. */
	void (*eof)(void *data, int error);
	/** `stream_close` has completed; the adapter will not touch the
	 *  handler again and the core may free its state. */
	void (*closed)(void *data);
	void *data;
};

/**
 * An event loop with TCP. The streams, listeners and timers are opaque
 * pointers owned by the adapter.
 */
struct ProtobufCGrpcIoSystem {
	/**
	 * Listen on host:port ("0.0.0.0", "::" or an IP literal). For every
	 * connection accepted, call `accepted(accepted_data, stream)`; the
	 * core then calls `stream_start` or `stream_close` on it. Stores the
	 * listener handle in `*listener`. Returns 0 or -1.
	 */
	int (*listen)(ProtobufCGrpcIoSystem *io, const char *host,
		      unsigned port,
		      void (*accepted)(void *accepted_data, void *stream),
		      void *accepted_data, void **listener);
	/** Stop listening. May complete asynchronously; `accepted` is not
	 *  called after this returns. */
	void (*unlisten)(ProtobufCGrpcIoSystem *io, void *listener);

	/**
	 * Connect to host:port. `host` may be a name; the adapter resolves it
	 * and tries the addresses in order. Completion is always reported
	 * asynchronously (never from inside this call) as
	 * `connected(connected_data, stream, error)`: on success `stream` is a
	 * new stream and `error` is 0; otherwise `stream` is NULL and `error`
	 * is a nonzero, adapter specific code. `*handle` identifies the attempt
	 * until `connected` has been called. Returns 0, or -1 if it cannot
	 * even start (and then `connected` is not called).
	 */
	int (*connect)(ProtobufCGrpcIoSystem *io, const char *host,
		       unsigned port,
		       void (*connected)(void *connected_data, void *stream,
					 int error),
		       void *connected_data, void **handle);
	/** Abandon a connection attempt that has not completed; `connected`
	 *  is then not called. */
	void (*cancel_connect)(ProtobufCGrpcIoSystem *io, void *handle);

	/** Begin reading from a stream and delivering events to `handler`. */
	int (*stream_start)(ProtobufCGrpcIoSystem *io, void *stream,
			    const ProtobufCGrpcIoHandler *handler);
	/** Queue `len` bytes for writing; the data is copied. 0 or -1. */
	int (*stream_write)(ProtobufCGrpcIoSystem *io, void *stream,
			    size_t len, const uint8_t *data);
	/** Close the stream; `handler->closed` is called once finished
	 *  (never re-entrantly). A stream that was never started is simply
	 *  released, with no callback. */
	void (*stream_close)(ProtobufCGrpcIoSystem *io, void *stream);

	/** A one-shot, restartable timer. `callback(data)` runs on expiry. */
	void *(*timer_new)(ProtobufCGrpcIoSystem *io, void (*callback)(void *),
			   void *data);
	/** (Re)start the timer to fire in `ms` milliseconds. */
	void (*timer_start)(ProtobufCGrpcIoSystem *io, void *timer,
			    uint64_t ms);
	void (*timer_stop)(ProtobufCGrpcIoSystem *io, void *timer);
	/** Release the timer; its callback is not called afterwards. */
	void (*timer_free)(ProtobufCGrpcIoSystem *io, void *timer);

	/**
	 * Arrange for `hook(data)` to be called every time the event loop is
	 * about to wait for events, after the callbacks (I/O and timers) of
	 * the current iteration have run, for as long as it is registered.
	 * This is where the core sends the output produced by callbacks and
	 * handlers, so it must run even when the output came from a timer:
	 * with libuv use a prepare handle, not a check handle, which would
	 * only run after the next wakeup. The hook must not by itself keep the
	 * loop alive. Returns a handle, or NULL on failure.
	 */
	void *(*add_iteration_hook)(ProtobufCGrpcIoSystem *io,
				    void (*hook)(void *), void *data);
	void (*remove_iteration_hook)(ProtobufCGrpcIoSystem *io, void *hook);

	/**
	 * Optional. Release one reference to the system, freeing it when the
	 * last one goes. Servers and clients call it when they are freed,
	 * after all their streams are closed.
	 */
	void (*destroy)(ProtobufCGrpcIoSystem *io);
	/**
	 * Optional. Take one more reference. Servers and clients call it
	 * when they are created with the system as their `io` option, so a
	 * system can be shared freely. A system with a `ref` member is
	 * created "floating", as with g_object_ref_sink(): the first
	 * call claims its creation reference instead of adding one, so the
	 * creator never releases it, and a later call adds a reference. If
	 * nothing ever takes it (a system used only directly, for timers,
	 * say) the creator calls `ref` itself, and `destroy` when done. A
	 * system without `ref` is instead owned by the first server or
	 * client it is given to, which calls `destroy` on it.
	 */
	void (*ref)(ProtobufCGrpcIoSystem *io);

	/**
	 * Optional, and the one member that may be called from any thread:
	 * arrange for `func(data)` to be called from the event loop's thread,
	 * and wake the loop if it is waiting. `func` is never called from inside
	 * this call (not even when it is made from the loop's thread), and
	 * posted functions run in the order they were posted. Returns 0, or -1
	 * (and then `func` will not be called).
	 *
	 * The caller must keep the system alive until `func` has run. Posted
	 * functions do not keep the loop running: a program that expects
	 * them must keep the loop alive itself, as it would to wait for a
	 * network event. A system without `post` cannot serve clients created
	 * with `thread_safe`.
	 */
	int (*post)(ProtobufCGrpcIoSystem *io, void (*func)(void *), void *data);

	/**
	 * Optional: run one iteration of the loop, dispatching what is due and
	 * ready, after waiting at most `timeout_ms` milliseconds for
	 * something to happen (0: do not wait, -1: no limit). Returns at once
	 * if the loop has nothing to wait for. A post() ends the wait.
	 *
	 * A system that has this lets its loop be run by different threads in
	 * turn: never by two at once, and whoever calls has synchronized with
	 * the one that ran it last. (The poll adapter has this, and runs the
	 * loop that sync clients share.)
	 */
	int (*run_once)(ProtobufCGrpcIoSystem *io, int timeout_ms);

	/**
	 * Optional: call `func(data)` once, from the loop's thread, at the next
	 * iteration hook (see add_iteration_hook): a one-shot hook. Called
	 * from the loop's thread, and `func` never runs inside this call. `func`
	 * may defer again, which takes effect at the next iteration, not this
	 * one. The order of several deferrals is not specified. Like
	 * `post`, a deferral does not keep the loop running. The caller keeps
	 * the system alive until `func` has run. Returns 0, or -1 (and then
	 * `func` will not be called).
	 *
	 * Call protobuf_c_grpc_io_defer(), not this member: it makes do with
	 * add_iteration_hook() for a system that has none.
	 */
	int (*defer)(ProtobufCGrpcIoSystem *io, void (*func)(void *), void *data);

	/**
	 * Optional: call `run(data)` on another thread, not the loop's, then
	 * `done(output, done_data)` from the loop's thread, where `output` is
	 * what `run` returned: for work that would block the loop. `done` is
	 * called exactly once and never inside this call; the caller keeps the
	 * system alive until then, and the loop running (whether the work
	 * itself keeps the loop alive depends on the system: libuv's does,
	 * `post`'s does not). Called from the loop's thread. Returns 0, or -1
	 * (and then neither function will be called).
	 *
	 * The libuv and GLib systems supply this from their own thread pools
	 * (uv_queue_work, GThreadPool). The poll, epoll and io_uring systems
	 * run a pool of protobuf-c-grpc-threadpool.h of their own, of the
	 * size given by their options' `thread_pool_size`. Other systems with
	 * `post` need not have it: call protobuf_c_grpc_io_run_in_background(),
	 * not this member, which then uses a process-wide pool.
	 */
	int (*run_in_background)(ProtobufCGrpcIoSystem *io,
				 void *(*run)(void *data), void *data,
				 void (*done)(void *output, void *done_data),
				 void *done_data);
	/**
	 * Optional (NULL: failures are reported without details). Describe an
	 * `error` that was passed to `connected` or `eof`: fill `out->adapter`,
	 * `out->operation` (only to say RESOLVE: left 0 otherwise), `out->os_errno`
	 * and `out->message` (written in `buf`, of `size` bytes, and valid as long
	 * as it is). Called from the loop's thread. Added after the members above:
	 * an implementation that predates it must have this zeroed.
	 */
	void (*describe_error)(ProtobufCGrpcIoSystem *io, int error,
			       ProtobufCGrpcIoFailure *out, size_t size,
			       char *buf);
	/**
	 * Optional (NULL: servers do not know their callers' addresses). The
	 * address of the other end of an accepted `stream`: store it in `*addr`
	 * and its length in `*len`, and return 0; -1 if it is not known. A
	 * Unix-domain peer has the family AF_UNIX and, usually, no path. Called
	 * from the loop's thread, from the `accepted` callback, before
	 * `stream_start`. Added after the members above: an implementation
	 * that predates it must have this zeroed. For a socket, an adapter
	 * calls protobuf_c_grpc_io_fd_peer_address().
	 */
	int (*stream_peer_address)(ProtobufCGrpcIoSystem *io, void *stream,
				   struct sockaddr_storage *addr, socklen_t *len);
};

/** getpeername() of a connected socket `fd`, for `stream_peer_address`. 0 or -1. */
int protobuf_c_grpc_io_fd_peer_address(int fd, struct sockaddr_storage *addr,
					socklen_t *len);

/**
 * Call `func(data)` once from the loop's thread at the next iteration hook, as
 * the `defer` member describes. Works on every system. Returns 0 or -1.
 */
int protobuf_c_grpc_io_defer(ProtobufCGrpcIoSystem *io, void (*func)(void *),
			      void *data);

/**
 * Run `run(data)` on a background thread, then `done(output, done_data)` on
 * the loop's thread, as the `run_in_background` member describes. Returns -1,
 * with nothing called, if the system has neither that member nor `post`.
 */
int protobuf_c_grpc_io_run_in_background(ProtobufCGrpcIoSystem *io,
					  void *(*run)(void *data), void *data,
					  void (*done)(void *output,
						       void *done_data),
					  void *done_data);

/* ------------------------------------------------------------------ */
/* Secure transport (TLS) */

/**
 * Whether a TLS server asks its clients for a certificate (mutual TLS). The
 * certificate must verify against the trust roots configured with the TLS
 * library (see the adapter headers); one that does not fails the handshake.
 */
typedef enum ProtobufCGrpcClientAuth {
	/** Do not ask: clients are anonymous at the TLS level (the default). */
	PROTOBUF_C_GRPC_CLIENT_AUTH_NONE = 0,
	/** Ask; a client without a certificate is let in (and has no peer
	 *  identity), one with a bad certificate is not. An authenticator can
	 *  then decide about the anonymous ones. */
	PROTOBUF_C_GRPC_CLIENT_AUTH_OPTIONAL = 1,
	/** Ask, and refuse clients without a valid certificate. */
	PROTOBUF_C_GRPC_CLIENT_AUTH_REQUIRED = 2
} ProtobufCGrpcClientAuth;

/**
 * What the identity of a verified peer certificate is, as reported through
 * ProtobufCGrpcSecureTransportVTable::peer_identity() and, on the server,
 * ProtobufCGrpcAuthCallInfo::peer.
 */
typedef enum ProtobufCGrpcPeerIdentity {
	/** The first URI subject alternative name (a SPIFFE ID, say), else
	 *  the first DNS name, else the first e-mail address, else the
	 *  certificate's common name (the default). */
	PROTOBUF_C_GRPC_PEER_IDENTITY_AUTO = 0,
	/** The subject's distinguished name, as in RFC 4514 ("CN=...,O=..."). */
	PROTOBUF_C_GRPC_PEER_IDENTITY_SUBJECT = 1,
	/** The SHA-256 fingerprint of the certificate, in lower case hex:
	 *  identifies one certificate, for pinning. */
	PROTOBUF_C_GRPC_PEER_IDENTITY_FINGERPRINT = 2
} ProtobufCGrpcPeerIdentity;

/**
 * Why a TLS session failed, as its TLS library says. A session that fails
 * reports this through ProtobufCGrpcSecureTransportVTable::failure(), and a
 * call that the failure ended carries it as a detail of its error, under
 * protobuf_c_grpc_tls_failure_key. All adapters use this one type, so a
 * program can tell what happened without knowing which library is under it:
 * `message` is for people, and `library` with `library_code` and `alert` are
 * for programs that know them.
 */
typedef struct ProtobufCGrpcTlsFailure {
	/** sizeof(ProtobufCGrpcTlsFailure). */
	size_t struct_size;
	/** The library: "openssl" or "gnutls". */
	const char *library;
	/**
	 * The library's own code: for OpenSSL the value of ERR_get_error() (which
	 * ERR_GET_LIB() and ERR_GET_REASON() take apart), for GnuTLS the negative
	 * GNUTLS_E_* return value. 0 if there is none.
	 */
	long library_code;
	/** What went wrong, in words: "certificate verify failed: self-signed
	 *  certificate in certificate chain", "tlsv1 alert unknown ca"... Never
	 *  holds keys or certificate contents. */
	const char *message;
	/** The number of the TLS alert that the peer sent to say why it ended the
	 *  session (RFC 8446 section 6: 42 bad_certificate, 48 unknown_ca, 116
	 *  certificate_required...), or -1 if it sent none. A peer that turns
	 *  our certificate down shows up here, since our own handshake may have
	 *  finished before it did. */
	int alert;
	/** True if the failure was in the handshake, false once it was done. */
	bool during_handshake;
} ProtobufCGrpcTlsFailure;

/**
 * Names the ProtobufCGrpcTlsFailure detail of a ProtobufCError:
 *
 *     const ProtobufCGrpcTlsFailure *f = protobuf_c_error_get_detail(
 *         error, &protobuf_c_grpc_tls_failure_key);
 *
 * The data belongs to the connection, and is valid only while the error is,
 * that is, during the callback it is passed to: copy what you keep.
 */
extern const ProtobufCErrorDetailKey protobuf_c_grpc_tls_failure_key;

/**
 * One TLS session, driven "sans-I/O" like the HTTP/2 engine: the core moves
 * bytes between the network and the session, and between the session and
 * HTTP/2. Derive from this struct; `vtable` must be the first member.
 */
typedef struct ProtobufCGrpcSecureTransportVTable
	ProtobufCGrpcSecureTransportVTable;
struct ProtobufCGrpcSecureTransportVTable {
	/** Bytes received from the network. Returns 0, or -1 on a fatal TLS
	 *  error (the connection must then be closed). */
	int (*feed_ciphertext)(ProtobufCGrpcSecureTransport *t,
			       size_t len, const uint8_t *data);
	/** Decrypted application data, if any. Returns the number of bytes
	 *  (0 if none is available now), or -1 when the session has failed
	 *  or been closed by the peer. */
	ssize_t (*read_plaintext)(ProtobufCGrpcSecureTransport *t,
				  size_t len, uint8_t *buf);
	/** Encrypt application data. The transport buffers as much as
	 *  needed; returns `len` or -1. Only called once the handshake is
	 *  complete. */
	ssize_t (*write_plaintext)(ProtobufCGrpcSecureTransport *t,
				   size_t len, const uint8_t *data);
	/** Bytes to send to the network (handshake messages and encrypted
	 *  data). Returns the number of bytes, 0 if none. */
	ssize_t (*read_ciphertext)(ProtobufCGrpcSecureTransport *t,
				   size_t len, uint8_t *buf);
	/** 1 when the handshake is complete, 0 while in progress, -1 if it
	 *  failed. */
	int (*handshake_state)(ProtobufCGrpcSecureTransport *t);
	/** The negotiated ALPN protocol (e.g. "h2"), or NULL. */
	const char *(*alpn)(ProtobufCGrpcSecureTransport *t);
	void (*destroy)(ProtobufCGrpcSecureTransport *t);
	/**
	 * Optional (NULL: no identities). The identity of the peer, as
	 * established by its certificate, or NULL: the peer presented none, it
	 * was not verified (a client that does not verify its server, say), or
	 * none could be derived from it. Called once the handshake is complete
	 * (handshake_state is 1); the string stays valid until `destroy`. See
	 * ProtobufCGrpcPeerIdentity for what the identity is.
	 */
	const char *(*peer_identity)(ProtobufCGrpcSecureTransport *t);
	/**
	 * Optional (NULL: no details). Why the session failed, once
	 * feed_ciphertext, read_plaintext, write_plaintext or handshake_state has
	 * said so; NULL if it has not failed, or only ended (the peer closed it
	 * properly). Valid until `destroy`. Added after the members above: an
	 * implementation that predates it must have this zeroed.
	 */
	const ProtobufCGrpcTlsFailure *(*failure)(ProtobufCGrpcSecureTransport *t);
};

struct ProtobufCGrpcSecureTransport {
	const ProtobufCGrpcSecureTransportVTable *vtable;
};

/** A factory of TLS sessions: typically wraps one TLS context. */
struct ProtobufCGrpcSecureTransportSystem {
	/** A session for an accepted connection. NULL on failure. */
	ProtobufCGrpcSecureTransport *(*new_server)(
		ProtobufCGrpcSecureTransportSystem *sts);
	/** A session for an outgoing connection to `server_name` (used for
	 *  SNI and certificate checks). May be NULL if the implementation
	 *  only supports servers. */
	ProtobufCGrpcSecureTransport *(*new_client)(
		ProtobufCGrpcSecureTransportSystem *sts,
		const char *server_name);
	/**
	 * Optional. Release one reference to the system, freeing it when the
	 * last one goes. Servers and clients call it when they are freed.
	 */
	void (*destroy)(ProtobufCGrpcSecureTransportSystem *sts);
	/**
	 * Optional. Take one reference. Servers and clients call it when
	 * they are created with the system as their `secure_transport`
	 * option, so one system can be shared. A system with a `ref` member
	 * is created "floating", as with g_object_ref_sink(): the first call
	 * claims its creation reference instead of adding one, so the
	 * creator never releases it, and a later call adds a reference. If
	 * nothing ever takes it, the creator frees it with `destroy`. A
	 * system without `ref` is instead owned by the first server or
	 * client it is given to, which calls `destroy` on it.
	 */
	void (*ref)(ProtobufCGrpcSecureTransportSystem *sts);
	/**
	 * Optional. Like `new_client`, but offering the one ALPN protocol
	 * `alpn` ("http/1.1", say) instead of "h2", for clients of other
	 * protocols than gRPC (such as protobuf-c-grpc-http1). Added after the
	 * members above: an implementation that predates it must have this
	 * zeroed.
	 */
	ProtobufCGrpcSecureTransport *(*new_client_alpn)(
		ProtobufCGrpcSecureTransportSystem *sts,
		const char *server_name, const char *alpn);
};

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_IO_H */
