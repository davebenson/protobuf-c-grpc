/*
 * Copyright (c) 2008-2025, Dave Benson and the protobuf-c authors.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 *     * Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 *
 *     * Redistributions in binary form must reproduce the above
 * copyright notice, this list of conditions and the following disclaimer
 * in the documentation and/or other materials provided with the
 * distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/* ProtobufCError: see protobuf-c-grpc-error.h. */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#include "protobuf-c-grpc-error.h"

void
protobuf_c_error_init(ProtobufCError *error)
{
	static const ProtobufCError nothing = PROTOBUF_C_ERROR_INIT;

	*error = nothing;
}

void
protobuf_c_error_clear(ProtobufCError *error)
{
	ProtobufCErrorDetail *detail = error->details;

	while (detail != NULL) {
		ProtobufCErrorDetail *next = detail->next;

		if (detail->key->destroy != NULL)
			detail->key->destroy(detail->key, detail->data);
		free(detail);
		detail = next;
	}
	if (error->flags & PROTOBUF_C_ERROR_FLAG_MESSAGE_OWNED)
		free((char *) error->message);
	protobuf_c_error_init(error);
}

void
protobuf_c_error_add_detail(ProtobufCError *error,
			    const ProtobufCErrorDetailKey *key, void *data)
{
	ProtobufCErrorDetail *detail = malloc(sizeof(*detail));

	if (detail == NULL) {
		if (key->destroy != NULL)
			key->destroy(key, data);
		return;
	}
	detail->key = key;
	detail->data = data;
	detail->next = error->details;
	detail->flags = 0;
	detail->reserved = NULL;
	error->details = detail;
}

int
protobuf_c_error_copy_details(ProtobufCError *dst, const ProtobufCError *src)
{
	ProtobufCErrorDetail **tail = &dst->details;
	const ProtobufCErrorDetail *d;

	while (*tail != NULL)
		tail = &(*tail)->next;
	for (d = src->details; d != NULL; d = d->next) {
		ProtobufCErrorDetail *n;
		void *data;

		if (d->key->copy == NULL)
			continue;
		data = d->key->copy(d->key, d->data);
		if (data == NULL)
			return -1;
		n = malloc(sizeof(*n));
		if (n == NULL) {
			if (d->key->destroy != NULL)
				d->key->destroy(d->key, data);
			return -1;
		}
		n->key = d->key;
		n->data = data;
		n->next = NULL;
		n->flags = 0;
		n->reserved = NULL;
		*tail = n;
		tail = &n->next;
	}
	return 0;
}

void *
protobuf_c_error_get_detail(const ProtobufCError *error,
			    const ProtobufCErrorDetailKey *key)
{
	const ProtobufCErrorDetail *detail;

	for (detail = error->details; detail != NULL; detail = detail->next)
		if (detail->key == key)
			return detail->data;
	return NULL;
}

/* ---- the detail of a TLS failure ---- */

#include <stdio.h>
#include "protobuf-c-grpc-io.h"

static void
tls_failure_to_string(const ProtobufCErrorDetailKey *key, const void *data,
		      ProtobufCBuffer *out)
{
	const ProtobufCGrpcTlsFailure *f = data;
	char text[512];
	int n;

	(void) key;
	n = snprintf(text, sizeof text, "%s: %s (code %ld", f->library,
		     f->message != NULL ? f->message : "?", f->library_code);
	if (f->alert >= 0 && n > 0 && (size_t) n < sizeof text)
		n += snprintf(text + n, sizeof text - (size_t) n, ", peer alert %d", f->alert);
	if (n > 0 && (size_t) n < sizeof text)
		n += snprintf(text + n, sizeof text - (size_t) n, "%s)",
			      f->during_handshake ? ", in the handshake" : "");
	if (n > 0)
		out->append(out, (size_t) n < sizeof text ? (size_t) n : sizeof text - 1,
			    (const uint8_t *) text);
}

const ProtobufCErrorDetailKey protobuf_c_grpc_tls_failure_key = {
	"tls-failure", NULL, tls_failure_to_string, 0, NULL, NULL
};

/* ---- the detail of an I/O failure ---- */

#include <errno.h>
#include <netdb.h>
#include <string.h>

static const char *
io_operation_name(int op)
{
	switch (op) {
	case PROTOBUF_C_GRPC_IO_RESOLVE: return "resolving";
	case PROTOBUF_C_GRPC_IO_CONNECT: return "connecting";
	case PROTOBUF_C_GRPC_IO_READ: return "reading";
	default: return "?";
	}
}

static void
io_failure_to_string(const ProtobufCErrorDetailKey *key, const void *data,
		     ProtobufCBuffer *out)
{
	const ProtobufCGrpcIoFailure *f = data;
	char text[512];
	int n;

	(void) key;
	n = snprintf(text, sizeof text, "%s: %s %s%s%.0u: %s (code %d, errno %d)",
		     f->adapter != NULL ? f->adapter : "io", io_operation_name(f->operation),
		     f->host != NULL ? f->host : "?", f->port != 0 ? ":" : "", f->port,
		     f->message != NULL ? f->message : "?", f->code, f->os_errno);
	if (n > 0)
		out->append(out, (size_t) n < sizeof text ? (size_t) n : sizeof text - 1,
			    (const uint8_t *) text);
}

const ProtobufCErrorDetailKey protobuf_c_grpc_io_failure_key = {
	"io-failure", NULL, io_failure_to_string, 0, NULL, NULL
};

void
protobuf_c_grpc_io_describe_posix_error(const char *adapter, int error,
					 ProtobufCGrpcIoFailure *out, size_t size,
					 char *buf)
{
	out->adapter = adapter;
	out->code = error;
	out->message = buf;
	if (error <= -1000) {
		/* a resolver error: the sign of EAI_* differs between systems */
		int mag = -(error + 1000);

		out->operation = PROTOBUF_C_GRPC_IO_RESOLVE;
		out->os_errno = 0;
		snprintf(buf, size, "%s", gai_strerror(EAI_NONAME < 0 ? -mag : mag));
	} else {
		out->os_errno = error;
		snprintf(buf, size, "%s", strerror(error));
	}
}

/* ---- why a connection failed, for the calls it ends ---- */

#include "protobuf-c-grpc-internal.h"

static void
failure_update_text(ProtobufCGrpc__Failure *f)
{
	if (f->has_tls)
		snprintf(f->text, sizeof f->text, "connection closed: TLS %s: %s",
			 f->tls.during_handshake ? "handshake failed" : "failed",
			 f->tls_message);
	else if (f->has_io && f->io.operation == PROTOBUF_C_GRPC_IO_READ)
		snprintf(f->text, sizeof f->text, "connection closed: %s", f->io_message);
	else if (f->has_io && f->io.port != 0)
		snprintf(f->text, sizeof f->text, "could not connect to %s:%u: %s",
			 f->io_host, f->io.port, f->io_message);
	else if (f->has_io)
		snprintf(f->text, sizeof f->text, "could not connect to %s: %s",
			 f->io_host, f->io_message);
}

void
protobuf_c_grpc__failure_set_tls(ProtobufCGrpc__Failure *f,
				  const ProtobufCGrpcTlsFailure *tls)
{
	if (f->has_tls)
		return;
	f->has_tls = true;
	snprintf(f->tls_library, sizeof f->tls_library, "%s",
		 tls->library != NULL ? tls->library : "tls");
	snprintf(f->tls_message, sizeof f->tls_message, "%s",
		 tls->message != NULL ? tls->message : "failed");
	f->tls = *tls;
	f->tls.struct_size = sizeof f->tls;
	f->tls.library = f->tls_library;
	f->tls.message = f->tls_message;
	failure_update_text(f);
}

void
protobuf_c_grpc__failure_set_io(ProtobufCGrpc__Failure *f,
				 const ProtobufCGrpcIoFailure *io)
{
	if (f->has_io)
		return;
	f->has_io = true;
	snprintf(f->io_adapter, sizeof f->io_adapter, "%s",
		 io->adapter != NULL ? io->adapter : "io");
	snprintf(f->io_message, sizeof f->io_message, "%s",
		 io->message != NULL ? io->message : "failed");
	snprintf(f->io_host, sizeof f->io_host, "%s", io->host != NULL ? io->host : "");
	f->io = *io;
	f->io.struct_size = sizeof f->io;
	f->io.adapter = f->io_adapter;
	f->io.message = f->io_message;
	f->io.host = f->io_host;
	failure_update_text(f);
}

void
protobuf_c_grpc__failure_describe_io(ProtobufCGrpc__Failure *f,
				      ProtobufCGrpcIoSystem *io, int error,
				      ProtobufCGrpcIoOperation operation,
				      const char *host, unsigned port)
{
	ProtobufCGrpcIoFailure d;
	char buf[160];

	if (f->has_io || error == 0)
		return;
	memset(&d, 0, sizeof d);
	d.struct_size = sizeof d;
	if (io != NULL && io->describe_error != NULL) {
		io->describe_error(io, error, &d, sizeof buf, buf);
	} else {
		d.adapter = "io";
		d.code = error;
		d.os_errno = error > 0 ? error : 0;
		snprintf(buf, sizeof buf, "error %d", error);
		d.message = buf;
	}
	if (d.operation == 0)
		d.operation = operation;
	d.host = host;
	d.port = port;
	protobuf_c_grpc__failure_set_io(f, &d);
}

void
protobuf_c_grpc__failure_set_connect_timeout(ProtobufCGrpc__Failure *f,
					      const char *host, unsigned port)
{
	ProtobufCGrpcIoFailure d;

	memset(&d, 0, sizeof d);
	d.struct_size = sizeof d;
	d.adapter = "client";
	d.operation = PROTOBUF_C_GRPC_IO_CONNECT;
	d.os_errno = ETIMEDOUT;
	d.message = "the connection attempt timed out";
	d.host = host;
	d.port = port;
	protobuf_c_grpc__failure_set_io(f, &d);
}

void
protobuf_c_grpc__failure_copy(ProtobufCGrpc__Failure *to,
			       const ProtobufCGrpc__Failure *from)
{
	memset(to, 0, sizeof *to);
	if (from->has_tls)
		protobuf_c_grpc__failure_set_tls(to, &from->tls);
	if (from->has_io)
		protobuf_c_grpc__failure_set_io(to, &from->io);
}

void
protobuf_c_grpc__error_add_failure(ProtobufCError *error,
				    const ProtobufCGrpc__Failure *f)
{
	/* the data is the failure's own: the keys have no destroy */
	if (f->has_io)
		protobuf_c_error_add_detail(error, &protobuf_c_grpc_io_failure_key,
					    (void *) &f->io);
	if (f->has_tls)
		protobuf_c_error_add_detail(error, &protobuf_c_grpc_tls_failure_key,
					    (void *) &f->tls);
}

void
protobuf_c_grpc__error_set(ProtobufCError *error, ProtobufCErrorCode code,
			    const char *format, ...)
{
	char text[512];
	va_list args;
	char *message;

	if (error == NULL)
		return;
	va_start(args, format);
	vsnprintf(text, sizeof text, format, args);
	va_end(args);
	protobuf_c_error_init(error);
	error->code = code;
	message = strdup(text);
	if (message != NULL) {
		error->message = message;
		error->flags = PROTOBUF_C_ERROR_FLAG_MESSAGE_OWNED;
	} else {
		error->message = "out of memory";
	}
}

void
protobuf_c_grpc__fatal(const char *what, ProtobufCError *error)
{
	fprintf(stderr, "protobuf-c-grpc: %s: %s\n", what,
		error->message != NULL ? error->message : "failed");
	exit(1);
}
