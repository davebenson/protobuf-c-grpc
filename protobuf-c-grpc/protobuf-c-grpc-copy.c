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

/* A copy of a message in one allocation (see protobuf-c-grpc-internal.h). */

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <protobuf-c/protobuf-c.h>

#include "protobuf-c-grpc-internal.h"

#define ASSERT_IS_MESSAGE(message) \
	assert((message)->descriptor != NULL && (message)->descriptor->magic == PROTOBUF_C__MESSAGE_DESCRIPTOR_MAGIC)

#define STRUCT_MEMBER_P(struct_p, struct_offset) \
    ((void *) ((uint8_t *) (struct_p) + (struct_offset)))
#define STRUCT_MEMBER(member_type, struct_p, struct_offset) \
    (*(member_type *) STRUCT_MEMBER_P((struct_p), (struct_offset)))

static inline ProtobufCType
field_type(const ProtobufCFieldDescriptor *field)
{
	return field->type;
}

static size_t
sizeof_elt_in_repeated_array(ProtobufCType type)
{
	switch (type) {
	case PROTOBUF_C_TYPE_SINT32:
	case PROTOBUF_C_TYPE_INT32:
	case PROTOBUF_C_TYPE_UINT32:
	case PROTOBUF_C_TYPE_SFIXED32:
	case PROTOBUF_C_TYPE_FIXED32:
	case PROTOBUF_C_TYPE_FLOAT:
	case PROTOBUF_C_TYPE_ENUM:
		return 4;
	case PROTOBUF_C_TYPE_SINT64:
	case PROTOBUF_C_TYPE_INT64:
	case PROTOBUF_C_TYPE_UINT64:
	case PROTOBUF_C_TYPE_SFIXED64:
	case PROTOBUF_C_TYPE_FIXED64:
	case PROTOBUF_C_TYPE_DOUBLE:
		return 8;
	case PROTOBUF_C_TYPE_BOOL:
		return sizeof(protobuf_c_boolean);
	case PROTOBUF_C_TYPE_STRING:
	case PROTOBUF_C_TYPE_MESSAGE:
		return sizeof(void *);
	case PROTOBUF_C_TYPE_BYTES:
		return sizeof(ProtobufCBinaryData);
	}
	assert(0);
	return 0;
}

static inline protobuf_c_boolean
bytes_are_owned(const ProtobufCBinaryData *bd, const void *default_value)
{
	const ProtobufCBinaryData *def = default_value;

	return bd->data != NULL &&
	       bd->data != (const uint8_t *) protobuf_c_empty_string &&
	       (def == NULL || bd->data != def->data);
}

/*
 * Contiguous copies. A message and everything it owns (what
 * protobuf_c_message_free_unpacked() would free) are laid out in one block:
 * the message first, then its pieces, each followed by what it owns in turn.
 * Every piece is rounded up to CONTIGUOUS_ALIGN, so each begins aligned and
 * the size is the sum of the pieces, in any order. What is not owned (static
 * defaults and protobuf_c_empty_string) is pointed to, not copied.
 *
 * get_contiguous_message_size() and pack_contiguous() must visit the same
 * pieces.
 */
typedef union {
	void *p;
	size_t z;
	uint64_t u;
	double d;
} ContiguousAlign;

#define CONTIGUOUS_ALIGN	sizeof(ContiguousAlign)

static inline size_t
contiguous_round(size_t n)
{
	return (n + CONTIGUOUS_ALIGN - 1) / CONTIGUOUS_ALIGN * CONTIGUOUS_ALIGN;
}

/* Is the string, or the data of the bytes, of a singular field one that the
 * message owns? (An element of a repeated field is, unless NULL.) */
static inline protobuf_c_boolean
string_is_owned(const char *s, const void *default_value)
{
	return s != NULL && s != default_value && s != protobuf_c_empty_string;
}

static size_t
get_contiguous_message_size(const ProtobufCMessage *message)
{
	const ProtobufCMessageDescriptor *desc = message->descriptor;
	size_t size = contiguous_round(desc->sizeof_message);
	unsigned f, i;

	ASSERT_IS_MESSAGE(message);
	for (f = 0; f < desc->n_fields; f++) {
		const ProtobufCFieldDescriptor *field = desc->fields + f;
		ProtobufCType type = field_type(field);
		const void *member = STRUCT_MEMBER_P(message, field->offset);

		if ((field->flags & PROTOBUF_C_FIELD_FLAG_ONEOF) &&
		    field->id != STRUCT_MEMBER(uint32_t, message, field->quantifier_offset))
			continue;	/* not the selected member of its oneof */

		if (field->label == PROTOBUF_C_LABEL_REPEATED) {
			size_t n = STRUCT_MEMBER(size_t, message, field->quantifier_offset);
			const void *arr = *(void *const *) member;

			if (n == 0 || arr == NULL)
				continue;
			size += contiguous_round(n * sizeof_elt_in_repeated_array(type));
			for (i = 0; i < n; i++) {
				if (type == PROTOBUF_C_TYPE_STRING) {
					const char *s = ((char *const *) arr)[i];

					if (string_is_owned(s, NULL))
						size += contiguous_round(strlen(s) + 1);
				} else if (type == PROTOBUF_C_TYPE_BYTES) {
					size += contiguous_round(((const ProtobufCBinaryData *) arr)[i].len);
				} else if (type == PROTOBUF_C_TYPE_MESSAGE) {
					const ProtobufCMessage *sub = ((ProtobufCMessage *const *) arr)[i];

					if (sub != NULL)
						size += get_contiguous_message_size(sub);
				}
			}
		} else if (type == PROTOBUF_C_TYPE_STRING) {
			const char *s = *(char *const *) member;

			if (string_is_owned(s, field->default_value))
				size += contiguous_round(strlen(s) + 1);
		} else if (type == PROTOBUF_C_TYPE_BYTES) {
			const ProtobufCBinaryData *bd = member;

			if (bytes_are_owned(bd, field->default_value))
				size += contiguous_round(bd->len);
		} else if (type == PROTOBUF_C_TYPE_MESSAGE) {
			const ProtobufCMessage *sub = *(ProtobufCMessage *const *) member;

			if (sub != NULL && sub != field->default_value)
				size += get_contiguous_message_size(sub);
		}
	}

	if (message->n_unknown_fields > 0) {
		size += contiguous_round(message->n_unknown_fields *
					 sizeof(ProtobufCMessageUnknownField));
		for (i = 0; i < message->n_unknown_fields; i++)
			size += contiguous_round(message->unknown_fields[i].len);
	}
	return size;
}

/* Take the next piece of the block: `len` bytes, copied from `data`. */
static void *
contiguous_append(uint8_t *output_buffer, size_t *used, const void *data, size_t len)
{
	void *rv;

	if (len == 0)
		return NULL;
	rv = output_buffer + *used;
	memcpy(rv, data, len);
	*used += contiguous_round(len);
	return rv;
}

/*
 * Copy the message into `output_buffer`, which is aligned as an allocation is
 * and has the get_contiguous_message_size() bytes; the copy is at its start.
 * Returns the number of bytes used.
 */
static size_t
pack_contiguous(const ProtobufCMessage *message, uint8_t *output_buffer)
{
	const ProtobufCMessageDescriptor *desc = message->descriptor;
	ProtobufCMessage *copy = (ProtobufCMessage *) output_buffer;
	size_t used = 0;
	unsigned f, i;

	/* everything that is not a pointer is right already */
	contiguous_append(output_buffer, &used, message, desc->sizeof_message);

	for (f = 0; f < desc->n_fields; f++) {
		const ProtobufCFieldDescriptor *field = desc->fields + f;
		ProtobufCType type = field_type(field);
		void *member = STRUCT_MEMBER_P(copy, field->offset);

		if ((field->flags & PROTOBUF_C_FIELD_FLAG_ONEOF) &&
		    field->id != STRUCT_MEMBER(uint32_t, copy, field->quantifier_offset))
			continue;

		if (field->label == PROTOBUF_C_LABEL_REPEATED) {
			size_t n = STRUCT_MEMBER(size_t, copy, field->quantifier_offset);
			void *arr = *(void **) member;

			if (n == 0 || arr == NULL) {
				*(void **) member = NULL;
				continue;
			}
			arr = contiguous_append(output_buffer, &used, arr,
						n * sizeof_elt_in_repeated_array(type));
			*(void **) member = arr;
			for (i = 0; i < n; i++) {
				if (type == PROTOBUF_C_TYPE_STRING) {
					char **s = (char **) arr + i;

					if (string_is_owned(*s, NULL))
						*s = contiguous_append(output_buffer, &used,
								       *s, strlen(*s) + 1);
				} else if (type == PROTOBUF_C_TYPE_BYTES) {
					ProtobufCBinaryData *bd = (ProtobufCBinaryData *) arr + i;

					bd->data = contiguous_append(output_buffer, &used,
								     bd->data, bd->len);
				} else if (type == PROTOBUF_C_TYPE_MESSAGE) {
					ProtobufCMessage **sub = (ProtobufCMessage **) arr + i;

					if (*sub != NULL) {
						uint8_t *at = output_buffer + used;

						used += pack_contiguous(*sub, at);
						*sub = (ProtobufCMessage *) at;
					}
				}
			}
		} else if (type == PROTOBUF_C_TYPE_STRING) {
			char **s = member;

			if (string_is_owned(*s, field->default_value))
				*s = contiguous_append(output_buffer, &used, *s, strlen(*s) + 1);
		} else if (type == PROTOBUF_C_TYPE_BYTES) {
			ProtobufCBinaryData *bd = member;

			if (bytes_are_owned(bd, field->default_value))
				bd->data = contiguous_append(output_buffer, &used, bd->data, bd->len);
		} else if (type == PROTOBUF_C_TYPE_MESSAGE) {
			ProtobufCMessage **sub = member;

			if (*sub != NULL && *sub != field->default_value) {
				uint8_t *at = output_buffer + used;

				used += pack_contiguous(*sub, at);
				*sub = (ProtobufCMessage *) at;
			}
		}
	}

	copy->unknown_fields = contiguous_append(output_buffer, &used, message->unknown_fields,
		message->n_unknown_fields * sizeof(ProtobufCMessageUnknownField));
	for (i = 0; i < copy->n_unknown_fields; i++)
		copy->unknown_fields[i].data =
			contiguous_append(output_buffer, &used, copy->unknown_fields[i].data,
					  copy->unknown_fields[i].len);
	return used;
}

/*
 * Zero bytes before the message, so that the pointer to it is not the one that
 * was allocated: a program that gives a copy to
 * protobuf_c_message_free_unpacked(), which is wrong, is stopped by the
 * allocator (the zeros are where glibc looks for the size of a block) rather
 * than freeing it and going on. What it may do to the heap before that, on the
 * pieces inside the block, a memory checker will report.
 */
#define PREFIX	16	/* keeps the message aligned as an allocation is */

ProtobufCMessage *
protobuf_c_grpc_message_copy(const ProtobufCMessage *message,
				   ProtobufCAllocator *allocator)
{
	uint8_t *rv;
	size_t size, used;

	if (message == NULL)
		return NULL;
	size = get_contiguous_message_size(message);
	rv = allocator != NULL ? allocator->alloc(allocator->allocator_data, PREFIX + size)
			       : malloc(PREFIX + size);
	if (rv == NULL)
		return NULL;
	memset(rv, 0, PREFIX);
	used = pack_contiguous(message, rv + PREFIX);
	assert(used == size);
	(void) used;
	return (ProtobufCMessage *) (rv + PREFIX);
}

void
protobuf_c_grpc_message_copy_free(ProtobufCMessage *copy, ProtobufCAllocator *allocator)
{
	if (copy == NULL)
		return;
	if (allocator != NULL)
		allocator->free(allocator->allocator_data, (uint8_t *) copy - PREFIX);
	else
		free((uint8_t *) copy - PREFIX);
}
