/*
 * Validation of messages by the rules of protovalidate (buf.validate): what
 * the code made by protoc-gen-c-validate (validate/README.md) uses to report,
 * and what a program uses to read the report.
 *
 *     // person.proto: string name = 1 [(buf.validate.field).string.min_len = 1];
 *     ProtobufCValidation *v = protobuf_c_validation_new(0);
 *     if (example__person__validate(person, v) != 0) {
 *         char *text = protobuf_c_validation_to_string(v);
 *         fputs(text, stderr);               // "name: must be at least 1 characters (string.min_len)"
 *         free(text);
 *     }
 *     protobuf_c_validation_free(v);
 */
#ifndef PROTOBUF_C_VALIDATE_H
#define PROTOBUF_C_VALIDATE_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#include <protobuf-c/protobuf-c.h>

#ifdef __cplusplus
extern "C" {
#endif

/** One element of the path of a field: a name, or the subscript of the name before it. */
typedef enum {
	PROTOBUF_C_PATH_NAME,		/**< a field: `name` */
	PROTOBUF_C_PATH_INDEX,		/**< an item of a repeated field: `index` */
	PROTOBUF_C_PATH_KEY_STRING,	/**< an entry of a map with string keys: `key_string` */
	PROTOBUF_C_PATH_KEY_INT,	/**< ... with signed integer keys: `key_int` */
	PROTOBUF_C_PATH_KEY_UINT,	/**< ... with unsigned integer keys: `key_uint` */
	PROTOBUF_C_PATH_KEY_BOOL	/**< ... with bool keys: `key_int` is 0 or 1 */
} ProtobufCPathKind;

typedef struct ProtobufCPathElement {
	ProtobufCPathKind kind;
	const char *name;		/**< PATH_NAME and PATH_KEY_STRING (the key) */
	uint64_t index;			/**< PATH_INDEX, PATH_KEY_UINT */
	int64_t key_int;		/**< PATH_KEY_INT, PATH_KEY_BOOL */
} ProtobufCPathElement;

/** One rule that a message breaks. */
typedef struct ProtobufCViolation {
	/** The field, as a path: `name`, `address.street`, `phones[2].number`,
	 *  `labels["env"]` (a map's key), `ids[1]`; empty for the message itself. */
	char *field_path;
	/** The rule, as protovalidate names it: `string.min_len`, `int32.gt_lt`,
	 *  `required`, `repeated.unique`... */
	char *rule_id;
	/** The rule that is broken, as a path into the rules of the field, as
	 *  protovalidate's `Violation.rule` has it: `int32.gt` (for rule_id `int32.gt_lt`),
	 *  `map.keys.string.min_len`, `repeated.items.string.min_len`, `required`. */
	char *rule_path;
	/** A sentence for a person: `must be at least 3 characters`. */
	char *message;
	/** The path of the field in parts (the names and subscripts of field_path),
	 *  for a program that wants field numbers or its own format. */
	ProtobufCPathElement *path;
	size_t n_path;
	/** The rule is of the key of a map entry, not of its value. */
	int for_key;
} ProtobufCViolation;

/** What a validation found; made by protobuf_c_validation_new(). */
typedef struct ProtobufCValidation ProtobufCValidation;

/** Flags of protobuf_c_validation_new(). */
#define PROTOBUF_C_VALIDATION_FAIL_FAST 1	/**< stop at the first violation */

/** A report for one or more validations (NULL if memory is short). */
ProtobufCValidation *protobuf_c_validation_new(unsigned flags);
/** Forget the violations, to use the report again. */
void protobuf_c_validation_clear(ProtobufCValidation *v);
void protobuf_c_validation_free(ProtobufCValidation *v);

size_t protobuf_c_validation_n_violations(const ProtobufCValidation *v);
/** The `i`th violation, in the order found; valid until the report is cleared or freed. */
const ProtobufCViolation *protobuf_c_validation_violation(const ProtobufCValidation *v, size_t i);
/** True if memory was short at some point: the violations may be fewer than there were. */
int protobuf_c_validation_out_of_memory(const ProtobufCValidation *v);
/** One line for each violation (`field: message (rule_id)`); to give to free(). */
char *protobuf_c_validation_to_string(const ProtobufCValidation *v);

/**
 * The function that protoc-gen-c-validate makes for a message type: adds the
 * violations of `message` (and of the messages in it) to `v`, and returns 0 if
 * there are none (of this call's: `v` may have more from before), else -1.
 */
typedef int (*ProtobufCValidateFn)(const ProtobufCMessage *message, ProtobufCValidation *v);

/** An entry of the table that each generated file has (`<file>__validators`). */
typedef struct ProtobufCValidatorEntry {
	const ProtobufCMessageDescriptor *descriptor;
	ProtobufCValidateFn validate;
} ProtobufCValidatorEntry;

/** The validator of a message's type in `table`, or NULL. */
ProtobufCValidateFn protobuf_c_validator_find(const ProtobufCValidatorEntry *table, size_t n,
					      const ProtobufCMessageDescriptor *descriptor);

/* ---- for the generated code ---- */

void protobuf_c_validation_push_name(ProtobufCValidation *v, const char *name);
void protobuf_c_validation_push_index(ProtobufCValidation *v, size_t index);
void protobuf_c_validation_push_key_string(ProtobufCValidation *v, const char *key);
void protobuf_c_validation_push_key_int(ProtobufCValidation *v, int64_t key);
void protobuf_c_validation_push_key_uint(ProtobufCValidation *v, uint64_t key);
void protobuf_c_validation_push_key_bool(ProtobufCValidation *v, int key);
void protobuf_c_validation_pop(ProtobufCValidation *v);
/** Violations from now are of a map's key (`for_key`), until set to 0 again. */
void protobuf_c_validation_set_for_key(ProtobufCValidation *v, int for_key);
void protobuf_c_validation_add(ProtobufCValidation *v, const char *rule_id, const char *rule_path,
			       const char *message);
void protobuf_c_validation_addf(ProtobufCValidation *v, const char *rule_id, const char *rule_path,
				const char *fmt, ...) __attribute__((format(printf, 4, 5)));
/** Is it over: fail-fast, and a violation has been found. */
int protobuf_c_validation_stopped(const ProtobufCValidation *v);

/** Is `value` the default that protobuf-c puts in the field `id` of a message that does not set it? */
int protobuf_c_validate_is_default(const ProtobufCMessageDescriptor *d, unsigned id, const void *value);
/** The number of characters (code points) in a UTF-8 string. */
size_t protobuf_c_validate_utf8_length(const char *s);
int protobuf_c_validate_bytes_has_prefix(const ProtobufCBinaryData *d, const void *prefix, size_t n);
int protobuf_c_validate_bytes_has_suffix(const ProtobufCBinaryData *d, const void *suffix, size_t n);
int protobuf_c_validate_bytes_contains(const ProtobufCBinaryData *d, const void *needle, size_t n);
int protobuf_c_validate_bytes_equal(const ProtobufCBinaryData *d, const void *p, size_t n);
/** 1 if no two of the `n` values are equal (the values are not changed; O(n log n)). */
int protobuf_c_validate_unique_i32(const int32_t *a, size_t n);
int protobuf_c_validate_unique_u32(const uint32_t *a, size_t n);
int protobuf_c_validate_unique_i64(const int64_t *a, size_t n);
int protobuf_c_validate_unique_u64(const uint64_t *a, size_t n);
int protobuf_c_validate_unique_f32(const float *a, size_t n);
int protobuf_c_validate_unique_f64(const double *a, size_t n);
int protobuf_c_validate_unique_bool(const protobuf_c_boolean *a, size_t n);
int protobuf_c_validate_unique_string(char *const *a, size_t n);
int protobuf_c_validate_unique_bytes(const ProtobufCBinaryData *a, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_VALIDATE_H */
