/*
 * The validators that protoc-gen-c-validate makes for rules.proto, rules2.proto
 * (proto2) and rules3.proto (an edition): a valid message, then one rule broken
 * at a time, and what is reported (the path of the field and the rule's id).
 */
#include "t/test-assert.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rules.validate.pb-c.h"
#include "rules2.validate.pb-c.h"
#include "rules3.validate.pb-c.h"

static ProtobufCValidation *V;
static unsigned flags;

/* "path:rule path:rule", as found; for_key violations have a `key:` in front of the rule */
static char *
summary(ProtobufCValidation *v)
{
	size_t i, n = protobuf_c_validation_n_violations(v);
	char *out = calloc(1, 4096);

	for (i = 0; i < n; i++) {
		const ProtobufCViolation *x = protobuf_c_validation_violation(v, i);

		sprintf(out + strlen(out), "%s%s:%s%s", i ? " " : "", x->field_path,
			x->for_key ? "key:" : "", x->rule_id);
	}
	return out;
}

#define EXPECT(call, want) do { \
		char *got_; \
		int rv_; \
		protobuf_c_validation_clear(V); \
		rv_ = (call); \
		got_ = summary(V); \
		if (strcmp(got_, (want)) != 0) { \
			fprintf(stderr, "%s:%d: wanted [%s], got [%s]\n", __FILE__, __LINE__, (want), got_); \
			test_assert(0); \
		} \
		test_assert((rv_ == 0) == (want[0] == 0)); \
		free(got_); \
	} while (0)

/* the rule's path of the first violation, and the parts of the field's path */
#define EXPECT_RULE_PATH(want) do { \
		const ProtobufCViolation *x_ = protobuf_c_validation_violation(V, 0); \
		if (strcmp(x_->rule_path, (want)) != 0) { \
			fprintf(stderr, "%s:%d: rule path wanted [%s], got [%s]\n", __FILE__, __LINE__, (want), x_->rule_path); \
			test_assert(0); \
		} \
	} while (0)

#define CHECK_PERSON(p, want) EXPECT(validatetest__person__validate(&(p), V), want)

/* ---- a valid Person, to break ---- */

typedef struct {
	Validatetest__Person p;
	Validatetest__Address addr, skipped;
	char *tags[4];
	Validatetest__Person__LimitsEntry e0, e1, e2, *entries[3];
	int32_t nums[1000];
	uint8_t token[8];
} Valid;

static void
make_valid(Valid *x)
{
	validatetest__person__init(&x->p);
	validatetest__address__init(&x->addr);
	validatetest__address__init(&x->skipped);
	x->addr.street = "main";
	x->addr.zip = "12345";
	x->skipped.street = "";			/* broken, but the field says to ignore it */
	x->skipped.zip = "no";
	x->p.name = "alice";
	x->p.age = 30;
	x->p._nick_case = 4;
	x->p.nick = "x-al";
	x->p.address = &x->addr;
	x->tags[0] = "ab";
	x->tags[1] = "cd";
	x->p.n_tags = 2;
	x->p.tags = x->tags;
	validatetest__person__limits_entry__init(&x->e0);
	validatetest__person__limits_entry__init(&x->e1);
	validatetest__person__limits_entry__init(&x->e2);
	x->e0.key = "a"; x->e0.value = 1;
	x->e1.key = "b"; x->e1.value = 2;
	x->e2.key = "c"; x->e2.value = 3;
	x->entries[0] = &x->e0; x->entries[1] = &x->e1; x->entries[2] = &x->e2;
	x->p.n_limits = 2;
	x->p.limits = x->entries;
	x->p.level = VALIDATETEST__LEVEL__HIGH;
	memcpy(x->token, "\x01" "abcd", 5);
	x->p.token.len = 5;
	x->p.token.data = x->token;
	x->p.contact_case = 10;
	x->p.email = "a@b.c";
	x->p.ratio = 0.5;
	x->p.flag = 1;
	x->p.outside = 4;
	x->p.big = 2;
	x->p.u = 50;
	x->p.f = 1.5f;
	x->p.maybe = "";
	x->nums[0] = 1; x->nums[1] = 2; x->nums[2] = 3;
	x->p.n_nums = 3;
	x->p.nums = x->nums;
	x->p.word = "xab!";
	x->p.skipped = &x->skipped;
}

static void
test_person(void)
{
	static Valid x;
	size_t i;

	make_valid(&x);
	CHECK_PERSON(x.p, "");

	/* strings: characters, not bytes */
	x.p.name = "a";
	CHECK_PERSON(x.p, "name:string.min_len");
	x.p.name = "abcdefghijk";
	CHECK_PERSON(x.p, "name:string.max_len");
	x.p.name = "\xc3\xa9\xc3\xa9\xc3\xa9";		/* three characters, six bytes */
	CHECK_PERSON(x.p, "");
	x.p.name = NULL;				/* no string: an empty one */
	CHECK_PERSON(x.p, "name:string.min_len");
	x.p.name = "alice";

	/* a range, both ends in */
	x.p.age = -1;
	CHECK_PERSON(x.p, "age:int32.gte_lte");
	EXPECT_RULE_PATH("int32.gte");
	x.p.age = 151;
	CHECK_PERSON(x.p, "age:int32.gte_lte");
	x.p.age = 0;
	CHECK_PERSON(x.p, "");
	x.p.age = 150;
	CHECK_PERSON(x.p, "");
	x.p.age = 30;

	/* a proto3 optional: the rule is for when it is set (its case says so) */
	x.p._score_case = 3;
	x.p.score = 5;
	CHECK_PERSON(x.p, "score:int32.gt");
	x.p.score = 11;
	CHECK_PERSON(x.p, "");
	x.p._score_case = 0;
	x.p.score = 5;
	CHECK_PERSON(x.p, "");

	/* required, on a field with presence; and its rule when set */
	x.p._nick_case = 0;
	CHECK_PERSON(x.p, "nick:required");
	x.p._nick_case = 4;
	x.p.nick = "y";
	CHECK_PERSON(x.p, "nick:string.prefix");
	x.p.nick = "x-al";

	/* a message that is required, and the rules of the message in it, with the path */
	x.p.address = NULL;
	CHECK_PERSON(x.p, "address:required");
	x.p.address = &x.addr;
	x.addr.zip = "123";
	CHECK_PERSON(x.p, "address.zip:string.len");
	x.addr.zip = "12345";

	/* a list */
	x.p.n_tags = 0;
	CHECK_PERSON(x.p, "tags:repeated.min_items");
	x.tags[2] = "ef"; x.tags[3] = "gh";
	x.p.n_tags = 4;
	CHECK_PERSON(x.p, "tags:repeated.max_items");
	x.tags[1] = "ab";
	x.p.n_tags = 2;
	CHECK_PERSON(x.p, "tags:repeated.unique");
	x.tags[1] = "a";
	CHECK_PERSON(x.p, "tags[1]:string.min_len");
	EXPECT_RULE_PATH("repeated.items.string.min_len");
	{
		const ProtobufCViolation *x_ = protobuf_c_validation_violation(V, 0);

		test_assert(x_->n_path == 2);
		test_assert(x_->path[0].kind == PROTOBUF_C_PATH_NAME && strcmp(x_->path[0].name, "tags") == 0);
		test_assert(x_->path[1].kind == PROTOBUF_C_PATH_INDEX && x_->path[1].index == 1);
	}
	x.tags[1] = "cd";
	x.p.n_tags = 2;

	/* a map: how many, its keys (for_key), its values (by key) */
	x.p.n_limits = 3;
	CHECK_PERSON(x.p, "limits:map.max_pairs");
	x.p.n_limits = 2;
	x.e1.key = "";
	CHECK_PERSON(x.p, "limits[\"\"]:key:string.min_len");
	EXPECT_RULE_PATH("map.keys.string.min_len");
	x.e1.key = "b";
	x.e1.value = 0;
	CHECK_PERSON(x.p, "limits[\"b\"]:int32.gt");
	EXPECT_RULE_PATH("map.values.int32.gt");
	x.e1.value = 2;

	/* an enum */
	x.p.level = (Validatetest__Level) 7;
	CHECK_PERSON(x.p, "level:enum.defined_only");
	x.p.level = VALIDATETEST__LEVEL__LEVEL_UNSPECIFIED;
	CHECK_PERSON(x.p, "level:enum.not_in");
	x.p.level = VALIDATETEST__LEVEL__LOW;

	/* bytes */
	x.p.token.len = 3;
	CHECK_PERSON(x.p, "token:bytes.min_len");
	memcpy(x.token, "abcd", 4);
	x.p.token.len = 4;
	CHECK_PERSON(x.p, "token:bytes.prefix");
	memcpy(x.token, "\x01" "abcd", 5);
	x.p.token.len = 5;

	/* a oneof that is required, and a rule of one of its fields */
	x.p.contact_case = 0;
	CHECK_PERSON(x.p, "contact:required");
	x.p.contact_case = 11;
	x.p.phone = "123";
	CHECK_PERSON(x.p, "phone:string.min_len");
	x.p.phone = "12345";
	CHECK_PERSON(x.p, "");
	x.p.contact_case = 10;

	/* doubles: an open range; NaN is outside every range */
	x.p.ratio = 0;
	CHECK_PERSON(x.p, "ratio:double.gt_lt");
	x.p.ratio = 1;
	CHECK_PERSON(x.p, "ratio:double.gt_lt");
	x.p.ratio = NAN;
	CHECK_PERSON(x.p, "ratio:double.gt_lt");
	x.p.ratio = 0.5;

	x.p.flag = 0;
	CHECK_PERSON(x.p, "flag:bool.const");
	x.p.flag = 1;

	/* gt above lt: the value must be outside [lt, gt] */
	x.p.outside = 7;
	CHECK_PERSON(x.p, "outside:int32.gt_lt_exclusive");
	x.p.outside = 5;
	CHECK_PERSON(x.p, "outside:int32.gt_lt_exclusive");
	x.p.outside = 10;
	CHECK_PERSON(x.p, "outside:int32.gt_lt_exclusive");
	x.p.outside = 11;
	CHECK_PERSON(x.p, "");
	x.p.outside = 4;

	x.p.big = 4;
	CHECK_PERSON(x.p, "big:int64.in");
	x.p.big = 2;
	x.p.u = 101;
	CHECK_PERSON(x.p, "u:uint32.lte");
	x.p.u = 50;
	x.p.f = INFINITY;
	CHECK_PERSON(x.p, "f:float.finite");
	x.p.f = NAN;
	CHECK_PERSON(x.p, "f:float.finite");
	x.p.f = 1.5f;

	/* ignore if zero: empty is fine, a value is checked */
	x.p.maybe = "ab";
	CHECK_PERSON(x.p, "maybe:string.min_len");
	x.p.maybe = "abc";
	CHECK_PERSON(x.p, "");
	x.p.maybe = "";

	/* unique, of numbers: a duplicate, and a long list of none (not O(n^2)) */
	x.nums[2] = 1;
	CHECK_PERSON(x.p, "nums:repeated.unique");
	for (i = 0; i < 1000; i++)
		x.nums[i] = (int32_t) i;
	x.p.n_nums = 1000;
	CHECK_PERSON(x.p, "");
	x.nums[999] = 0;
	CHECK_PERSON(x.p, "nums:repeated.unique");
	x.p.n_nums = 3;
	x.nums[0] = 1; x.nums[1] = 2; x.nums[2] = 3;

	/* contains, not_contains, suffix */
	x.p.word = "xab";
	CHECK_PERSON(x.p, "word:string.suffix");
	x.p.word = "zzab!";
	CHECK_PERSON(x.p, "word:string.not_contains");
	x.p.word = "xyz!";
	CHECK_PERSON(x.p, "word:string.contains");
	x.p.word = "xab!";

	/* more than one, in the order of the fields; and fail-fast stops at the first */
	x.p.name = "a";
	x.p.age = 200;
	x.p.flag = 0;
	CHECK_PERSON(x.p, "name:string.min_len age:int32.gte_lte flag:bool.const");
	{
		ProtobufCValidation *ff = protobuf_c_validation_new(PROTOBUF_C_VALIDATION_FAIL_FAST);
		char *s;

		test_assert(validatetest__person__validate(&x.p, ff) == -1);
		s = summary(ff);
		test_assert(strcmp(s, "name:string.min_len") == 0);
		free(s);
		protobuf_c_validation_free(ff);
	}
	{
		char *text = protobuf_c_validation_to_string(V);

		test_assert(strstr(text, "name: must be at least 2 characters (string.min_len)\n") != NULL);
		free(text);
	}
	puts("validate: person ok");
}

static void
test_ranges(void)
{
	Validatetest__Ranges r;

	validatetest__ranges__init(&r);
	/* all zero: closed, half, half2, open, rev_gte_lte and only_gte hold or not by their rules */
	r.closed = 1; r.half = 5; r.half2 = 5; r.open = 5;
	r.rev_gte_lte = 1;
	r.only_lt = -1; r.only_gte = 0;
	r.min = 0; r.big = 0; r.d = 1.0; r.dconst = 2.5;
	EXPECT(validatetest__ranges__validate(&r, V), "");
	r.closed = 0;
	EXPECT(validatetest__ranges__validate(&r, V), "closed:int32.gte_lte");
	r.closed = 9;
	EXPECT(validatetest__ranges__validate(&r, V), "");
	r.closed = 10;
	EXPECT(validatetest__ranges__validate(&r, V), "closed:int32.gte_lte");
	r.closed = 1;
	r.half = 1;
	EXPECT(validatetest__ranges__validate(&r, V), "half:int32.gt_lte");
	r.half = 9;
	EXPECT(validatetest__ranges__validate(&r, V), "");
	r.half = 10;
	EXPECT(validatetest__ranges__validate(&r, V), "half:int32.gt_lte");
	r.half = 5;
	r.half2 = 9;
	EXPECT(validatetest__ranges__validate(&r, V), "half2:int32.gte_lt");
	r.half2 = 1;
	EXPECT(validatetest__ranges__validate(&r, V), "");
	r.half2 = 5;
	r.open = 1;
	EXPECT(validatetest__ranges__validate(&r, V), "open:int32.gt_lt");
	r.open = 9;
	EXPECT(validatetest__ranges__validate(&r, V), "open:int32.gt_lt");
	r.open = 5;
	/* gte 9, lte 1: outside of (1, 9) is fine, inside is not */
	r.rev_gte_lte = 5;
	EXPECT(validatetest__ranges__validate(&r, V), "rev_gte_lte:int32.gte_lte_exclusive");
	r.rev_gte_lte = 9;
	EXPECT(validatetest__ranges__validate(&r, V), "");
	r.rev_gte_lte = 0;
	EXPECT(validatetest__ranges__validate(&r, V), "");
	r.rev_gte_lte = 1;
	r.only_lt = 0;
	EXPECT(validatetest__ranges__validate(&r, V), "only_lt:int32.lt");
	r.only_lt = -1;
	r.only_gte = -1;
	EXPECT(validatetest__ranges__validate(&r, V), "only_gte:int32.gte");
	r.only_gte = 0;
	/* the extremes of the types */
	r.min = INT64_MIN;
	EXPECT(validatetest__ranges__validate(&r, V), "min:sint64.gt");
	r.min = -INT64_C(9223372036854775807);
	EXPECT(validatetest__ranges__validate(&r, V), "min:sint64.gt");
	r.min = -INT64_C(9223372036854775806);
	EXPECT(validatetest__ranges__validate(&r, V), "");
	r.min = 0;
	r.big = UINT64_MAX;
	EXPECT(validatetest__ranges__validate(&r, V), "big:fixed64.lt");
	r.big = UINT64_MAX - 1;
	EXPECT(validatetest__ranges__validate(&r, V), "");
	r.big = 0;
	r.d = 0.4;
	EXPECT(validatetest__ranges__validate(&r, V), "d:double.gte_lte");
	r.d = 1.5;
	EXPECT(validatetest__ranges__validate(&r, V), "");
	r.d = 1.6;
	EXPECT(validatetest__ranges__validate(&r, V), "d:double.gte_lte");
	r.d = 1.0;
	r.dconst = 2;
	EXPECT(validatetest__ranges__validate(&r, V), "dconst:double.const");
	puts("validate: ranges ok");
}

static void
test_nested(void)
{
	Validatetest__Holder h;
	Validatetest__Address good, bad, bad2, *list[2];
	Validatetest__Holder__ByNameEntry e, *entries[1];

	validatetest__holder__init(&h);
	validatetest__address__init(&good);
	validatetest__address__init(&bad);
	validatetest__address__init(&bad2);
	good.street = "a"; good.zip = "12345";
	bad.street = ""; bad.zip = "12345";
	bad2.street = "b"; bad2.zip = "1";
	EXPECT(validatetest__holder__validate(&h, V), "");
	h.address = &bad;
	EXPECT(validatetest__holder__validate(&h, V), "address.street:string.min_len");
	h.address = &good;
	list[0] = &good; list[1] = &bad2;
	h.n_addresses = 2;
	h.addresses = list;
	EXPECT(validatetest__holder__validate(&h, V), "addresses[1].zip:string.len");
	h.n_addresses = 0;
	validatetest__holder__by_name_entry__init(&e);
	e.key = "k\"1";
	e.value = &bad;
	entries[0] = &e;
	h.n_by_name = 1;
	h.by_name = entries;
	EXPECT(validatetest__holder__validate(&h, V), "by_name[\"k\\\"1\"].street:string.min_len");
	puts("validate: nested ok");
}

static void
test_pair(void)
{
	Validatetest__Pair p;

	validatetest__pair__init(&p);
	EXPECT(validatetest__pair__validate(&p, V), ":message.oneof");
	p.a = "x";
	EXPECT(validatetest__pair__validate(&p, V), "");
	p.b = "y";
	EXPECT(validatetest__pair__validate(&p, V), ":message.oneof");
	p.a = "";				/* an empty string is not set, for a field without presence */
	EXPECT(validatetest__pair__validate(&p, V), "");
	puts("validate: message oneof ok");
}

static void
test_proto2(void)
{
	Validatetest2__Old o;
	Validatetest2__Inner in;
	int32_t f[2] = { 1, 2 };

	validatetest2__old__init(&o);
	validatetest2__inner__init(&in);
	in.s = "xyz";
	o.a = 1;
	o.has_b = 0;
	o.c = NULL;
	o.has_d = 0;
	o.e = &in;
	o.n_f = 2;
	o.f = f;
	o.has_g = 1; o.g = 0;
	o.ch_case = 9;
	o.o2 = "anything";
	o.has_req_set = 1; o.req_set = 0;
	EXPECT(validatetest2__old__validate(&o, V), "");
	o.a = 0;				/* required: always there, and checked */
	EXPECT(validatetest2__old__validate(&o, V), "a:int32.gt");
	o.a = 1;
	o.has_b = 1; o.b = 0;
	EXPECT(validatetest2__old__validate(&o, V), "b:int32.gt");
	o.has_b = 0;
	o.c = "ab";
	EXPECT(validatetest2__old__validate(&o, V), "c:string.min_len");
	o.c = NULL;
	o.has_d = 1; o.d.len = 1;
	EXPECT(validatetest2__old__validate(&o, V), "d:bytes.min_len");
	o.has_d = 0;
	o.e = NULL;
	EXPECT(validatetest2__old__validate(&o, V), "e:required");
	in.s = "x";
	o.e = &in;
	EXPECT(validatetest2__old__validate(&o, V), "e.s:string.min_len");
	in.s = "xyz";
	o.n_f = 1;
	EXPECT(validatetest2__old__validate(&o, V), "f:repeated.min_items");
	o.n_f = 2;
	o.has_g = 0;
	EXPECT(validatetest2__old__validate(&o, V), "g:required");
	o.has_g = 1;
	o.ch_case = 8;
	o.o1 = 7;
	EXPECT(validatetest2__old__validate(&o, V), "o1:int32.lt");
	o.o1 = 4;
	EXPECT(validatetest2__old__validate(&o, V), "");
	o.ch_case = 9;
	o.has_req_set = 0;
	EXPECT(validatetest2__old__validate(&o, V), "req_set:required");
	puts("validate: proto2 ok");
}

static void
test_edition(void)
{
	Validatetest3__Ed e;

	validatetest3__ed__init(&e);
	e.has_a = 0;				/* explicit presence, not set: the rule is not for it */
	e.b = 1;
	e.c = "x";
	EXPECT(validatetest3__ed__validate(&e, V), "");
	e.has_a = 1; e.a = 0;
	EXPECT(validatetest3__ed__validate(&e, V), "a:int32.gt");
	e.has_a = 0;
	e.b = 0;				/* implicit: always checked */
	EXPECT(validatetest3__ed__validate(&e, V), "b:int32.gt");
	e.b = 1;
	e.c = "";
	EXPECT(validatetest3__ed__validate(&e, V), "c:string.min_len");
	puts("validate: edition ok");
}

static void
test_table(void)
{
	ProtobufCValidateFn fn;

	/* the table finds a message type's validator by its descriptor */
	fn = protobuf_c_validator_find(rules__validators, rules__n_validators, &validatetest__person__descriptor);
	test_assert(fn == (ProtobufCValidateFn) validatetest__person__validate);
	fn = protobuf_c_validator_find(rules__validators, rules__n_validators, &validatetest2__old__descriptor);
	test_assert(fn == NULL);
	test_assert(protobuf_c_validator_find(rules2__validators, rules2__n_validators,
					      &validatetest2__old__descriptor) != NULL);
	/* a message that has no rules, and none in it, has no validator */
	puts("validate: table ok");
}

int
main(void)
{
	V = protobuf_c_validation_new(flags);
	test_assert(V != NULL);
	test_person();
	test_ranges();
	test_nested();
	test_pair();
	test_proto2();
	test_edition();
	test_table();
	protobuf_c_validation_free(V);
	puts("validate: ok");
	return 0;
}
