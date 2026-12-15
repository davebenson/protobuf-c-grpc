/*
 * The library's ID table, against a plain array that is obviously right,
 * including when memory runs out. The source is included, so that its
 * allocations can be made to fail.
 */
#include <stdio.h>
#include <stdlib.h>

static int fail_alloc;

static void *
test_calloc(size_t n, size_t size)
{
	return fail_alloc ? NULL : calloc(n, size);
}

#define calloc test_calloc
#include "protobuf-c-grpc/protobuf-c-grpc-idmap.c"
#undef calloc

#include "t/test-assert.h"

#define N_IDS 600

static ProtobufCGrpc__IdMap map;
static void *model[N_IDS];		/* by index; NULL: absent */
static char values[N_IDS];

/* consecutive IDs, and some far apart */
static int64_t
id_of(int i)
{
	return i % 5 == 4 ? ((int64_t) i << 40) + 1 : i + 1;
}

static void
compare(void)
{
	size_t present = 0;
	int i;

	for (i = 0; i < N_IDS; i++) {
		test_assert(protobuf_c_grpc__idmap_get(&map, id_of(i)) == model[i]);
		if (model[i] != NULL)
			present++;
	}
	test_assert(map.n_used == present);
	test_assert(map.n_slots == 0 || map.n_used < map.n_slots);
}

int
main(void)
{
	long step;
	int i;

	/* empty */
	test_assert(protobuf_c_grpc__idmap_get(&map, 1) == NULL);
	test_assert(protobuf_c_grpc__idmap_remove(&map, 1) == NULL);
	test_assert(protobuf_c_grpc__idmap_get(&map, 0) == NULL);

	/* out of memory: nothing changes */
	fail_alloc = 1;
	test_assert(protobuf_c_grpc__idmap_insert(&map, 1, &values[0]) == -1);
	test_assert(map.n_used == 0 && map.n_slots == 0);
	fail_alloc = 0;
	for (i = 0; i < 6; i++) {
		model[i] = &values[i];
		test_assert(protobuf_c_grpc__idmap_insert(&map, id_of(i),
							   model[i]) == 0);
	}
	fail_alloc = 1;			/* the next one would grow it */
	test_assert(protobuf_c_grpc__idmap_insert(&map, id_of(6),
						   &values[6]) == -1);
	compare();
	fail_alloc = 0;

	/* random insertion and removal, mostly filling then mostly emptying */
	srand(1);
	for (step = 0; step < 60000; step++) {
		int filling = (step / 5000) % 2 == 0;

		i = rand() % N_IDS;
		if (model[i] == NULL && (filling || rand() % 4 == 0)) {
			model[i] = &values[i];
			test_assert(protobuf_c_grpc__idmap_insert(
				&map, id_of(i), model[i]) == 0);
		} else if (!filling || rand() % 4 == 0) {
			test_assert(protobuf_c_grpc__idmap_remove(
				&map, id_of(i)) == model[i]);
			model[i] = NULL;
		}
		if (step % 97 == 0)
			compare();
	}
	compare();
	for (i = 0; i < N_IDS; i++) {
		test_assert(protobuf_c_grpc__idmap_remove(&map, id_of(i)) ==
			    model[i]);
		model[i] = NULL;
	}
	compare();
	protobuf_c_grpc__idmap_clear(&map);
	test_assert(map.n_slots == 0);
	puts("idmap: ok");
	return 0;
}
