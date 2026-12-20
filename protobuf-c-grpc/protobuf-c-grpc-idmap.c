/* See protobuf-c-grpc-idmap.h. */
#include <stdlib.h>

#include "protobuf-c-grpc-idmap.h"

#define MIN_SLOTS 8

/* Where an ID would be if nothing were in the way. IDs tend to be
 * consecutive: multiply to spread them, and take the well mixed high bits. */
static size_t
home_slot(int64_t id, size_t n_slots)
{
	uint64_t h = (uint64_t) id * UINT64_C(0x9E3779B97F4A7C15);

	return (size_t) (h >> 32) & (n_slots - 1);
}

/* The slot holding `id`, or the empty one where it belongs. There is always
 * an empty slot, so this ends. */
static size_t
find_slot(size_t n_slots, const ProtobufCGrpc__IdSlot *slots, int64_t id)
{
	size_t i = home_slot(id, n_slots);

	while (slots[i].id != 0 && slots[i].id != id)
		i = (i + 1) & (n_slots - 1);
	return i;
}

static int
grow(ProtobufCGrpc__IdMap *map)
{
	size_t n = map->n_slots != 0 ? map->n_slots * 2 : MIN_SLOTS;
	ProtobufCGrpc__IdSlot *slots;
	size_t i;

	if (n < map->n_slots || n > SIZE_MAX / sizeof(*slots))
		return -1;
	slots = calloc(n, sizeof(*slots));
	if (slots == NULL)
		return -1;
	for (i = 0; i < map->n_slots; i++)
		if (map->slots[i].id != 0)
			slots[find_slot(n, slots, map->slots[i].id)] =
				map->slots[i];
	free(map->slots);
	map->slots = slots;
	map->n_slots = n;
	return 0;
}

int
protobuf_c_grpc__idmap_insert(ProtobufCGrpc__IdMap *map, int64_t id,
			       void *value)
{
	size_t i;

	/* at most 3/4 full */
	if ((map->n_used + 1) * 4 > map->n_slots * 3 && grow(map) != 0)
		return -1;
	i = find_slot(map->n_slots, map->slots, id);
	map->slots[i].id = id;
	map->slots[i].value = value;
	map->n_used++;
	return 0;
}

void *
protobuf_c_grpc__idmap_get(const ProtobufCGrpc__IdMap *map, int64_t id)
{
	size_t i;

	if (id <= 0 || map->n_slots == 0)
		return NULL;
	i = find_slot(map->n_slots, map->slots, id);
	return map->slots[i].id == id ? map->slots[i].value : NULL;
}

void *
protobuf_c_grpc__idmap_remove(ProtobufCGrpc__IdMap *map, int64_t id)
{
	size_t mask = map->n_slots - 1, i, j;
	void *value;

	if (id <= 0 || map->n_slots == 0)
		return NULL;
	i = find_slot(map->n_slots, map->slots, id);
	if (map->slots[i].id != id)
		return NULL;
	value = map->slots[i].value;
	/* Close the gap: an entry further along the run moves into it unless
	 * its home lies after the gap (it would no longer be found). */
	for (j = (i + 1) & mask; map->slots[j].id != 0; j = (j + 1) & mask) {
		size_t home = home_slot(map->slots[j].id, map->n_slots);

		if (((j - home) & mask) >= ((j - i) & mask)) {
			map->slots[i] = map->slots[j];
			i = j;
		}
	}
	map->slots[i].id = 0;
	map->slots[i].value = NULL;
	map->n_used--;
	return value;
}

void
protobuf_c_grpc__idmap_clear(ProtobufCGrpc__IdMap *map)
{
	free(map->slots);
	map->slots = NULL;
	map->n_slots = map->n_used = 0;
}
