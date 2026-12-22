/* What the stress test's implementations share: see common.h. */
#include "t/test-assert.h"
#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "common.h"

const char *const method_names[N_METHODS] = {
	"noop", "spin", "delay", "echo", "lookup", "collect", "mixed"
};
const char *const impl_names[2] = { "c", "cpp" };

StressConfig cfg = { 1, M_NOOP, 10, 1000, 1, 4, 50099, 120, NULL,
		     IMPL_C, IMPL_C, NULL, NULL, 0 };

int64_t
now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t) ts.tv_sec * 1000000000 + ts.tv_nsec;
}

int64_t
now_us_gtod(void)
{
	struct timeval tv;
	gettimeofday(&tv, NULL);
	return (int64_t) tv.tv_sec * 1000000 + tv.tv_usec;
}

Method
method_for(int64_t id)
{
	/* mixed: noop, spin, delay, echo, lookup, collect in turn */
	return cfg.method == M_MIXED ? (Method) (id % N_MIXED) : cfg.method;
}

/* ------------------------------------------------------------------ */
/* the address book, loaded by the driver before it forks */

Row *book;
size_t n_book;

int
load_book(const char *path)
{
	FILE *f = fopen(path, "r");
	char line[1024];
	size_t cap = 0;

	if (f == NULL) {
		fprintf(stderr, "stress: cannot read %s\n", path);
		return -1;
	}
	while (fgets(line, sizeof line, f) != NULL) {
		char *fields[7], *p = line;
		int i;

		line[strcspn(line, "\r\n")] = '\0';
		if (line[0] == '\0' || line[0] == '#')
			continue;
		for (i = 0; i < 7; i++) {
			fields[i] = p;
			p = strchr(p, '\t');
			if (p == NULL)
				break;
			*p++ = '\0';
		}
		if (i != 6) {
			fprintf(stderr, "stress: %s: bad line: %s\n", path, line);
			fclose(f);
			return -1;
		}
		if (n_book == cap) {
			cap = cap ? cap * 2 : 128;
			book = realloc(book, cap * sizeof(*book));
			test_assert(book != NULL);
		}
		book[n_book].first = strdup(fields[0]);
		book[n_book].last = strdup(fields[1]);
		book[n_book].street = strdup(fields[2]);
		book[n_book].city = strdup(fields[3]);
		book[n_book].state = strdup(fields[4]);
		book[n_book].zip = strdup(fields[5]);
		book[n_book].phone = strdup(fields[6]);
		n_book++;
	}
	fclose(f);
	if (n_book == 0) {
		fprintf(stderr, "stress: %s: no records\n", path);
		return -1;
	}
	return 0;
}

/* An empty query field matches anything; names are compared ignoring case. */
int
row_matches(const Row *r, const char *first, const char *last)
{
	return (first[0] == '\0' || strcasecmp(first, r->first) == 0) &&
	       (last[0] == '\0' || strcasecmp(last, r->last) == 0);
}

size_t
count_matches(const char *first, const char *last)
{
	size_t i, n = 0;

	for (i = 0; i < n_book; i++)
		n += row_matches(&book[i], first, last);
	return n;
}

/* The query of call `id`, which the client and nothing else knows: a person
 * (both names) from the book, or only the last name (so every person who has
 * it), or, for every 7th call, somebody who is not there. */
void
query_for(int64_t id, const char **first, const char **last)
{
	const Row *r = &book[(size_t) id % n_book];

	if (id % 7 == 0) {
		*first = "Zzyzx";
		*last = "Nobody";
	} else if (id % 3 == 0) {
		*first = "";
		*last = r->last;
	} else {
		*first = r->first;
		*last = r->last;
	}
}

int
address_valid(int64_t id, const Row *got)
{
	const char *first, *last;
	size_t i;

	query_for(id, &first, &last);
	for (i = 0; i < n_book; i++) {
		const Row *r = &book[i];

		if (row_matches(r, first, last) &&
		    strcmp(got->first, r->first) == 0 &&
		    strcmp(got->last, r->last) == 0 &&
		    strcmp(got->street, r->street) == 0 &&
		    strcmp(got->city, r->city) == 0 &&
		    strcmp(got->state, r->state) == 0 &&
		    strcmp(got->zip, r->zip) == 0 &&
		    strcmp(got->phone, r->phone) == 0)
			return 1;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* latency */

static uint32_t *lat_us;
static size_t n_lat, cap_lat;

void
latency_record(int64_t sent_ns)
{
	int64_t d = (now_ns() - sent_ns) / 1000;

	if (n_lat == cap_lat) {
		cap_lat = cap_lat ? cap_lat * 2 : 4096;
		lat_us = (uint32_t *) realloc(lat_us, cap_lat * sizeof(*lat_us));
		test_assert(lat_us != NULL);
	}
	lat_us[n_lat++] = d < 0 ? 0 : (uint32_t) d;
}

static int
cmp_u32(const void *a, const void *b)
{
	uint32_t x = *(const uint32_t *) a, y = *(const uint32_t *) b;
	return x < y ? -1 : x > y;
}

void
result_summarize(Result *r, uint64_t completed, uint64_t errors,
		 uint64_t replies, int64_t t_start, int64_t t_end)
{
	size_t i;
	double sum = 0;

	memset(r, 0, sizeof(*r));
	r->completed = completed;
	r->errors = errors;
	r->replies = replies;
	r->elapsed_s = (double) (t_end - t_start) / 1e9;
	if (n_lat == 0)
		return;
	qsort(lat_us, n_lat, sizeof(*lat_us), cmp_u32);
	for (i = 0; i < n_lat; i++)
		sum += lat_us[i];
	r->mean_us = sum / (double) n_lat;
	/* two passes: the deviations from the mean, not sum(x^2) - mean^2,
	 * which loses digits (and the sum of squares overflows 64 bits) */
	sum = 0;
	for (i = 0; i < n_lat; i++) {
		double d = (double) lat_us[i] - r->mean_us;

		sum += d * d;
	}
	r->stddev_us = sqrt(sum / (double) n_lat);
	r->min_us = lat_us[0];
	r->p50_us = lat_us[n_lat / 2];
	r->p99_us = lat_us[(n_lat * 99) / 100 < n_lat ? (n_lat * 99) / 100 : n_lat - 1];
	r->max_us = lat_us[n_lat - 1];
}

/* ------------------------------------------------------------------ */
/* the line protocol */

static void
write_all(int fd, size_t n, const char *s)
{
	while (n > 0) {
		ssize_t w = write(fd, s, n);

		if (w <= 0)
			_exit(1);	/* the driver is gone */
		s += w;
		n -= (size_t) w;
	}
}

void
proto_ready(int fd)
{
	write_all(fd, 6, "ready\n");
}

int
proto_read_line(int fd, size_t size, char *buf)
{
	size_t n = 0;

	while (n + 1 < size) {
		char c;
		ssize_t r = read(fd, &c, 1);

		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			return -1;
		if (c == '\n') {
			buf[n] = '\0';
			return 0;
		}
		buf[n++] = c;
	}
	return -1;
}

int
proto_wait_go(int fd)
{
	char line[64];

	return proto_read_line(fd, sizeof line, line) == 0 &&
	       strcmp(line, "go") == 0 ? 0 : -1;
}

void
proto_result(int fd, const Result *r)
{
	char line[512];
	int n = snprintf(line, sizeof line,
		"result completed=%" PRIu64 " errors=%" PRIu64 " replies=%" PRIu64
		" elapsed_s=%.6f mean_us=%.1f stddev_us=%.1f min_us=%u p50_us=%u p99_us=%u"
		" max_us=%u\n",
		r->completed, r->errors, r->replies, r->elapsed_s, r->mean_us,
		r->stddev_us, r->min_us, r->p50_us, r->p99_us, r->max_us);

	write_all(fd, (size_t) n, line);
}

int
proto_parse_result(const char *line, Result *r)
{
	unsigned long long completed, errors, replies;
	unsigned min_us, p50_us, p99_us, max_us;

	memset(r, 0, sizeof *r);
	if (sscanf(line, "result completed=%llu errors=%llu replies=%llu "
		   "elapsed_s=%lf mean_us=%lf stddev_us=%lf min_us=%u p50_us=%u "
		   "p99_us=%u max_us=%u", &completed, &errors, &replies,
		   &r->elapsed_s, &r->mean_us, &r->stddev_us, &min_us, &p50_us,
		   &p99_us, &max_us) != 10)
		return -1;
	r->completed = completed;
	r->errors = errors;
	r->replies = replies;
	r->min_us = min_us;
	r->p50_us = p50_us;
	r->p99_us = p99_us;
	r->max_us = max_us;
	return 0;
}
