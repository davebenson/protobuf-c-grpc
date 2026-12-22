/*
 * What the stress test's pieces share: the configuration, the address book
 * and the checks on it, the latency log, and the entry points of the
 * implementations (impl-c.c: protobuf-c-grpc; impl-cpp.cc: gRPC C++).
 * Usable from C and C++.
 */
#ifndef STRESS_COMMON_H
#define STRESS_COMMON_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum { M_NOOP, M_SPIN, M_DELAY, M_ECHO, M_LOOKUP, M_COLLECT, M_MIXED } Method;
#define N_METHODS 7
#define N_MIXED 6		/* the methods that `mixed` goes through, in the order of the enum */
extern const char *const method_names[N_METHODS];

/* Which implementation plays the server, or a client: the ones linked into
 * this program, or any other program (any language) that speaks the line
 * protocol below, which the driver starts with exec. */
typedef enum { IMPL_C, IMPL_CPP, IMPL_EXEC } Impl;
extern const char *const impl_names[2];	/* "c", "cpp" */

typedef struct {
	int n_clients;
	Method method;
	int pending;
	long requests;
	int duration_ms;
	int echo_count;
	unsigned port;
	int timeout_s;
	const char *book_path;
	Impl server_impl, client_impl;
	const char *server_prog, *client_prog;	/* for IMPL_EXEC */
	unsigned long glitch_limit;	/* C server: flood protection bucket; 0 = default */
} StressConfig;

extern StressConfig cfg;

/* What a client process reports to the driver. */
typedef struct {
	uint64_t completed, errors, replies;
	double elapsed_s;
	double mean_us;
	double stddev_us;	/* of the latencies of this client (population) */
	uint32_t min_us, p50_us, p99_us, max_us;
} Result;

int64_t now_ns(void);		/* monotonic */
int64_t now_us_gtod(void);	/* wall clock, for the server's busy loop */

/* ---- the address book (loaded by the driver before it forks) ---- */

typedef struct {
	char *first, *last, *street, *city, *state, *zip, *phone;
} Row;

extern Row *book;
extern size_t n_book;

int load_book(const char *path);	/* 0, or -1 (and a message) */

/* An empty query field matches anything; names are compared ignoring case. */
int row_matches(const Row *r, const char *first, const char *last);
size_t count_matches(const char *first, const char *last);

/* The method of call `id` (the configured one, or one of them in turn). */
Method method_for(int64_t id);

/* The query of call `id` of a lookup, which only the client knows: a person
 * (both names) from the book, or only the last name (so every person who has
 * it), or, for every 7th call, somebody who is not there. */
void query_for(int64_t id, const char **first, const char **last);

/* Is `got` a record the book has, for a name the query of call `id` matches? */
int address_valid(int64_t id, const Row *got);

/* ---- latency ---- */

/* Not thread safe: a multithreaded client calls it under its own lock. */
void latency_record(int64_t sent_ns);
void result_summarize(Result *r, uint64_t completed, uint64_t errors,
		      uint64_t replies, int64_t t_start, int64_t t_end);

/* ---- the line protocol between the driver and a server or client ----
 *
 * The driver starts every server and client as a process whose standard
 * input and output (for the ones linked in: the descriptor they are given)
 * are one connection to the driver, and talks to it in lines:
 *
 *   server:  after it listens, it writes "ready\n"; it then serves until
 *            the driver kills it. If it cannot listen it exits with a status
 *            other than 0 (and says why on standard error).
 *   client:  after it has set itself up and connected (the first call of a
 *            gRPC channel is slow, so it makes one throw-away call), it
 *            writes "ready\n" and waits for a line "go\n". Only then does it
 *            start its calls and its clock, so that the setup of any client
 *            is out of every client's time. At the end it writes one line
 *              result completed=N errors=N replies=N elapsed_s=F mean_us=F
 *                     stddev_us=F min_us=N p50_us=N p99_us=N max_us=N
 *            (a single line, fields in this order) and exits with 0, or
 *            with another status if anything failed.
 *
 * A program that is not linked in is started as
 *   PROG server --port P [--book FILE]
 *   PROG client --port P --method M --pending N --requests N --duration-ms D
 *               --echo-count C [--book FILE]
 * (see driver.cc). Its standard error is the driver's.
 */
void proto_ready(int fd);			/* write "ready\n" */
int proto_wait_go(int fd);			/* 0 after "go\n"; -1 */
void proto_result(int fd, const Result *r);	/* write the result line */
/* The driver's side: read a line (without its newline), 0, or -1 at end of
 * file or error; parse a result line. */
int proto_read_line(int fd, size_t size, char *buf);
int proto_parse_result(const char *line, Result *r);

/* ---- the implementations ---- */

/* Serve on cfg.port; write "ready\n" to `out_fd` once listening; never
 * return (the driver kills the process). */
void run_server_c(int out_fd);
/* Run a client; `fd` is its connection to the driver (see above). Returns
 * the exit status. */
int run_client_c(int fd);

#ifdef STRESS_HAVE_CPP
void run_server_cpp(int out_fd);
int run_client_cpp(int fd);
#endif

#ifdef __cplusplus
}
#endif

#endif
