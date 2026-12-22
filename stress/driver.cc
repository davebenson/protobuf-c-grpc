/*
 * stress: forks a server and N clients, each client keeping a fixed number of
 * requests in flight until it has had a given number of them answered.
 *
 *   usage: stress [-n clients] [-m method] [-p pending] [-r requests]
 *                 [-d duration_ms] [-c echo_messages] [-f addresses.tsv]
 *                 [-S c|cpp] [-C c|cpp] [-P port] [-t seconds]
 *
 *   -n  number of client processes                       (default 1)
 *   -m  noop | spin | delay | echo | lookup | collect | mixed   (default noop)
 *         noop   the server answers at once
 *         spin   the server busy-waits for -d milliseconds, then answers
 *         delay  the server answers after -d milliseconds, from a timer
 *         echo   bidirectional stream: -c request messages, each answered
 *         lookup address book: the request is a name, the response is a
 *                stream of that person's address records, read from the
 *                -f file (the client checks every record and the count)
 *         collect client stream: -c request messages, one answer for all
 *                (it says how many it got, which the client checks)
 *         mixed  rotate through all of the above
 *   -p  requests each client keeps in flight             (default 10)
 *   -r  responses each client waits for before it stops  (default 1000)
 *   -d  duration for spin and delay, in milliseconds     (default 1)
 *   -c  messages per echo or collect call                (default 4)
 *   -f  address book, tab separated: first_name last_name street city
 *       state zip phone; '#' starts a comment line  (default addresses.tsv
 *       next to this program's sources; needed by lookup and mixed)
 *   -g  C server: tokens of the HTTP/2 flood protection (burst, and per
 *       second); the default is too low for gRPC C++ clients at full speed
 *       (default: the library's)
 *   -S  implementation of the server: c (protobuf-c-grpc, the default),
 *       cpp (gRPC C++, if built), or a program in any language that speaks
 *       the line protocol of common.h: a path, or "exec:" and a path
 *       (stress/rust is one)
 *   -C  implementation of the clients, the same choice; so -S cpp -C c is the
 *       C client against the C++ server, and the other way around
 *   -P  server port                                      (default 50099)
 *   -t  give up (and kill everything) after this long    (default 120 s)
 *
 * Every server and client is a process that talks to this driver in lines
 * (see common.h): a server says it is ready once it listens; each client
 * connects, says it is ready, and starts only when all of them are, so the
 * time reported is from that moment and leaves out every client's setup.
 *
 * The exit status is nonzero if any call failed or anything went missing.
 * The C implementation (impl-c.c) is linked with one event loop backend, see
 * t/loop-backend.h; the C++ one (impl-cpp.cc) uses gRPC's own threads. This
 * driver forks before either has started anything.
 */
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <math.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "common.h"

extern "C" const char *test_backend_name(void);	/* the loop backend, t/loop-backend-*.c */

static pid_t *children;

/* peak resident set size of a finished child, in MB (bytes on macOS,
 * kilobytes elsewhere) */
static double
peak_rss_mb(const struct rusage *ru)
{
#ifdef __APPLE__
	return (double) ru->ru_maxrss / (1024.0 * 1024.0);
#else
	return (double) ru->ru_maxrss / 1024.0;
#endif
}
static int n_children;

static void
on_alarm(int sig)
{
	int i;
	(void) sig;
	for (i = 0; i < n_children; i++)
		if (children[i] > 0)
			kill(children[i], SIGKILL);
	(void) !write(2, "stress: timed out\n", 18);
	_exit(2);
}

static void
usage(const char *prog)
{
	fprintf(stderr,
		"usage: %s [-n clients] [-m noop|spin|delay|echo|lookup|collect|mixed]\n"
		"          [-p pending] [-r requests] [-d duration_ms] [-c echo_messages]\n"
		"          [-f addresses.tsv] [-g glitch_limit] [-S impl] [-C impl] [-P port]\n"
		"          [-t seconds]\n", prog);
	exit(2);
}

static long
num_arg(const char *prog, const char *s, long min)
{
	char *end;
	long v = strtol(s, &end, 10);

	if (*s == '\0' || *end != '\0' || v < min)
		usage(prog);
	return v;
}

/* ---- starting the servers and clients ---- */

/* The driver's end of each connection, which a child must close. */
static int parent_fds[1024];
static int n_parent_fds;

static const char *
num_str(size_t size, char *buf, unsigned long v)
{
	snprintf(buf, size, "%lu", v);
	return buf;
}

/* Replace this process by `prog`, with the arguments of the line protocol
 * (see common.h). Does not return. */
static void
exec_impl(const char *prog, int server)
{
	char port[16], pending[16], requests[24], dur[16], echo[16];
	const char *argv[32];
	int n = 0;

	argv[n++] = prog;
	argv[n++] = server ? "server" : "client";
	argv[n++] = "--port";
	argv[n++] = num_str(sizeof port, port, cfg.port);
	if (!server) {
		argv[n++] = "--method";
		argv[n++] = method_names[cfg.method];
		argv[n++] = "--pending";
		argv[n++] = num_str(sizeof pending, pending, (unsigned long) cfg.pending);
		argv[n++] = "--requests";
		argv[n++] = num_str(sizeof requests, requests, (unsigned long) cfg.requests);
		argv[n++] = "--duration-ms";
		argv[n++] = num_str(sizeof dur, dur, (unsigned long) cfg.duration_ms);
		argv[n++] = "--echo-count";
		argv[n++] = num_str(sizeof echo, echo, (unsigned long) cfg.echo_count);
	}
	if (cfg.book_path != NULL) {
		argv[n++] = "--book";
		argv[n++] = cfg.book_path;
	}
	argv[n] = NULL;
	execv(prog, (char *const *) argv);
	fprintf(stderr, "stress: cannot run %s: %s\n", prog, strerror(errno));
	_exit(127);
}

/* Start a server or a client of the given kind. Returns the driver's end of
 * the connection to it (a socket), or -1. */
static int
spawn(Impl impl, const char *prog, int server, pid_t *pid)
{
	int sv[2], i;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
		perror("socketpair");
		return -1;
	}
	*pid = fork();
	if (*pid < 0) {
		perror("fork");
		close(sv[0]);
		close(sv[1]);
		return -1;
	}
	if (*pid == 0) {
		for (i = 0; i < n_parent_fds; i++)
			close(parent_fds[i]);
		close(sv[0]);
		if (impl == IMPL_EXEC) {
			dup2(sv[1], 0);
			dup2(sv[1], 1);
			if (sv[1] > 1)
				close(sv[1]);
			exec_impl(prog, server);
		}
#ifdef STRESS_HAVE_CPP
		if (impl == IMPL_CPP) {
			if (server)
				run_server_cpp(sv[1]);
			_exit(run_client_cpp(sv[1]));
		}
#endif
		if (server)
			run_server_c(sv[1]);
		_exit(run_client_c(sv[1]));
	}
	close(sv[1]);
	if (n_parent_fds < (int) (sizeof parent_fds / sizeof *parent_fds))
		parent_fds[n_parent_fds++] = sv[0];
	return sv[0];
}

/* "c", "cpp", or a program (a path, or "exec:" and a path) */
static void
parse_impl(const char *prog, const char *arg, Impl *impl, const char **path)
{
	int k;

	for (k = 0; k < 2; k++)
		if (strcmp(arg, impl_names[k]) == 0) {
			*impl = (Impl) k;
			return;
		}
	if (strncmp(arg, "exec:", 5) == 0)
		arg += 5;
	else if (strchr(arg, '/') == NULL)
		usage(prog);
	*impl = IMPL_EXEC;
	*path = arg;
}

static const char *
impl_label(Impl impl, const char *path)
{
	if (impl != IMPL_EXEC)
		return impl_names[impl];
	return strrchr(path, '/') ? strrchr(path, '/') + 1 : path;
}

int
main(int argc, char **argv)
{
	int opt, i, status, failed = 0;
	int server_fd, *client_fd;
	pid_t server_pid;
	struct rusage ru_server;
	double server_rss = 0, client_rss_sum = 0, client_rss_max = 0;
	char line[512];
	Result total, r;
	int64_t t0, t1;
	double p50_sum = 0;
	uint32_t worst_p99 = 0, worst_max = 0;
	int n_results = 0;
	Result *results;
	double pooled_mean = 0, pooled_var = 0, n_samples = 0;

	while ((opt = getopt(argc, argv, "n:m:p:r:d:c:f:g:S:C:P:t:h")) != -1) {
		switch (opt) {
		case 'n': cfg.n_clients = (int) num_arg(argv[0], optarg, 1); break;
		case 'p': cfg.pending = (int) num_arg(argv[0], optarg, 1); break;
		case 'r': cfg.requests = num_arg(argv[0], optarg, 1); break;
		case 'd': cfg.duration_ms = (int) num_arg(argv[0], optarg, 0); break;
		case 'c': cfg.echo_count = (int) num_arg(argv[0], optarg, 0); break;
		case 'f': cfg.book_path = optarg; break;
		case 'g': cfg.glitch_limit = (unsigned long) num_arg(argv[0], optarg, 1); break;
		case 'P': cfg.port = (unsigned) num_arg(argv[0], optarg, 1); break;
		case 't': cfg.timeout_s = (int) num_arg(argv[0], optarg, 1); break;
		case 'S': parse_impl(argv[0], optarg, &cfg.server_impl, &cfg.server_prog); break;
		case 'C': parse_impl(argv[0], optarg, &cfg.client_impl, &cfg.client_prog); break;
		case 'm': {
			int k, found = 0;
			for (k = 0; k < N_METHODS; k++)
				if (strcmp(optarg, method_names[k]) == 0) {
					cfg.method = (Method) k;
					found = 1;
				}
			if (!found)
				usage(argv[0]);
			break;
		}
		default: usage(argv[0]);
		}
	}
	if (optind != argc)
		usage(argv[0]);
#ifndef STRESS_HAVE_CPP
	if (cfg.server_impl == IMPL_CPP || cfg.client_impl == IMPL_CPP) {
		fprintf(stderr, "stress: built without gRPC C++ (-S/-C cpp)\n");
		return 2;
	}
#endif
	if (cfg.method == M_LOOKUP || cfg.method == M_MIXED) {
		if (cfg.book_path == NULL)
			cfg.book_path = "stress/addresses.tsv";
		if (load_book(cfg.book_path) != 0)
			return 2;
	}

	children = (pid_t *) calloc((size_t) cfg.n_clients + 1, sizeof(*children));
	client_fd = (int *) calloc((size_t) cfg.n_clients, sizeof(*client_fd));
	if (children == NULL || client_fd == NULL)
		return 1;
	n_children = cfg.n_clients + 1;
	signal(SIGALRM, on_alarm);
	alarm((unsigned) cfg.timeout_s);
	signal(SIGPIPE, SIG_IGN);

	/* the server, then wait until it listens */
	server_fd = spawn(cfg.server_impl, cfg.server_prog, 1, &server_pid);
	if (server_fd < 0)
		return 1;
	children[0] = server_pid;
	if (proto_read_line(server_fd, sizeof line, line) != 0 ||
	    strcmp(line, "ready") != 0) {
		fprintf(stderr, "stress: the server did not start\n");
		kill(server_pid, SIGKILL);
		waitpid(server_pid, NULL, 0);
		return 1;
	}

	/* the clients, then wait until all of them are connected */
	for (i = 0; i < cfg.n_clients; i++) {
		client_fd[i] = spawn(cfg.client_impl, cfg.client_prog, 0,
				     &children[i + 1]);
		if (client_fd[i] < 0) {
			failed = 1;
			break;
		}
	}
	for (i = 0; i < cfg.n_clients && !failed; i++)
		if (proto_read_line(client_fd[i], sizeof line, line) != 0 ||
		    strcmp(line, "ready") != 0) {
			fprintf(stderr, "stress: client %d did not get ready\n", i);
			failed = 1;
		}

	/* everybody at once; the time is from here, not from the setup */
	t0 = now_ns();
	for (i = 0; i < cfg.n_clients && !failed; i++)
		if (write(client_fd[i], "go\n", 3) != 3)
			failed = 1;

	memset(&total, 0, sizeof total);
	results = (Result *) calloc((size_t) cfg.n_clients, sizeof(*results));
	if (results == NULL)
		return 1;
	for (i = 0; i < cfg.n_clients && !failed; i++) {
		if (proto_read_line(client_fd[i], sizeof line, line) != 0 ||
		    proto_parse_result(line, &r) != 0) {
			fprintf(stderr, "stress: client %d gave no result\n", i);
			failed = 1;
			break;
		}
		results[n_results] = r;
		total.completed += r.completed;
		total.errors += r.errors;
		total.replies += r.replies;
		p50_sum += r.p50_us;
		if (r.p99_us > worst_p99)
			worst_p99 = r.p99_us;
		if (r.max_us > worst_max)
			worst_max = r.max_us;
		n_results++;
	}
	t1 = now_ns();
	/* the latencies of all clients as one set: the mean of the means, and
	 * the variance within each client plus the spread of their means (each
	 * client has as many samples as it has replies) */
	for (i = 0; i < n_results; i++) {
		n_samples += (double) results[i].replies;
		pooled_mean += (double) results[i].replies * results[i].mean_us;
	}
	if (n_samples > 0) {
		pooled_mean /= n_samples;
		for (i = 0; i < n_results; i++) {
			double d = results[i].mean_us - pooled_mean;

			pooled_var += (double) results[i].replies *
				      (results[i].stddev_us * results[i].stddev_us + d * d);
		}
		pooled_var /= n_samples;
	}
	if (failed)
		for (i = 0; i < cfg.n_clients; i++)
			if (children[i + 1] > 0)
				kill(children[i + 1], SIGKILL);
	for (i = 0; i < cfg.n_clients; i++) {
		struct rusage ru;

		if (children[i + 1] > 0 &&
		    wait4(children[i + 1], &status, 0, &ru) > 0) {
			double mb = peak_rss_mb(&ru);

			client_rss_sum += mb;
			if (mb > client_rss_max)
				client_rss_max = mb;
			if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0))
				failed = 1;
		}
	}
	kill(server_pid, SIGTERM);
	if (wait4(server_pid, NULL, 0, &ru_server) > 0)
		server_rss = peak_rss_mb(&ru_server);
	alarm(0);

	if (n_results != cfg.n_clients)
		failed = 1;
	printf("backend=%s server=%s client=%s method=%s clients=%d pending=%d "
	       "requests/client=%ld duration=%dms\n", test_backend_name(),
	       impl_label(cfg.server_impl, cfg.server_prog ? cfg.server_prog : ""),
	       impl_label(cfg.client_impl, cfg.client_prog ? cfg.client_prog : ""),
	       method_names[cfg.method], cfg.n_clients, cfg.pending,
	       cfg.requests, cfg.duration_ms);
	printf("  %" PRIu64 " calls in %.2f s: %.0f calls/s, %" PRIu64 " replies, "
	       "%" PRIu64 " errors\n", total.completed, (double) (t1 - t0) / 1e9,
	       (double) total.completed / ((double) (t1 - t0) / 1e9),
	       total.replies, total.errors);
	if (n_results > 0)
		printf("  latency (us): mean %.0f, stddev %.0f, median %.0f, "
		       "worst p99 %u, max %u\n", pooled_mean, sqrt(pooled_var),
		       p50_sum / n_results, worst_p99, worst_max);
	printf("  peak memory (MB): server %.1f, clients %.1f each (max %.1f)\n",
	       server_rss, client_rss_sum / cfg.n_clients, client_rss_max);
	puts(failed ? "FAILED" : "ok");
	free(results);
	free(client_fd);
	return failed ? 1 : 0;
}
