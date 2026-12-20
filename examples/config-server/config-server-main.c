/*
 * The main() of a configuration server: see config-server-main.h.
 */
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <protobuf-c-grpc/protobuf-c-grpc.h>
#include <protobuf-c-grpc/protobuf-c-grpc-log.h>
#include <protobuf-c-grpc/protobuf-c-grpc-poll.h>

#include "config-server-main.h"
#include "config-service.h"

#define DEFAULT_LISTEN "127.0.0.1:50051"

/* what the program has said so far */
static struct {
	const ProtobufCSvcDescriptor **descriptors;
	size_t n_descriptors, cap_descriptors;
	int out_of_memory;
	const char **listen;			/* "HOST:PORT", as the command line had them */
	size_t n_listen, cap_listen;
	const char *data_dir;
	int verbose;
	const char *prog;
} g;

/* ---- the tables ---- */

void
config_server_main_add_svc_descriptor(const ProtobufCSvcDescriptor *descriptor)
{
	if (g.n_descriptors == g.cap_descriptors) {
		size_t cap = g.cap_descriptors != 0 ? g.cap_descriptors * 2 : 4;
		const ProtobufCSvcDescriptor **d = realloc(g.descriptors, cap * sizeof *d);

		if (d == NULL) {
			g.out_of_memory = 1;
			return;
		}
		g.descriptors = d;
		g.cap_descriptors = cap;
	}
	g.descriptors[g.n_descriptors++] = descriptor;
}

void
config_server_main_add_svc_descriptors(size_t n_descriptors, const ProtobufCSvcDescriptor *const *descriptors)
{
	size_t i;

	for (i = 0; i < n_descriptors; i++)
		config_server_main_add_svc_descriptor(descriptors[i]);
}

/* ---- the command line ---- */

static void
usage(FILE *out)
{
	fprintf(out,
		"usage: %s [options]\n"
		"\n"
		"A configuration server: tables of keys and values, with Get, Set and Watch.\n"
		"\n"
		"  --listen HOST:PORT   where to listen (more than once for more addresses; [::1]:PORT for IPv6)\n"
		"                       default: " DEFAULT_LISTEN "\n"
		"  --data-dir DIR       keep the values in DIR, a directory for each table; default: in memory only\n"
		"  --verbose, -v        log connections and calls to standard error\n"
		"  --help, -h           this\n"
		"\n"
		"There is no authentication and no encryption: listen on addresses that only your own\n"
		"programs can reach.\n",
		g.prog != NULL ? g.prog : "config-server");
}

/* "--name VALUE" or "--name=VALUE" at argv[*i]: 1 and the value, or 0 if it is another option, or -1 for a missing value */
static int
option_value(int argc, char **argv, int *i, const char *name, const char **value)
{
	size_t n = strlen(name);
	const char *arg = argv[*i];

	if (strncmp(arg, name, n) != 0)
		return 0;
	if (arg[n] == '=') {
		*value = arg + n + 1;
		return 1;
	}
	if (arg[n] != 0)
		return 0;
	if (*i + 1 >= argc)
		return -1;
	*value = argv[++*i];
	return 1;
}

/* HOST:PORT -> a host (from malloc: "0.0.0.0" if there is none) and a port. */
static int
parse_address(const char *s, char **host, unsigned *port)
{
	const char *colon = strrchr(s, ':');
	char *end;
	unsigned long p;
	size_t n;

	if (colon == NULL || colon[1] == 0)
		return -1;
	p = strtoul(colon + 1, &end, 10);
	if (*end != 0 || p == 0 || p > 65535)
		return -1;
	n = (size_t) (colon - s);
	if (n >= 2 && s[0] == '[' && s[n - 1] == ']') {		/* [::1]:PORT */
		s++;
		n -= 2;
	}
	*host = n != 0 ? strndup(s, n) : strdup("0.0.0.0");
	*port = (unsigned) p;
	return *host != NULL ? 0 : -1;
}

int
config_server_main_parse_command_line(int argc, char **argv)
{
	int i;

	g.prog = argc > 0 && argv[0] != NULL ? argv[0] : "config-server";
	for (i = 1; i < argc; i++) {
		const char *value = NULL;
		int rc;

		if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
			usage(stdout);
			return 0;
		} else if (strcmp(argv[i], "--verbose") == 0 || strcmp(argv[i], "-v") == 0) {
			g.verbose = 1;
		} else if ((rc = option_value(argc, argv, &i, "--listen", &value)) != 0) {
			char *host;
			unsigned port;

			if (rc < 0 || parse_address(value, &host, &port) != 0) {
				fprintf(stderr, "%s: --listen needs HOST:PORT, not \"%s\"\n", g.prog, rc < 0 ? "" : value);
				usage(stderr);
				return 2;
			}
			free(host);
			if (g.n_listen == g.cap_listen) {
				size_t cap = g.cap_listen != 0 ? g.cap_listen * 2 : 4;
				const char **l = realloc(g.listen, cap * sizeof *l);

				if (l == NULL) {
					fprintf(stderr, "%s: out of memory\n", g.prog);
					return 2;
				}
				g.listen = l;
				g.cap_listen = cap;
			}
			g.listen[g.n_listen++] = value;
		} else if ((rc = option_value(argc, argv, &i, "--data-dir", &value)) != 0) {
			if (rc < 0 || value[0] == 0) {
				fprintf(stderr, "%s: --data-dir needs a directory\n", g.prog);
				usage(stderr);
				return 2;
			}
			g.data_dir = value;
		} else {
			fprintf(stderr, "%s: unknown argument \"%s\"\n", g.prog, argv[i]);
			usage(stderr);
			return 2;
		}
	}
	return CONFIG_SERVER_MAIN_CONTINUE;
}

/* ---- running ---- */

typedef struct {
	ProtobufCGrpcPollLoop *loop;
	ProtobufCGrpcIoSystem *io;
} Stopper;

static void
stop_loop(void *data)
{
	protobuf_c_grpc_poll_loop_stop(((Stopper *) data)->loop);
}

/* Waits for SIGINT or SIGTERM (which are blocked in every thread), and tells the loop. */
static void *
signal_thread(void *data)
{
	Stopper *s = data;
	sigset_t set;
	int sig;

	sigemptyset(&set);
	sigaddset(&set, SIGINT);
	sigaddset(&set, SIGTERM);
	if (sigwait(&set, &sig) == 0)
		(void) s->io->post(s->io, stop_loop, s);
	return NULL;
}

static int
make_directory(const char *dir)
{
	struct stat st;

	if (stat(dir, &st) == 0)
		return S_ISDIR(st.st_mode) ? 0 : (errno = ENOTDIR, -1);
	return errno == ENOENT ? mkdir(dir, 0755) : -1;
}

int
config_server_main_run(void)
{
	ProtobufCAsyncSvc **services = NULL;
	size_t n_services = 0, i;
	ProtobufCGrpcPollLoop *loop = NULL;
	ProtobufCGrpcIoSystem *io = NULL;
	ProtobufCGrpcServer *server = NULL;
	ProtobufCGrpcObserver *log = NULL;
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcPollOptions po = PROTOBUF_C_GRPC_POLL_OPTIONS_INIT;
	Stopper stopper;
	pthread_t thread;
	sigset_t set;
	const char *prog = g.prog != NULL ? g.prog : "config-server";
	int status = 1;

	if (g.out_of_memory) {
		fprintf(stderr, "%s: out of memory\n", prog);
		return 1;
	}
	if (g.n_descriptors == 0) {
		fprintf(stderr, "%s: no table to serve (the program has to call config_server_main_add_svc_descriptor())\n", prog);
		return 1;
	}
	if (g.n_listen == 0) {
		g.listen = malloc(sizeof *g.listen);
		if (g.listen == NULL)
			return 1;
		g.listen[0] = DEFAULT_LISTEN;
		g.n_listen = g.cap_listen = 1;
	}

	/* the signals are for the thread that waits for them (and a signal that comes early waits for it) */
	sigemptyset(&set);
	sigaddset(&set, SIGINT);
	sigaddset(&set, SIGTERM);
	pthread_sigmask(SIG_BLOCK, &set, NULL);
	signal(SIGPIPE, SIG_IGN);

	if (g.data_dir != NULL && make_directory(g.data_dir) != 0) {
		fprintf(stderr, "%s: cannot use the directory \"%s\": %s\n", prog, g.data_dir, strerror(errno));
		return 1;
	}
	services = calloc(g.n_descriptors, sizeof *services);
	if (services == NULL) {
		fprintf(stderr, "%s: out of memory\n", prog);
		return 1;
	}
	for (i = 0; i < g.n_descriptors; i++) {
		const ProtobufCSvcDescriptor *d = g.descriptors[i];
		ConfigServiceOptions o = CONFIG_SERVICE_OPTIONS_INIT;
		ProtobufCError error = PROTOBUF_C_ERROR_INIT;
		char *dir = NULL;
		size_t j;

		for (j = 0; j < n_services; j++)
			if (strcmp(services[j]->descriptor->name, d->name) == 0) {
				fprintf(stderr, "%s: the table %s was added twice\n", prog, d->name);
				goto done;
			}
		if (g.data_dir != NULL) {
			size_t dir_size = strlen(g.data_dir) + strlen(d->name) + 2;

			dir = malloc(dir_size);
			if (dir == NULL) {
				fprintf(stderr, "%s: out of memory\n", prog);
				goto done;
			}
			snprintf(dir, dir_size, "%s/%s", g.data_dir, d->name);
			o.directory = dir;
		}
		services[n_services] = config_service_implement(d, &o, &error);
		free(dir);
		if (services[n_services] == NULL) {
			fprintf(stderr, "%s: %s: %s\n", prog, d != NULL && d->name != NULL ? d->name : "?",
				error.message != NULL ? error.message : "cannot make the service");
			protobuf_c_error_clear(&error);
			goto done;
		}
		n_services++;
	}

	loop = protobuf_c_grpc_poll_loop_new();
	if (loop == NULL)
		goto done;
	po.loop = loop;
	io = protobuf_c_grpc_io_system_new_poll(&po);
	if (io == NULL)
		goto done;
	io->ref(io);				/* ours, besides the server's */
	so.io = io;
	if (g.verbose) {
		log = protobuf_c_grpc_log_observer_new(NULL);
		so.observers = &log;
		so.n_observers = log != NULL ? 1 : 0;
	}
	server = protobuf_c_grpc_server_new(&so);
	if (server == NULL) {
		fprintf(stderr, "%s: cannot make the server\n", prog);
		goto done;
	}
	for (i = 0; i < n_services; i++)
		if (protobuf_c_grpc_server_add_service(server, services[i], NULL) != 0) {
			fprintf(stderr, "%s: cannot serve %s\n", prog,
				services[i]->descriptor->name);
			goto done;
		}
	for (i = 0; i < g.n_listen; i++) {
		char *host;
		unsigned port;

		if (parse_address(g.listen[i], &host, &port) != 0 ||
		    protobuf_c_grpc_server_listen(server, host, port) != 0) {
			fprintf(stderr, "%s: cannot listen on %s\n", prog, g.listen[i]);
			free(host);
			goto done;
		}
		free(host);
		fprintf(stderr, "%s: listening on %s\n", prog, g.listen[i]);
	}
	for (i = 0; i < n_services; i++)
		fprintf(stderr, "%s: serving %s%s%s\n", prog, services[i]->descriptor->name,
			g.data_dir != NULL ? ", values kept in " : ", in memory only",
			g.data_dir != NULL ? g.data_dir : "");

	stopper.loop = loop;
	stopper.io = io;
	if (pthread_create(&thread, NULL, signal_thread, &stopper) != 0) {
		fprintf(stderr, "%s: cannot make a thread\n", prog);
		goto done;
	}
	protobuf_c_grpc_poll_loop_run(loop);	/* until a signal */
	pthread_join(thread, NULL);
	fprintf(stderr, "%s: shutting down\n", prog);
	status = 0;

done:
	if (server != NULL) {
		protobuf_c_grpc_server_free(server);	/* closes its connections */
		protobuf_c_grpc_poll_loop_run(loop);
	}
	for (i = 0; i < n_services; i++)		/* ends the streams that are left */
		protobuf_c_async_svc_destroy(services[i]);
	if (loop != NULL) {
		protobuf_c_grpc_poll_loop_run(loop);
		if (io != NULL)
			io->destroy(io);
		protobuf_c_grpc_poll_loop_run(loop);
		protobuf_c_grpc_poll_loop_close(loop);
	}
	if (log != NULL)
		protobuf_c_grpc_log_observer_free(log);
	free(services);
	return status;
}
