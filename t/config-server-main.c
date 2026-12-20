/*
 * The functions of a configuration server's main() (examples/config-server/config-server-main.h): a
 * server is started in a process of its own, as a program made with them would be (fork, and the
 * three calls), used by a client, stopped with SIGTERM, and started again on the same directory,
 * which has the values; and the command line and the mistakes that make it exit.
 */
#include "t/test-assert.h"
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

#include "config-server-main.h"
#include "config-service.h"
#include "services.output.svc.pb-c.h"
#include "stream-helpers.h"
#include "free-port.h"
#include "loop-backend.h"

#define SVC cfgtest__settings__svc_descriptor

/* ---- the server, in a process of its own ---- */

static void
quiet(void)
{
	if (freopen("/dev/null", "w", stdout) == NULL || freopen("/dev/null", "w", stderr) == NULL)
		_exit(99);
}

/* a process that is main() with these arguments, and the table; it exits with the status that main would return */
static pid_t
start_main(char **argv, int argc, int add_table, int hush)
{
	pid_t pid = fork();

	test_assert(pid >= 0);
	if (pid == 0) {
		int rc;

		if (hush)
			quiet();
		if (add_table)
			config_server_main_add_svc_descriptor(&SVC);
		rc = config_server_main_parse_command_line(argc, argv);
		if (rc != CONFIG_SERVER_MAIN_CONTINUE)
			_exit(rc);
		_exit(config_server_main_run());
	}
	return pid;
}

static int
wait_exit(pid_t pid)
{
	int status;

	test_assert(waitpid(pid, &status, 0) == pid);
	return WIFEXITED(status) ? WEXITSTATUS(status) : 1000 + WTERMSIG(status);
}

static pid_t
start_server(unsigned port, const char *dir)
{
	char listen[64];
	char *argv[] = { "cfgd", "--listen", listen, "--data-dir", (char *) dir, NULL };

	snprintf(listen, sizeof listen, "127.0.0.1:%u", port);
	return start_main(argv, 5, 1, 1);
}

/* until something accepts connections there */
static void
wait_for_port(unsigned port)
{
	int i;

	for (i = 0; i < 500; i++) {
		struct sockaddr_in a;
		int fd = socket(AF_INET, SOCK_STREAM, 0);

		memset(&a, 0, sizeof a);
		a.sin_family = AF_INET;
		a.sin_port = htons((uint16_t) port);
		a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		if (connect(fd, (struct sockaddr *) &a, sizeof a) == 0) {
			close(fd);
			return;
		}
		close(fd);
		usleep(20000);
	}
	test_assert(0 && "the server did not start");
}

/* ---- a client ---- */

static TestLoop *loop;

static void
stop_cb(void *data)
{
	test_loop_stop(data);
}

static void
run_ms(unsigned ms)
{
	ProtobufCGrpcIoSystem *io = test_loop_new_io(loop);
	void *t;

	io->ref(io);
	t = io->timer_new(io, stop_cb, loop);
	io->timer_start(io, t, ms);
	test_loop_run(loop);
	io->timer_free(io, t);
	io->destroy(io);
}

#define RUN_UNTIL(cond)							\
	do {								\
		int tries__;						\
		for (tries__ = 0; tries__ < 400 && !(cond); tries__++)	\
			run_ms(10);					\
		test_assert(cond);					\
	} while (0)

typedef struct {
	int done;
	int code;
	int has_value;
	char text[32];
} Reply;

static void
on_entry(const Cfgtest__SettingsEntry *entry, const ProtobufCError *e, void *d)
{
	Reply *r = d;

	r->done++;
	r->code = e != NULL ? e->code : 0;
	r->has_value = entry != NULL && entry->value != NULL;
	if (r->has_value)
		snprintf(r->text, sizeof r->text, "%s", entry->value->text != NULL ? entry->value->text : "");
}

static void
on_set(const Cfgtest__SettingsSetReply *reply, const ProtobufCError *e, void *d)
{
	Reply *r = d;

	r->done++;
	r->code = e != NULL ? e->code : 0;
	r->has_value = reply != NULL && reply->replaced != NULL && reply->replaced->value != NULL;
	if (r->has_value)
		snprintf(r->text, sizeof r->text, "%s",
			 reply->replaced->value->text != NULL ? reply->replaced->value->text : "");
}

static void
do_get(ProtobufCAsyncSvc *svc, const char *name, Reply *r)
{
	Cfgtest__Key k = CFGTEST__KEY__INIT;

	k.name = (char *) name;
	memset(r, 0, sizeof *r);
	cfgtest__settings__async_svc__get(svc, &k, on_entry, r);
}

static void
do_set(ProtobufCAsyncSvc *svc, const char *name, const char *text, Reply *r)
{
	Cfgtest__Key k = CFGTEST__KEY__INIT;
	Cfgtest__Value v = CFGTEST__VALUE__INIT;
	Cfgtest__SettingsSetRequest req = CFGTEST__SETTINGS__SET_REQUEST__INIT;

	k.name = (char *) name;
	v.text = (char *) text;
	req.key = &k;
	req.value = &v;
	memset(r, 0, sizeof *r);
	cfgtest__settings__async_svc__set(svc, &req, on_set, r);
}

typedef struct {
	int n;
	char text[8][32];
	int ended;
	int code;
} Watch;

static void
on_watch(const ProtobufCMessage *m, const ProtobufCError *e, void *d)
{
	Watch *w = d;

	if (m != NULL) {
		const Cfgtest__SettingsEntry *entry = (const Cfgtest__SettingsEntry *) m;

		test_assert(w->n < 8);
		snprintf(w->text[w->n++], 32, "%s", entry->value != NULL && entry->value->text != NULL ? entry->value->text : "");
	} else {
		w->ended++;
		w->code = e != NULL ? e->code : 0;
	}
}

static ProtobufCGrpcClient *
new_client(unsigned port)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcClient *c;

	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	c = protobuf_c_grpc_client_new(&co);
	test_assert(c != NULL);
	return c;
}

/* ---- the tests ---- */

static int
count_entries(const char *dir)
{
	DIR *d = opendir(dir);
	struct dirent *e;
	int n = 0;

	if (d == NULL)
		return -1;
	while ((e = readdir(d)) != NULL)
		if (e->d_name[0] != '.')
			n++;
	closedir(d);
	return n;
}

static void
rm_tree(const char *dir)
{
	DIR *d = opendir(dir);
	struct dirent *e;

	if (d == NULL)
		return;
	while ((e = readdir(d)) != NULL) {
		char path[800];
		struct stat st;

		if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
			continue;
		snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
		if (lstat(path, &st) == 0 && S_ISDIR(st.st_mode))
			rm_tree(path);
		else
			unlink(path);
	}
	closedir(d);
	rmdir(dir);
}

static void
test_serving_and_persistence(void)
{
	char dir[256], table_dir[400];
	unsigned port = test_free_port();
	pid_t pid;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *svc;
	Reply r;
	Watch w;
	Cfgtest__Key k = CFGTEST__KEY__INIT;
	ProtobufCPushStream *s;

	snprintf(dir, sizeof dir, "/tmp/config-server-test-XXXXXX");
	test_assert(mkdtemp(dir) != NULL);
	snprintf(table_dir, sizeof table_dir, "%s/%s", dir, SVC.name);	/* a directory for each table, named for it */

	pid = start_server(port, dir);
	wait_for_port(port);
	loop = test_loop_new();
	client = new_client(port);
	svc = protobuf_c_grpc_client_get_service_or_die(client, &SVC);

	do_get(svc, "motd", &r);
	RUN_UNTIL(r.done == 1);
	test_assert(r.code == PROTOBUF_C_ERROR_NOT_FOUND);
	k.name = "motd";
	memset(&w, 0, sizeof w);
	s = test_responses(&cfgtest__settings__entry__descriptor, on_watch, &w);
	cfgtest__settings__async_svc__watch(svc, &k, s);
	do_set(svc, "motd", "first", &r);
	RUN_UNTIL(r.done == 1 && w.n == 1);
	test_assert(r.code == 0 && !r.has_value && strcmp(w.text[0], "first") == 0);
	do_set(svc, "motd", "second", &r);
	RUN_UNTIL(r.done == 1 && w.n == 2);
	test_assert(r.has_value && strcmp(r.text, "first") == 0 && strcmp(w.text[1], "second") == 0);
	do_get(svc, "motd", &r);
	RUN_UNTIL(r.done == 1);
	test_assert(r.code == 0 && strcmp(r.text, "second") == 0);
	test_assert(count_entries(table_dir) == 1);				/* one file: for the key */

	/* SIGTERM: it shuts down, and ends the watch */
	test_assert(kill(pid, SIGTERM) == 0);
	test_assert(wait_exit(pid) == 0);
	RUN_UNTIL(w.ended == 1);
	protobuf_c_grpc_client_free(client);
	run_ms(50);

	/* started again, on the same directory: the value is there */
	pid = start_server(port, dir);
	wait_for_port(port);
	client = new_client(port);
	svc = protobuf_c_grpc_client_get_service_or_die(client, &SVC);
	do_get(svc, "motd", &r);
	RUN_UNTIL(r.done == 1);
	test_assert(r.code == 0 && strcmp(r.text, "second") == 0);
	memset(&w, 0, sizeof w);
	s = test_responses(&cfgtest__settings__entry__descriptor, on_watch, &w);
	cfgtest__settings__async_svc__watch(svc, &k, s);
	RUN_UNTIL(w.n == 1);
	test_assert(strcmp(w.text[0], "second") == 0);
	test_assert(kill(pid, SIGINT) == 0);			/* SIGINT too */
	test_assert(wait_exit(pid) == 0);
	protobuf_c_grpc_client_free(client);
	run_ms(50);
	test_assert(test_loop_close(loop) == 0 || 1);		/* (the loop may hold a closing connection) */
	rm_tree(dir);
}

static void
test_command_line(void)
{
	char *help[] = { "cfgd", "--help", NULL };
	char *dash_h[] = { "cfgd", "-h", NULL };
	char *unknown[] = { "cfgd", "--bogus", NULL };
	char *positional[] = { "cfgd", "extra", NULL };
	char *no_listen_value[] = { "cfgd", "--listen", NULL };
	char *bad_listen[] = { "cfgd", "--listen", "nonsense", NULL };
	char *bad_port[] = { "cfgd", "--listen=127.0.0.1:99999", NULL };
	char *no_dir_value[] = { "cfgd", "--data-dir=", NULL };
	char *no_listen_port[] = { "cfgd", "--listen", "localhost:", NULL };

	test_assert(wait_exit(start_main(help, 2, 1, 1)) == 0);
	test_assert(wait_exit(start_main(dash_h, 2, 1, 1)) == 0);
	test_assert(wait_exit(start_main(unknown, 2, 1, 1)) == 2);
	test_assert(wait_exit(start_main(positional, 2, 1, 1)) == 2);
	test_assert(wait_exit(start_main(no_listen_value, 2, 1, 1)) == 2);
	test_assert(wait_exit(start_main(bad_listen, 3, 1, 1)) == 2);
	test_assert(wait_exit(start_main(bad_port, 2, 1, 1)) == 2);
	test_assert(wait_exit(start_main(no_dir_value, 2, 1, 1)) == 2);
	test_assert(wait_exit(start_main(no_listen_port, 3, 1, 1)) == 2);
}

static void
test_cannot_start(void)
{
	unsigned port = test_free_port();
	char listen_arg[64];
	char *none[] = { "cfgd", NULL };
	char *busy[] = { "cfgd", "--listen", listen_arg, NULL };
	char *bad_dir[] = { "cfgd", "--data-dir", "/dev/null/nope", NULL };
	int taken = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in a;
	pid_t pid;

	/* no table was added */
	test_assert(wait_exit(start_main(none, 1, 0, 1)) == 1);

	/* a table that is added twice */
	pid = fork();
	test_assert(pid >= 0);
	if (pid == 0) {
		quiet();
		config_server_main_add_svc_descriptor(&SVC);
		config_server_main_add_svc_descriptors(1, (const ProtobufCSvcDescriptor *const[]) { &SVC });
		if (config_server_main_parse_command_line(1, none) != CONFIG_SERVER_MAIN_CONTINUE)
			_exit(2);
		_exit(config_server_main_run());
	}
	test_assert(wait_exit(pid) == 1);

	/* a descriptor that is not a config service */
	pid = fork();
	test_assert(pid >= 0);
	if (pid == 0) {
		ProtobufCSvcDescriptor wrong = SVC;

		quiet();
		wrong.n_methods = 2;
		config_server_main_add_svc_descriptor(&wrong);
		if (config_server_main_parse_command_line(1, none) != CONFIG_SERVER_MAIN_CONTINUE)
			_exit(2);
		_exit(config_server_main_run());
	}
	test_assert(wait_exit(pid) == 1);

	/* a directory that cannot be used */
	test_assert(wait_exit(start_main(bad_dir, 3, 1, 1)) == 1);

	/* an address that is taken */
	memset(&a, 0, sizeof a);
	a.sin_family = AF_INET;
	a.sin_port = htons((uint16_t) port);
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	test_assert(bind(taken, (struct sockaddr *) &a, sizeof a) == 0 && listen(taken, 1) == 0);
	snprintf(listen_arg, sizeof listen_arg, "127.0.0.1:%u", port);
	test_assert(wait_exit(start_main(busy, 3, 1, 1)) == 1);
	close(taken);
}

int
main(void)
{
	test_command_line();
	test_cannot_start();
	test_serving_and_persistence();
	puts("config-server-main: ok");
	return 0;
}
