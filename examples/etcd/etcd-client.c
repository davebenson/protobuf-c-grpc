/*
 * etcd-client: a command line client of etcd (https://etcd.io), whose only
 * client API is gRPC. One operation per run, on the poll adapter, over a
 * cleartext connection (etcd's default):
 *
 *   etcd-client [OPTIONS] COMMAND ARGS...
 *
 * Options:
 *   -h HOST, -p PORT   the server (default 127.0.0.1:2379)
 *   --ca FILE          use TLS, and verify the server against these CA
 *                      certificates (the name checked is HOST)
 *   --cert FILE --key FILE
 *                      with --ca: present this client certificate (mutual TLS,
 *                      as etcd with --client-cert-auth wants)
 *   -t MS              give every call a deadline of MS milliseconds (default:
 *                      none, which a watch needs)
 *   -u USER            log in as an etcd user, with the password in the
 *                      environment variable ETCD_PASSWORD (not on the command
 *                      line, where others can see it): the token that etcd's
 *                      Authenticate call gives is sent with every other call
 *                      (call credentials). The library only sends credentials
 *                      over TLS, so this needs --ca.
 *
 *   put KEY VALUE [LEASE_ID]   store a value, optionally tied to a lease
 *   get KEY [--prefix]         print KEY=VALUE for the key, or those with the prefix
 *   del KEY [--prefix]         delete; prints "deleted N"
 *   lease-grant TTL            create a lease of TTL seconds; prints its ID
 *   keepalive LEASE_ID [N]     keep a lease alive: prints "ttl T" for each of N
 *                              (default 3) answers, a second apart, on a
 *                              bidirectional stream
 *   watch KEY [--prefix] [N]   print "PUT KEY=VALUE" and "DELETE KEY" as they
 *                              happen, until N events (default 1) have come: a
 *                              bidirectional stream, canceled when it is done
 *
 *   user-add NAME PASSWORD | role-add NAME | user-grant-role USER ROLE
 *   role-grant-permission ROLE read|write|readwrite KEY [--prefix]
 *   auth-enable        make etcd require a login (the user "root" must exist)
 *
 * The exit status is 0 if the operation succeeded. Defaults: 127.0.0.1:2379.
 * examples/etcd/smoke-test.sh runs it against etcd in a container.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <protobuf-c-grpc/protobuf-c-grpc.h>
#include <protobuf-c-grpc/protobuf-c-grpc-poll.h>
#ifdef HAVE_OPENSSL
#include <protobuf-c-grpc/protobuf-c-grpc-openssl.h>
#endif

#include "etcd.svc.pb-c.h"

static ProtobufCGrpcClient *client;
static ProtobufCGrpcIoSystem *io;
static ProtobufCGrpcPollLoop *loop;
static int failed = 1;
static ProtobufCAsyncSvc *auth_svc;
static uint64_t deadline_ms;
static bool finished;

static void
finish_cb(void *unused)
{
	(void) unused;
	protobuf_c_grpc_client_free(client);	/* then the loop runs out */
}

/* Ends the run, from the loop (the client is not freed inside its own
 * callbacks). */
static void
finish(int status)
{
	if (finished)
		return;
	finished = true;
	failed = status;
	io->post(io, finish_cb, NULL);
}

static int
report(const ProtobufCError *error)
{
	if (error == NULL)
		return 0;
	fprintf(stderr, "etcd-client: %s%s%s\n",
		protobuf_c_grpc_status_name(error->code),
		error->message ? ": " : "", error->message ? error->message : "");
	/* if the connection could not be made or broke, the error says why:
	 * the adapter's code and the errno it stands for */
	{
		const ProtobufCGrpcIoFailure *io_ = protobuf_c_error_get_detail(
			error, &protobuf_c_grpc_io_failure_key);

		if (io_ != NULL)
			fprintf(stderr, "etcd-client:   I/O (%s): %s [code %d, errno %d]\n",
				io_->adapter, io_->message, io_->code, io_->os_errno);
	}
	/* if it died of a TLS failure, the error says why: the library's own
	 * code and, if the server turned us away, its alert */
	{
		const ProtobufCGrpcTlsFailure *tls = protobuf_c_error_get_detail(
			error, &protobuf_c_grpc_tls_failure_key);

		if (tls != NULL)
			fprintf(stderr, "etcd-client:   TLS (%s): %s [code %ld%s%.0d]\n",
				tls->library, tls->message, tls->library_code,
				tls->alert >= 0 ? ", peer alert " : "",
				tls->alert >= 0 ? tls->alert : 0);
	}
	return 1;
}

/* ---- login: call credentials that get etcd's token ---- */

typedef struct Waiter Waiter;
struct Waiter {
	Waiter *next;
	ProtobufCGrpcCredentialsDone done;
	void *done_data;
};

typedef struct {
	ProtobufCGrpcCallCredentials base;	/* must be first */
	const char *user, *password;
	char *token;
	bool fetching;
	Waiter *waiters;
	ProtobufCAsyncSvc *auth;		/* to call Authenticate on */
} EtcdLogin;

static void
login_answer_all(EtcdLogin *l, ProtobufCErrorCode status, const char *message)
{
	ProtobufCGrpcHeader h = { "token", l->token };
	Waiter *w = l->waiters;

	l->waiters = NULL;
	while (w != NULL) {
		Waiter *next = w->next;

		if (status == PROTOBUF_C_ERROR_OK)
			w->done(w->done_data, status, NULL, 1, &h);
		else
			w->done(w->done_data, status, message, 0, NULL);
		free(w);
		w = next;
	}
}

static void
on_authenticated(const Etcdserverpb__AuthenticateResponse *r,
		 const ProtobufCError *error, void *data)
{
	EtcdLogin *l = data;

	l->fetching = false;
	if (r != NULL && r->token != NULL && r->token[0] != '\0') {
		l->token = strdup(r->token);
		login_answer_all(l, PROTOBUF_C_ERROR_OK, NULL);
	} else {
		/* the message never has the password in it */
		login_answer_all(l, PROTOBUF_C_ERROR_UNAUTHENTICATED,
				 error != NULL && error->message != NULL
				 ? error->message : "login failed");
	}
}

static void
login_get(ProtobufCGrpcCallCredentials *self, ProtobufCGrpcIoSystem *io_,
	  const ProtobufCGrpcAuthCallInfo *info, ProtobufCGrpcCredentialsDone done,
	  void *done_data)
{
	EtcdLogin *l = (EtcdLogin *) self;
	Waiter *w;

	(void) io_;
	/* the login call itself carries no token */
	if (info != NULL && info->method != NULL &&
	    strcmp(info->method->name, "Authenticate") == 0) {
		done(done_data, PROTOBUF_C_ERROR_OK, NULL, 0, NULL);
		return;
	}
	if (l->token != NULL) {
		ProtobufCGrpcHeader h = { "token", l->token };

		done(done_data, PROTOBUF_C_ERROR_OK, NULL, 1, &h);
		return;
	}
	w = malloc(sizeof *w);
	w->done = done;
	w->done_data = done_data;
	w->next = l->waiters;		/* the order does not matter */
	l->waiters = w;
	if (!l->fetching) {
		Etcdserverpb__AuthenticateRequest req = ETCDSERVERPB__AUTHENTICATE_REQUEST__INIT;

		l->fetching = true;
		req.name = (char *) l->user;
		req.password = (char *) l->password;
		etcdserverpb__auth__async_svc__authenticate(l->auth, &req,
							    on_authenticated, l);
	}
}

static void
login_destroy(ProtobufCGrpcCallCredentials *self)
{
	EtcdLogin *l = (EtcdLogin *) self;

	free(l->token);		/* (a real program would wipe it) */
	free(l);
}

static ProtobufCBinaryData
bin(const char *s)
{
	ProtobufCBinaryData d;

	d.data = (uint8_t *) s;
	d.len = strlen(s);
	return d;
}

/* The end of the range of the keys that start with `prefix`: the prefix with
 * its last byte one higher (etcd's own convention). Allocated. */
static ProtobufCBinaryData
prefix_end(const char *prefix)
{
	ProtobufCBinaryData d;
	size_t n = strlen(prefix);

	d.len = n;
	d.data = malloc(n + 1);
	memcpy(d.data, prefix, n);
	while (d.len > 0 && d.data[d.len - 1] == 0xff)
		d.len--;
	if (d.len > 0)
		d.data[d.len - 1]++;
	else {
		d.data[0] = 0;		/* every key */
		d.len = 1;
	}
	return d;
}

/* ---- unary calls ---- */

static void
on_put(const Etcdserverpb__PutResponse *r, const ProtobufCError *error, void *d)
{
	(void) d;
	if (r != NULL)
		puts("OK");
	finish(report(error));
}

static void
on_range(const Etcdserverpb__RangeResponse *r, const ProtobufCError *error, void *d)
{
	size_t i;

	(void) d;
	for (i = 0; r != NULL && i < r->n_kvs; i++)
		printf("%.*s=%.*s\n", (int) r->kvs[i]->key.len, r->kvs[i]->key.data,
		       (int) r->kvs[i]->value.len, r->kvs[i]->value.data);
	finish(report(error));
}

static void
on_delete(const Etcdserverpb__DeleteRangeResponse *r, const ProtobufCError *error, void *d)
{
	(void) d;
	if (r != NULL)
		printf("deleted %" PRId64 "\n", r->deleted);
	finish(report(error));
}

static void
on_grant(const Etcdserverpb__LeaseGrantResponse *r, const ProtobufCError *error, void *d)
{
	(void) d;
	if (r != NULL && r->error != NULL && r->error[0] != '\0') {
		fprintf(stderr, "etcd-client: %s\n", r->error);
		finish(1);
		return;
	}
	if (r != NULL)
		printf("lease %" PRId64 " ttl %" PRId64 "\n", r->id, r->ttl);
	finish(report(error));
}

/* The admin calls answer with a header only: one callback for each type. */
#define ADMIN_CALLBACK(name, type)					\
	static void							\
	name(const type *response, const ProtobufCError *error, void *d)\
	{								\
		(void) d;						\
		if (response != NULL)					\
			puts("OK");					\
		finish(report(error));					\
	}
ADMIN_CALLBACK(on_auth_enable, Etcdserverpb__AuthEnableResponse)
ADMIN_CALLBACK(on_user_add, Etcdserverpb__AuthUserAddResponse)
ADMIN_CALLBACK(on_role_add, Etcdserverpb__AuthRoleAddResponse)
ADMIN_CALLBACK(on_grant_role, Etcdserverpb__AuthUserGrantRoleResponse)
ADMIN_CALLBACK(on_grant_permission, Etcdserverpb__AuthRoleGrantPermissionResponse)

/* ---- the streams ---- */

static int remaining;			/* answers or events still wanted */
static ProtobufCPushStream *requests;	/* what we write to the call */
static int64_t watch_id;
static bool cancelling;

static void
stream_end(ProtobufCPushStream *s)
{
	(void) s;
	finish(cancelling || remaining <= 0 ? 0 : 1);
}

static void
stream_error(ProtobufCPushStream *s, const ProtobufCError *error)
{
	(void) s;
	if (!finished)		/* else it is only the connection closing */
		finish(report(error) || 1);
}

static void
watch_message(ProtobufCPushStream *s, const ProtobufCMessage *m)
{
	const Etcdserverpb__WatchResponse *r = (const Etcdserverpb__WatchResponse *) m;
	size_t i;

	(void) s;
	if (r->canceled && cancelling) {
		/* etcd keeps a watch stream open until the call is dropped: our
		 * cancel being answered is all of it that we wanted */
		finish(0);
		return;
	}
	if (r->created) {
		watch_id = r->watch_id;
		puts("created");
		fflush(stdout);		/* a script waits for this */
	}
	for (i = 0; i < r->n_events && remaining > 0; i++) {
		const Etcdserverpb__Event *e = r->events[i];

		if (e->type == ETCDSERVERPB__EVENT__EVENT_TYPE__DELETE)
			printf("DELETE %.*s\n", (int) e->kv->key.len, e->kv->key.data);
		else
			printf("PUT %.*s=%.*s\n", (int) e->kv->key.len, e->kv->key.data,
			       (int) e->kv->value.len, e->kv->value.data);
		fflush(stdout);
		remaining--;
	}
	if (remaining <= 0 && !cancelling) {
		/* done: cancel the watch and end our side of the stream */
		Etcdserverpb__WatchRequest req = ETCDSERVERPB__WATCH_REQUEST__INIT;
		Etcdserverpb__WatchCancelRequest cancel = ETCDSERVERPB__WATCH_CANCEL_REQUEST__INIT;

		cancelling = true;
		cancel.watch_id = watch_id;
		req.request_union_case = ETCDSERVERPB__WATCH_REQUEST__REQUEST_UNION_CANCEL_REQUEST;
		req.cancel_request = &cancel;
		protobuf_c_push_stream_message(requests, &req.base);
		protobuf_c_push_stream_end(requests);
	}
}

static void
keepalive_message(ProtobufCPushStream *s, const ProtobufCMessage *m)
{
	const Etcdserverpb__LeaseKeepAliveResponse *r =
		(const Etcdserverpb__LeaseKeepAliveResponse *) m;

	(void) s;
	printf("ttl %" PRId64 "\n", r->ttl);
	fflush(stdout);
	if (--remaining > 0) {
		/* the next keep-alive: each answer gives the lease its full TTL
		 * again */
		Etcdserverpb__LeaseKeepAliveRequest req = ETCDSERVERPB__LEASE_KEEP_ALIVE_REQUEST__INIT;

		req.id = (int64_t) (intptr_t) s->consumer_data;
		protobuf_c_push_stream_message(requests, &req.base);
	} else {
		cancelling = true;
		protobuf_c_push_stream_end(requests);
	}
}

static ProtobufCPushStream *
new_stream(const ProtobufCMessageDescriptor *d,
	   void (*message)(ProtobufCPushStream *, const ProtobufCMessage *))
{
	ProtobufCPushStream *s = protobuf_c_push_stream_alloc(d, NULL);

	if (s == NULL) {
		fprintf(stderr, "etcd-client: out of memory\n");
		exit(1);
	}
	s->message = message;
	s->end = stream_end;
	s->error = stream_error;
	return s;
}

/* ---- commands ---- */

static void
usage(void)
{
	fprintf(stderr,
		"usage: etcd-client [-h HOST] [-p PORT] [-t MS] [--ca FILE [--cert FILE --key FILE]]\n"
		"                   [-u USER (password in ETCD_PASSWORD)] COMMAND\n"
		"  put KEY VALUE [LEASE_ID] | get KEY [--prefix] | del KEY [--prefix]\n"
		"  lease-grant TTL | keepalive LEASE_ID [N] | watch KEY [--prefix] [N]\n"
		"  user-add NAME PASSWORD | role-add NAME | user-grant-role USER ROLE\n"
		"  role-grant-permission ROLE read|write|readwrite KEY [--prefix] | auth-enable\n");
	exit(2);
}

static void
run(const char *cmd, int argc, char **argv)
{
	ProtobufCAsyncSvc *kv = protobuf_c_grpc_client_get_service(
		client, &etcdserverpb__kv__svc_descriptor);
	ProtobufCAsyncSvc *watch = protobuf_c_grpc_client_get_service(
		client, &etcdserverpb__watch__svc_descriptor);
	ProtobufCAsyncSvc *lease = protobuf_c_grpc_client_get_service(
		client, &etcdserverpb__lease__svc_descriptor);
	ProtobufCAsyncSvc *auth = auth_svc;

	if (deadline_ms != 0) {
		protobuf_c_grpc_client_service_set_timeout_ms(kv, deadline_ms);
		protobuf_c_grpc_client_service_set_timeout_ms(watch, deadline_ms);
		protobuf_c_grpc_client_service_set_timeout_ms(lease, deadline_ms);
		protobuf_c_grpc_client_service_set_timeout_ms(auth, deadline_ms);
	}
	bool prefix = argc > 1 && strcmp(argv[argc - 1], "--prefix") == 0;

	if (strcmp(cmd, "put") == 0 && (argc == 2 || argc == 3)) {
		Etcdserverpb__PutRequest req = ETCDSERVERPB__PUT_REQUEST__INIT;

		req.key = bin(argv[0]);
		req.value = bin(argv[1]);
		req.lease = argc == 3 ? atoll(argv[2]) : 0;
		etcdserverpb__kv__async_svc__put(kv, &req, on_put, NULL);
	} else if (strcmp(cmd, "get") == 0 && argc >= 1 && argc <= 2) {
		Etcdserverpb__RangeRequest req = ETCDSERVERPB__RANGE_REQUEST__INIT;

		req.key = bin(argv[0]);
		if (prefix) {
			req.range_end = prefix_end(argv[0]);
		}
		etcdserverpb__kv__async_svc__range(kv, &req, on_range, NULL);
	} else if (strcmp(cmd, "del") == 0 && argc >= 1 && argc <= 2) {
		Etcdserverpb__DeleteRangeRequest req = ETCDSERVERPB__DELETE_RANGE_REQUEST__INIT;

		req.key = bin(argv[0]);
		if (prefix)
			req.range_end = prefix_end(argv[0]);
		etcdserverpb__kv__async_svc__delete_range(kv, &req, on_delete, NULL);
	} else if (strcmp(cmd, "lease-grant") == 0 && argc == 1) {
		Etcdserverpb__LeaseGrantRequest req = ETCDSERVERPB__LEASE_GRANT_REQUEST__INIT;

		req.ttl = atoll(argv[0]);
		etcdserverpb__lease__async_svc__lease_grant(lease, &req, on_grant, NULL);
	} else if (strcmp(cmd, "keepalive") == 0 && (argc == 1 || argc == 2)) {
		Etcdserverpb__LeaseKeepAliveRequest req = ETCDSERVERPB__LEASE_KEEP_ALIVE_REQUEST__INIT;
		ProtobufCPushStream *responses = new_stream(
			&etcdserverpb__lease_keep_alive_response__descriptor, keepalive_message);

		remaining = argc == 2 ? atoi(argv[1]) : 3;
		requests = protobuf_c_push_stream_alloc(
			&etcdserverpb__lease_keep_alive_request__descriptor, NULL);
		responses->consumer_data = (void *) (intptr_t) atoll(argv[0]);
		etcdserverpb__lease__async_svc__lease_keep_alive(lease, requests, responses);
		req.id = atoll(argv[0]);
		protobuf_c_push_stream_message(requests, &req.base);
	} else if (strcmp(cmd, "watch") == 0 && argc >= 1) {
		Etcdserverpb__WatchRequest req = ETCDSERVERPB__WATCH_REQUEST__INIT;
		Etcdserverpb__WatchCreateRequest create = ETCDSERVERPB__WATCH_CREATE_REQUEST__INIT;
		ProtobufCPushStream *responses = new_stream(
			&etcdserverpb__watch_response__descriptor, watch_message);
		int n = argc - 1;		/* the optional arguments after the key */

		remaining = 1;
		if (n >= 1 && strcmp(argv[argc - 1], "--prefix") != 0)
			remaining = atoi(argv[argc - 1]);
		prefix = false;
		for (int i = 1; i < argc; i++)
			prefix |= strcmp(argv[i], "--prefix") == 0;
		create.key = bin(argv[0]);
		if (prefix)
			create.range_end = prefix_end(argv[0]);
		requests = protobuf_c_push_stream_alloc(
			&etcdserverpb__watch_request__descriptor, NULL);
		etcdserverpb__watch__async_svc__watch(watch, requests, responses);
		req.request_union_case = ETCDSERVERPB__WATCH_REQUEST__REQUEST_UNION_CREATE_REQUEST;
		req.create_request = &create;
		protobuf_c_push_stream_message(requests, &req.base);
	} else if (strcmp(cmd, "user-add") == 0 && argc == 2) {
		Etcdserverpb__AuthUserAddRequest req = ETCDSERVERPB__AUTH_USER_ADD_REQUEST__INIT;

		req.name = argv[0];
		req.password = argv[1];
		etcdserverpb__auth__async_svc__user_add(auth, &req, on_user_add, NULL);
	} else if (strcmp(cmd, "role-add") == 0 && argc == 1) {
		Etcdserverpb__AuthRoleAddRequest req = ETCDSERVERPB__AUTH_ROLE_ADD_REQUEST__INIT;

		req.name = argv[0];
		etcdserverpb__auth__async_svc__role_add(auth, &req, on_role_add, NULL);
	} else if (strcmp(cmd, "user-grant-role") == 0 && argc == 2) {
		Etcdserverpb__AuthUserGrantRoleRequest req = ETCDSERVERPB__AUTH_USER_GRANT_ROLE_REQUEST__INIT;

		req.user = argv[0];
		req.role = argv[1];
		etcdserverpb__auth__async_svc__user_grant_role(auth, &req, on_grant_role, NULL);
	} else if (strcmp(cmd, "role-grant-permission") == 0 && argc >= 3 && argc <= 4) {
		Etcdserverpb__AuthRoleGrantPermissionRequest req =
			ETCDSERVERPB__AUTH_ROLE_GRANT_PERMISSION_REQUEST__INIT;
		Etcdserverpb__Permission perm = ETCDSERVERPB__PERMISSION__INIT;

		req.name = argv[0];
		if (strcmp(argv[1], "read") == 0)
			perm.permtype = ETCDSERVERPB__PERMISSION__TYPE__READ;
		else if (strcmp(argv[1], "write") == 0)
			perm.permtype = ETCDSERVERPB__PERMISSION__TYPE__WRITE;
		else if (strcmp(argv[1], "readwrite") == 0)
			perm.permtype = ETCDSERVERPB__PERMISSION__TYPE__READWRITE;
		else
			usage();
		perm.key = bin(argv[2]);
		if (prefix)
			perm.range_end = prefix_end(argv[2]);
		req.perm = &perm;
		etcdserverpb__auth__async_svc__role_grant_permission(auth, &req, on_grant_permission, NULL);
	} else if (strcmp(cmd, "auth-enable") == 0 && argc == 0) {
		Etcdserverpb__AuthEnableRequest req = ETCDSERVERPB__AUTH_ENABLE_REQUEST__INIT;

		etcdserverpb__auth__async_svc__auth_enable(auth, &req, on_auth_enable, NULL);
	} else {
		usage();
	}
}

#ifdef HAVE_OPENSSL
/* TLS: verify the server against `ca`, and present a client certificate if
 * `cert` is given. */
static ProtobufCGrpcSecureTransportSystem *
make_tls(const char *ca, const char *cert, const char *key)
{
	ProtobufCGrpcOpensslOptions so = PROTOBUF_C_GRPC_OPENSSL_OPTIONS_INIT;
	ProtobufCGrpcSecureTransportSystem *sts;
	SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());

	if (ctx == NULL || SSL_CTX_load_verify_locations(ctx, ca, NULL) != 1) {
		fprintf(stderr, "etcd-client: cannot load the CA file %s\n", ca);
		exit(2);
	}
	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
	if (cert != NULL &&
	    (SSL_CTX_use_certificate_chain_file(ctx, cert) != 1 ||
	     SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1)) {
		fprintf(stderr, "etcd-client: cannot load the client certificate and key\n");
		exit(2);
	}
	so.ctx = ctx;
	sts = protobuf_c_grpc_secure_transport_system_new_openssl(&so);
	SSL_CTX_free(ctx);	/* the transport has its own reference */
	return sts;
}
#endif

int
main(int argc, char **argv)
{
	ProtobufCGrpcClientOptions o = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcPollOptions po = PROTOBUF_C_GRPC_POLL_OPTIONS_INIT;
	const char *host = "127.0.0.1", *ca = NULL, *cert = NULL, *key = NULL, *user = NULL;
	unsigned port = 2379;
	uint64_t timeout_ms = 0;
	EtcdLogin *login = NULL;

	while (argc > 2 && argv[1][0] == '-') {
		const char *opt = argv[1], *val = argv[2];

		if (strcmp(opt, "-p") == 0)
			port = (unsigned) atoi(val);
		else if (strcmp(opt, "-h") == 0)
			host = val;
		else if (strcmp(opt, "-u") == 0)
			user = val;
		else if (strcmp(opt, "-t") == 0)
			timeout_ms = (uint64_t) atoll(val);
		else if (strcmp(opt, "--ca") == 0)
			ca = val;
		else if (strcmp(opt, "--cert") == 0)
			cert = val;
		else if (strcmp(opt, "--key") == 0)
			key = val;
		else
			usage();
		argc -= 2;
		argv += 2;
	}
	if (argc < 2 || (cert != NULL) != (key != NULL) || (cert != NULL && ca == NULL))
		usage();
	loop = protobuf_c_grpc_poll_loop_new();
	po.loop = loop;
	io = protobuf_c_grpc_io_system_new_poll(&po);
	io->ref(io);			/* ours, to post with */
	o.host = host;
	o.port = port;
	o.io = io;
	if (ca != NULL) {
#ifdef HAVE_OPENSSL
		o.secure_transport = make_tls(ca, cert, key);
#else
		fprintf(stderr, "etcd-client: built without OpenSSL: no TLS\n");
		return 2;
#endif
	}
	if (user != NULL) {
		const char *pw = getenv("ETCD_PASSWORD");

		if (pw == NULL || ca == NULL) {
			fprintf(stderr, "etcd-client: -u needs --ca (credentials are only sent "
				"over TLS) and the password in ETCD_PASSWORD\n");
			return 2;
		}
		login = calloc(1, sizeof *login);
		login->base.get = login_get;
		login->base.destroy = login_destroy;
		login->user = user;
		login->password = pw;
		o.credentials = &login->base;
	}
	client = protobuf_c_grpc_client_new(&o);
	if (client == NULL)
		return 1;
	auth_svc = protobuf_c_grpc_client_get_service(
		client, &etcdserverpb__auth__svc_descriptor);
	if (login != NULL)
		login->auth = auth_svc;
	deadline_ms = timeout_ms;
	run(argv[1], argc - 2, argv + 2);
	protobuf_c_grpc_poll_loop_run(loop);
	io->destroy(io);
	protobuf_c_grpc_poll_loop_run_once(loop, 0);
	protobuf_c_grpc_poll_loop_close(loop);
	return failed;
}
