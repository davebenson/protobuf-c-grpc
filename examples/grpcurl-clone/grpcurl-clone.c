/*
 * grpcurl-clone: a command line tool in the manner of grpcurl
 * (https://github.com/fullstorydev/grpcurl), to call gRPC servers with JSON
 * (or the protobuf text format) and to ask them what they serve. Its purpose
 * is to find what protobuf-c-grpc lacks for such a tool: the gaps are listed
 * in README.md.
 *
 *   grpcurl-clone [flags] [address] list [service]
 *   grpcurl-clone [flags] [address] describe [symbol]
 *   grpcurl-clone [flags] address service/method
 *
 * Where the descriptors come from (as in grpcurl): from the .proto files and
 * descriptor sets of -proto and -protoset, if there are any (list and describe
 * then do not ask the server); else, for list and describe, from the server's
 * reflection service, or, with no address, from the services compiled into this
 * program (Greeter, etcd's KV, Watch, Lease and Auth, the file store and the
 * reflection service). For a call: those of the files, then the compiled-in
 * ones, then (for a service that the program does not have, or always with
 * -use-reflection) the server's reflection, which fills a registry
 * (protobuf-c-registry.h) with descriptors made at run time. The request is read
 * as JSON (-d), the responses are written as JSON.
 *
 * -api sync|async chooses which of the library's client APIs makes the calls:
 * ProtobufCGrpcSyncClient (calls that wait) or ProtobufCGrpcClient on the
 * poll loop (callbacks and push streams). Both do the same.
 */
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <strings.h>
#include <unistd.h>

#include <protobuf-c-grpc/protobuf-c-grpc-describe.h>
#include <protobuf-c-grpc/protobuf-c-grpc-events.h>
#include <protobuf-c-grpc/protobuf-c-grpc-poll.h>
#include <protobuf-c-grpc/protobuf-c-grpc-retry.h>
#ifdef HAVE_LB
#include <protobuf-c-grpc/protobuf-c-grpc-lb.h>
#endif
#ifdef HAVE_SERVICE_CONFIG
#include <protobuf-c-grpc/protobuf-c-grpc-service-config.h>
#endif
#include <protobuf-c-grpc/protobuf-c-grpc-synchronous.h>
#include <protobuf-c-grpc/protobuf-c-json.h>
#include <protobuf-c-grpc/protobuf-c-registry-reflection.h>
#include <protobuf-c-grpc/protobuf-c-grpc-status.h>
#include <protobuf-c-grpc/protobuf-c-text.h>
#ifdef HAVE_ZLIB
#include <protobuf-c-grpc/protobuf-c-grpc-zlib.h>
#endif
#ifdef HAVE_ZSTD
#include <protobuf-c-grpc/protobuf-c-grpc-zstd.h>
#endif
#ifdef HAVE_SNAPPY
#include <protobuf-c-grpc/protobuf-c-grpc-snappy.h>
#endif
#ifdef HAVE_OPENSSL
#include <protobuf-c-grpc/protobuf-c-grpc-openssl.h>
#endif

#include "etcd.svc.pb-c.h"
#include "files.svc.pb-c.h"
#include "greeter.svc.pb-c.h"
#include <protobuf-c-grpc/grpc-reflection.svc.pb-c.h>

#define CLONE_VERSION "grpcurl-clone 0.1 (protobuf-c-grpc)"
#define EXIT_RPC_BASE 64		/* as grpcurl: 64 + the gRPC status code */

/* ================================================================== */
/* what is compiled in */

static ProtobufCSvcDescriptor reflection_v1;	/* the reflection service, named as servers have it */

static const ProtobufCSvcDescriptor *known[] = {
	&example__greeter__svc_descriptor,
	&etcdserverpb__kv__svc_descriptor,
	&etcdserverpb__watch__svc_descriptor,
	&etcdserverpb__lease__svc_descriptor,
	&etcdserverpb__auth__svc_descriptor,
	&files__file_store__svc_descriptor,
	&reflection_v1,
};
#define N_KNOWN (sizeof known / sizeof known[0])

static void
init_known(void)
{
	/* the descriptor of the reflection service is named for the library's own
	 * package; servers (and so a client) know it as grpc.reflection.v1 */
	reflection_v1 = pbc_grpc__reflection__server_reflection__svc_descriptor;
	reflection_v1.name = "grpc.reflection.v1.ServerReflection";
}

/* ================================================================== */
/* flags */

typedef struct Header { const char *name, *value; } Header;

typedef struct {
	bool plaintext, insecure, emit_defaults, allow_unknown, verbose, msg_template;
	bool use_sync, unix_socket, use_reflection, text_format;
	const char *cacert, *cert, *key, *servername, *authority, *user_agent;
	const char *data[64];		/* -d, as often as given */
	size_t n_data;
	unsigned repeat, parallel;	/* -repeat, -parallel */
	double max_time, connect_timeout, keepalive_time;
	long max_msg_sz;
	const char *compression;	/* -compression, or gzip for -use-compression */
	size_t n_protos, n_protosets, n_import_paths;
	const char *protos[32], *protosets[32], *import_paths[32];
	size_t n_rpc_headers, n_reflect_headers;
	Header rpc_headers[32], reflect_headers[32];
	/* retries, hedging, throttling and balancing: see docs/RETRY.md */
	unsigned retry_attempts;	/* -retry-attempts: attempts in all, the first included */
	unsigned hedge_attempts;	/* -hedge-attempts: the same, started at once or by -hedge-delay */
	bool retry_transparent;		/* -retry-transparent: only what no server has processed */
	const char *retry_codes;	/* -retry-codes: names or numbers; the default is UNAVAILABLE */
	double retry_initial, retry_max_backoff, retry_multiplier, hedge_delay;
	unsigned throttle_tokens;	/* -retry-throttle MAX,RATIO */
	double throttle_ratio;
	const char *lb;			/* -lb: pick_first or round_robin */
	const char *service_config;	/* -service-config: a file, or JSON itself */
	bool wait_for_ready;		/* -wait-for-ready */
	const char *address;		/* as given: -lb takes a list */
} Opts;

static void
die(int code, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("grpcurl-clone: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
	exit(code);
}

static const char *help_text =
"Usage:\n"
"  grpcurl-clone [flags] [address] [list|describe] [symbol]\n"
"  grpcurl-clone [flags] address service/method [-d DATA]... [service/method [-d DATA]...]...\n"
"\n"
"Flags:\n"
"  -plaintext               no TLS\n"
"  -insecure                TLS, but do not verify the server's certificate\n"
"  -cacert FILE             CA certificates to verify the server with\n"
"  -cert FILE -key FILE     client certificate and key (mutual TLS)\n"
"  -servername NAME         the name the certificate is verified against\n"
"  -authority NAME          the :authority header\n"
"  -unix                    the address is the path of a unix-domain socket\n"
"  -user-agent NAME         the user-agent, put in front of the library's own\n"
"  -d DATA                  request data: JSON values, or \"@\" for standard input. For a\n"
"                           method with a stream of requests they are the stream (from\n"
"                           standard input, each is sent as soon as it is read); for\n"
"                           any other, each is a call of its own. -d may be given again\n"
"                           after a method name, for that method alone\n"
"  -repeat N                make each call N times\n"
"  -parallel N              run up to N calls at once (their responses are written\n"
"                           call by call, as each is over)\n"
"  -H 'name: value'         a header, for calls and reflection\n"
"  -rpc-header 'n: v'       a header for calls only\n"
"  -reflect-header 'n: v'   a header for reflection only\n"
"  -proto FILE              a .proto file to take descriptors from (more than one is\n"
"                           fine); its imports are followed, looked for in the\n"
"                           -import-path directories; with it, list and describe do\n"
"                           not ask the server\n"
"  -protoset FILE           a descriptor set (protoc --descriptor_set_out) likewise\n"
"  -import-path DIR         a directory to look for -proto files and their imports in\n"
"                           (more than one is fine; default: the current directory)\n"
"  -use-reflection          get the descriptors of a call from the server, even\n"
"                           for the services that are compiled in; any other\n"
"                           service is always looked up there\n"
"  -format json|text        JSON (default), or the protobuf text format (the request\n"
"                           is then one message: no stream of requests)\n"
"  -emit-defaults           write fields that have their default value\n"
"  -allow-unknown-fields    ignore JSON members that the message has no field for\n"
"  -msg-template            describe a message: add a template of it, in JSON\n"
"  -use-compression         send the request compressed (gzip), without waiting to\n"
"                           hear what the server reads; all the algorithms built in\n"
"                           (gzip, deflate, zstd, snappy) are accepted, the one of\n"
"                           -compression ranked first\n"
"  -compression NAME|none   as -use-compression, with that algorithm; none: send as\n"
"                           it is\n"
"  -max-time SECONDS        the longest a call may take: the deadline, over all its\n"
"                           attempts (also -timeout, -deadline)\n"
"  -retry-attempts N        try a failed call up to N times in all, the first\n"
"                           included, after a growing wait\n"
"  -retry-codes LIST        the statuses to try again, names or numbers, as\n"
"                           UNAVAILABLE,ABORTED (default UNAVAILABLE)\n"
"  -retry-initial-backoff S, -retry-max-backoff S, -retry-multiplier X\n"
"                           the waits between attempts (default 0.1, 1, 2)\n"
"  -retry-transparent       try again only what no server processed (a refused\n"
"                           stream); safe for any method (alone, or with the above)\n"
"  -hedge-attempts N        hedge: start up to N attempts of a call, one every\n"
"                           -hedge-delay SECONDS (all at once if 0); the first to\n"
"                           answer wins. -retry-codes then lists the statuses that\n"
"                           start the next at once\n"
"  -wait-for-ready          a call that finds no connection (the server is not up yet,\n"
"                           an address that fails) waits for one instead of failing,\n"
"                           for -max-time, or for ever without it\n"
"  -service-config FILE|JSON  a gRPC service config (JSON, in a file or given here):\n"
"                           the balancing policy, and for each method its timeout and\n"
"                           retry or hedging policy, and throttling. The flags above\n"
"                           win over it. The timeout applies where it is sooner than\n"
"                           -max-time\n"
"  -retry-throttle MAX,RATIO a budget for retries (gRPC's retryThrottling); -api async\n"
"  -lb pick_first|round_robin  balance over the addresses of the name, or over a\n"
"                           list host:port,host:port; -api async\n"
"  -connect-timeout SECONDS the longest to wait for the connection\n"
"  -keepalive-time SECONDS  send keepalive pings this often\n"
"  -max-msg-sz BYTES        the largest message to accept\n"
"  -api sync|async          which client API to use (default async)\n"
"  -v                       say what is being done (with retries, each attempt)\n"
"  -version, -help\n"
"Not supported (see README.md): -expand-headers.\n";

/* "name: value" into a header, lower-casing the name as HTTP/2 wants */
static Header
parse_header(const char *s)
{
	Header h;
	const char *colon = strchr(s, ':');
	char *name;
	size_t i;

	if (colon == NULL || colon == s)
		die(2, "a header is 'name: value', not \"%s\"", s);
	name = strndup(s, (size_t) (colon - s));
	for (i = 0; name[i] != '\0'; i++)
		if (name[i] >= 'A' && name[i] <= 'Z')
			name[i] = (char) (name[i] - 'A' + 'a');
	colon++;
	while (*colon == ' ' || *colon == '\t')
		colon++;
	h.name = name;
	h.value = colon;
	return h;
}

static void
add_header(Header *list, size_t *n, const char *s)
{
	if (*n >= 32)
		die(2, "too many headers");
	list[(*n)++] = parse_header(s);
}

static unsigned
positive_count(const char *flag, const char *val)
{
	long n = atol(val);

	if (n < 1 || n > 1000)
		die(2, "-%s is a number from 1 to 1000, not \"%s\"", flag, val);
	return (unsigned) n;
}

/* Parses the flags; returns the index of the first argument that is not one. */
static int
parse_flags(int argc, char **argv, Opts *o)
{
	int i;

	for (i = 1; i < argc; i++) {
		const char *a = argv[i], *val = NULL;
		char *eq;
		char name[40];

		if (a[0] != '-' || a[1] == '\0')
			break;
		if (strcmp(a, "--") == 0) {
			i++;
			break;
		}
		a += a[1] == '-' ? 2 : 1;
		snprintf(name, sizeof name, "%s", a);
		eq = strchr(name, '=');
		if (eq != NULL) {
			*eq = '\0';
			val = strchr(a, '=') + 1;
		}
#define IS(x) (strcmp(name, x) == 0)
#define NEED() do { if (val == NULL) { \
			if (i + 1 >= argc) die(2, "flag -%s needs a value", name); \
			val = argv[++i]; } } while (0)
		if (IS("plaintext")) o->plaintext = true;
		else if (IS("insecure")) o->insecure = true;
		else if (IS("unix")) o->unix_socket = true;
		else if (IS("emit-defaults")) o->emit_defaults = true;
		else if (IS("allow-unknown-fields")) o->allow_unknown = true;
		else if (IS("msg-template")) o->msg_template = true;
		else if (IS("v") || IS("vv")) o->verbose = true;
		else if (IS("use-reflection")) o->use_reflection = true;
		else if (IS("version")) { puts(CLONE_VERSION); exit(0); }
		else if (IS("help") || IS("h")) { fputs(help_text, stdout); exit(0); }
		else if (IS("cacert")) { NEED(); o->cacert = val; }
		else if (IS("cert")) { NEED(); o->cert = val; }
		else if (IS("key")) { NEED(); o->key = val; }
		else if (IS("servername")) { NEED(); o->servername = val; }
		else if (IS("authority")) { NEED(); o->authority = val; }
		else if (IS("user-agent")) { NEED(); o->user_agent = val; }
		else if (IS("d")) {
			NEED();
			if (o->n_data == sizeof o->data / sizeof o->data[0]) die(2, "too many -d");
			o->data[o->n_data++] = val;
		}
		else if (IS("repeat")) {
			NEED();
			if (atol(val) < 1 || atol(val) > 100000) die(2, "-repeat is a number from 1 to 100000, not \"%s\"", val);
			o->repeat = (unsigned) atol(val);
		}
		else if (IS("parallel")) {
			NEED();
			if (atol(val) < 1 || atol(val) > 256) die(2, "-parallel is a number from 1 to 256, not \"%s\"", val);
			o->parallel = (unsigned) atol(val);
		}
		else if (IS("H")) { NEED(); add_header(o->rpc_headers, &o->n_rpc_headers, val);
				    add_header(o->reflect_headers, &o->n_reflect_headers, val); }
		else if (IS("rpc-header")) { NEED(); add_header(o->rpc_headers, &o->n_rpc_headers, val); }
		else if (IS("reflect-header")) { NEED(); add_header(o->reflect_headers, &o->n_reflect_headers, val); }
		else if (IS("max-time") || IS("timeout") || IS("deadline")) { NEED(); o->max_time = atof(val); }
		else if (IS("retry-attempts")) { NEED(); o->retry_attempts = positive_count(name, val); }
		else if (IS("hedge-attempts")) { NEED(); o->hedge_attempts = positive_count(name, val); }
		else if (IS("retry-transparent")) o->retry_transparent = true;
		else if (IS("retry-codes")) { NEED(); o->retry_codes = val; }
		else if (IS("retry-initial-backoff")) { NEED(); o->retry_initial = atof(val); }
		else if (IS("retry-max-backoff")) { NEED(); o->retry_max_backoff = atof(val); }
		else if (IS("retry-multiplier")) { NEED(); o->retry_multiplier = atof(val); }
		else if (IS("hedge-delay")) { NEED(); o->hedge_delay = atof(val); }
		else if (IS("retry-throttle")) {
			char *end;

			NEED();
			o->throttle_tokens = (unsigned) strtoul(val, &end, 10);
			if (*end != ',' || o->throttle_tokens == 0 || o->throttle_tokens > 1000 ||
			    (o->throttle_ratio = atof(end + 1)) <= 0)
				die(2, "-retry-throttle is MAX,RATIO: MAX from 1 to 1000, RATIO above 0, not \"%s\"", val);
		} else if (IS("wait-for-ready")) {
			o->wait_for_ready = true;
		} else if (IS("service-config")) {
			NEED();
#ifndef HAVE_SERVICE_CONFIG
			die(2, "-service-config needs a build with the service config library (protobuf-c 1.5.3)");
#endif
			o->service_config = val;
		} else if (IS("lb")) {
			NEED();
			if (strcmp(val, "pick_first") != 0 && strcmp(val, "round_robin") != 0)
				die(2, "-lb is pick_first or round_robin, not \"%s\"", val);
#ifndef HAVE_LB
			die(2, "-lb needs a build with the balancer library");
#endif
			o->lb = val;
		}
		else if (IS("connect-timeout")) { NEED(); o->connect_timeout = atof(val); }
		else if (IS("keepalive-time")) { NEED(); o->keepalive_time = atof(val); }
		else if (IS("max-msg-sz")) { NEED(); o->max_msg_sz = atol(val); }
		else if (IS("api")) {
			NEED();
			if (strcmp(val, "sync") == 0) o->use_sync = true;
			else if (strcmp(val, "async") == 0) o->use_sync = false;
			else die(2, "-api is sync or async, not \"%s\"", val);
		} else if (IS("format")) {
			NEED();
			if (strcmp(val, "text") == 0)
				o->text_format = true;
			else if (strcmp(val, "json") != 0)
				die(2, "-format is json or text, not \"%s\"", val);
		} else if (IS("proto")) {
			NEED();
			if (o->n_protos >= 32) die(2, "too many -proto");
			o->protos[o->n_protos++] = val;
		} else if (IS("protoset")) {
			NEED();
			if (o->n_protosets >= 32) die(2, "too many -protoset");
			o->protosets[o->n_protosets++] = val;
		} else if (IS("import-path")) {
			NEED();
			if (o->n_import_paths >= 32) die(2, "too many -import-path");
			o->import_paths[o->n_import_paths++] = val;
		} else if (IS("use-compression")) {
#ifdef HAVE_ZLIB
			o->compression = "gzip";
		} else if (IS("compression")) {
			NEED();
			o->compression = val;
#else
			die(2, "-use-compression needs a build with zlib");
		} else if (IS("compression")) {
			die(2, "-compression needs a build with zlib");
#endif
		} else if (IS("expand-headers")) {
			die(2, "-%s is not supported: see the gaps in README.md", name);
		} else {
			die(2, "unknown flag -%s (try -help)", name);
		}
#undef NEED
#undef IS
	}
	return i;
}

/* ================================================================== */
/* JSON */

/* The types of `Any`: the messages of the registry that the call's descriptors
 * come from (-proto, or the server's reflection), then those compiled in. */
static ProtobufCRegistry *any_registry;
static void collect_known(void);
static const ProtobufCMessageDescriptor *seen_msgs[256];
static size_t n_seen_msgs;

static const ProtobufCMessageDescriptor *
any_resolve(void *unused, const char *type_name)
{
	size_t i;

	(void) unused;
	if (any_registry != NULL) {
		const ProtobufCMessageDescriptor *d = protobuf_c_registry_find_message(any_registry, type_name);

		if (d != NULL)
			return d;
	}
	collect_known();
	for (i = 0; i < n_seen_msgs; i++)
		if (strcmp(seen_msgs[i]->name, type_name) == 0)
			return seen_msgs[i];
	return NULL;
}

#ifdef HAVE_ZLIB
/* What any client here can read, best first; -use-compression sends gzip,
 * -compression NAME that one (the first of the list), without waiting to
 * hear what the server reads. */
static ProtobufCGrpcCompressor *const readable[] = {
	&protobuf_c_grpc_zlib_gzip, &protobuf_c_grpc_zlib_deflate,
#ifdef HAVE_ZSTD
	&protobuf_c_grpc_zstd,
#endif
#ifdef HAVE_SNAPPY
	&protobuf_c_grpc_snappy,
#endif
};
#define N_READABLE (sizeof readable / sizeof readable[0])

/* the compressor of -compression (NULL: no such, or none asked) */
static ProtobufCGrpcCompressor *
find_compressor(const char *name)
{
	size_t i;

	for (i = 0; name != NULL && i < N_READABLE; i++)
		if (strcmp(readable[i]->name, name) == 0)
			return readable[i];
	return NULL;
}

/* the list, with that of -compression first (ranked first, so what is sent) */
static ProtobufCGrpcCompressor *const *
compression_order(const char *name)
{
	static ProtobufCGrpcCompressor *order[N_READABLE];
	ProtobufCGrpcCompressor *first = find_compressor(name);
	size_t i, n = 0;

	if (first != NULL)
		order[n++] = first;
	for (i = 0; i < N_READABLE; i++)
		if (readable[i] != first)
			order[n++] = readable[i];
	return order;
}

static ProtobufCGrpcCompressionMode
compression_mode(const char *name)
{
	if (name == NULL)
		return PROTOBUF_C_GRPC_COMPRESSION_AUTO;	/* the calls here are one each: as it is */
	return strcmp(name, "none") == 0 ? PROTOBUF_C_GRPC_COMPRESSION_NONE
					 : PROTOBUF_C_GRPC_COMPRESSION_FORCE;
}
#define SET_COMPRESSION(opts, o) do { \
		(opts).compressors = compression_order((o)->compression); \
		(opts).n_compressors = N_READABLE; \
		(opts).compression = compression_mode((o)->compression); \
	} while (0)
#else
#define SET_COMPRESSION(opts, o) ((void) 0)
#endif

static bool text_output;		/* -format text */

/* where the messages that print_json() writes go: this thread's own stream (a call's held responses), or standard output */
static _Thread_local FILE *tl_out;
#define OUT (tl_out != NULL ? tl_out : stdout)

static void
print_json(const ProtobufCMessage *m, bool emit_defaults)
{
	if (text_output) {
		uint8_t tpad[512];
		ProtobufCBufferSimple tbuf = PROTOBUF_C_BUFFER_SIMPLE_INIT(tpad);
		ProtobufCTextPrintOptions to = PROTOBUF_C_TEXT_PRINT_OPTIONS_INIT;

		to.resolve = any_resolve;
		to.flags = PROTOBUF_C_TEXT_PRINT_EXPAND_ANY | PROTOBUF_C_TEXT_PRINT_UTF8 | PROTOBUF_C_TEXT_PRINT_SORT_MAPS |
			   (emit_defaults ? PROTOBUF_C_TEXT_PRINT_EMIT_DEFAULTS : 0);
		if (protobuf_c_text_print(m, &tbuf.base, &to))
			fwrite(tbuf.data, 1, tbuf.len, OUT);
		else
			fprintf(stderr, "grpcurl-clone: cannot write a %s as text\n", m->descriptor->name);
		PROTOBUF_C_BUFFER_SIMPLE_CLEAR(&tbuf);
		fputs("\n", OUT);		/* (a blank line between messages) */
		fflush(OUT);
		return;
	}
	uint8_t pad[512];
	ProtobufCBufferSimple buf = PROTOBUF_C_BUFFER_SIMPLE_INIT(pad);
	ProtobufCJsonPrintOptions po = PROTOBUF_C_JSON_PRINT_OPTIONS_INIT;

	po.resolve = any_resolve;
	po.flags = PROTOBUF_C_JSON_PRINT_NEWLINE |
		   (emit_defaults ? PROTOBUF_C_JSON_PRINT_EMIT_DEFAULTS : 0);
	po.format = PROTOBUF_C_JSON_PRINT_FORMAT_PRETTY;
	if (protobuf_c_json_print(m, &buf.base, &po))
		fwrite(buf.data, 1, buf.len, OUT);
	else
		fprintf(stderr, "grpcurl-clone: cannot write a %s as JSON\n", m->descriptor->name);
	PROTOBUF_C_BUFFER_SIMPLE_CLEAR(&buf);
	fflush(OUT);
}

/* a copy that outlives the call it was made in */
static ProtobufCMessage *
message_dup(const ProtobufCMessage *m)
{
	size_t n = protobuf_c_message_get_packed_size(m);
	uint8_t *p = malloc(n + 1);
	ProtobufCMessage *copy;

	if (p == NULL)
		return NULL;
	protobuf_c_message_pack(m, p);
	copy = protobuf_c_message_unpack(m->descriptor, NULL, n, p);
	free(p);
	return copy;
}

typedef struct {
	size_t n, cap;
	ProtobufCMessage **msgs;
	const char *error;
	char what[300];
} Requests;

static protobuf_c_boolean
on_json_message(const ProtobufCMessage *m, void *data)
{
	Requests *r = data;
	ProtobufCMessage *copy = message_dup(m);

	if (copy == NULL)
		return 0;
	if (r->n == r->cap) {
		r->cap = r->cap ? r->cap * 2 : 4;
		r->msgs = realloc(r->msgs, r->cap * sizeof *r->msgs);
	}
	r->msgs[r->n++] = copy;
	return 1;
}

/* The JSON values of `text`, as messages of `descriptor`. */
static void
parse_requests(const Opts *o, const ProtobufCMessageDescriptor *d, const char *text,
	       Requests *out)
{
	ProtobufCJsonParserOptions po = PROTOBUF_C_JSON_PARSER_OPTIONS_INIT;
	ProtobufCJsonParser *p;

	memset(out, 0, sizeof *out);
	if (o->text_format) {
		/* the text format: one message */
		ProtobufCTextParserOptions to = PROTOBUF_C_TEXT_PARSER_OPTIONS_INIT;
		ProtobufCTextError te;

		to.descriptor = d;
		to.on_message = on_json_message;
		to.user_data = out;
		to.flags = o->allow_unknown ? PROTOBUF_C_TEXT_PARSER_IGNORE_UNKNOWN_FIELDS : 0;
		if (text[0] != '\0' && !protobuf_c_text_parse(&to, strlen(text), text, &te))
			die(2, "bad request data: %s", te.message);
		return;
	}
	po.descriptor = d;
	po.on_message = on_json_message;
	po.user_data = out;
	po.resolve = any_resolve;
	po.flags = o->allow_unknown ? PROTOBUF_C_JSON_PARSER_IGNORE_UNKNOWN_FIELDS : 0;
	p = protobuf_c_json_parser_new(&po);
	if (p == NULL ||
	    !protobuf_c_json_parser_feed(p, strlen(text), text) ||
	    !protobuf_c_json_parser_finish(p))
		die(2, "bad request data: %s",
		    p != NULL ? protobuf_c_json_parser_error(p)->message : "out of memory");
	protobuf_c_json_parser_free(p);
}

static char *
read_all(FILE *f)
{
	size_t n = 0, cap = 4096;
	char *s = malloc(cap);

	for (;;) {
		size_t r = fread(s + n, 1, cap - n - 1, f);

		n += r;
		if (r == 0)
			break;
		if (n + 1 >= cap)
			s = realloc(s, cap *= 2);
	}
	s[n] = '\0';
	return s;
}

/* ================================================================== */
/* connecting */

typedef struct {
	ProtobufCGrpcCallCredentials base;
	size_t n;
	Header *headers;
} StaticHeaders;

static void
headers_get(ProtobufCGrpcCallCredentials *self, ProtobufCGrpcIoSystem *io,
	    const ProtobufCGrpcAuthCallInfo *info, ProtobufCGrpcCredentialsDone done,
	    void *done_data)
{
	StaticHeaders *s = (StaticHeaders *) self;
	ProtobufCGrpcHeader h[32];
	size_t i;

	(void) io; (void) info;
	for (i = 0; i < s->n; i++) {
		h[i].name = s->headers[i].name;
		h[i].value = s->headers[i].value;
	}
	done(done_data, PROTOBUF_C_ERROR_OK, NULL, s->n, h);
}

static void
headers_destroy(ProtobufCGrpcCallCredentials *self)
{
	free(self);
}

static ProtobufCGrpcCallCredentials *
make_header_credentials(size_t n, const Header *list)
{
	StaticHeaders *s;

	if (n == 0)
		return NULL;
	s = calloc(1, sizeof *s);
	s->base.get = headers_get;
	s->base.destroy = headers_destroy;
	s->headers = (Header *) list;		/* lives as long as the program */
	s->n = n;
	return &s->base;
}

static ProtobufCGrpcSecureTransportSystem *
make_tls(const Opts *o)
{
#ifdef HAVE_OPENSSL
	ProtobufCGrpcOpensslOptions so = PROTOBUF_C_GRPC_OPENSSL_OPTIONS_INIT;
	ProtobufCGrpcSecureTransportSystem *sts;
	SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());

	if (ctx == NULL)
		die(1, "cannot set up TLS");
	if (o->insecure) {
		SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
	} else {
		if (o->cacert != NULL ? SSL_CTX_load_verify_locations(ctx, o->cacert, NULL) != 1
				      : SSL_CTX_set_default_verify_paths(ctx) != 1)
			die(1, "cannot load the CA certificates%s%s", o->cacert ? " from " : "",
			    o->cacert ? o->cacert : "");
		SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
	}
	if (o->cert != NULL &&
	    (o->key == NULL || SSL_CTX_use_certificate_chain_file(ctx, o->cert) != 1 ||
	     SSL_CTX_use_PrivateKey_file(ctx, o->key, SSL_FILETYPE_PEM) != 1))
		die(1, "cannot load the client certificate and key (-cert needs -key)");
	so.ctx = ctx;
	sts = protobuf_c_grpc_secure_transport_system_new_openssl(&so);
	SSL_CTX_free(ctx);
	return sts;
#else
	(void) o;
	die(1, "built without OpenSSL: use -plaintext");
	return NULL;
#endif
}

static void
split_address(const Opts *o, const char *address, char **host, unsigned *port)
{
	const char *colon = strrchr(address, ':');

	if (o->unix_socket) {		/* a path: the library's "unix:" host */
		size_t n = strlen(address) + 6;

		*host = malloc(n);
		snprintf(*host, n, "unix:%s", address);
		*port = 0;
		return;
	}

	if (colon == NULL || colon == address || colon[1] == '\0')
		die(2, "the address is host:port, not \"%s\"", address);
	if (address[0] == '[' && colon[-1] == ']')
		*host = strndup(address + 1, (size_t) (colon - address) - 2);
	else
		*host = strndup(address, (size_t) (colon - address));
	*port = (unsigned) atoi(colon + 1);
}

/* ================================================================== */
/* one call, on either API */

typedef void (*ResponseFunc)(const ProtobufCMessage *response, void *data);

typedef struct Call {
	const Opts *o;
	const char *host;
	unsigned port;
	size_t n_headers;
	const Header *headers;
	const ProtobufCSvcDescriptor *service;
	unsigned method_index;
	size_t n_requests;
	ProtobufCMessage **requests;
	ResponseFunc on_response;
	void *on_response_data;
	bool plain;		/* reflection: none of the retry, balancing and throttling flags */
	unsigned id;		/* in a run of calls, from 1 */
	FILE *out;		/* responses held until the call is over (calls at once), or NULL */
	char *out_buf;
	size_t out_len;
	struct Feed *feed;	/* requests that arrive on standard input, as they do, or NULL */
	void (*on_done)(struct Call *);	/* the call is over: its outcome is set */
	/* the outcome */
	ProtobufCGrpcStatus *status;		/* the details of a failure, if any */
	const ProtobufCRegistry *status_registry; /* the types that they are read as */
	ProtobufCErrorCode code;
	char message[400];
} Call;

static bool
input_streams(const Call *c)
{
	return c->service->methods[c->method_index].flags & PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING;
}

static bool
output_streams(const Call *c)
{
	return c->service->methods[c->method_index].flags & PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING;
}

static void
set_outcome(Call *c, ProtobufCErrorCode code, const char *message)
{
	c->code = code;
	snprintf(c->message, sizeof c->message, "%s", message != NULL ? message : "");
}

/* keep the google.rpc.Status of a failed call, if the server sent one */
static void
keep_status(Call *c, const ProtobufCError *error)
{
	ProtobufCGrpcStatus *st = error != NULL && error->code != PROTOBUF_C_ERROR_OK ?
		protobuf_c_error_get_detail(error, &protobuf_c_grpc_status_key) : NULL;

	if (st != NULL && c->status == NULL)
		c->status = protobuf_c_grpc_status_copy(st);
}

static uint64_t
ms(double seconds)
{
	return seconds > 0 ? (uint64_t) (seconds * 1000) : 0;
}

/* -v: the headers and the trailers of the response, as grpcurl shows them */
static void
show_headers(const ProtobufCGrpcHeadersInfo *info, void *data)
{
	size_t i;

	(void) data;
	printf("\nResponse %s received:\n",
	       info->kind == PROTOBUF_C_GRPC_HEADERS_INITIAL ? "headers" : "trailers");
	for (i = 0; i < info->n_headers; i++)
		printf("%s: %s\n", info->headers[i].name, info->headers[i].value);
}

/* ---- retries, hedging, throttling, balancing ---- */

#ifdef HAVE_SERVICE_CONFIG
static ProtobufCGrpcServiceConfig *service_config;	/* -service-config, or NULL */
static bool config_verbose;

static void
config_unsupported(void *data, const char *setting)
{
	(void) data;
	if (config_verbose)
		fprintf(stderr, "service config: %s is not acted on\n", setting);
}

/* The config is JSON in the argument, or the contents of the file that it names. */
static void
load_service_config(const Opts *o)
{
	ProtobufCGrpcServiceConfigOptions co = PROTOBUF_C_GRPC_SERVICE_CONFIG_OPTIONS_INIT;
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	const char *text = o->service_config;
	char *from_file = NULL;

	while (*text == ' ' || *text == '\t' || *text == '\n')
		text++;
	if (*text != '{') {
		FILE *f = fopen(o->service_config, "r");

		if (f == NULL)
			die(2, "-service-config: cannot read %s: %s", o->service_config, strerror(errno));
		text = from_file = read_all(f);
		fclose(f);
	}
	config_verbose = o->verbose;
	co.on_unsupported = config_unsupported;
	service_config = protobuf_c_grpc_service_config_try_new(strlen(text), text, &co, &error);
	if (service_config == NULL)
		die(2, "-service-config: %s", error.message);
	free(from_file);
}

/* What the config gives add_service() for this service, in `options`; `policies` and `timeouts` are
 * the room for it (one for each method) and must stay while `options` is used. The flags win:
 * a retry policy that they ask for is the caller's, which is not this one. */
static void
config_service_options(const ProtobufCSvcDescriptor *d, ProtobufCGrpcClientAddServiceOptions *options,
		       ProtobufCGrpcRetryPolicy ***policies, uint64_t **timeouts)
{
	unsigned i;
	bool any_policy = false, any_timeout = false;

	*policies = calloc(d->n_methods ? d->n_methods : 1, sizeof **policies);
	*timeouts = calloc(d->n_methods ? d->n_methods : 1, sizeof **timeouts);
	for (i = 0; i < d->n_methods; i++) {
		(*policies)[i] = protobuf_c_grpc_service_config_retry_policy(service_config, d->name, d->methods[i].name);
		(*timeouts)[i] = protobuf_c_grpc_service_config_timeout_ms(service_config, d->name, d->methods[i].name);
		any_policy = any_policy || (*policies)[i] != NULL;
		any_timeout = any_timeout || (*timeouts)[i] != 0;
	}
	if (any_policy) {
		options->n_method_retries = d->n_methods;
		options->method_retries = *policies;
	}
	if (any_timeout) {
		options->n_method_timeouts_ms = d->n_methods;
		options->method_timeouts_ms = *timeouts;
	}
}
#endif

static ProtobufCErrorCode
code_by_name(const char *tok)
{
	char *end;
	long n = strtol(tok, &end, 10);
	int i;

	if (*tok != '\0' && *end == '\0' && n >= 1 && n <= 16)
		return (ProtobufCErrorCode) n;
	for (i = 1; i <= 16; i++)
		if (strcasecmp(tok, protobuf_c_grpc_status_name((ProtobufCErrorCode) i)) == 0)
			return (ProtobufCErrorCode) i;
	die(2, "-retry-codes: \"%s\" is not a status (a name such as UNAVAILABLE, or 1 to 16)", tok);
	return PROTOBUF_C_ERROR_UNKNOWN;
}

static uint32_t
parse_codes(const char *list)
{
	char *copy = strdup(list), *save = NULL, *tok;
	uint32_t bits = 0;

	for (tok = strtok_r(copy, ",", &save); tok != NULL; tok = strtok_r(NULL, ",", &save))
		bits |= PROTOBUF_C_GRPC_RETRY_CODE(code_by_name(tok));
	if (bits == 0)
		die(2, "-retry-codes names no status");
	free(copy);
	return bits;
}

/* seconds as milliseconds, but not 0 for something that is not 0 */
static uint64_t
ms_up(double seconds)
{
	uint64_t n = seconds > 0 ? (uint64_t) (seconds * 1000) : 0;

	return n == 0 && seconds > 0 ? 1 : n;
}

static bool
policy_wanted(const Opts *o)
{
	return o->retry_attempts >= 2 || o->hedge_attempts >= 2 || o->retry_transparent;
}

/* the policy that the flags ask for, or NULL; the caller drops its reference */
static ProtobufCGrpcRetryPolicy *
make_retry_policy(const Opts *o)
{
	ProtobufCGrpcRetryPolicyOptions po;
	ProtobufCGrpcRetryPolicy *policy;
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;

	if (o->retry_attempts == 1 && o->hedge_attempts < 2) {
		/* one attempt: no retries, whatever the service config says */
		memset(&po, 0, sizeof po);
		po.struct_size = sizeof po;
		po.max_attempts = 1;
		policy = protobuf_c_grpc_retry_policy_try_new(&po, &error);
		if (policy == NULL)
			die(2, "the retry flags are not valid: %s", error.message);
		return policy;
	}
	if (!policy_wanted(o))
		return NULL;
	if (o->retry_attempts >= 2 && o->hedge_attempts >= 2)
		die(2, "-retry-attempts and -hedge-attempts are two ways to make attempts: use one");
	memset(&po, 0, sizeof po);
	po.struct_size = sizeof po;
	if (o->retry_attempts < 2 && o->hedge_attempts < 2) {
		po.transparent_only = true;
	} else {
		po.max_attempts = o->hedge_attempts >= 2 ? o->hedge_attempts : o->retry_attempts;
		po.allow_hedging = o->hedge_attempts >= 2;
		po.hedging_delay_ms = ms_up(o->hedge_delay);
		po.retryable_codes = parse_codes(o->retry_codes != NULL ? o->retry_codes : "UNAVAILABLE");
		po.initial_backoff_ms = o->retry_initial > 0 ? ms_up(o->retry_initial) : 100;
		po.max_backoff_ms = o->retry_max_backoff > 0 ? ms_up(o->retry_max_backoff) : 1000;
		if (po.max_backoff_ms < po.initial_backoff_ms)
			po.max_backoff_ms = po.initial_backoff_ms;
		po.backoff_multiplier = o->retry_multiplier > 0 ? o->retry_multiplier : 2;
	}
	policy = protobuf_c_grpc_retry_policy_try_new(&po, &error);
	if (policy == NULL)
		die(2, "the retry flags are not valid: %s", error.message);
	return policy;
}

/* -v with retries or hedging: each attempt, as it ends */
static void
show_attempt(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	(void) self;
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_ENDED)
		fprintf(stderr, "Attempt %d ended: %s%s%s\n", ev->attempt, protobuf_c_grpc_status_name(ev->status),
			ev->message != NULL && ev->message[0] != '\0' ? ": " : "", ev->message != NULL ? ev->message : "");
}

static ProtobufCGrpcObserver attempt_observer;
static ProtobufCGrpcObserver *attempt_observers[1] = { &attempt_observer };

static void
init_attempt_observer(void)
{
	memset(&attempt_observer, 0, sizeof attempt_observer);
	attempt_observer.interest = PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_ENDED);
	attempt_observer.event = show_attempt;
}

/* ---- async: ProtobufCGrpcClient on the poll loop ---- */

/* the client of a call: one connection, or with -lb one that balances over the addresses */
static ProtobufCGrpcClient *
async_client_new(const Call *c, ProtobufCGrpcClientOptions *co)
{
#ifdef HAVE_LB
	const Opts *o = c->o;

	ProtobufCGrpcLbPolicy *policy = NULL;

	if (!c->plain && o->lb != NULL)
		policy = strcmp(o->lb, "round_robin") == 0 ? protobuf_c_grpc_lb_policy_round_robin_new()
							   : protobuf_c_grpc_lb_policy_pick_first_new();
#ifdef HAVE_SERVICE_CONFIG
	else if (!c->plain && service_config != NULL)
		policy = protobuf_c_grpc_service_config_new_lb_policy(service_config);
#endif
	if (policy != NULL) {
		ProtobufCGrpcLbOptions lo = PROTOBUF_C_GRPC_LB_OPTIONS_INIT;

		if (o->unix_socket)
			die(2, "-lb needs addresses, not a unix-domain socket");
		if (o->address != NULL && strchr(o->address, ',') != NULL) {
			/* host:port,host:port: the addresses are as given */
			char *list = strdup(o->address), *save = NULL, *tok;
			ProtobufCGrpcLbAddress addrs[64];
			size_t n = 0;

			for (tok = strtok_r(list, ",", &save); tok != NULL; tok = strtok_r(NULL, ",", &save)) {
				char *host;
				unsigned port;

				if (n == 64)
					die(2, "-lb: more than 64 addresses");
				split_address(o, tok, &host, &port);
				memset(&addrs[n], 0, sizeof addrs[n]);
				addrs[n].host = host;	/* copied by the resolver; kept to the end */
				addrs[n].port = port;
				n++;
			}
			co->host = addrs[0].host;
			co->port = addrs[0].port;
			lo.resolver = protobuf_c_grpc_lb_resolver_static_new(n, addrs);
		} else {
			ProtobufCGrpcLbResolverDnsOptions ro = PROTOBUF_C_GRPC_LB_RESOLVER_DNS_OPTIONS_INIT;

			ro.host = c->host;
			ro.port = c->port;
			lo.resolver = protobuf_c_grpc_lb_resolver_dns_new(&ro);
		}
		lo.client = co;
		lo.policy = policy;
		return protobuf_c_grpc_lb_client_new(&lo);
	}
#endif
	return protobuf_c_grpc_client_new(co);
}

/* ---- where the responses of a call go ---- */

/* With calls at once, a call's responses are held, and written out whole when it is over, so
 * that they do not mix; one at a time, they go to standard output as they arrive. */
static pthread_mutex_t out_mutex = PTHREAD_MUTEX_INITIALIZER;

static void
call_hold_output(Call *c)
{
	c->out = open_memstream(&c->out_buf, &c->out_len);
	if (c->out == NULL)
		die(1, "out of memory");
}

static void
deliver(Call *c, const ProtobufCMessage *m)
{
	tl_out = c->out;
	c->on_response(m, c->on_response_data);
	tl_out = NULL;
}

/* The call is over (its outcome is set): its held responses, then its report. */
static void
call_over(Call *c)
{
	pthread_mutex_lock(&out_mutex);
	if (c->out != NULL) {
		fclose(c->out);
		c->out = NULL;
		fwrite(c->out_buf, 1, c->out_len, stdout);
		fflush(stdout);
		free(c->out_buf);
		c->out_buf = NULL;
	}
	if (c->on_done != NULL)
		c->on_done(c);
	pthread_mutex_unlock(&out_mutex);
}

/* ---- requests as they arrive on standard input ---- */

/* A thread reads standard input, and parses the JSON values it finds as they come; the call
 * sends them when it can. For a stream of requests, so that a call can be driven by
 * what is typed or piped, and a bidirectional one can answer as it goes. */
typedef struct Feed {
	const Opts *o;
	const ProtobufCMessageDescriptor *d;
	pthread_mutex_t mu;		/* recursive: a notified stream may call back */
	ProtobufCMessage **q;
	size_t nq, cap, taken;
	bool eof, failed, closed;
	char error[240];
	/* asynchronous: where to post, and the stream to push to */
	ProtobufCGrpcIoSystem *io;
	ProtobufCPushStream *push;
	bool posted;
	/* synchronous: the stream that the library reads, and whether it waits */
	ProtobufCPullStream *pull;
	bool blocked;
	bool stdin_wanted;		/* the thread is to read standard input */
} Feed;

static Feed *
feed_new(const Opts *o, const ProtobufCMessageDescriptor *d)
{
	Feed *f = calloc(1, sizeof *f);
	pthread_mutexattr_t attr;

	f->o = o;
	f->d = d;
	pthread_mutexattr_init(&attr);
	pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
	pthread_mutex_init(&f->mu, &attr);
	pthread_mutexattr_destroy(&attr);
	return f;
}

static void
feed_add(Feed *f, ProtobufCMessage *m)	/* before the thread runs: no lock needed */
{
	if (f->nq == f->cap) {
		f->cap = f->cap ? f->cap * 2 : 8;
		f->q = realloc(f->q, f->cap * sizeof *f->q);
	}
	f->q[f->nq++] = m;
}

static void feed_drain(void *arg);

/* something happened: tell whoever is waiting; the lock is held */
static void
feed_notify(Feed *f)
{
	if (f->closed)
		return;
	if (f->io != NULL && !f->posted) {
		f->posted = true;
		f->io->post(f->io, feed_drain, f);
	}
	if (f->pull != NULL && f->blocked) {
		f->blocked = false;
		protobuf_c_pull_stream_ready(f->pull);
	}
}

static protobuf_c_boolean
feed_on_message(const ProtobufCMessage *m, void *data)
{
	Feed *f = data;
	ProtobufCMessage *copy = message_dup(m);

	pthread_mutex_lock(&f->mu);
	if (f->closed || copy == NULL) {
		pthread_mutex_unlock(&f->mu);
		free(copy);
		return 0;
	}
	feed_add(f, copy);
	feed_notify(f);
	pthread_mutex_unlock(&f->mu);
	return 1;
}

static void *
feed_thread(void *arg)
{
	Feed *f = arg;
	ProtobufCJsonParserOptions po = PROTOBUF_C_JSON_PARSER_OPTIONS_INIT;
	ProtobufCJsonParser *p;
	char buf[4096];
	bool ok = true;

	po.descriptor = f->d;
	po.on_message = feed_on_message;
	po.user_data = f;
	po.resolve = any_resolve;
	po.flags = f->o->allow_unknown ? PROTOBUF_C_JSON_PARSER_IGNORE_UNKNOWN_FIELDS : 0;
	p = protobuf_c_json_parser_new(&po);
	for (; p != NULL && ok;) {
		ssize_t n = read(0, buf, sizeof buf);	/* what there is: not a full buffer */

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;
		ok = protobuf_c_json_parser_feed(p, (size_t) n, buf);
	}
	if (p != NULL && ok)
		ok = protobuf_c_json_parser_finish(p);
	pthread_mutex_lock(&f->mu);
	if (!ok && !f->closed)
		snprintf(f->error, sizeof f->error, "bad request data: %s", protobuf_c_json_parser_error(p)->message);
	if (p == NULL)
		snprintf(f->error, sizeof f->error, "out of memory");
	f->failed = !ok || p == NULL;
	f->eof = true;
	feed_notify(f);
	pthread_mutex_unlock(&f->mu);
	if (p != NULL)
		protobuf_c_json_parser_free(p);
	return NULL;
}

static void
feed_start(Feed *f)
{
	pthread_t t;

	if (!f->stdin_wanted) {
		pthread_mutex_lock(&f->mu);
		f->eof = true;
		feed_notify(f);
		pthread_mutex_unlock(&f->mu);
		return;
	}
	if (pthread_create(&t, NULL, feed_thread, f) != 0)
		die(1, "cannot start a thread to read standard input");
	pthread_detach(t);		/* it may be waiting for input when the program ends */
}

/* asynchronous: on the loop, give the stream what has arrived */
static void
feed_drain(void *arg)
{
	Feed *f = arg;

	pthread_mutex_lock(&f->mu);
	f->posted = false;
	while (!f->closed && f->push != NULL && f->taken < f->nq) {
		ProtobufCMessage *m = f->q[f->taken++];

		(void) protobuf_c_push_stream_message(f->push, m);	/* valid only during the call */
		protobuf_c_message_free_unpacked(m, NULL);
	}
	if (!f->closed && f->push != NULL && f->eof) {
		ProtobufCPushStream *s = f->push;

		f->push = NULL;
		if (f->failed) {
			ProtobufCError e = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_INVALID_ARGUMENT, f->error);

			protobuf_c_push_stream_error(s, &e);
		} else {
			protobuf_c_push_stream_end(s);
		}
	}
	pthread_mutex_unlock(&f->mu);
}

/* the call is over, or it is over for the stream: no more is wanted */
static void
feed_push_destroy(ProtobufCPushStream *s)
{
	Feed *f = s->producer_data;

	pthread_mutex_lock(&f->mu);
	f->push = NULL;
	f->closed = true;
	pthread_mutex_unlock(&f->mu);
}

/* synchronous: the library reads the requests with these */
static ProtobufCPullResult
feed_get(ProtobufCPullStream *s, ProtobufCMessage **out, ProtobufCError *error)
{
	Feed *f = s->producer_data;
	ProtobufCPullResult r;

	pthread_mutex_lock(&f->mu);
	if (f->taken < f->nq) {
		*out = f->q[f->taken++];
		r = PROTOBUF_C_PULL_MESSAGE;
	} else if (f->failed) {
		*out = NULL;
		protobuf_c_error_init(error);
		error->code = PROTOBUF_C_ERROR_INVALID_ARGUMENT;
		error->message = f->error;
		r = PROTOBUF_C_PULL_ERROR;
	} else if (f->eof) {
		*out = NULL;
		r = PROTOBUF_C_PULL_END;
	} else {
		*out = NULL;
		f->blocked = true;
		r = PROTOBUF_C_PULL_BLOCKED;
	}
	pthread_mutex_unlock(&f->mu);
	return r;
}

static void
feed_free_message(ProtobufCPullStream *s, ProtobufCMessage *m)
{
	(void) s;
	protobuf_c_message_free_unpacked(m, NULL);
}

static void
feed_pull_destroy(ProtobufCPullStream *s)
{
	Feed *f = s->producer_data;

	pthread_mutex_lock(&f->mu);
	f->pull = NULL;
	f->closed = true;
	pthread_mutex_unlock(&f->mu);
}

/* ---- running calls ---- */

typedef struct Session Session;

typedef struct {
	Session *s;
	Call *call;
	bool finished;
} Running;

typedef struct {
	const ProtobufCSvcDescriptor *d;
	ProtobufCGrpcClientCaller caller;
} AsyncSvc;

struct Session {
	const Opts *o;
	ProtobufCGrpcIoSystem *io;
	ProtobufCGrpcClient *client;
	Call **calls;
	Running *runs;
	size_t n, next, running;
	unsigned parallel;
	bool client_freed;
	ProtobufCGrpcRetryPolicy *policy;
	AsyncSvc svcs[32];
	size_t n_svcs;
};

static void session_advance(void *arg);

static void
running_finish(Running *r, ProtobufCErrorCode code, const char *message)
{
	Session *s = r->s;

	if (r->finished)
		return;
	r->finished = true;
	set_outcome(r->call, code, message);
	call_over(r->call);
	s->running--;
	s->io->post(s->io, session_advance, s);	/* start the next, or end */
}

static void
async_unary(const ProtobufCMessage *response, const ProtobufCError *error, void *data)
{
	Running *r = data;

	if (response != NULL)
		deliver(r->call, response);
	keep_status(r->call, error);
	running_finish(r, error != NULL ? error->code : PROTOBUF_C_ERROR_OK,
		       error != NULL ? error->message : NULL);
}

static void
async_message(ProtobufCPushStream *st, const ProtobufCMessage *m)
{
	Running *r = st->consumer_data;

	deliver(r->call, m);
}

static void
async_end(ProtobufCPushStream *st)
{
	running_finish(st->consumer_data, PROTOBUF_C_ERROR_OK, NULL);
}

static void
async_error(ProtobufCPushStream *st, const ProtobufCError *error)
{
	Running *r = st->consumer_data;

	keep_status(r->call, error);
	running_finish(r, error->code, error->message);
}

/* the caller of a service of the session: made once, with what the flags and the service config say */
static ProtobufCGrpcClientCaller *
session_caller(Session *s, const Call *c)
{
	const Opts *o = s->o;
	ProtobufCAsyncSvc *svc;
	AsyncSvc *a;
	size_t i;

	for (i = 0; i < s->n_svcs; i++)
		if (s->svcs[i].d == c->service)
			return &s->svcs[i].caller;
	if (s->n_svcs == sizeof s->svcs / sizeof s->svcs[0])
		die(1, "too many services in one run");
	a = &s->svcs[s->n_svcs++];
	a->d = c->service;
#ifdef HAVE_SERVICE_CONFIG
	if (!c->plain && service_config != NULL) {
		ProtobufCGrpcClientAddServiceOptions so = PROTOBUF_C_GRPC_CLIENT_ADD_SERVICE_OPTIONS_INIT;
		ProtobufCGrpcRetryPolicy **policies;
		uint64_t *timeouts;

		config_service_options(c->service, &so, &policies, &timeouts);
		svc = protobuf_c_grpc_client_add_service(s->client, c->service, &so);
		free(policies);
		free(timeouts);
	} else
#endif
	svc = protobuf_c_grpc_client_add_service(s->client, c->service, NULL);
	if (o->max_time > 0)
		protobuf_c_grpc_client_service_set_timeout_ms(svc, ms(o->max_time));
	/* the headers go with the call (as grpcurl does, in the clear too) */
	if (protobuf_c_grpc_client_caller_init(&a->caller, svc) != 0)
		die(1, "cannot make a caller");
	a->caller.request_headers = (const ProtobufCGrpcHeader *) c->headers;
	a->caller.n_request_headers = c->n_headers;
	if (o->verbose)
		a->caller.headers = show_headers;
	a->caller.retry = s->policy;
	if (o->wait_for_ready && !c->plain)
		a->caller.wait_for_ready = PROTOBUF_C_GRPC_WAIT_FOR_READY_YES;
	return &a->caller;
}

static ProtobufCGrpcClient *
session_client_new(const Opts *o, const Call *c, ProtobufCGrpcIoSystem *io)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;

	co.host = c->host;
	co.port = c->port;
	co.io = io;
	co.server_name = o->servername;
	co.authority = o->authority;
	co.user_agent = o->user_agent;
	SET_COMPRESSION(co, o);
	co.connect_timeout_ms = ms(o->connect_timeout);
	co.keepalive_time_ms = ms(o->keepalive_time);
	co.max_message_size = o->max_msg_sz > 0 ? (size_t) o->max_msg_sz : 0;
	co.status_registry = c->status_registry;
	if (!o->plaintext)
		co.secure_transport = make_tls(o);
	if (!c->plain) {
		co.retry_max_tokens = o->throttle_tokens;
		co.retry_token_ratio = o->throttle_ratio;
#ifdef HAVE_SERVICE_CONFIG
		if (service_config != NULL && o->throttle_tokens == 0)
			protobuf_c_grpc_service_config_client_options(service_config, &co);
#endif
		if (o->verbose && (policy_wanted(o) || o->service_config != NULL)) {
			co.observers = attempt_observers;
			co.n_observers = 1;
		}
	}
	return async_client_new(c, &co);
}

/* start the next call */
static void
session_start(Session *s)
{
	size_t index = s->next++;
	Call *c = s->calls[index];
	Running *r = &s->runs[index];
	ProtobufCGrpcClientCaller *caller = session_caller(s, c);
	ProtobufCAsyncSvc *svc = &caller->service;
	const ProtobufCSvcMethodDescriptor *m = &c->service->methods[c->method_index];
	ProtobufCAsyncInvokeData d;
	ProtobufCPushStream *requests = NULL;
	size_t i;

	r->s = s;
	r->call = c;
	memset(&d, 0, sizeof d);
	d.struct_size = sizeof d;
	d.method_index = c->method_index;
	if (input_streams(c)) {
		requests = protobuf_c_push_stream_alloc(m->input, NULL);
		d.requests = requests;
		if (c->feed != NULL) {		/* what arrives on standard input, as it does */
			c->feed->io = s->io;
			c->feed->push = requests;
			requests->producer_data = c->feed;
			requests->producer_destroy = feed_push_destroy;
		}
	} else {
		d.input = c->requests[0];
	}
	if (output_streams(c)) {
		ProtobufCPushStream *responses = protobuf_c_push_stream_alloc(m->output, NULL);

		responses->message = async_message;
		responses->end = async_end;
		responses->error = async_error;
		responses->consumer_data = r;
		d.responses = responses;
	} else {
		d.closure = async_unary;
		d.closure_data = r;
	}
	s->running++;
	svc->invoke(svc, &d);
	if (requests != NULL && c->feed != NULL) {
		feed_drain(c->feed);		/* what was there at the start */
		feed_start(c->feed);
	} else if (requests != NULL) {		/* the requests, and the end of them */
		for (i = 0; i < c->n_requests; i++)
			protobuf_c_push_stream_message(requests, c->requests[i]);
		protobuf_c_push_stream_end(requests);
	}
}

static void
session_advance(void *arg)
{
	Session *s = arg;

	while (s->running < s->parallel && s->next < s->n)
		session_start(s);
	if (s->running == 0 && s->next == s->n && !s->client_freed) {
		s->client_freed = true;
		protobuf_c_grpc_client_free(s->client);	/* then the loop runs out */
	}
}

static void
run_async(const Opts *o, Call **calls, size_t n, unsigned parallel)
{
	Session s;

	memset(&s, 0, sizeof s);
	s.o = o;
	s.calls = calls;
	s.n = n;
	s.parallel = parallel > 0 ? parallel : 1;
	s.runs = calloc(n ? n : 1, sizeof *s.runs);
	s.io = protobuf_c_grpc_io_system_new_poll(NULL);
	s.io->ref(s.io);			/* ours, to post with */
	s.client = session_client_new(o, calls[0], s.io);
	s.policy = calls[0]->plain ? NULL : make_retry_policy(o);
	session_advance(&s);
	protobuf_c_grpc_poll_run(s.io);
	protobuf_c_grpc_retry_policy_unref(s.policy);
	s.io->destroy(s.io);
	protobuf_c_grpc_poll_run_once(s.io, 0);
	protobuf_c_grpc_poll_close(s.io);
	free(s.runs);
}

/* ---- sync: ProtobufCGrpcSyncClient, with a thread for each call at once ---- */

typedef struct {
	ProtobufCMessage **m;
	size_t n, i;
} Vec;

static ProtobufCPullResult
vec_get(ProtobufCPullStream *s, ProtobufCMessage **out, ProtobufCError *error)
{
	Vec *v = s->producer_data;

	(void) error;
	if (v->i < v->n) {
		*out = v->m[v->i++];
		return PROTOBUF_C_PULL_MESSAGE;
	}
	*out = NULL;
	return PROTOBUF_C_PULL_END;
}

static void
vec_free_message(ProtobufCPullStream *s, ProtobufCMessage *m)
{
	(void) s; (void) m;		/* the messages are the program's */
}

static void
vec_destroy(ProtobufCPullStream *s)
{
	free(s->producer_data);
}

static ProtobufCPullStream *
vec_stream(const ProtobufCMessageDescriptor *d, size_t n, ProtobufCMessage **m)
{
	ProtobufCPullStream *s = protobuf_c_pull_stream_alloc(d, NULL);
	Vec *v = calloc(1, sizeof *v);

	v->m = m;
	v->n = n;
	s->get_message = vec_get;
	s->free_message = vec_free_message;
	s->producer_data = v;
	s->producer_destroy = vec_destroy;
	return s;
}

typedef struct {
	const Opts *o;
	ProtobufCGrpcSyncClient *client;
	ProtobufCGrpcRetryPolicy *policy;
	pthread_mutex_t mu;		/* the next call, and the services */
	Call **calls;
	size_t n, next;
	struct {
		const ProtobufCSvcDescriptor *d;
		ProtobufCSyncSvc *svc;
	} svcs[32];
	size_t n_svcs;
} SyncSession;

static ProtobufCSyncSvc *
sync_service(SyncSession *s, const Call *c)
{
	ProtobufCSyncSvc *svc = NULL;
	size_t i;

	pthread_mutex_lock(&s->mu);
	for (i = 0; i < s->n_svcs && svc == NULL; i++)
		if (s->svcs[i].d == c->service)
			svc = s->svcs[i].svc;
	if (svc == NULL) {
		if (s->n_svcs == sizeof s->svcs / sizeof s->svcs[0])
			die(1, "too many services in one run");
#ifdef HAVE_SERVICE_CONFIG
		if (!c->plain && service_config != NULL) {
			ProtobufCGrpcClientAddServiceOptions cso = PROTOBUF_C_GRPC_CLIENT_ADD_SERVICE_OPTIONS_INIT;
			ProtobufCGrpcRetryPolicy **policies;
			uint64_t *timeouts;

			config_service_options(c->service, &cso, &policies, &timeouts);
			svc = protobuf_c_grpc_sync_client_add_service(s->client, c->service, &cso);
			free(policies);
			free(timeouts);
		} else
#endif
		svc = protobuf_c_grpc_sync_client_add_service(s->client, c->service, NULL);
		s->svcs[s->n_svcs].d = c->service;
		s->svcs[s->n_svcs++].svc = svc;
	}
	pthread_mutex_unlock(&s->mu);
	return svc;
}

static void
sync_one(SyncSession *s, Call *c)
{
	const Opts *o = s->o;
	ProtobufCSyncSvc *svc = sync_service(s, c);
	ProtobufCGrpcSyncCaller caller;
	ProtobufCSyncInvokeData d;
	ProtobufCSyncCallResult result;
	ProtobufCPullStream *responses = NULL;
	const ProtobufCSvcMethodDescriptor *m = &c->service->methods[c->method_index];

	if (protobuf_c_grpc_sync_caller_init(&caller, svc) != 0)
		die(1, "cannot make a caller");
	caller.request_headers = (const ProtobufCGrpcHeader *) c->headers;
	caller.n_request_headers = c->n_headers;
	if (o->verbose)
		caller.headers = show_headers;
	caller.retry = s->policy;
	if (o->wait_for_ready && !c->plain)
		caller.wait_for_ready = PROTOBUF_C_GRPC_WAIT_FOR_READY_YES;
	if (o->max_time > 0)
		caller.timeout_ms = ms(o->max_time);

	memset(&d, 0, sizeof d);
	memset(&result, 0, sizeof result);
	d.struct_size = sizeof d;
	d.method_index = c->method_index;
	if (input_streams(c)) {
		if (c->feed != NULL) {
			ProtobufCPullStream *ps = protobuf_c_pull_stream_alloc(m->input, NULL);

			ps->get_message = feed_get;
			ps->free_message = feed_free_message;
			ps->producer_data = c->feed;
			ps->producer_destroy = feed_pull_destroy;
			c->feed->pull = ps;
			feed_start(c->feed);	/* it tells the stream when it has something, once it waits */
			d.requests = ps;
		} else {
			d.requests = vec_stream(m->input, c->n_requests, c->requests);
		}
	} else {
		d.input = c->requests[0];
	}
	if (output_streams(c))
		d.responses = &responses;
	else
		d.result = &result;
	protobuf_c_sync_svc_invoke(&caller.service, c->service, &d);

	if (!output_streams(c)) {
		ProtobufCError error;
		ProtobufCMessage *response = protobuf_c_sync_call_result_take(&result, &error);

		if (response != NULL) {
			deliver(c, response);
			protobuf_c_sync_svc_free_message(svc, response);
		}
		set_outcome(c, error.code, error.message);
		keep_status(c, &error);
		protobuf_c_error_clear(&error);
	} else if (responses == NULL) {
		set_outcome(c, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
	} else {
		for (;;) {
			ProtobufCMessage *response;
			ProtobufCError error = PROTOBUF_C_ERROR_INIT;
			ProtobufCPullResult r = protobuf_c_pull_stream_get_message(responses, &response, &error);

			if (r == PROTOBUF_C_PULL_MESSAGE) {
				deliver(c, response);
				protobuf_c_pull_stream_free_message(responses, response);
				continue;
			}
			if (r == PROTOBUF_C_PULL_ERROR) {
				set_outcome(c, error.code, error.message);
				keep_status(c, &error);
			}
			else if (r == PROTOBUF_C_PULL_END)
				set_outcome(c, PROTOBUF_C_ERROR_OK, NULL);
			else
				set_outcome(c, PROTOBUF_C_ERROR_INTERNAL, "a stream of responses blocked");
			protobuf_c_error_clear(&error);
			break;
		}
		protobuf_c_pull_stream_close(responses);
	}
	call_over(c);
}

static void *
sync_worker(void *arg)
{
	SyncSession *s = arg;

	for (;;) {
		Call *c;

		pthread_mutex_lock(&s->mu);
		c = s->next < s->n ? s->calls[s->next++] : NULL;
		pthread_mutex_unlock(&s->mu);
		if (c == NULL)
			return NULL;
		sync_one(s, c);
	}
}

static void
run_sync(const Opts *o, Call **calls, size_t n, unsigned parallel)
{
	const Call *c0 = calls[0];
	ProtobufCGrpcSyncClientOptions so = PROTOBUF_C_GRPC_SYNC_CLIENT_OPTIONS_INIT;
	SyncSession s;
	pthread_t threads[256];
	unsigned i, n_threads = parallel > n ? (unsigned) n : parallel;

	memset(&s, 0, sizeof s);
	s.o = o;
	s.calls = calls;
	s.n = n;
	pthread_mutex_init(&s.mu, NULL);
	so.host = c0->host;
	so.port = c0->port;
	so.server_name = o->servername;
	so.authority = o->authority;
	so.user_agent = o->user_agent;
	SET_COMPRESSION(so, o);
	so.default_timeout_ms = ms(o->max_time);
	so.connect_timeout_ms = ms(o->connect_timeout);
	so.keepalive_time_ms = ms(o->keepalive_time);
	so.max_message_size = o->max_msg_sz > 0 ? (size_t) o->max_msg_sz : 0;
	so.status_registry = c0->status_registry;
	if (!c0->plain && o->verbose && (policy_wanted(o) || o->service_config != NULL)) {
		so.observers = attempt_observers;
		so.n_observers = 1;
	}
	if (!o->plaintext)
		so.secure_transport = make_tls(o);
	s.client = protobuf_c_grpc_sync_client_new(&so);
	s.policy = c0->plain ? NULL : make_retry_policy(o);
	if (n_threads <= 1) {
		sync_worker(&s);
	} else {
		if (n_threads > 256)
			n_threads = 256;
		for (i = 0; i < n_threads; i++)
			if (pthread_create(&threads[i], NULL, sync_worker, &s) != 0)
				die(1, "cannot start a thread");
		for (i = 0; i < n_threads; i++)
			pthread_join(threads[i], NULL);
	}
	protobuf_c_grpc_sync_client_free(s.client);
	protobuf_c_grpc_retry_policy_unref(s.policy);
}

/* Run the calls, up to `parallel` at once; each has its outcome set when this returns. */
static void
run_calls(const Opts *o, Call **calls, size_t n, unsigned parallel)
{
	if (n == 0)
		return;
	collect_known();		/* once, before there are threads that print or parse an Any */
	if (o->use_sync)
		run_sync(o, calls, n, parallel);
	else
		run_async(o, calls, n, parallel);
}

static void
run_call(Call *c)
{
	Call *one[1] = { c };

	run_calls(c->o, one, 1, 1);
}


/* ================================================================== */
/* reflection */

typedef struct {
	PbcGrpc__Reflection__ServerReflectionResponse *response;
} Reflected;

static void
keep_response(const ProtobufCMessage *m, void *data)
{
	Reflected *r = data;

	if (r->response == NULL)
		r->response = (PbcGrpc__Reflection__ServerReflectionResponse *) message_dup(m);
}

/* One request to the server's reflection service; NULL (and a message) on failure. */
static PbcGrpc__Reflection__ServerReflectionResponse *
reflect(const Opts *o, const char *host, unsigned port,
	PbcGrpc__Reflection__ServerReflectionRequest *req)
{
	Reflected r = { NULL };
	Call c;
	ProtobufCMessage *requests[1];

	memset(&c, 0, sizeof c);
	c.o = o;
	c.host = host;
	c.port = port;
	c.headers = o->reflect_headers;
	c.n_headers = o->n_reflect_headers;
	c.service = &reflection_v1;
	c.plain = true;
	c.method_index = 0;		/* ServerReflectionInfo */
	requests[0] = &req->base;
	c.requests = requests;
	c.n_requests = 1;
	c.on_response = keep_response;
	c.on_response_data = &r;
	run_call(&c);
	if (c.code != PROTOBUF_C_ERROR_OK)
		die(EXIT_RPC_BASE + (int) c.code, "reflection failed: %s%s%s",
		    protobuf_c_grpc_status_name(c.code), c.message[0] ? ": " : "", c.message);
	if (r.response == NULL)
		die(1, "the server's reflection service did not answer");
	return r.response;
}

static Google__Protobuf__FileDescriptorProto **
reflect_files(const Opts *o, const char *host, unsigned port, const char *symbol, size_t *n)
{
	PbcGrpc__Reflection__ServerReflectionRequest req = PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__INIT;
	PbcGrpc__Reflection__ServerReflectionResponse *resp;
	Google__Protobuf__FileDescriptorProto **files;
	size_t i;

	req.message_request_case =
		PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__MESSAGE_REQUEST_FILE_CONTAINING_SYMBOL;
	req.file_containing_symbol = (char *) symbol;
	resp = reflect(o, host, port, &req);
	if (resp->message_response_case ==
	    PBC_GRPC__REFLECTION__SERVER_REFLECTION_RESPONSE__MESSAGE_RESPONSE_ERROR_RESPONSE) {
		/* error_code is a gRPC status: 5, NOT_FOUND, is a symbol it does not have */
		if (resp->error_response->error_code == PROTOBUF_C_ERROR_NOT_FOUND)
			die(1, "Symbol not found: %s", symbol);
		die(1, "reflection: %s", resp->error_response->error_message);
	}
	if (resp->message_response_case !=
	    PBC_GRPC__REFLECTION__SERVER_REFLECTION_RESPONSE__MESSAGE_RESPONSE_FILE_DESCRIPTOR_RESPONSE)
		die(1, "the server did not send a file for %s", symbol);
	*n = resp->file_descriptor_response->n_file_descriptor_proto;
	files = calloc(*n + 1, sizeof *files);
	for (i = 0; i < *n; i++) {
		ProtobufCBinaryData b = resp->file_descriptor_response->file_descriptor_proto[i];

		files[i] = google__protobuf__file_descriptor_proto__unpack(NULL, b.len, b.data);
		if (files[i] == NULL)
			die(1, "the server sent a file descriptor that cannot be read");
	}
	return files;
}

/* ================================================================== */
/* describing: a .proto-like text of a service, message or enum */

static const char *
field_type_name(const Google__Protobuf__FieldDescriptorProto *f)
{
	switch (f->type) {
	case GOOGLE__PROTOBUF__FIELD_DESCRIPTOR_PROTO__TYPE__TYPE_DOUBLE: return "double";
	case GOOGLE__PROTOBUF__FIELD_DESCRIPTOR_PROTO__TYPE__TYPE_FLOAT: return "float";
	case GOOGLE__PROTOBUF__FIELD_DESCRIPTOR_PROTO__TYPE__TYPE_INT64: return "int64";
	case GOOGLE__PROTOBUF__FIELD_DESCRIPTOR_PROTO__TYPE__TYPE_UINT64: return "uint64";
	case GOOGLE__PROTOBUF__FIELD_DESCRIPTOR_PROTO__TYPE__TYPE_INT32: return "int32";
	case GOOGLE__PROTOBUF__FIELD_DESCRIPTOR_PROTO__TYPE__TYPE_FIXED64: return "fixed64";
	case GOOGLE__PROTOBUF__FIELD_DESCRIPTOR_PROTO__TYPE__TYPE_FIXED32: return "fixed32";
	case GOOGLE__PROTOBUF__FIELD_DESCRIPTOR_PROTO__TYPE__TYPE_BOOL: return "bool";
	case GOOGLE__PROTOBUF__FIELD_DESCRIPTOR_PROTO__TYPE__TYPE_STRING: return "string";
	case GOOGLE__PROTOBUF__FIELD_DESCRIPTOR_PROTO__TYPE__TYPE_BYTES: return "bytes";
	case GOOGLE__PROTOBUF__FIELD_DESCRIPTOR_PROTO__TYPE__TYPE_UINT32: return "uint32";
	case GOOGLE__PROTOBUF__FIELD_DESCRIPTOR_PROTO__TYPE__TYPE_SFIXED32: return "sfixed32";
	case GOOGLE__PROTOBUF__FIELD_DESCRIPTOR_PROTO__TYPE__TYPE_SFIXED64: return "sfixed64";
	case GOOGLE__PROTOBUF__FIELD_DESCRIPTOR_PROTO__TYPE__TYPE_SINT32: return "sint32";
	case GOOGLE__PROTOBUF__FIELD_DESCRIPTOR_PROTO__TYPE__TYPE_SINT64: return "sint64";
	default: return f->type_name != NULL ? f->type_name : "?";
	}
}

static void
render_enum(const Google__Protobuf__EnumDescriptorProto *e, int indent)
{
	size_t i;

	printf("%*senum %s {\n", indent, "", e->name);
	for (i = 0; i < e->n_value; i++)
		printf("%*s%s = %d;\n", indent + 2, "", e->value[i]->name, e->value[i]->number);
	printf("%*s}\n", indent, "");
}

static void
render_message(const Google__Protobuf__DescriptorProto *m, int indent, bool proto3)
{
	size_t i, j;

	printf("%*smessage %s {\n", indent, "", m->name);
	for (i = 0; i < m->n_nested_type; i++)
		if (m->nested_type[i]->options == NULL || !m->nested_type[i]->options->map_entry)
			render_message(m->nested_type[i], indent + 2, proto3);
	for (i = 0; i < m->n_enum_type; i++)
		render_enum(m->enum_type[i], indent + 2);
	for (i = 0; i < m->n_field; i++) {
		const Google__Protobuf__FieldDescriptorProto *f = m->field[i];
		const char *label = "";

		/* a map is a repeated entry message, which has the key and value */
		for (j = 0; j < m->n_nested_type; j++) {
			const Google__Protobuf__DescriptorProto *n = m->nested_type[j];
			const char *tn = f->type_name != NULL ? strrchr(f->type_name, '.') : NULL;

			if (tn != NULL && strcmp(tn + 1, n->name) == 0 && n->options != NULL &&
			    n->options->map_entry && n->n_field == 2) {
				printf("%*smap<%s, %s> %s = %d;\n", indent + 2, "",
				       field_type_name(n->field[0]), field_type_name(n->field[1]),
				       f->name, f->number);
				goto next;
			}
		}
		if (f->label == GOOGLE__PROTOBUF__FIELD_DESCRIPTOR_PROTO__LABEL__LABEL_REPEATED)
			label = "repeated ";
		else if (f->label == GOOGLE__PROTOBUF__FIELD_DESCRIPTOR_PROTO__LABEL__LABEL_REQUIRED)
			label = "required ";
		else if (!proto3 || f->proto3_optional)
			label = "optional ";
		printf("%*s%s%s %s = %d;\n", indent + 2, "", label, field_type_name(f), f->name,
		       f->number);
next:		;
	}
	printf("%*s}\n", indent, "");
}

static void
render_service(const Google__Protobuf__ServiceDescriptorProto *s)
{
	size_t i;

	printf("service %s {\n", s->name);
	for (i = 0; i < s->n_method; i++) {
		const Google__Protobuf__MethodDescriptorProto *m = s->method[i];

		printf("  rpc %s ( %s%s ) returns ( %s%s );\n", m->name,
		       m->client_streaming ? "stream " : "", m->input_type,
		       m->server_streaming ? "stream " : "", m->output_type);
	}
	printf("}\n");
}

/* ---- finding a symbol in the files that reflection sent ---- */

static bool
find_in_message(const Google__Protobuf__DescriptorProto *m, const char *prefix,
		const char *symbol, bool proto3)
{
	char full[512];
	size_t i;

	snprintf(full, sizeof full, "%s%s", prefix, m->name);
	if (strcmp(full, symbol) == 0) {
		printf("%s is a message:\n", symbol);
		render_message(m, 0, proto3);
		return true;
	}
	strncat(full, ".", sizeof full - strlen(full) - 1);
	for (i = 0; i < m->n_enum_type; i++) {
		char ef[512];

		snprintf(ef, sizeof ef, "%s%s", full, m->enum_type[i]->name);
		if (strcmp(ef, symbol) == 0) {
			printf("%s is an enum:\n", symbol);
			render_enum(m->enum_type[i], 0);
			return true;
		}
	}
	for (i = 0; i < m->n_nested_type; i++)
		if (find_in_message(m->nested_type[i], full, symbol, proto3))
			return true;
	return false;
}

static bool
find_in_file(const Google__Protobuf__FileDescriptorProto *f, const char *symbol)
{
	char prefix[256];
	bool proto3 = f->syntax != NULL && strcmp(f->syntax, "proto3") == 0;
	size_t i, j;

	snprintf(prefix, sizeof prefix, "%s%s", f->package != NULL ? f->package : "",
		 f->package != NULL && f->package[0] ? "." : "");
	for (i = 0; i < f->n_service; i++) {
		const Google__Protobuf__ServiceDescriptorProto *s = f->service[i];
		char full[512];

		snprintf(full, sizeof full, "%s%s", prefix, s->name);
		if (strcmp(full, symbol) == 0) {
			printf("%s is a service:\n", symbol);
			render_service(s);
			return true;
		}
		for (j = 0; j < s->n_method; j++) {
			char mf[640];

			snprintf(mf, sizeof mf, "%s.%s", full, s->method[j]->name);
			if (strcmp(mf, symbol) == 0) {
				const Google__Protobuf__MethodDescriptorProto *m = s->method[j];

				printf("%s is a method:\nrpc %s ( %s%s ) returns ( %s%s );\n", symbol,
				       m->name, m->client_streaming ? "stream " : "", m->input_type,
				       m->server_streaming ? "stream " : "", m->output_type);
				return true;
			}
		}
	}
	for (i = 0; i < f->n_message_type; i++)
		if (find_in_message(f->message_type[i], prefix, symbol, proto3))
			return true;
	for (i = 0; i < f->n_enum_type; i++) {
		char full[512];

		snprintf(full, sizeof full, "%s%s", prefix, f->enum_type[i]->name);
		if (strcmp(full, symbol) == 0) {
			printf("%s is an enum:\n", symbol);
			render_enum(f->enum_type[i], 0);
			return true;
		}
	}
	return false;
}

/* ---- the same, from what is compiled in ---- */

static const ProtobufCEnumDescriptor *seen_enums[256];
static size_t n_seen_enums;

static void
collect_message(const ProtobufCMessageDescriptor *d)
{
	size_t i;

	for (i = 0; i < n_seen_msgs; i++)
		if (seen_msgs[i] == d)
			return;
	if (n_seen_msgs >= 256)
		return;
	seen_msgs[n_seen_msgs++] = d;
	for (i = 0; i < d->n_fields; i++) {
		const ProtobufCFieldDescriptor *f = &d->fields[i];
		size_t j;

		if (f->type == PROTOBUF_C_TYPE_MESSAGE)
			collect_message(f->descriptor);
		else if (f->type == PROTOBUF_C_TYPE_ENUM) {
			for (j = 0; j < n_seen_enums; j++)
				if (seen_enums[j] == f->descriptor)
					break;
			if (j == n_seen_enums && n_seen_enums < 256)
				seen_enums[n_seen_enums++] = f->descriptor;
		}
	}
}

static void
collect_known(void)
{
	size_t i, j;

	for (i = 0; i < N_KNOWN; i++)
		for (j = 0; j < known[i]->n_methods; j++) {
			collect_message(known[i]->methods[j].input);
			collect_message(known[i]->methods[j].output);
		}
}

static void
describe_known(const Opts *o, const char *symbol)
{
	size_t i, j;
	Google__Protobuf__DescriptorProto *mp;

	for (i = 0; i < N_KNOWN; i++) {
		const ProtobufCSvcDescriptor *s = known[i];

		if (strcmp(s->name, symbol) == 0) {
			Google__Protobuf__ServiceDescriptorProto *sp =
				protobuf_c_service_descriptor_proto_new(s, NULL);

			printf("%s is a service:\n", symbol);
			render_service(sp);
			return;
		}
		for (j = 0; j < s->n_methods; j++) {
			char full[256];

			snprintf(full, sizeof full, "%s.%s", s->name, s->methods[j].name);
			if (strcmp(full, symbol) == 0) {
				printf("%s is a method:\nrpc %s ( %s%s ) returns ( %s%s );\n", symbol,
				       s->methods[j].name,
				       s->methods[j].flags & PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING ? "stream " : "",
				       s->methods[j].input->name,
				       s->methods[j].flags & PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING ? "stream " : "",
				       s->methods[j].output->name);
				return;
			}
		}
	}
	collect_known();
	for (i = 0; i < n_seen_msgs; i++)
		if (strcmp(seen_msgs[i]->name, symbol) == 0) {
			mp = protobuf_c_descriptor_proto_new(seen_msgs[i], NULL);
			printf("%s is a message:\n", symbol);
			render_message(mp, 0, true);
			if (o->msg_template) {
				ProtobufCMessage *t = calloc(1, seen_msgs[i]->sizeof_message);

				protobuf_c_registry_message_init(seen_msgs[i], t);
				printf("\nMessage template:\n");
				print_json(t, true);
				free(t);
			}
			return;
		}
	for (i = 0; i < n_seen_enums; i++)
		if (strcmp(seen_enums[i]->name, symbol) == 0) {
			Google__Protobuf__EnumDescriptorProto *ep =
				protobuf_c_enum_descriptor_proto_new(seen_enums[i], NULL);

			printf("%s is an enum:\n", symbol);
			render_enum(ep, 0);
			return;
		}
	die(1, "Symbol not found: %s", symbol);
}

/* ================================================================== */
/* descriptors from files: -proto and -protoset */

static ProtobufCRegistry *file_registry;

static char *
read_file(const char *path, size_t *len)
{
	FILE *fp = fopen(path, "rb");
	size_t n = 0, cap = 1 << 16;
	char *buf;

	if (fp == NULL)
		return NULL;
	buf = malloc(cap);
	for (;;) {
		size_t r = fread(buf + n, 1, cap - n, fp);

		n += r;
		if (r == 0)
			break;
		if (n == cap)
			buf = realloc(buf, cap *= 2);
	}
	fclose(fp);
	*len = n;
	return buf;
}

static void
load_files(const Opts *o)
{
	size_t i;

	if (o->n_protos == 0 && o->n_protosets == 0)
		return;
	file_registry = protobuf_c_registry_new(NULL);
	for (i = 0; i < o->n_protosets; i++) {
		size_t len;
		char *data = read_file(o->protosets[i], &len);
		ProtobufCRegistryResult r;

		if (data == NULL)
			die(2, "cannot read %s", o->protosets[i]);
		if (!protobuf_c_registry_add_file_descriptor_set_data(file_registry, len,
								      (const uint8_t *) data, &r))
			die(2, "%s: %s", o->protosets[i], r.message);
		protobuf_c_registry_result_clear(&r);
		free(data);
	}
	{	/* as grpcurl: with no -import-path, names are relative to the working directory */
		static const char *const here[] = { "." };
		ProtobufCRegistryParseOptions po = PROTOBUF_C_REGISTRY_PARSE_OPTIONS_INIT;

		po.import_dirs = o->n_import_paths > 0 ? o->import_paths : here;
		po.n_import_dirs = o->n_import_paths > 0 ? o->n_import_paths : 1;
		for (i = 0; i < o->n_protos; i++) {
			ProtobufCRegistryResult r;

			if (!protobuf_c_registry_parse_proto_file(file_registry, o->protos[i], &po, &r)) {
				if (r.line > 0)
					die(2, "%s:%zu:%zu: %s", r.file[0] ? r.file : o->protos[i],
					    r.line, r.column, r.message);
				die(2, "%s: %s", r.file[0] ? r.file : o->protos[i], r.message);
			}
			protobuf_c_registry_result_clear(&r);
		}
	}
	any_registry = file_registry;
}

static void
list_namespace(const ProtobufCRegistryNamespace *ns, const char *only)
{
	size_t i;

	for (i = 0; i < protobuf_c_registry_namespace_n_services(ns); i++) {
		const ProtobufCSvcDescriptor *d = protobuf_c_registry_namespace_service(ns, i);
		size_t j;

		if (only == NULL) {
			puts(d->name);
		} else if (strcmp(d->name, only) == 0) {
			for (j = 0; j < d->n_methods; j++)
				printf("%s.%s\n", d->name, d->methods[j].name);
		}
	}
	for (i = 0; i < protobuf_c_registry_namespace_n_namespaces(ns); i++)
		list_namespace(protobuf_c_registry_namespace_namespace(ns, i), only);
}

static void
describe_services(const ProtobufCRegistryNamespace *ns)
{
	size_t i;

	for (i = 0; i < protobuf_c_registry_namespace_n_services(ns); i++) {
		const ProtobufCSvcDescriptor *d = protobuf_c_registry_namespace_service(ns, i);

		printf("%s is a service:\n", d->name);
		render_service(protobuf_c_service_descriptor_proto_new(d, NULL));
		puts("");
	}
	for (i = 0; i < protobuf_c_registry_namespace_n_namespaces(ns); i++)
		describe_services(protobuf_c_registry_namespace_namespace(ns, i));
}

/* a service, method, message or enum of the files, described; false if there is none */
static bool
describe_registry(const Opts *o, const ProtobufCRegistry *reg, const char *symbol)
{
	const ProtobufCSvcDescriptor *sv = protobuf_c_registry_find_service(reg, symbol);
	const ProtobufCMessageDescriptor *m;
	const ProtobufCEnumDescriptor *e;
	char *dot;

	if (sv != NULL) {
		printf("%s is a service:\n", symbol);
		render_service(protobuf_c_service_descriptor_proto_new(sv, NULL));
		return true;
	}
	if ((m = protobuf_c_registry_find_message(reg, symbol)) != NULL) {
		printf("%s is a message:\n", symbol);
		render_message(protobuf_c_descriptor_proto_new(m, NULL), 0, true);
		if (o->msg_template) {
			ProtobufCMessage *t = calloc(1, m->sizeof_message);

			protobuf_c_registry_message_init(m, t);
			printf("\nMessage template:\n");
			print_json(t, true);
			free(t);
		}
		return true;
	}
	if ((e = protobuf_c_registry_find_enum(reg, symbol)) != NULL) {
		printf("%s is an enum:\n", symbol);
		render_enum(protobuf_c_enum_descriptor_proto_new(e, NULL), 0);
		return true;
	}
	dot = strrchr(symbol, '.');
	if (dot != NULL) {		/* service.method */
		char *svc = strndup(symbol, (size_t) (dot - symbol));
		const ProtobufCSvcDescriptor *d = protobuf_c_registry_find_service(reg, svc);
		unsigned j;

		free(svc);
		for (j = 0; d != NULL && j < d->n_methods; j++)
			if (strcmp(d->methods[j].name, dot + 1) == 0) {
				const ProtobufCSvcMethodDescriptor *md = &d->methods[j];

				printf("%s is a method:\nrpc %s ( %s%s ) returns ( %s%s );\n", symbol,
				       md->name, md->flags & PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING ? "stream " : "",
				       md->input->name,
				       md->flags & PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING ? "stream " : "",
				       md->output->name);
				return true;
			}
	}
	return false;
}

/* ================================================================== */
/* the commands */

static void
cmd_list(const Opts *o, const char *host, unsigned port, const char *service)
{
	size_t i;

	if (file_registry != NULL) {		/* the files, as grpcurl: the server is not asked */
		list_namespace(protobuf_c_registry_root(file_registry), service);
		return;
	}

	if (host == NULL) {		/* what is compiled in */
		for (i = 0; i < N_KNOWN; i++) {
			if (service == NULL) {
				puts(known[i]->name);
			} else if (strcmp(known[i]->name, service) == 0) {
				size_t j;

				for (j = 0; j < known[i]->n_methods; j++)
					printf("%s.%s\n", service, known[i]->methods[j].name);
				return;
			}
		}
		if (service != NULL)
			die(1, "Service not found: %s", service);
		return;
	}
	if (service == NULL) {
		PbcGrpc__Reflection__ServerReflectionRequest req = PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__INIT;
		PbcGrpc__Reflection__ServerReflectionResponse *resp;

		req.message_request_case =
			PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__MESSAGE_REQUEST_LIST_SERVICES;
		req.list_services = "*";
		resp = reflect(o, host, port, &req);
		if (resp->message_response_case !=
		    PBC_GRPC__REFLECTION__SERVER_REFLECTION_RESPONSE__MESSAGE_RESPONSE_LIST_SERVICES_RESPONSE)
			die(1, "the server did not list its services%s%s",
			    resp->message_response_case ==
			    PBC_GRPC__REFLECTION__SERVER_REFLECTION_RESPONSE__MESSAGE_RESPONSE_ERROR_RESPONSE ? ": " : "",
			    resp->message_response_case ==
			    PBC_GRPC__REFLECTION__SERVER_REFLECTION_RESPONSE__MESSAGE_RESPONSE_ERROR_RESPONSE
			    ? resp->error_response->error_message : "");
		for (i = 0; i < resp->list_services_response->n_service; i++)
			puts(resp->list_services_response->service[i]->name);
	} else {
		size_t n, j, k;
		Google__Protobuf__FileDescriptorProto **files = reflect_files(o, host, port, service, &n);

		for (i = 0; i < n; i++)
			for (j = 0; j < files[i]->n_service; j++) {
				char full[512];

				snprintf(full, sizeof full, "%s%s%s", files[i]->package ? files[i]->package : "",
					 files[i]->package && files[i]->package[0] ? "." : "",
					 files[i]->service[j]->name);
				if (strcmp(full, service) != 0)
					continue;
				for (k = 0; k < files[i]->service[j]->n_method; k++)
					printf("%s.%s\n", service, files[i]->service[j]->method[k]->name);
				return;
			}
		die(1, "Service not found: %s", service);
	}
}

static void
cmd_describe(const Opts *o, const char *host, unsigned port, const char *symbol)
{
	size_t i;

	if (file_registry != NULL) {
		if (symbol == NULL) {		/* every service of the files */
			describe_services(protobuf_c_registry_root(file_registry));
			return;
		}
		if (!describe_registry(o, file_registry, symbol))
			die(1, "Symbol not found: %s", symbol);
		return;
	}

	if (host == NULL) {
		if (symbol != NULL) {
			describe_known(o, symbol);
		} else {
			for (i = 0; i < N_KNOWN; i++) {
				describe_known(o, known[i]->name);
				puts("");
			}
		}
		return;
	}
	if (symbol == NULL) {		/* everything the server lists */
		PbcGrpc__Reflection__ServerReflectionRequest req = PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__INIT;
		PbcGrpc__Reflection__ServerReflectionResponse *resp;

		req.message_request_case =
			PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__MESSAGE_REQUEST_LIST_SERVICES;
		req.list_services = "*";
		resp = reflect(o, host, port, &req);
		for (i = 0; resp->message_response_case ==
			    PBC_GRPC__REFLECTION__SERVER_REFLECTION_RESPONSE__MESSAGE_RESPONSE_LIST_SERVICES_RESPONSE &&
			    i < resp->list_services_response->n_service; i++) {
			cmd_describe(o, host, port, resp->list_services_response->service[i]->name);
			puts("");
		}
		return;
	}
	{
		size_t n;
		Google__Protobuf__FileDescriptorProto **files = reflect_files(o, host, port, symbol, &n);

		for (i = 0; i < n; i++)
			if (find_in_file(files[i], symbol))
				return;
		die(1, "Symbol not found: %s", symbol);
	}
}

/* service/method, or service.method */
static bool
find_method(const char *name, const ProtobufCSvcDescriptor **svc, unsigned *index)
{
	size_t i, j;

	for (i = 0; i < N_KNOWN; i++) {
		size_t n = strlen(known[i]->name);

		if (strncmp(name, known[i]->name, n) != 0 || (name[n] != '/' && name[n] != '.'))
			continue;
		for (j = 0; j < known[i]->n_methods; j++)
			if (strcmp(name + n + 1, known[i]->methods[j].name) == 0) {
				*svc = known[i];
				*index = (unsigned) j;
				return true;
			}
	}
	return false;
}

/* ---- services of the server: its reflection fills a registry ---- */

typedef struct {
	ProtobufCGrpcClient *client;
	ProtobufCGrpcIoSystem *io;
	bool ok;
	char message[300];
} Fetched;

static void
fetched_free_client(void *arg)
{
	protobuf_c_grpc_client_free(((Fetched *) arg)->client);	/* then the loop runs out */
}

static void
fetched_done(const ProtobufCRegistryReflectionResult *r, void *data)
{
	Fetched *f = data;

	f->ok = r->ok;
	snprintf(f->message, sizeof f->message, "%s", r->message);
	f->io->post(f->io, fetched_free_client, f);
}

/* Ask the server what it serves, into a registry (which lives for the rest of
 * the program: what it makes is used by the call). The fetch is made with the
 * asynchronous client, whichever API the call is then made with. */
static ProtobufCRegistry *
fetch_registry(const Opts *o, const char *host, unsigned port)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	static ProtobufCRegistry *cached;	/* once, for any number of methods */
	ProtobufCRegistry *registry;
	Fetched f;

	if (cached != NULL)
		return cached;
	registry = protobuf_c_registry_new(NULL);

	memset(&f, 0, sizeof f);
	f.io = protobuf_c_grpc_io_system_new_poll(NULL);
	f.io->ref(f.io);			/* ours, to post with */
	co.host = host;
	co.port = port;
	co.io = f.io;
	co.server_name = o->servername;
	co.authority = o->authority;
	co.user_agent = o->user_agent;
	SET_COMPRESSION(co, o);
	co.connect_timeout_ms = ms(o->connect_timeout);
	if (!o->plaintext)
		co.secure_transport = make_tls(o);
	co.credentials = make_header_credentials(o->n_reflect_headers, o->reflect_headers);
	co.allow_insecure_credentials = o->plaintext;
	f.client = protobuf_c_grpc_client_new(&co);
	if (registry == NULL)
		die(1, "cannot create the client");
	any_registry = registry;
	protobuf_c_registry_reflection_fetch(registry, f.client, ms(o->max_time), fetched_done, &f);
	protobuf_c_grpc_poll_run(f.io);
	f.io->destroy(f.io);
	protobuf_c_grpc_poll_run_once(f.io, 0);
	protobuf_c_grpc_poll_close(f.io);
	if (!f.ok)
		die(1, "cannot get the server's services by reflection: %s",
		    f.message[0] ? f.message : "it failed");
	cached = registry;
	return registry;
}

/* "pkg.Service/Method" or "pkg.Service.Method", among the services that the server told of */
static bool
find_dynamic_method(ProtobufCRegistry *registry, const char *name,
		    const ProtobufCSvcDescriptor **svc, unsigned *index)
{
	char *copy = strdup(name), *sep = strchr(copy, '/');
	const ProtobufCSvcDescriptor *d;
	unsigned j;

	if (sep == NULL)
		sep = strrchr(copy, '.');
	if (sep == NULL) {
		free(copy);
		return false;
	}
	*sep = '\0';
	d = protobuf_c_registry_find_service(registry, copy);
	if (d != NULL)
		for (j = 0; j < d->n_methods; j++)
			if (strcmp(sep + 1, d->methods[j].name) == 0) {
				*svc = d;
				*index = j;
				free(copy);
				return true;
			}
	free(copy);
	return false;
}

static void
print_response(const ProtobufCMessage *m, void *data)
{
	print_json(m, ((const Opts *) data)->emit_defaults);
}

/* The types that a failure's details are read as: the standard error details, the server's
 * or the files' messages, and those compiled in. NULL: only the standard ones. */
static void
add_types(ProtobufCRegistry *to, const ProtobufCRegistryNamespace *ns)
{
	size_t i;

	for (i = 0; i < protobuf_c_registry_namespace_n_messages(ns); i++) {
		const ProtobufCMessageDescriptor *d = protobuf_c_registry_namespace_message(ns, i);

		if (protobuf_c_registry_find_message(to, d->name) == NULL)
			protobuf_c_registry_add_message(to, d);
	}
	for (i = 0; i < protobuf_c_registry_namespace_n_namespaces(ns); i++)
		add_types(to, protobuf_c_registry_namespace_namespace(ns, i));
}

static ProtobufCRegistry *
detail_types(void)
{
	ProtobufCRegistry *r = protobuf_c_grpc_status_registry_new();
	size_t i;

	if (r == NULL)
		return NULL;
	if (any_registry != NULL)
		add_types(r, protobuf_c_registry_root(any_registry));
	collect_known();
	for (i = 0; i < n_seen_msgs; i++)
		if (protobuf_c_registry_find_message(r, seen_msgs[i]->name) == NULL)
			protobuf_c_registry_add_message(r, seen_msgs[i]);
	return r;
}

/* one detail, as grpcurl has it: the JSON of the google.protobuf.Any that carried it, with
 * the lines after the first under the first */
static void
print_detail(const ProtobufCMessage *m, size_t number)
{
	uint8_t pad[512];
	ProtobufCBufferSimple buf = PROTOBUF_C_BUFFER_SIMPLE_INIT(pad);
	const char *name = m->descriptor->name, *line, *end;
	char prefix[32];
	int width = snprintf(prefix, sizeof prefix, "  %zu)", number);
	size_t len;
	bool ok, first = true;

	if (text_output) {
		ProtobufCTextPrintOptions to = PROTOBUF_C_TEXT_PRINT_OPTIONS_INIT;

		to.resolve = any_resolve;
		to.flags = PROTOBUF_C_TEXT_PRINT_EXPAND_ANY | PROTOBUF_C_TEXT_PRINT_UTF8 |
			   PROTOBUF_C_TEXT_PRINT_SORT_MAPS;
		ok = protobuf_c_text_print(m, &buf.base, &to);
		fprintf(stderr, "%s\t[type.googleapis.com/%s]:\n", prefix, name);
		first = false;
	} else {
		ProtobufCJsonPrintOptions po = PROTOBUF_C_JSON_PRINT_OPTIONS_INIT;

		po.resolve = any_resolve;
		po.format = PROTOBUF_C_JSON_PRINT_FORMAT_PRETTY;
		ok = protobuf_c_json_print(m, &buf.base, &po);
	}
	if (!ok) {
		fprintf(stderr, "%s\tError parsing detail message: cannot write a %s\n", prefix, name);
		PROTOBUF_C_BUFFER_SIMPLE_CLEAR(&buf);
		return;
	}
	line = (const char *) buf.data;
	len = buf.len;
	for (end = line + len; line < end;) {
		const char *nl = memchr(line, '\n', (size_t) (end - line));
		int n = (int) ((nl != NULL ? nl : end) - line);

		if (first) {
			/* "@type" goes first in the object, as an Any's JSON has it */
			bool empty = n >= 2 && line[0] == '{' && line[1] == '}';

			fprintf(stderr, "%s\t{\n%*s\t  \"@type\": \"type.googleapis.com/%s\"%s\n", prefix,
				width, "", name, empty ? "" : ",");
			if (empty)
				fprintf(stderr, "%*s\t}\n", width, "");
			first = false;
		} else if (n > 0) {
			fprintf(stderr, "%*s\t%s%.*s\n", width, "", text_output ? "  " : "", n, line);
		}
		line += n + 1;
	}
	PROTOBUF_C_BUFFER_SIMPLE_CLEAR(&buf);
}

static void
print_details(const ProtobufCGrpcStatus *st)
{
	size_t i;

	if (st == NULL || st->n_details + st->n_left_out == 0)
		return;
	fputs("  Details:\n", stderr);
	for (i = 0; i < st->n_details; i++)
		print_detail(st->details[i], i + 1);
	for (i = 0; i < st->n_left_out; i++)
		fprintf(stderr, "  %zu)\tError parsing detail message: %s is not a type that is known here\n",
			st->n_details + i + 1, st->left_out[i]);
}

/* a method to call, and the -d that come after it on the command line */
typedef struct {
	const char *method;
	size_t n_data;
	const char *data[64];
} Spec;

static unsigned batch_size;	/* the calls of the run */

/* a call is over: say how it failed */
static void
report_failure(Call *c)
{
	if (c->code == PROTOBUF_C_ERROR_OK)
		return;
	fputs("ERROR:\n", stderr);
	if (batch_size > 1)
		fprintf(stderr, "  Call: %u (%s/%s)\n", c->id, c->service->name, c->service->methods[c->method_index].name);
	fprintf(stderr, "  Code: %s\n  Message: %s\n", protobuf_c_grpc_status_name(c->code), c->message);
	print_details(c->status);
}

static void
requests_append(Requests *to, Requests *from)
{
	size_t i;

	for (i = 0; i < from->n; i++) {
		if (to->n == to->cap) {
			to->cap = to->cap ? to->cap * 2 : 4;
			to->msgs = realloc(to->msgs, to->cap * sizeof *to->msgs);
		}
		to->msgs[to->n++] = from->msgs[i];
	}
	free(from->msgs);
}

static void
add_call(Call ***calls, size_t *n, size_t *cap, Call *c)
{
	if (*n == *cap) {
		*cap = *cap ? *cap * 2 : 16;
		*calls = realloc(*calls, *cap * sizeof **calls);
	}
	c->id = (unsigned) (*n + 1);
	(*calls)[(*n)++] = c;
}

static int
cmd_invoke(const Opts *o, const char *host, unsigned port, int n_args, char **args)
{
	Spec *specs = calloc((size_t) n_args, sizeof *specs);
	size_t n_specs = 0, si, i;
	Call **calls = NULL;
	size_t n_calls = 0, cap_calls = 0;
	bool stdin_used = false;
	const ProtobufCRegistry *types;
	unsigned repeat = o->repeat > 0 ? o->repeat : 1, parallel = o->parallel > 0 ? o->parallel : 1;
	int a;

	/* the methods, each with the -d that follow it (flags go before the address) */
	for (a = 0; a < n_args; a++) {
		const char *arg = args[a];

		if (strcmp(arg, "-d") == 0 || strcmp(arg, "--d") == 0 || strncmp(arg, "-d=", 3) == 0 ||
		    strncmp(arg, "--d=", 4) == 0) {
			const char *val;
			Spec *sp;

			if (n_specs == 0)
				die(2, "%s comes after a method, or before the address", arg);
			if (strchr(arg, '=') != NULL)
				val = strchr(arg, '=') + 1;
			else if (a + 1 < n_args)
				val = args[++a];
			else
				die(2, "flag %s needs a value", arg);
			sp = &specs[n_specs - 1];
			if (sp->n_data == sizeof sp->data / sizeof sp->data[0])
				die(2, "too many -d for %s", sp->method);
			sp->data[sp->n_data++] = val;
		} else if (arg[0] == '-' && arg[1] != '\0') {
			die(2, "%s: flags go before the address (only -d may follow a method)", arg);
		} else {
			specs[n_specs++].method = arg;
		}
	}
	if (n_specs == 0)
		die(2, "what to call? service/method");

	/* standard input is for one reader: say so before anything is read */
	{
		size_t uses = 0, k;

		for (si = 0; si < n_specs; si++) {
			const char *const *texts = specs[si].n_data > 0 ? specs[si].data : o->data;
			size_t n_texts = specs[si].n_data > 0 ? specs[si].n_data : o->n_data;

			for (k = 0; k < n_texts; k++)
				uses += strcmp(texts[k], "@") == 0;
		}
		if (uses > 1)
			die(2, "standard input (-d @) can be read once");
	}

	for (si = 0; si < n_specs; si++) {
		const Spec *sp = &specs[si];
		const ProtobufCSvcDescriptor *svc;
		unsigned index;
		const ProtobufCSvcMethodDescriptor *m;
		const char *const *texts = sp->n_data > 0 ? sp->data : o->data;
		size_t n_texts = sp->n_data > 0 ? sp->n_data : o->n_data;
		bool streams_in, live = false;
		Requests reqs;

		if (file_registry != NULL && find_dynamic_method(file_registry, sp->method, &svc, &index)) {
			/* the descriptors of the files */
		} else if (o->use_reflection || !find_method(sp->method, &svc, &index)) {
			/* not compiled in (or not wanted): the server's own descriptors */
			if (host == NULL)
				die(1, "this program has no method %s compiled in (see `list`)", sp->method);
			if (!find_dynamic_method(fetch_registry(o, host, port), sp->method, &svc, &index))
				die(1, "the server has no method %s", sp->method);
		}
		m = &svc->methods[index];
		streams_in = m->flags & PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING;

		/* the requests: the JSON values of every -d; standard input, as it arrives, for a stream */
		memset(&reqs, 0, sizeof reqs);
		for (i = 0; i < n_texts; i++) {
			Requests part;
			char *text;

			if (strcmp(texts[i], "@") == 0) {
				if (stdin_used)
					die(2, "standard input (-d @) can be read once");
				stdin_used = true;
				if (streams_in && !o->text_format) {
					live = true;
					continue;
				}
				text = read_all(stdin);
			} else {
				text = strdup(texts[i]);
			}
			parse_requests(o, m->input, text, &part);
			free(text);
			requests_append(&reqs, &part);
		}
		if (!streams_in && reqs.n == 0) {	/* as grpcurl: an empty request */
			ProtobufCMessage *empty = calloc(1, m->input->sizeof_message);

			protobuf_c_registry_message_init(m->input, empty);
			reqs.msgs = calloc(1, sizeof *reqs.msgs);
			reqs.msgs[0] = message_dup(empty);
			reqs.n = 1;
			free(empty);
		}
		if (o->verbose)
			fprintf(stderr, "Resolved method descriptor: rpc %s ( %s%s ) returns ( %s%s );\n"
					"Sending %s request message(s) with the %s API\n", m->name,
				streams_in ? "stream " : "", m->input->name,
				m->flags & PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING ? "stream " : "", m->output->name,
				live ? "the" : (reqs.n == 1 ? "1" : "the"), o->use_sync ? "sync" : "async");

		/* a stream of requests is one call; any other request is a call of its own; each is made `repeat` times */
		for (i = 0; i < (streams_in ? 1 : reqs.n); i++) {
			unsigned r;

			for (r = 0; r < repeat; r++) {
				Call *c = calloc(1, sizeof *c);

				c->o = o;
				c->host = host;
				c->port = port;
				c->headers = o->rpc_headers;
				c->n_headers = o->n_rpc_headers;
				c->service = svc;
				c->method_index = index;
				c->on_response = print_response;
				c->on_response_data = (void *) o;
				c->on_done = report_failure;
				if (live) {
					size_t k;

					if (repeat > 1)
						die(2, "-repeat cannot make a call again that reads standard input (-d @)");
					c->feed = feed_new(o, m->input);
					c->feed->stdin_wanted = true;
					for (k = 0; k < reqs.n; k++)
						feed_add(c->feed, message_dup(reqs.msgs[k]));
				} else if (streams_in) {
					c->requests = reqs.msgs;
					c->n_requests = reqs.n;
				} else {
					c->requests = &reqs.msgs[i];
					c->n_requests = 1;
				}
				add_call(&calls, &n_calls, &cap_calls, c);
			}
		}
	}

	/* the types that a failed call's details are read as: after the methods, which may have fetched some */
	types = detail_types();
	batch_size = (unsigned) n_calls;
	for (i = 0; i < n_calls; i++) {
		calls[i]->status_registry = types;
		if (parallel > 1 && n_calls > 1)
			call_hold_output(calls[i]);
	}
	run_calls(o, calls, n_calls, parallel);
	for (i = 0; i < n_calls; i++)
		if (calls[i]->code != PROTOBUF_C_ERROR_OK)
			return EXIT_RPC_BASE + (int) calls[i]->code;
	return 0;
}

int
main(int argc, char **argv)
{
	Opts o;
	int first, n_args;
	char **args;
	char *host = NULL;
	unsigned port = 0;

	memset(&o, 0, sizeof o);
	init_known();
	first = parse_flags(argc, argv, &o);
	text_output = o.text_format;
	init_attempt_observer();
#ifdef HAVE_SERVICE_CONFIG
	if (o.service_config != NULL)
		load_service_config(&o);
#endif
	if (o.use_sync && (o.throttle_tokens > 0 || o.lb != NULL))
		die(2, "-retry-throttle and -lb need -api async (the synchronous client has neither)");
#ifdef HAVE_ZLIB
	if (o.compression != NULL && strcmp(o.compression, "none") != 0 &&
	    find_compressor(o.compression) == NULL)
		die(2, "-compression: no such algorithm %s (none, or in this build gzip, deflate"
#ifdef HAVE_ZSTD
		    ", zstd"
#endif
#ifdef HAVE_SNAPPY
		    ", snappy"
#endif
		    ")", o.compression);
#endif
	load_files(&o);
	args = argv + first;
	n_args = argc - first;
	if (n_args == 0) {
		fputs(help_text, stderr);
		return 2;
	}
	/* [address] list|describe [symbol]  |  address service/method */
	if ((strcmp(args[0], "list") == 0 || strcmp(args[0], "describe") == 0) &&
	    strchr(args[0], ':') == NULL && n_args <= 2) {
		/* no address: what is compiled in */
		if (strcmp(args[0], "list") == 0)
			cmd_list(&o, NULL, 0, n_args > 1 ? args[1] : NULL);
		else
			cmd_describe(&o, NULL, 0, n_args > 1 ? args[1] : NULL);
		return 0;
	}
	o.address = args[0];
	split_address(&o, o.lb != NULL && strchr(args[0], ',') != NULL ?
			  strndup(args[0], (size_t) (strchr(args[0], ',') - args[0])) : args[0], &host, &port);
	if (n_args == 1)
		die(2, "what to do with %s? (list, describe, or service/method)", args[0]);
	if (strcmp(args[1], "list") == 0) {
		cmd_list(&o, host, port, n_args > 2 ? args[2] : NULL);
		return 0;
	}
	if (strcmp(args[1], "describe") == 0) {
		cmd_describe(&o, host, port, n_args > 2 ? args[2] : NULL);
		return 0;
	}
	return cmd_invoke(&o, host, port, n_args - 1, args + 1);
}
