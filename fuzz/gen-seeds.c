/*
 * Writes the seed corpus of the fuzz harnesses: a real client connection and a
 * real server connection talk to one another, and what each says is saved, in
 * the input format of fuzz-common.h.
 *
 *   gen-seeds DIR   (writes the .bin files in server/ and client/ of DIR)
 */
#include "fuzz/fuzz-common.h"
#include <sys/stat.h>

typedef struct {
	size_t n, cap;
	uint8_t *p;
} Rec;

static void
rec_add(Rec *r, size_t n, const uint8_t *d)
{
	if (r->n + n > r->cap) {
		r->cap = (r->n + n) * 2;
		r->p = realloc(r->p, r->cap);
		if (r->p == NULL)
			abort();
	}
	memcpy(r->p + r->n, d, n);
	r->n += n;
}

static void
save(const char *dir, const char *kind, const char *name, unsigned selector,
     const Rec *r, size_t skip)
{
	char path[512];
	FILE *f;

	snprintf(path, sizeof path, "%s/%s", dir, kind);
	mkdir(dir, 0777);
	mkdir(path, 0777);
	snprintf(path, sizeof path, "%s/%s/%s.bin", dir, kind, name);
	f = fopen(path, "wb");
	if (f == NULL) {
		perror(path);
		exit(1);
	}
	fputc((int) selector, f);
	fwrite(r->p + skip, 1, r->n - skip, f);
	fclose(f);
}

/* Both ends talk until quiet; `cancel_after` rounds, then the down call is cancelled. */
static void
talk(ProtobufCGrpcConn *cc, ProtobufCGrpcConn *sc, Rec *to_server, Rec *to_client,
     int cancel_after)
{
	uint8_t buf[16384];
	int round = 0, moved;

	do {
		ssize_t n;

		moved = 0;
		while ((n = protobuf_c_grpc_conn_write(cc, sizeof buf, buf)) > 0) {
			rec_add(to_server, (size_t) n, buf);
			if (protobuf_c_grpc_conn_read(sc, (size_t) n, buf) < 0)
				abort();
			moved = 1;
		}
		while ((n = protobuf_c_grpc_conn_write(sc, sizeof buf, buf)) > 0) {
			rec_add(to_client, (size_t) n, buf);
			if (protobuf_c_grpc_conn_read(cc, (size_t) n, buf) < 0)
				abort();
			moved = 1;
		}
		if (++round == cancel_after)
			protobuf_c_grpc_conn_call_cancel(cc, 3);
	} while (moved && round < 1000);
}

static void
scenario(const char *dir, const char *name, int compressed, int cancel_after)
{
	ProtobufCGrpcConnOptions co, so;
	ProtobufCGrpcConn *cc, *sc;
	ProtobufCAsyncSvc *svc;
	Rec to_server = {0}, to_client = {0};
	char big[300];

	fuzz_conn_options(&co);
	fuzz_conn_options(&so);
#ifdef FUZZ_ZLIB
	if (compressed)
		co.compression = PROTOBUF_C_GRPC_COMPRESSION_FORCE;
#endif
	(void) compressed;
	sc = protobuf_c_grpc_conn_server_new(fuzz_server(), &so);
	cc = protobuf_c_grpc_conn_client_new(&co);
	svc = protobuf_c_grpc_conn_client_service(cc, &loopback__counter__svc_descriptor);
	if (sc == NULL || cc == NULL || svc == NULL)
		abort();
	memset(big, 'a', sizeof big - 1);
	big[sizeof big - 1] = 0;
	fuzz_issue_calls(svc, compressed ? big : "fuzz");
	talk(cc, sc, &to_server, &to_client, cancel_after);
	protobuf_c_grpc_conn_free(cc);
	protobuf_c_grpc_conn_free(sc);
	if (to_server.n < FUZZ_PREFACE_LEN)
		abort();
	/* the harness supplies the preface; and in reads of one size, and whole */
	{
		char n2[64];

		save(dir, "server", name, 0x00, &to_server, FUZZ_PREFACE_LEN);
		snprintf(n2, sizeof n2, "%s-chunks", name);
		save(dir, "server", n2, 0x40 | 31, &to_server, FUZZ_PREFACE_LEN);
		save(dir, "client", name, 0x00, &to_client, 0);
		save(dir, "client", n2, 0x40 | 31, &to_client, 0);
	}
	free(to_server.p);
	free(to_client.p);
}

int
main(int argc, char **argv)
{
	const char *dir = argc > 1 ? argv[1] : "fuzz/corpus";

	scenario(dir, "plain", 0, 0);
	scenario(dir, "cancelled", 0, 2);
#ifdef FUZZ_ZLIB
	scenario(dir, "compressed", 1, 0);
#endif
	printf("seeds in %s\n", dir);
	return 0;
}
