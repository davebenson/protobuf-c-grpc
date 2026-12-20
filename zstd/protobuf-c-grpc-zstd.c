#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <zstd.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc/protobuf-c-grpc-zstd.h"

/* A compressor made here: its level after the struct that the library sees. */
typedef struct {
	ProtobufCGrpcCompressor base;		/* must be first */
	int level;
} ZstdCompressor;

static int
compress_at(int level, size_t in_len, const uint8_t *in, size_t *out_len, uint8_t **out)
{
	size_t bound = ZSTD_compressBound(in_len), n;
	uint8_t *buf = malloc(bound ? bound : 1);

	if (buf == NULL)
		return PROTOBUF_C_GRPC_COMPRESS_ERROR;
	n = ZSTD_compress(buf, bound, in, in_len, level);
	if (ZSTD_isError(n)) {
		free(buf);
		return PROTOBUF_C_GRPC_COMPRESS_ERROR;
	}
	*out = buf;
	*out_len = n;
	return 0;
}

static int
zs_compress(ProtobufCGrpcCompressor *self, size_t in_len, const uint8_t *in, size_t *out_len,
	    uint8_t **out)
{
	return compress_at(((ZstdCompressor *) self)->level, in_len, in, out_len, out);
}

static int
zs_compress_default(ProtobufCGrpcCompressor *self, size_t in_len, const uint8_t *in, size_t *out_len,
		    uint8_t **out)
{
	(void) self;
	return compress_at(ZSTD_CLEVEL_DEFAULT, in_len, in, out_len, out);
}

static int
zs_decompress(ProtobufCGrpcCompressor *self, size_t in_len, const uint8_t *in, size_t max_out_len,
	      size_t *out_len, uint8_t **out)
{
	unsigned long long known = ZSTD_getFrameContentSize(in, in_len);
	ZSTD_DCtx *ctx;
	ZSTD_inBuffer ib;
	size_t cap, n = 0;
	uint8_t *buf;

	(void) self;
	if (known != ZSTD_CONTENTSIZE_UNKNOWN && known != ZSTD_CONTENTSIZE_ERROR &&
	    known > max_out_len)
		return PROTOBUF_C_GRPC_COMPRESS_TOO_LARGE;
	/* known sizes are trusted for nothing but the first guess: the limit is
	 * checked on what is really produced */
	cap = known != ZSTD_CONTENTSIZE_UNKNOWN && known != ZSTD_CONTENTSIZE_ERROR
		? (size_t) known + 1 : in_len * 4 + 64;
	if (cap > max_out_len + 1)
		cap = max_out_len + 1;
	buf = malloc(cap);
	ctx = ZSTD_createDCtx();
	if (buf == NULL || ctx == NULL) {
		free(buf);
		ZSTD_freeDCtx(ctx);
		return PROTOBUF_C_GRPC_COMPRESS_ERROR;
	}
	ib.src = in;
	ib.size = in_len;
	ib.pos = 0;
	for (;;) {
		ZSTD_outBuffer ob;
		size_t rv;

		if (n == cap) {
			uint8_t *nb;

			if (cap > max_out_len) {
				free(buf);
				ZSTD_freeDCtx(ctx);
				return PROTOBUF_C_GRPC_COMPRESS_TOO_LARGE;
			}
			cap = cap * 2 > max_out_len + 1 ? max_out_len + 1 : cap * 2;
			nb = realloc(buf, cap);
			if (nb == NULL) {
				free(buf);
				ZSTD_freeDCtx(ctx);
				return PROTOBUF_C_GRPC_COMPRESS_ERROR;
			}
			buf = nb;
		}
		ob.dst = buf;
		ob.size = cap;
		ob.pos = n;
		rv = ZSTD_decompressStream(ctx, &ob, &ib);
		n = ob.pos;
		if (ZSTD_isError(rv)) {
			free(buf);
			ZSTD_freeDCtx(ctx);
			return PROTOBUF_C_GRPC_COMPRESS_ERROR;
		}
		if (rv == 0)		/* the frame is complete */
			break;
		if (ib.pos == ib.size && n < cap) {	/* cut short */
			free(buf);
			ZSTD_freeDCtx(ctx);
			return PROTOBUF_C_GRPC_COMPRESS_ERROR;
		}
	}
	ZSTD_freeDCtx(ctx);
	if (n > max_out_len) {
		free(buf);
		return PROTOBUF_C_GRPC_COMPRESS_TOO_LARGE;
	}
	*out = buf;
	*out_len = n;
	return 0;
}

ProtobufCGrpcCompressor protobuf_c_grpc_zstd = {
	"zstd", zs_compress_default, zs_decompress, NULL
};

static void
zs_destroy(ProtobufCGrpcCompressor *self)
{
	free(self);
}

ProtobufCGrpcCompressor *
protobuf_c_grpc_compressor_zstd_try_new(int level,
			ProtobufCError *error)
{
	ZstdCompressor *z;

	if (level == 0)
		level = ZSTD_CLEVEL_DEFAULT;
	if (level < ZSTD_minCLevel() || level > ZSTD_maxCLevel()) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad compression level %d", level);
		return NULL;
	}
	z = calloc(1, sizeof *z);
	if (z == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	z->base.name = "zstd";
	z->base.compress = zs_compress;
	z->base.decompress = zs_decompress;
	z->base.destroy = zs_destroy;
	z->level = level;
	return &z->base;
}

ProtobufCGrpcCompressor *
protobuf_c_grpc_compressor_zstd_new(int level)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcCompressor *made =
		protobuf_c_grpc_compressor_zstd_try_new(level, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("compressor_zstd_new", &error);
	return made;
}
