#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc/protobuf-c-grpc-zlib.h"

/* windowBits: 15+16 for gzip, 15 for zlib */
#define WBITS_GZIP_FLAG 16
#define WBITS_GZIP (15 + 16)		/* what is read: gzip, any window; or zlib's format, any window */
#define WBITS_ZLIB 15

typedef struct {
	int level, wbits, mem_level, strategy;	/* as deflateInit2() has them */
} Settings;

/* A compressor made here: its settings after the struct that the library sees. */
typedef struct {
	ProtobufCGrpcCompressor base;		/* must be first */
	Settings settings;
	int gzip;
} ZCompressor;

static int
compress_with(const Settings *st, size_t in_len, const uint8_t *in,
	      size_t *out_len, uint8_t **out)
{
	z_stream zs;
	uLong bound;
	uint8_t *buf;
	int rv;

	memset(&zs, 0, sizeof zs);
	if (in_len > 0xffffffffu)
		return PROTOBUF_C_GRPC_COMPRESS_ERROR;
	if (deflateInit2(&zs, st->level, Z_DEFLATED, st->wbits, st->mem_level,
			 st->strategy) != Z_OK)
		return PROTOBUF_C_GRPC_COMPRESS_ERROR;
	bound = deflateBound(&zs, (uLong) in_len);
	buf = malloc(bound ? bound : 1);
	if (buf == NULL) {
		deflateEnd(&zs);
		return PROTOBUF_C_GRPC_COMPRESS_ERROR;
	}
	zs.next_in = (Bytef *) in;
	zs.avail_in = (uInt) in_len;
	zs.next_out = buf;
	zs.avail_out = (uInt) bound;
	rv = deflate(&zs, Z_FINISH);
	if (rv != Z_STREAM_END) {
		free(buf);
		deflateEnd(&zs);
		return PROTOBUF_C_GRPC_COMPRESS_ERROR;
	}
	*out = buf;
	*out_len = zs.total_out;
	deflateEnd(&zs);
	return 0;
}

static int
zcompress(ProtobufCGrpcCompressor *self, size_t in_len, const uint8_t *in,
	  size_t *out_len, uint8_t **out)
{
	return compress_with(&((ZCompressor *) self)->settings, in_len, in, out_len, out);
}

static int
decompress_with(int wbits, size_t in_len, const uint8_t *in, size_t max_out_len,
	    size_t *out_len, uint8_t **out)
{
	z_stream zs;
	size_t cap, n = 0;
	uint8_t *buf;
	int rv;

	memset(&zs, 0, sizeof zs);
	if (in_len > 0xffffffffu)
		return PROTOBUF_C_GRPC_COMPRESS_ERROR;
	if (inflateInit2(&zs, wbits) != Z_OK)
		return PROTOBUF_C_GRPC_COMPRESS_ERROR;
	/* start from a guess; grow, never past max_out_len (+1 byte, to tell
	 * "exactly max_out_len" from "more") */
	cap = in_len * 4 + 64;
	if (cap > max_out_len + 1)
		cap = max_out_len + 1;
	buf = malloc(cap);
	if (buf == NULL) {
		inflateEnd(&zs);
		return PROTOBUF_C_GRPC_COMPRESS_ERROR;
	}
	zs.next_in = (Bytef *) in;
	zs.avail_in = (uInt) in_len;
	for (;;) {
		size_t room = cap - n;

		if (room == 0) {
			uint8_t *nb;

			if (cap > max_out_len) {
				free(buf);
				inflateEnd(&zs);
				return PROTOBUF_C_GRPC_COMPRESS_TOO_LARGE;
			}
			cap = cap * 2 > max_out_len + 1 ? max_out_len + 1 : cap * 2;
			nb = realloc(buf, cap);
			if (nb == NULL) {
				free(buf);
				inflateEnd(&zs);
				return PROTOBUF_C_GRPC_COMPRESS_ERROR;
			}
			buf = nb;
			continue;
		}
		zs.next_out = buf + n;
		zs.avail_out = room > 0xffffffffu ? 0xffffffffu : (uInt) room;
		rv = inflate(&zs, Z_NO_FLUSH);
		n = (size_t) (zs.next_out - buf);
		if (rv == Z_STREAM_END)
			break;
		if (rv != Z_OK && rv != Z_BUF_ERROR) {
			free(buf);
			inflateEnd(&zs);
			return PROTOBUF_C_GRPC_COMPRESS_ERROR;
		}
		if (rv == Z_BUF_ERROR && zs.avail_in == 0 && n < cap) {
			/* the input ended before the stream did */
			free(buf);
			inflateEnd(&zs);
			return PROTOBUF_C_GRPC_COMPRESS_ERROR;
		}
	}
	inflateEnd(&zs);
	if (n > max_out_len) {
		free(buf);
		return PROTOBUF_C_GRPC_COMPRESS_TOO_LARGE;
	}
	*out = buf;
	*out_len = n;
	return 0;
}

static int
zdecompress(ProtobufCGrpcCompressor *self, size_t in_len, const uint8_t *in, size_t max_out_len,
	    size_t *out_len, uint8_t **out)
{
	return decompress_with(((ZCompressor *) self)->gzip ? WBITS_GZIP : WBITS_ZLIB, in_len, in,
			       max_out_len, out_len, out);
}

/* ---- the static ones: the default settings, no state ---- */

static const Settings default_gzip = { Z_DEFAULT_COMPRESSION, WBITS_GZIP, 8, Z_DEFAULT_STRATEGY };
static const Settings default_deflate = { Z_DEFAULT_COMPRESSION, WBITS_ZLIB, 8, Z_DEFAULT_STRATEGY };

static int
gzip_compress(ProtobufCGrpcCompressor *self, size_t in_len, const uint8_t *in,
	      size_t *out_len, uint8_t **out)
{
	(void) self;
	return compress_with(&default_gzip, in_len, in, out_len, out);
}

static int
deflate_compress(ProtobufCGrpcCompressor *self, size_t in_len, const uint8_t *in,
		 size_t *out_len, uint8_t **out)
{
	(void) self;
	return compress_with(&default_deflate, in_len, in, out_len, out);
}

static int
gzip_decompress(ProtobufCGrpcCompressor *self, size_t in_len, const uint8_t *in, size_t max_out_len,
		size_t *out_len, uint8_t **out)
{
	(void) self;
	return decompress_with(WBITS_GZIP, in_len, in, max_out_len, out_len, out);
}

static int
deflate_decompress(ProtobufCGrpcCompressor *self, size_t in_len, const uint8_t *in, size_t max_out_len,
		   size_t *out_len, uint8_t **out)
{
	(void) self;
	return decompress_with(WBITS_ZLIB, in_len, in, max_out_len, out_len, out);
}

ProtobufCGrpcCompressor protobuf_c_grpc_zlib_gzip = {
	"gzip", gzip_compress, gzip_decompress, NULL
};

ProtobufCGrpcCompressor protobuf_c_grpc_zlib_deflate = {
	"deflate", deflate_compress, deflate_decompress, NULL
};

/* ---- the ones that are made ---- */

static void
zdestroy(ProtobufCGrpcCompressor *self)
{
	free(self);
}

ProtobufCGrpcCompressor *
protobuf_c_grpc_compressor_zlib_try_new(const ProtobufCGrpcZlibOptions *options,
			ProtobufCError *error)
{
	ZCompressor *z;
	ProtobufCGrpcZlibOptions o;
	int window;

	memset(&o, 0, sizeof o);
	if (options != NULL) {
		size_t n = options->struct_size < sizeof o ? options->struct_size : sizeof o;

		if (n < offsetof(ProtobufCGrpcZlibOptions, level)) {
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
				"bad options: struct_size is too small");
			return NULL;
		}
		memcpy(&o, options, n);
	}
	window = o.window_bits != 0 ? o.window_bits : 15;
	if (window < 9 || window > 15 || o.mem_level < 0 || o.mem_level > 9 ||
	    (o.format != PROTOBUF_C_GRPC_ZLIB_GZIP && o.format != PROTOBUF_C_GRPC_ZLIB_DEFLATE)) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad window_bits, mem_level or format");
		return NULL;
	}
	if (o.level < -1 || o.level > 9) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the level must be -1 to 9");
		return NULL;
	}
	z = calloc(1, sizeof *z);
	if (z == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	z->gzip = o.format == PROTOBUF_C_GRPC_ZLIB_GZIP;
	z->base.name = z->gzip ? "gzip" : "deflate";
	z->base.compress = zcompress;
	z->base.decompress = zdecompress;
	z->base.destroy = zdestroy;
	z->settings.level = o.level_set || o.level != 0 ? o.level : Z_DEFAULT_COMPRESSION;
	z->settings.wbits = z->gzip ? window + WBITS_GZIP_FLAG : window;
	z->settings.mem_level = o.mem_level != 0 ? o.mem_level : 8;
	z->settings.strategy = o.strategy;
	return &z->base;
}

ProtobufCGrpcCompressor *
protobuf_c_grpc_compressor_zlib_new(const ProtobufCGrpcZlibOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcCompressor *made =
		protobuf_c_grpc_compressor_zlib_try_new(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("compressor_zlib_new", &error);
	return made;
}

static ProtobufCGrpcCompressor *
new_at_level(ProtobufCGrpcZlibFormat format, int level,
	     ProtobufCError *error)
{
	ProtobufCGrpcZlibOptions o;

	memset(&o, 0, sizeof o);
	o.struct_size = sizeof o;
	o.format = format;
	o.level = level;
	o.level_set = 1;
	return protobuf_c_grpc_compressor_zlib_try_new(&o, error);
}

ProtobufCGrpcCompressor *
protobuf_c_grpc_compressor_zlib_gzip_try_new(int level,
			ProtobufCError *error)
{
	return new_at_level(PROTOBUF_C_GRPC_ZLIB_GZIP, level, error);
}

ProtobufCGrpcCompressor *
protobuf_c_grpc_compressor_zlib_gzip_new(int level)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcCompressor *made =
		protobuf_c_grpc_compressor_zlib_gzip_try_new(level, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("compressor_zlib_gzip_new", &error);
	return made;
}

ProtobufCGrpcCompressor *
protobuf_c_grpc_compressor_zlib_deflate_try_new(int level,
			ProtobufCError *error)
{
	return new_at_level(PROTOBUF_C_GRPC_ZLIB_DEFLATE, level, error);
}

ProtobufCGrpcCompressor *
protobuf_c_grpc_compressor_zlib_deflate_new(int level)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcCompressor *made =
		protobuf_c_grpc_compressor_zlib_deflate_try_new(level, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("compressor_zlib_deflate_new", &error);
	return made;
}
