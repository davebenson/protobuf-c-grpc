#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#include "protobuf-c-grpc/protobuf-c-grpc-zlib.h"

/* data: the windowBits: 15+16 for gzip, 15 for zlib */
#define WBITS_GZIP (15 + 16)
#define WBITS_ZLIB 15

static int
zcompress(void *data, const uint8_t *in, size_t in_len,
	  uint8_t **out, size_t *out_len)
{
	z_stream zs;
	uLong bound;
	uint8_t *buf;
	int rv;

	memset(&zs, 0, sizeof zs);
	if (in_len > 0xffffffffu)
		return PROTOBUF_C_GRPC_COMPRESS_ERROR;
	if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED,
			 (int) (intptr_t) data, 8, Z_DEFAULT_STRATEGY) != Z_OK)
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
zdecompress(void *data, const uint8_t *in, size_t in_len, size_t max_out_len,
	    uint8_t **out, size_t *out_len)
{
	z_stream zs;
	size_t cap, n = 0;
	uint8_t *buf;
	int rv;

	memset(&zs, 0, sizeof zs);
	if (in_len > 0xffffffffu)
		return PROTOBUF_C_GRPC_COMPRESS_ERROR;
	if (inflateInit2(&zs, (int) (intptr_t) data) != Z_OK)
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

const ProtobufCGrpcCompressor protobuf_c_grpc_zlib_gzip = {
	"gzip", (void *) (intptr_t) WBITS_GZIP, zcompress, zdecompress
};

const ProtobufCGrpcCompressor protobuf_c_grpc_zlib_deflate = {
	"deflate", (void *) (intptr_t) WBITS_ZLIB, zcompress, zdecompress
};
