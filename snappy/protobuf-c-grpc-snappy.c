#include <stdlib.h>
#include <string.h>
#include <snappy-c.h>

#include "protobuf-c-grpc/protobuf-c-grpc-snappy.h"

static int
sn_compress(ProtobufCGrpcCompressor *self, const uint8_t *in, size_t in_len, uint8_t **out, size_t *out_len)
{
	size_t n = snappy_max_compressed_length(in_len);
	uint8_t *buf = malloc(n ? n : 1);

	(void) self;
	if (buf == NULL)
		return PROTOBUF_C_GRPC_COMPRESS_ERROR;
	if (snappy_compress((const char *) in, in_len, (char *) buf, &n) != SNAPPY_OK) {
		free(buf);
		return PROTOBUF_C_GRPC_COMPRESS_ERROR;
	}
	*out = buf;
	*out_len = n;
	return 0;
}

static int
sn_decompress(ProtobufCGrpcCompressor *self, const uint8_t *in, size_t in_len, size_t max_out_len,
	      uint8_t **out, size_t *out_len)
{
	size_t n;
	uint8_t *buf;

	(void) self;
	/* the length is in the block's header: no need to allocate to know */
	if (snappy_uncompressed_length((const char *) in, in_len, &n) != SNAPPY_OK)
		return PROTOBUF_C_GRPC_COMPRESS_ERROR;
	if (n > max_out_len)
		return PROTOBUF_C_GRPC_COMPRESS_TOO_LARGE;
	buf = malloc(n ? n : 1);
	if (buf == NULL)
		return PROTOBUF_C_GRPC_COMPRESS_ERROR;
	/* snappy_uncompress checks the data against the length, which is
	 * what bounds the output */
	if (snappy_uncompress((const char *) in, in_len, (char *) buf, &n) != SNAPPY_OK) {
		free(buf);
		return PROTOBUF_C_GRPC_COMPRESS_ERROR;
	}
	*out = buf;
	*out_len = n;
	return 0;
}

ProtobufCGrpcCompressor protobuf_c_grpc_snappy = {
	"snappy", sn_compress, sn_decompress, NULL
};

static void
sn_destroy(ProtobufCGrpcCompressor *self)
{
	free(self);
}

ProtobufCGrpcCompressor *
protobuf_c_grpc_compressor_snappy_new(void)
{
	ProtobufCGrpcCompressor *c = calloc(1, sizeof *c);

	if (c == NULL)
		return NULL;
	c->name = "snappy";
	c->compress = sn_compress;
	c->decompress = sn_decompress;
	c->destroy = sn_destroy;
	return c;
}
