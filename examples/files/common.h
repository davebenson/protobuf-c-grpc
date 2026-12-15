/* What the file store's server and clients share. */
#ifndef FILES_COMMON_H
#define FILES_COMMON_H

#include <stdbool.h>

#include <protobuf-c-grpc/protobuf-c-grpc.h>
#include <protobuf-c-grpc/protobuf-c-grpc-file.h>

#include "files.svc.pb-c.h"

/* the method indices of FileStore */
enum { M_LIST, M_DOWNLOAD, M_UPLOAD };

/* The format a file of this name holds, going by its ending. */
ProtobufCGrpcFileOptions files_format(const char *name);

/* Is it a name the store accepts? No directories, and a known ending. */
bool files_name_ok(const char *name);

/*
 * The requests that upload the local file `path` as `name`: the name, and then
 * the file's records. A file that cannot be read gives the stream's error, so
 * that the call is cancelled and the store left as it was. NULL if out of
 * memory.
 */
ProtobufCPullStream *files_upload_source(const char *path, const char *name);

/* ---- the command line of the clients ---- */

typedef struct {
	enum { OP_LIST, OP_GET, OP_PUT } kind;
	const char *name;		/* in the store */
	const char *path;		/* the local file */
} FilesOp;

/* "list", "get NAME FILE" or "put FILE NAME", any number of them. The number
 * read into `ops`, or -1 if they make no sense. */
int files_parse_ops(int argc, char **argv, FilesOp *ops, int max);

/* "OK" or what went wrong, for one operation. */
void files_report(const FilesOp *op, const ProtobufCError *error);

#endif
