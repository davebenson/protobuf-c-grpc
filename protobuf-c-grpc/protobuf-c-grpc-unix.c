/*
 * Unix-domain socket addresses for the I/O adapters: a host of the form
 * "unix:/path/to/socket" (or "unix:///path", or a relative "unix:path") names
 * a socket instead of a network address. See protobuf-c-grpc-io.h.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "protobuf-c-grpc-io.h"

const char *
protobuf_c_grpc_io_unix_path(const char *host)
{
	if (host == NULL || strncmp(host, "unix:", 5) != 0)
		return NULL;
	host += 5;
	if (strncmp(host, "//", 2) == 0)	/* unix:///absolute/path */
		host += 2;
	return host[0] != '\0' ? host : NULL;
}

int
protobuf_c_grpc_io_unix_sockaddr(const char *path, struct sockaddr_storage *addr,
				  socklen_t *len)
{
	struct sockaddr_un *a = (struct sockaddr_un *) addr;

	if (strlen(path) >= sizeof a->sun_path)
		return -1;
	memset(addr, 0, sizeof *addr);
	a->sun_family = AF_UNIX;
	memcpy(a->sun_path, path, strlen(path) + 1);
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
	a->sun_len = (unsigned char) sizeof *a;
#endif
	*len = sizeof *a;
	return 0;
}

void
protobuf_c_grpc_io_unix_unlink_stale(const char *path)
{
	struct stat st;

	/* a socket that a server left behind; anything else is not ours to remove */
	if (lstat(path, &st) == 0 && S_ISSOCK(st.st_mode))
		unlink(path);
}

void
protobuf_c_grpc_io_unix_remove(char *path)
{
	if (path != NULL) {
		unlink(path);
		free(path);
	}
}

/* a synthetic addrinfo, with its address after it; this tells it from the resolver's */
static const char unix_marker[] = "unix";

int
protobuf_c_grpc_io_getaddrinfo(const char *host, const char *service,
				const struct addrinfo *hints, struct addrinfo **res)
{
	const char *path = protobuf_c_grpc_io_unix_path(host);
	struct {
		struct addrinfo ai;		/* first: free() takes the block */
		struct sockaddr_storage sa;
	} *b;
	socklen_t len;

	if (path == NULL)
		return getaddrinfo(host, service, hints, res);
	b = calloc(1, sizeof *b);
	if (b == NULL)
		return EAI_MEMORY;
	if (protobuf_c_grpc_io_unix_sockaddr(path, &b->sa, &len) != 0) {
		free(b);
		return EAI_NONAME;
	}
	b->ai.ai_family = AF_UNIX;
	b->ai.ai_socktype = SOCK_STREAM;
	b->ai.ai_addrlen = len;
	b->ai.ai_addr = (struct sockaddr *) &b->sa;
	b->ai.ai_canonname = (char *) unix_marker;
	*res = &b->ai;
	return 0;
}

void
protobuf_c_grpc_io_freeaddrinfo(struct addrinfo *ai)
{
	if (ai == NULL)
		return;
	if (ai->ai_canonname == unix_marker)
		free(ai);
	else
		freeaddrinfo(ai);
}

int
protobuf_c_grpc_io_fd_peer_address(int fd, struct sockaddr_storage *addr, socklen_t *len)
{
	socklen_t n = sizeof *addr;

	memset(addr, 0, sizeof *addr);
	if (fd < 0 || getpeername(fd, (struct sockaddr *) addr, &n) != 0)
		return -1;
	*len = n;
	return 0;
}
