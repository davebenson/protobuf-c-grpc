/*
 * The linked-in implementations of the stress test (impl-c.c, or impl-cpp.cc
 * with -DCOMPARE_CPP) as a program of their own, with the arguments that the
 * driver gives to an external one (see ../common.h). The line protocol is on
 * descriptor 0, which is a socket.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "common.h"

int
main(int argc, char **argv)
{
	int i, k, server;

	if (argc < 2)
		return 2;
	server = strcmp(argv[1], "server") == 0;
	for (i = 2; i + 1 < argc; i += 2) {
		const char *v = argv[i + 1];

		if (strcmp(argv[i], "--port") == 0)
			cfg.port = (unsigned) atoi(v);
		else if (strcmp(argv[i], "--pending") == 0)
			cfg.pending = atoi(v);
		else if (strcmp(argv[i], "--requests") == 0)
			cfg.requests = atol(v);
		else if (strcmp(argv[i], "--duration-ms") == 0)
			cfg.duration_ms = atoi(v);
		else if (strcmp(argv[i], "--echo-count") == 0)
			cfg.echo_count = atoi(v);
		else if (strcmp(argv[i], "--book") == 0)
			cfg.book_path = v;
		else if (strcmp(argv[i], "--method") == 0)
			for (k = 0; k < N_METHODS; k++)
				if (strcmp(v, method_names[k]) == 0)
					cfg.method = (Method) k;
	}
	/* as in the other benchmarks: faster clients empty the default bucket */
	cfg.glitch_limit = 100000000;
	if (cfg.book_path != NULL && load_book(cfg.book_path) != 0)
		return 2;
#ifdef COMPARE_CPP
	if (server)
		run_server_cpp(0);
	return run_client_cpp(0);
#else
	if (server)
		run_server_c(0);
	return run_client_c(0);
#endif
}
