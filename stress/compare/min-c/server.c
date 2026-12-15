/* A minimal server of Stress.Lookup: protobuf-c-grpc on its epoll adapter. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <protobuf-c-grpc/protobuf-c-grpc.h>
#include <protobuf-c-grpc/protobuf-c-grpc-epoll.h>

#include "stress.svc.pb-c.h"

static char *rows[1000][7];
static size_t n_rows;

static void
load_book(const char *path)
{
	FILE *f = fopen(path, "r");
	char line[1024];

	if (f == NULL) {
		perror(path);
		exit(1);
	}
	while (n_rows < 1000 && fgets(line, sizeof line, f) != NULL) {
		char *rest = line;
		int i;

		line[strcspn(line, "\r\n")] = '\0';
		if (line[0] == '\0' || line[0] == '#')
			continue;
		for (i = 0; i < 7; i++) {
			char *field = strsep(&rest, "\t");

			rows[n_rows][i] = strdup(field != NULL ? field : "");
		}
		n_rows++;
	}
	fclose(f);
}

static void
lookup(Stress__Stress_AsyncSvc *service, const Stress__Query *q,
       ProtobufCPushStream *responses)
{
	size_t i;

	(void) service;
	for (i = 0; i < n_rows; i++) {
		Stress__Address a = STRESS__ADDRESS__INIT;
		char **r = rows[i];

		if ((q->first_name[0] && strcasecmp(q->first_name, r[0])) ||
		    (q->last_name[0] && strcasecmp(q->last_name, r[1])))
			continue;
		a.first_name = r[0];
		a.last_name = r[1];
		a.street = r[2];
		a.city = r[3];
		a.state = r[4];
		a.zip = r[5];
		a.phone = r[6];
		protobuf_c_push_stream_message(responses, &a.base);
	}
	protobuf_c_push_stream_end(responses);
}

/* the other methods of the service are not served */
#define stress_noop NULL
#define stress_spin NULL
#define stress_delay NULL
#define stress_echo NULL
#define stress_lookup lookup

int
main(int argc, char **argv)
{
	Stress__Stress_AsyncSvc service = STRESS__STRESS__ASYNC_SVC_INIT(stress_);
	ProtobufCAsyncSvc *services[] = { &service.base };
	ProtobufCGrpcEpollLoop *loop = protobuf_c_grpc_epoll_loop_new();
	ProtobufCGrpcEpollOptions po = PROTOBUF_C_GRPC_EPOLL_OPTIONS_INIT;
	ProtobufCGrpcServerOptions o = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcServer *server;

	if (argc != 3) {
		fprintf(stderr, "usage: %s PORT BOOK\n", argv[0]);
		return 2;
	}
	load_book(argv[2]);
	po.loop = loop;
	o.io = protobuf_c_grpc_io_system_new_epoll(&po);
	o.services = services;
	o.n_services = 1;
	server = protobuf_c_grpc_server_new(&o);
	if (server == NULL ||
	    protobuf_c_grpc_server_listen(server, "127.0.0.1",
					   (unsigned) atoi(argv[1])) != 0) {
		fprintf(stderr, "cannot listen\n");
		return 1;
	}
	protobuf_c_grpc_epoll_loop_run(loop);
	return 0;
}
