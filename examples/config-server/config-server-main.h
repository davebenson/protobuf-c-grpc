/*
 * The main() of a configuration server, as functions to call: the program says which tables it
 * serves, and these parse the command line, make a service for each table (config-service.h), and
 * run a gRPC server for them until the program is told to stop (SIGINT or SIGTERM).
 *
 *     #include "config-server-main.h"
 *     #include "services.output.svc.pb-c.h"           // made from the `services` file
 *
 *     int main(int argc, char **argv)
 *     {
 *         config_server_main_add_svc_descriptor(&mygame__location_config__svc_descriptor);
 *         int rc = config_server_main_parse_command_line(argc, argv);
 *         if (rc != CONFIG_SERVER_MAIN_CONTINUE)
 *             return rc;                                // --help, or a mistake in the arguments
 *         return config_server_main_run();
 *     }
 *
 * The command line:
 *
 *     --listen HOST:PORT    where to listen; more than once to listen on more addresses.
 *                           An IPv6 address is written [::1]:50051. Default: 127.0.0.1:50051, so that
 *                           a server that has no authentication or encryption (this one has none) is
 *                           not on the network until you say so.
 *     --data-dir DIR        keep the values in DIR, in a directory for each table named for the
 *                           service (DIR/mygame.LocationConfig/, and so on: see config-service.h).
 *                           Made if it does not exist. Default: in memory, and lost at exit.
 *     --verbose, -v         log connections, calls and their status to standard error
 *     --help, -h            say this, and exit
 *
 * An option may be written `--name value` or `--name=value`.
 *
 * The functions keep their state in the program (there is one configuration server to a
 * process): they are not for threads, and not to be called after config_server_main_run().
 */
#ifndef CONFIG_SERVER_MAIN_H
#define CONFIG_SERVER_MAIN_H

#include <stddef.h>

#include <protobuf-c-grpc/protobuf-c-grpc-svc.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Serve the table that `descriptor` describes (the service that gen-services.py made the .proto of, and
 * protoc-gen-c-svc the descriptor: `mygame__location_config__svc_descriptor`). A descriptor that is not
 * a config service (see config_service_implement()) is found out by config_server_main_run(), which then
 * fails. The descriptor must stay valid for the life of the program (a generated one does).
 */
void config_server_main_add_svc_descriptor(const ProtobufCSvcDescriptor *descriptor);

/** config_server_main_add_svc_descriptor() for each of `n_descriptors`. */
void config_server_main_add_svc_descriptors(size_t n_descriptors, const ProtobufCSvcDescriptor *const *descriptors);

/** What config_server_main_parse_command_line() returns if the program is to go on. */
#define CONFIG_SERVER_MAIN_CONTINUE (-1)

/**
 * Read the options of the command line (see the top of this file) as main() was given them.
 *
 * Returns CONFIG_SERVER_MAIN_CONTINUE (-1) if the program is to go on; else the status that it should exit
 * with, after this has said why: 0 after --help (the usage went to standard output), 2 after a mistake in the
 * arguments (the message and the usage went to standard error).
 */
int config_server_main_parse_command_line(int argc, char **argv);

/**
 * Make the services, listen, and serve until SIGINT or SIGTERM. Then it closes the server, lets the
 * calls that are under way end (their streams end with an error), destroys the services, and returns 0.
 *
 * Returns 1 at once, having said why on standard error, if it cannot start: no table was added, a
 * descriptor is not a config service or has the name of another, a directory cannot be used, or
 * an address cannot be listened on.
 */
int config_server_main_run(void);

#ifdef __cplusplus
}
#endif

#endif /* CONFIG_SERVER_MAIN_H */
