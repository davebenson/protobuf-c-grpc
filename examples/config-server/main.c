/*
 * A configuration server for the table of `services` (LocationConfig: from XY to LocationMetadata).
 *
 *     location-config-server --listen 127.0.0.1:50051 --data-dir /var/lib/mygame-config
 *
 * and, for example with grpcurl or any gRPC client of mygame.LocationConfig.
 */
#include "config-server-main.h"
#include "services.output.svc.pb-c.h"

int
main(int argc, char **argv)
{
	int rc;

	config_server_main_add_svc_descriptor(&mygame__location_config__svc_descriptor);
	rc = config_server_main_parse_command_line(argc, argv);
	if (rc != CONFIG_SERVER_MAIN_CONTINUE)
		return rc;
	return config_server_main_run();
}
