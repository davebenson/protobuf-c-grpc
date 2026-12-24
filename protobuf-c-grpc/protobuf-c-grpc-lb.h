/**
 * @file
 * Client-side load balancing: a client that connects to several servers, the addresses of which a *resolver*
 * says (and tells again, when they change), and gives each call to the connection that a *policy* picks.
 * Link protobuf-c-grpc-lb. A program that has a load balancer of its own (a proxy, a service mesh, DNS
 * that does the rounding) uses protobuf_c_grpc_client_new() and none of this.
 *
 *     ProtobufCGrpcLbAddress addrs[] = { { "10.0.0.1", 50051 }, { "10.0.0.2", 50051 } };
 *     ProtobufCGrpcLbResolver *r = protobuf_c_grpc_lb_resolver_static_new(2, addrs);
 *
 *     ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
 *     co.host = "greeter.example.com";                  // what the client calls itself: see below
 *     co.io = io;
 *     ProtobufCGrpcLbOptions lo = PROTOBUF_C_GRPC_LB_OPTIONS_INIT;
 *     lo.client = &co;
 *     lo.resolver = r;
 *     ProtobufCGrpcClient *client = protobuf_c_grpc_lb_client_new(&lo);
 *     ... protobuf_c_grpc_client_add_service(client, ..., NULL) as for any client ...
 *
 * It is the client of protobuf-c-grpc.h, with its services, callers, statistics and observers: only where its
 * calls go is different. Each address has a *subchannel*: a connection that is made when a call needs it, and made
 * again, after a backoff, when it fails. When the resolver tells of new addresses, what the old and the new have
 * in common is left as it is: an address that is in both (the same host, port and TLS name) keeps its
 * connection, whatever else changed; one that is no longer there gets no more calls, and its connection is closed
 * when its calls are done; a new one is connected when a policy asks for it.
 *
 * Everything is on the loop thread (of the client's I/O system): resolvers tell it from there.
 */
#ifndef PROTOBUF_C_GRPC_LB_H
#define PROTOBUF_C_GRPC_LB_H

#include <stddef.h>
#include <stdint.h>

#include <protobuf-c-grpc/protobuf-c-grpc-client.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Where a server is. */
typedef struct ProtobufCGrpcLbAddress {
	/** What the I/O system connects to: an IP address (the usual), or a name that it resolves. Copied. */
	const char *host;
	unsigned port;
	/** The name that the server's certificate is checked against: NULL is that of the client's options
	 *  (`server_name`, else the `host` of the client's options). An address with another name is another
	 *  address: it does not keep the connection of the one that has the same host and port. Copied. */
	const char *server_name;
	/** For policies that use it (none yet): 0 is 1. Changing it does not reconnect. */
	unsigned weight;
} ProtobufCGrpcLbAddress;

/* ------------------------------------------------------------------ */
/* Resolvers */

/** What a resolver tells of the addresses; the client gives it to `start`. */
typedef struct ProtobufCGrpcLbWatcher ProtobufCGrpcLbWatcher;

/**
 * These are *all* the addresses now, whatever the last list was (order counts: policies take the first as the
 * best). The client sees what changed: do not tell the changes. No addresses is a list too: the calls fail
 * (UNAVAILABLE) until there are some. Copies the list. Only on the loop thread.
 */
void protobuf_c_grpc_lb_watcher_update(ProtobufCGrpcLbWatcher *watcher,
				       size_t n, const ProtobufCGrpcLbAddress *addresses);

/** The resolver could not find out. The addresses that there were stay in use. (Kept for the
 *  failure messages of calls that have no address.) */
void protobuf_c_grpc_lb_watcher_error(ProtobufCGrpcLbWatcher *watcher, ProtobufCErrorCode code,
				      const char *message);

typedef struct ProtobufCGrpcLbResolver ProtobufCGrpcLbResolver;

struct ProtobufCGrpcLbResolver {
	/** How the client says what it calls, in the label `grpc.target` of its metrics ("static:10.0.0.1:50051"):
	 *  optional, and "lb:" if NULL. */
	const char *target;
	/**
	 * Begin telling `watcher` the addresses, now (before it returns, if you can) and whenever they change, until
	 * `destroy`. `io` is the client's: for timers. Returns 0, or -1.
	 */
	int (*start)(ProtobufCGrpcLbResolver *self, ProtobufCGrpcIoSystem *io,
		     ProtobufCGrpcLbWatcher *watcher);
	/** Optional: find out again now, as a connection has failed. */
	void (*resolve_now)(ProtobufCGrpcLbResolver *self);
	/** Stop and free: `watcher` is not to be used after this. */
	void (*destroy)(ProtobufCGrpcLbResolver *self);
};

/** The addresses of a list that does not change by itself (copied). The client frees it:
 *  do not use it after the client is freed. */
ProtobufCGrpcLbResolver *protobuf_c_grpc_lb_resolver_static_new(size_t n, const ProtobufCGrpcLbAddress *addresses);
/** protobuf_c_grpc_lb_resolver_static_new(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcLbResolver *protobuf_c_grpc_lb_resolver_static_try_new(
	size_t n, const ProtobufCGrpcLbAddress *addresses, ProtobufCError *error);

typedef struct ProtobufCGrpcLbResolverDnsOptions {
	/** sizeof(ProtobufCGrpcLbResolverDnsOptions). */
	size_t struct_size;
	/** Required: the name to look up (or an IP address, which is no lookup). Copied. */
	const char *host;
	/** The port that the addresses are given. */
	unsigned port;
	/** The time between lookups (the names have no time to live that could be used). 0: 30000. */
	unsigned refresh_ms;
	/**
	 * How long the creation of the client waits for the first lookup, so that its first call has addresses to use
	 * (the INIT value is 5000). 0: not at all, and the calls fail, UNAVAILABLE, until the list arrives. After that time
	 * the lookup goes on, and its answer comes by the loop as the later ones do.
	 */
	unsigned first_wait_ms;
	/** The least time between two lookups that the client asks for (after a connection failed): it asks at
	 *  every failure, and a name server should not be asked as often. (The INIT value is 5000; 0 is no limit.) The
	 *  periodic lookups are not limited by it. */
	unsigned resolve_now_interval_ms;
} ProtobufCGrpcLbResolverDnsOptions;

#define PROTOBUF_C_GRPC_LB_RESOLVER_DNS_OPTIONS_INIT { sizeof(ProtobufCGrpcLbResolverDnsOptions), NULL, 0, 30000, 5000, 5000 }

/**
 * The addresses of a DNS name (A and AAAA records, by getaddrinfo(), as the system's own programs see them), looked up
 * again every `refresh_ms` and when the client asks for it after a connection failed (at most once in 5 s). A lookup
 * runs on a thread of its own, and its result is posted to the loop: the client's I/O system needs `post`, `ref` and
 * `destroy`. The I/O system is kept alive until a running lookup has been posted, so the loop must run to let it finish
 * after the client is freed. The addresses take the TLS name of `host` (unless it is an IP address). If a lookup fails
 * the addresses that there were stay in use, and it is tried again after a backoff. Stops the program if the
 * options are not valid.
 */
ProtobufCGrpcLbResolver *protobuf_c_grpc_lb_resolver_dns_new(const ProtobufCGrpcLbResolverDnsOptions *options);
/** protobuf_c_grpc_lb_resolver_dns_new(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcLbResolver *protobuf_c_grpc_lb_resolver_dns_try_new(
	const ProtobufCGrpcLbResolverDnsOptions *options, ProtobufCError *error);

/** Change what a static resolver says, as a program that has its own source of addresses (a service
 *  registry's callbacks, say) does; on the loop thread, once the resolver is in use. 0, or -1 if out of memory
 *  (the old list stays). */
int protobuf_c_grpc_lb_resolver_static_set(ProtobufCGrpcLbResolver *resolver,
					   size_t n, const ProtobufCGrpcLbAddress *addresses);

/* ------------------------------------------------------------------ */
/* Policies */

/** The states of a subchannel: those of SUBCHANNEL_STATE events (GONE is not one that a policy sees). */
typedef ProtobufCGrpcSubchannelState ProtobufCGrpcLbState;
#define PROTOBUF_C_GRPC_LB_IDLE PROTOBUF_C_GRPC_SUBCHANNEL_IDLE
#define PROTOBUF_C_GRPC_LB_CONNECTING PROTOBUF_C_GRPC_SUBCHANNEL_CONNECTING
#define PROTOBUF_C_GRPC_LB_READY PROTOBUF_C_GRPC_SUBCHANNEL_READY
#define PROTOBUF_C_GRPC_LB_BACKOFF PROTOBUF_C_GRPC_SUBCHANNEL_BACKOFF

/** The connection of an address, as a policy sees it. */
typedef struct ProtobufCGrpcLbSubchannel ProtobufCGrpcLbSubchannel;

ProtobufCGrpcLbState protobuf_c_grpc_lb_subchannel_state(const ProtobufCGrpcLbSubchannel *subchannel);
const ProtobufCGrpcLbAddress *protobuf_c_grpc_lb_subchannel_address(const ProtobufCGrpcLbSubchannel *subchannel);

/** Start connecting an idle subchannel (a policy that spreads calls wants its subchannels ready before they are
 *  picked). Nothing if it is not idle. */
void protobuf_c_grpc_lb_subchannel_connect(ProtobufCGrpcLbSubchannel *subchannel);

/** How many calls are under way on a subchannel's connections (those that a policy gave it, and, while a connection winds down
 *  after a GOAWAY, those that are finishing on it). Not counted: the library's own calls for ORCA's out-of-band reports. */
size_t protobuf_c_grpc_lb_subchannel_n_calls(const ProtobufCGrpcLbSubchannel *subchannel);

typedef struct ProtobufCGrpcLbPolicy ProtobufCGrpcLbPolicy;

/** The ORCA report of a backend (protobuf-c-grpc-orca.h, docs/ORCA.md): include
 *  `xds/data/orca/v3/orca_load_report.pb-c.h` to read it. */
struct Xds__Data__Orca__V3__OrcaLoadReport;

/** Chooses where a call goes. */
struct ProtobufCGrpcLbPolicy {
	const char *name;
	/** The subchannels that there are now, in the order that the resolver gave them (the array stays valid
	 *  until the next call of this). Those that were there before are the same objects. */
	void (*update)(ProtobufCGrpcLbPolicy *self, size_t n, ProtobufCGrpcLbSubchannel *const *subchannels);
	/** The subchannel for a new call, or NULL if there is none now (the call fails). A subchannel that is
	 *  idle is connected by being picked; a call given to one that is connecting waits for it. */
	ProtobufCGrpcLbSubchannel *(*pick)(ProtobufCGrpcLbPolicy *self);
	void (*destroy)(ProtobufCGrpcLbPolicy *self);

	/*
	 * The following are optional, and for a policy that wants to know how loaded the backends are; a policy that
	 * leaves them NULL and 0 is as it was. (Added after `destroy`: a policy made before has zeros.)
	 */

	/**
	 * A call that was on `subchannel` is over, with `status` (the call's final status: a call that is retried is told once
	 * for each attempt). `report` is the ORCA report that came with its trailers (`endpoint-load-metrics-bin`),
	 * parsed, or NULL if there was none (or protobuf-c is older than 1.5.3); it is valid during the call only.
	 * Not called for the library's own calls (the out-of-band stream). Do not free the client from it.
	 */
	void (*call_finished)(ProtobufCGrpcLbPolicy *self, ProtobufCGrpcLbSubchannel *subchannel,
			      ProtobufCErrorCode status, const struct Xds__Data__Orca__V3__OrcaLoadReport *report);
	/**
	 * The interval, in milliseconds, at which the policy wants the backends to report their load out of band (0: it does not,
	 * and no stream is opened). The client keeps one `xds.service.orca.v3.OpenRcaService/StreamCoreMetrics` call open to each
	 * subchannel that is ready, and gives each report to `oob_report`: see docs/ORCA.md. A server raises the interval to
	 * its own minimum. The client looks at the field once an iteration of the loop, so a policy may change it: the streams
	 * are restarted with the new interval. Needs protobuf-c 1.5.3.
	 */
	uint64_t oob_interval_ms;
	/** A report from `subchannel`'s out-of-band stream; valid during the call only. */
	void (*oob_report)(ProtobufCGrpcLbPolicy *self, ProtobufCGrpcLbSubchannel *subchannel,
			   const struct Xds__Data__Orca__V3__OrcaLoadReport *report);
};

/** gRPC's `pick_first`: the first address that is not backing off, kept until it fails. */
ProtobufCGrpcLbPolicy *protobuf_c_grpc_lb_policy_pick_first_new(void);
/** protobuf_c_grpc_lb_policy_pick_first_new(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcLbPolicy *protobuf_c_grpc_lb_policy_pick_first_try_new(ProtobufCError *error);

/** gRPC's `round_robin`: the calls go to the subchannels that are ready, one after the other, in the order of the
 *  resolver. All the subchannels are connected as soon as there is a call; while none is ready, a call waits on one
 *  that is connecting. */
ProtobufCGrpcLbPolicy *protobuf_c_grpc_lb_policy_round_robin_new(void);
/** protobuf_c_grpc_lb_policy_round_robin_new(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcLbPolicy *protobuf_c_grpc_lb_policy_round_robin_try_new(ProtobufCError *error);

/** The settings of `least_request` (gRFC A48). */
typedef struct ProtobufCGrpcLbLeastRequestOptions {
	/** sizeof(ProtobufCGrpcLbLeastRequestOptions). */
	size_t struct_size;
	/** How many ready subchannels are looked at for each call: 2 to 10 (more is 10). 2 in INIT. */
	unsigned choice_count;
} ProtobufCGrpcLbLeastRequestOptions;

#define PROTOBUF_C_GRPC_LB_LEAST_REQUEST_OPTIONS_INIT { sizeof(ProtobufCGrpcLbLeastRequestOptions), 2 }

/**
 * gRPC's `least_request` (gRFC A48), "the power of two choices": for each call, `choice_count` of the ready subchannels are
 * drawn at random, and the call goes to the one with the fewest calls under way (the first drawn, if they are equal). Unlike
 * `round_robin` it follows what a backend is doing, so a slow one that calls pile up on gets fewer; unlike
 * `weighted_round_robin` it needs nothing from the backend. While none is ready it waits for one that is connecting, as
 * `round_robin` does. `options` NULL: the defaults.
 */
ProtobufCGrpcLbPolicy *protobuf_c_grpc_lb_policy_least_request_new(const ProtobufCGrpcLbLeastRequestOptions *options);
/** The same, but a failure is returned: NULL, with the reason in `error` (may be NULL). */
ProtobufCGrpcLbPolicy *protobuf_c_grpc_lb_policy_least_request_try_new(const ProtobufCGrpcLbLeastRequestOptions *options,
								       ProtobufCError *error);

/** The settings of `weighted_round_robin` (gRFC A58); the INIT has the spec's defaults. */
typedef struct ProtobufCGrpcLbWeightedRoundRobinOptions {
	/** sizeof(ProtobufCGrpcLbWeightedRoundRobinOptions). */
	size_t struct_size;
	/** Learn the weights from the backends' out-of-band streams, which also reach those that get no calls
	 *  (docs/ORCA.md); else from the reports that come with the calls. Off in INIT. */
	bool enable_oob_load_report;
	/** The interval asked for, with `enable_oob_load_report` (a server may keep to its own minimum). 10000 in INIT. */
	uint64_t oob_reporting_period_ms;
	/** A backend that is new, or whose weight went stale, counts for the average until it has reported this long. 10000 in INIT. */
	uint64_t blackout_period_ms;
	/** A weight that has not been renewed for this long is dropped. 180000 in INIT. */
	uint64_t weight_expiration_period_ms;
	/** How often the order of the picks is made again from the weights (not under 100). 1000 in INIT. */
	uint64_t weight_update_period_ms;
	/** What an error counts for: the utilization is raised by `eps / rps` times this. 1.0 in INIT; not negative. */
	double error_utilization_penalty;
} ProtobufCGrpcLbWeightedRoundRobinOptions;

#define PROTOBUF_C_GRPC_LB_WEIGHTED_ROUND_ROBIN_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcLbWeightedRoundRobinOptions), false, 10000, 10000, 180000, 1000, 1.0 }

/**
 * gRPC's `weighted_round_robin` (gRFC A58): the calls go to the ready subchannels in turn, each getting a share that follows
 * the weight that its backend's ORCA reports give it: the requests that it serves a second over how loaded it is (the
 * `application_utilization`, else the `cpu_utilization`, raised by the share of the requests that fail). A backend that has not
 * reported (or not for `blackout_period`), or has gone stale, is given the average weight; with fewer than two weights known the
 * policy is `round_robin`. Needs backends with the `orca` server option (docs/ORCA.md), and protobuf-c 1.5.3: without,
 * it is `round_robin`. `options` NULL: the defaults.
 */
ProtobufCGrpcLbPolicy *protobuf_c_grpc_lb_policy_weighted_round_robin_new(const ProtobufCGrpcLbWeightedRoundRobinOptions *options);
/** The same, but a failure is returned: NULL, with the reason in `error` (may be NULL). */
ProtobufCGrpcLbPolicy *protobuf_c_grpc_lb_policy_weighted_round_robin_try_new(
	const ProtobufCGrpcLbWeightedRoundRobinOptions *options, ProtobufCError *error);
/** The weight that a `weighted_round_robin` policy uses for a subchannel now: 0 while it has none (no report, still in
 *  the blackout, or gone stale), when the average is used instead. For metrics and tests. */
double protobuf_c_grpc_lb_policy_weighted_round_robin_weight(const ProtobufCGrpcLbPolicy *policy,
							     const ProtobufCGrpcLbSubchannel *subchannel);

/* ------------------------------------------------------------------ */
/* The client */

typedef struct ProtobufCGrpcLbOptions {
	/** sizeof(ProtobufCGrpcLbOptions). */
	size_t struct_size;
	/**
	 * Required: the options of the client, with the differences that `host` and `port` do not say where to connect
	 * (the resolver does): `host` is the name of the service, which is what the client calls itself (its `:authority`,
	 * the name of the TLS sessions: both can be given with `authority` and `server_name`), and `port` is only what `:authority` says (as `host:port`), unless `authority` is given.
	 */
	const ProtobufCGrpcClientOptions *client;
	/** Required. The client owns it from a successful return: it is freed with the client. If the function fails,
	 *  nothing was taken. */
	ProtobufCGrpcLbResolver *resolver;
	/** NULL: pick_first. Owned as the resolver is. */
	ProtobufCGrpcLbPolicy *policy;
	/** The label `grpc.target` of the metrics; NULL: the resolver's. */
	const char *target;
} ProtobufCGrpcLbOptions;

#define PROTOBUF_C_GRPC_LB_OPTIONS_INIT { sizeof(ProtobufCGrpcLbOptions) }

/** A client that balances; free it with protobuf_c_grpc_client_free(). Stops the program if it cannot make it
 *  (the resolver could not start, memory, a bad option). */
ProtobufCGrpcClient *protobuf_c_grpc_lb_client_new(const ProtobufCGrpcLbOptions *options);
/** protobuf_c_grpc_lb_client_new(), but a failure is returned: NULL, with the reason in `error` (may be NULL). */
ProtobufCGrpcClient *protobuf_c_grpc_lb_client_try_new(const ProtobufCGrpcLbOptions *options,
						       ProtobufCError *error);

/** The addresses that the client uses now, in order, as its policy has them; and each one's subchannel
 *  (NULL for a client that does not balance, or an index that is not there). */
size_t protobuf_c_grpc_lb_client_n_subchannels(const ProtobufCGrpcClient *client);
const ProtobufCGrpcLbSubchannel *protobuf_c_grpc_lb_client_subchannel(const ProtobufCGrpcClient *client,
								      size_t index);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_LB_H */
