# etcd-client

A command line client of [etcd](https://etcd.io), whose only client API is
gRPC, written on the poll adapter. It is the library's test against a real,
widely used gRPC server rather than one of its own.

`etcd.proto` is the part of etcd's v3 API it uses (the KV, Watch and Lease
services, with the field numbers of etcd's own `rpc.proto`, so that it speaks to
a real etcd; the rest of what etcd sends is skipped as unknown fields).

    etcd-client [-h HOST] [-p PORT] [-t MS] [--ca FILE [--cert FILE --key FILE]] [-u USER] COMMAND

| command | what it does | gRPC call |
| --- | --- | --- |
| `put KEY VALUE [LEASE_ID]` | store a value | KV.Put (unary) |
| `get KEY [--prefix]` | print `KEY=VALUE` | KV.Range (unary) |
| `del KEY [--prefix]` | delete | KV.DeleteRange (unary) |
| `lease-grant TTL` | a lease that expires unless kept alive | Lease.LeaseGrant (unary) |
| `keepalive LEASE_ID [N]` | keep it alive, N answers | Lease.LeaseKeepAlive (bidirectional stream) |
| `watch KEY [--prefix] [N]` | print `PUT k=v` / `DELETE k` as they happen, N events | Watch.Watch (bidirectional stream) |

| `user-add NAME PASSWORD`, `role-add NAME`, `user-grant-role USER ROLE`, `role-grant-permission ROLE read\|write\|readwrite KEY [--prefix]`, `auth-enable` | users, roles and permissions | Auth.* (unary) |

Options: `--ca FILE` turns TLS on and verifies the server against that CA (the
name checked is the host); `--cert` and `--key` add a client certificate, which
etcd's `--client-cert-auth` demands (mutual TLS); `-t MS` gives every call a
deadline. `-u USER` logs in with the password from the environment variable
`ETCD_PASSWORD` (not an argument, which others can see): the client's call
credentials (`login_get()` in `etcd-client.c`) call etcd's `Authenticate` once,
hold calls that need the token until it arrives, and send it as the `token`
header of every other call, which is how etcd's own authentication works. The
library only sends credentials over TLS, so `-u` needs `--ca`.

## The test

`smoke-test.sh` starts etcd in containers (docker; `ETCD_IMAGE` overrides
`quay.io/coreos/etcd:v3.5.17`), on ports docker chooses, in three setups:

1. **plain** (etcd's default): every command, including a watch that sees
   writes made while it runs and a lease kept alive;
2. **mutual TLS**: with a throwaway CA, made with the `openssl` tool, and etcd's
   `--client-cert-auth`; the commands work over TLS, including the streams, and a
   client without TLS, without a client certificate, or that trusts another CA
   is turned away;
3. **TLS and etcd's authentication**: root and a user who may use only the
   `secret/` prefix; without a login, with a wrong password, and outside her
   permissions calls fail, and with the right login they work.

It exits 77, which `make check` and `ctest` count as skipped, if there is no
docker, no `openssl` tool, or the image cannot be pulled, so a machine without
them still passes.

    examples/etcd/smoke-test.sh build/examples/etcd/etcd-client

Notes from writing it: etcd does not end a watch stream when the client half-closes
it (it waits for the call to be dropped), unlike the lease stream, which it ends
at once; so `watch` finishes when its cancel request has been answered.

A call that a TLS failure ended says why, as a `ProtobufCGrpcTlsFailure`
detail of its error (`protobuf_c_grpc_tls_failure_key`), which `etcd-client`
prints: for example `certificate verify failed: unable to get local issuer
certificate` when the CA is wrong, or `tlsv13 alert certificate required` (peer
alert 116) when etcd wanted a client certificate and there was none. A client
that does not speak TLS to a TLS server gets only `connection closed`: the
server just closes on it.
