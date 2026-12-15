# Authentication

`protobuf-c-grpc-auth.h` has two small plugin interfaces, one for each end,
that need no TLS or loop library. Ready-made implementations of both for
bearer tokens and for HTTP basic authentication follow below.

**Clients** use *call credentials* (`ProtobufCGrpcCallCredentials`, set as
`credentials` in the client options). Before each call is sent, the client
asks them for the headers to send. They are attached only to TLS
connections: `protobuf_c_grpc_client_new()` refuses credentials without a
`secure_transport`, unless `allow_insecure_credentials` is set (say, for a
TLS-terminating proxy on the same host).

**Servers** use an *authenticator* (`ProtobufCGrpcServerAuth`, set as `auth`
in the server options). It is asked after the method is known and before
anything is parsed or any handler runs. `header_names` lists the request
headers it wants to see (default `authorization`), and `check()` gets them
with the call's `info` (whose `peer` carries the identity of a TLS client that
presented a verified certificate: see [Mutual TLS and peer identity](TRANSPORTS.md#mutual-tls-and-peer-identity)). A
verdict of `PROTOBUF_C_ERROR_OK` lets the call through, with an optional
*principal* (a user name, say) that the handler reads with
`protobuf_c_grpc_server_call_principal()` on the call that
`protobuf_c_grpc_current_call(request)` gives it, inside its `invoke` (or
afterwards, if it took a reference with `protobuf_c_grpc_server_call_ref()`). Any other status (`UNAUTHENTICATED`, `PERMISSION_DENIED`...) ends the
call with it and the handler is never invoked.

Both hooks are asynchronous. They answer by calling the `done` function they
are given, either before they return, which is the fast path and costs
nothing extra, or later (after fetching a token, asking another service...),
from the loop thread: use the I/O system's `post` to bring an answer from
another thread back to it. While a server's answer is outstanding, the
request data that arrives is held, with its flow-control credit kept back so
that it never exceeds one window, and replayed when the answer is in; a call's
deadline keeps running meanwhile. A client's call waits for its credentials
in the same way.

Everything a hook is handed (`info`, headers, tokens, passwords) is valid only
until the hook returns: copy what you need to keep. Credentials are secrets:
the library never logs header values, and credential headers are sent with
HPACK's "never index" flag.

To write your own, embed the base struct as the first member of yours and fill
in the function pointers, as for the I/O systems. Credentials implement
`get(self, io, info, done, done_data)` and answer `done(done_data, status,
message, headers, n)`: with the headers to send, or with an error status (say
`UNAVAILABLE` when the token service is down) that fails the call. Here is
where a token is fetched or refreshed.

## Bearer Token Auth

On a client, send `authorization: Bearer <token>` with every call:

    ProtobufCGrpcBearerCredentialsOptions bc = PROTOBUF_C_GRPC_BEARER_CREDENTIALS_OPTIONS_INIT;
    bc.token = "s3cret";
    co.credentials = protobuf_c_grpc_call_credentials_new_bearer(&bc);

(For a token that changes, write credentials of your own, as above.)

Credentials of your own are told which call they are for:
`info->call_id` is the ID that the program's `begin_call` was told (see
[README.md](README.md)), so a program can note something about a call there,
such as whose behalf it is on, and look it up when asked for the headers.

On a server, give a `verify` function that checks the token and answers with a
verdict:

    static void verify(void *user_data, const char *token,
                       const ProtobufCGrpcAuthCallInfo *info,
                       ProtobufCGrpcAuthDone done, void *done_data)
    {
        if (token_is_valid(token))
            done(done_data, PROTOBUF_C_ERROR_OK, NULL, "alice");   /* the principal */
        else
            done(done_data, PROTOBUF_C_ERROR_UNAUTHENTICATED, "bad token", NULL);
    }
    ProtobufCGrpcBearerAuthOptions ba = PROTOBUF_C_GRPC_BEARER_AUTH_OPTIONS_INIT;
    ba.verify = verify;
    so.auth = protobuf_c_grpc_server_auth_new_bearer(&ba);

A call without a bearer token is answered `UNAUTHENTICATED` without asking
`verify`. `verify` may answer at once, as here, or later (checking the token
with another service, say).

## Basic Auth

On a client, `protobuf_c_grpc_call_credentials_new_basic()` takes a
`ProtobufCGrpcBasicCredentialsOptions` (`username`, which must not contain a
colon, and `password`) and sends `authorization: Basic
<base64(user:password)>` (RFC 7617). Since that is the password itself, the
TLS rule above applies to it with full force.

On a server, `protobuf_c_grpc_server_auth_new_basic()` takes a list of users
and a *password checker*. The checker is a plugin object, so any hash will do:
a `check` function, an optional `name`, and an optional `destroy` (called when
the authenticator is destroyed; a checker without state is one static object
and needs none). It is asynchronous because good password hashes are slow on
purpose: run them on a thread pool and answer with `done` from the loop
thread, or answer before returning if the hash is cheap:

    static void check(ProtobufCGrpcPasswordChecker *self, const char *password,
                      const char *hashed_password,
                      ProtobufCGrpcCheckPasswordDone done, void *done_data)
    {
        done(done_data, my_hash_verify(password, hashed_password));
    }
    static ProtobufCGrpcPasswordChecker my_checker = { "bcrypt", check, NULL };

    ProtobufCGrpcBasicAuthUser users[] = {
        { "alice", alice_hash, NULL, NULL, NULL },         /* may call anything */
        { "bob",   bob_hash,   only_reads, &bob_policy, free_policy },
    };
    ProtobufCGrpcBasicAuthOptions ba = PROTOBUF_C_GRPC_BASIC_AUTH_OPTIONS_INIT;
    ba.users = users;  ba.n_users = 2;
    ba.password_checker = &my_checker;
    so.auth = protobuf_c_grpc_server_auth_new_basic(&ba);

Once the password is right, the user's *authorizer* (optional) decides whether
this call is allowed: `void authorizer(const ProtobufCGrpcAuthCallInfo *info, void
*authorizer_data, ProtobufCGrpcAuthDone done, void *done_data)`, which also
may answer now or later and says `PERMISSION_DENIED` to refuse. The handler's
principal is the user name (or what the authorizer answers with instead).
Unknown users and wrong passwords get the same `UNAUTHENTICATED` answer; to
also hide *when* a user is unknown, set `unknown_user_hashed_password` so that
a decoy check takes the same time. `protobuf_c_grpc_password_checker_plain()`
compares plain text, for tests only.

Ready-made checkers for real hashes are in `protobuf-c-grpc-password.h`
(library `protobuf-c-grpc-password`, built when `crypt_r(3)` or libsodium is
found; `--without-password` / `-DWITH_PASSWORD=OFF` skip it).
`protobuf_c_grpc_password_checker_new_crypt()` verifies what the system's
`crypt_r` knows: bcrypt (`$2b$`), sha512-crypt, yescrypt... (bcrypt is not
there on macOS), and `_new_sodium()` verifies libsodium's argon2id/argon2i
(`crypto_pwhash_str()`) and scrypt hashes, everywhere. Both run the check in the
background, with the I/O system's `run_in_background` (its thread pool decides
how many run at once: `thread_pool_size` in the options of the poll, epoll and
io_uring systems), and answer on the loop thread, so they need an I/O system
that has it or `post`:

    ProtobufCGrpcThreadedCheckerOptions co =
        PROTOBUF_C_GRPC_THREADED_CHECKER_OPTIONS_INIT;
    co.io = io;
    ba.password_checker = protobuf_c_grpc_password_checker_new_sodium(&co);

A hash a checker does not recognise never matches. Each constructor returns
NULL if its library was not available when this one was built. The password
arrives in the clear: use
basic authentication only on TLS connections.

## OAuth 2.0 (clients)

`protobuf_c_grpc_call_credentials_new_oauth()` (`protobuf-c-grpc-oauth.h`,
library `protobuf-c-grpc-oauth`) makes call credentials that get an access
token from an authorization server's token endpoint (RFC 6749), cache it, renew
it shortly before it expires and send `authorization: Bearer <token>` with every
call. There is no server side: what a server accepts (introspection, JWT
signature checks, a session store) depends on the backend, so a server keeps
using `protobuf_c_grpc_server_auth_new_bearer()` with a verifier that knows it.

The grants differ in what they send and what a failure means, so each is
handled on its own terms: `CLIENT_CREDENTIALS` (service to service: there is
no refresh token, the grant is just asked again) and `REFRESH_TOKEN` (the
program holds a refresh token from a login done elsewhere; a rotated one is
kept and handed to `on_refresh_token` so you can store it, and a refresh token
the server calls `invalid_grant` is dead for good, so it is not sent again).
The client proves itself with HTTP Basic (default), in the body, or as a public
client (`client_auth`); `scope` and `extra_params` (`audience`, `resource`...)
are sent as given.

    ProtobufCGrpcCurlTransportOptions to =
        PROTOBUF_C_GRPC_CURL_TRANSPORT_OPTIONS_INIT;
    to.io = io;                            /* needs `post`, like the checkers */
    ProtobufCGrpcOAuthOptions oa = PROTOBUF_C_GRPC_OAUTH_OPTIONS_INIT;
    oa.grant = PROTOBUF_C_GRPC_OAUTH_CLIENT_CREDENTIALS;
    oa.transport = protobuf_c_grpc_token_transport_new_curl(&to);
    oa.token_url = "https://auth.example/oauth/token";
    oa.client_id = "svc";  oa.client_secret = secret;  oa.scope = "read write";
    co.credentials = protobuf_c_grpc_call_credentials_new_oauth(&oa);

How the HTTP request is made is a plugin too (`ProtobufCGrpcTokenTransport`).
`protobuf_c_grpc_token_transport_new_http1()` uses the library's own HTTP/1.1
client (`protobuf-c-grpc-http1`, with llhttp vendored in `third-party/llhttp`),
on the same event loop and TLS system as the calls, with no threads and no
libcurl; the curl transport runs each request on a worker thread and answers
on the loop. Calls
that need a token while one is being fetched share that one request, a renewal
that fails while the old token is still good keeps using it, and after a failed
fetch the next attempt waits `retry_backoff_ms`. Network trouble, 429 and 5xx
are `UNAVAILABLE`; a refusal (`invalid_client`, `invalid_grant`...) is
`UNAUTHENTICATED`, `invalid_scope` `PERMISSION_DENIED`. The token endpoint must
be `https://`, and redirects are not followed.

The token endpoint's answer is read with protobuf-c's JSON parser
(`protobuf-c-grpc/protobuf-c-json.h`, in a secure mode that wipes what it used, so
the tokens do not linger in freed memory), into the message of
`oauth/token-response.proto`; its generated code is checked in. The password
grant, the
interactive (device and authorization code) grants and JWT client
authentication are not implemented.

### On the clouds

`examples/cloud-auth-client.c` shows both of the following with one program
(`cloud-auth-client gcp|cognito host [port [name]]`, built when libuv and
OpenSSL are present). The only part that differs is how the credentials are
made; they are created once and kept, so the token is cached and renewed.

**Google Cloud (GCE, GKE, Cloud Run, Cloud Functions).** The service account
the workload runs as has access tokens served by the metadata server, so the
program holds no secret. `METADATA_SERVER` asks for one with a GET:

    static const ProtobufCGrpcHeader flavor = { "Metadata-Flavor", "Google" };
    oa.grant = PROTOBUF_C_GRPC_OAUTH_METADATA_SERVER;
    oa.transport = protobuf_c_grpc_token_transport_new_curl(&to);
    oa.token_url = "http://metadata.google.internal/computeMetadata/v1/"
                   "instance/service-accounts/default/token";
    oa.allow_insecure_http = true;   /* link-local, and no secret is sent */
    oa.request_headers = &flavor;
    oa.n_request_headers = 1;

This is an access token for Google APIs. Not covered here: identity tokens from the metadata server (a bare JWT, from
`.../identity?audience=`), and application default credentials files of users.
A service account key file is covered below.

**AWS (Cognito, or any OAuth 2.0 provider).** Few AWS services speak gRPC, but
what is in front of one (an Application Load Balancer or API Gateway with a JWT
authorizer, or your own server) can check a Cognito token. A Cognito app client
with a secret, and a resource server scope, use the client-credentials grant:

    oa.grant = PROTOBUF_C_GRPC_OAUTH_CLIENT_CREDENTIALS;
    oa.token_url = "https://<domain>.auth.<region>.amazoncognito.com/oauth2/token";
    oa.client_id = id;  oa.client_secret = secret;
    oa.scope = "my-api/read";

AWS's own request signing (SigV4) is not a bearer token and is not offered: it
signs the request, which call credentials, being asked before the message
exists, cannot.

**Google Cloud service accounts** (`protobuf-c-grpc-gcp`, needs OpenSSL).
A service account's key file is a private key; the program proves who it is by
signing a JWT with it (RS256), and what the calls carry is made from that:

    ProtobufCGrpcGcpKey *key = protobuf_c_grpc_gcp_key_from_environment(err, sizeof err);
    ProtobufCGrpcGcpOptions go = PROTOBUF_C_GRPC_GCP_OPTIONS_INIT;
    go.key = key;                       /* may be freed once the credentials exist */
    go.kind = PROTOBUF_C_GRPC_GCP_SELF_SIGNED_JWT;
    go.audience = "https://pubsub.googleapis.com/";
    co.credentials = protobuf_c_grpc_call_credentials_new_gcp(&go);

The three kinds:

| `kind` | what is sent | needs a `transport` |
| --- | --- | --- |
| `SELF_SIGNED_JWT` | the signed JWT itself, for an `audience` (the API's URL) or a `scope`; it is what Google's gRPC libraries send to Google APIs. Made locally, cached for an hour | no |
| `ACCESS_TOKEN` | an OAuth access token for `scope`s, from the token endpoint in exchange for a signed assertion (RFC 7523, the `JWT_BEARER` grant of the OAuth library) | yes |
| `ID_TOKEN` | an OpenID Connect ID token for an `audience`, which is what your own services behind Cloud Run, IAP or API Gateway check | yes |

The exchanges use the OAuth library, so tokens are cached, renewed before they
expire, shared by calls that need one at the same time and never logged; the
transport is, for example, `protobuf_c_grpc_token_transport_new_http1()`.
`examples/gcp-service-account.c` exchanges for a read-only Cloud Storage token
and lists the project's buckets. `protobuf_c_grpc_gcp_key_from_file()` and
`_from_json()` read a key too; the user credentials of `gcloud auth
application-default login` are refused, being a different thing. The key file
is secret: do not commit it (and keep it out of the source tree).

The examples were not run against a real cloud by the tests; the credentials are tested with a
scripted transport and a local HTTP server (`t/oauth.c`, `t/oauth-curl.c`).
