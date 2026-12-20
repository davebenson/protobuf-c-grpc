# OAuth: to do

## Use a refresh token automatically

A token response may carry a `refresh_token`. Today it is used only by
credentials made with the `REFRESH_TOKEN` grant, which keep a rotated one. With
the other grants it is ignored, and every renewal asks for a new grant.

The credentials should renew with whatever refresh token they were last given:

- [ ] Keep the `refresh_token` of any successful response (wiped like the other
      secrets), and renew with `grant_type=refresh_token` while there is one.
- [ ] If the server answers `invalid_grant`, drop it and go back to the grant
      the credentials were made with, at once. Only `REFRESH_TOKEN` credentials,
      which have nothing to go back to, are dead then, as now.
- [ ] Call `on_refresh_token` for it whatever the grant, so that a program can
      store it.
- [ ] Say how the client authenticates on those requests: `JWT_BEARER` sends no
      client authentication today, and a server may want it for a refresh.
- [ ] Tests (`t/oauth.c`): a refresh token from another grant is used; a refused
      one falls back to the original grant; a rotated one replaces it.
- [ ] Update `docs/AUTH.md` and the grants' description in
      `protobuf-c-grpc-oauth.h`.

The metadata server gives no refresh tokens, so it is not affected.

## Renew before expiry without making calls wait

Today a call made within `refresh_leeway_s` (default 30) of expiry starts a
renewal and waits for it, as do the calls after it, though the old token is
still good. Split that in two:

- [ ] Early window: a call starts the renewal and is answered with the old token
      at once. Proposed default: the last 5 minutes, or the last quarter of the
      lifetime if that is shorter.
- [ ] Last margin: calls wait for the new token, as now. Proposed default: 30
      seconds (or half the lifetime if shorter), for clock differences and the
      time a request takes to arrive.
- [ ] A renewal that fails in the early window fails no call: try again after
      `retry_backoff_ms`.
- [ ] Options: `refresh_leeway_s` sets the early window; add one for the margin.
- [ ] Tests (`t/oauth.c`) for each window.

This applies to every grant, with or without a refresh token. Renewal stays
driven by calls, with no timer: an idle client asks for nothing, and its first
call after expiry waits.
