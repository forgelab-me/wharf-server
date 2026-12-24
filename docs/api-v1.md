# Wharf API v1

The JSON API of the mobile app, and of your scripts. The machine-readable contract is [`openapi.yaml`](openapi.yaml) (OpenAPI 3.1, what a Swift client is generated from); a test keeps it in step with the routes. This page is the reasoning around it. It is a door of its own, next to the web UI and the agent channel:

- **Listener:** `WHARF_API_ADDR` (default `:9444`), HTTPS only, with the controller's own certificate — the same one, and the same fingerprint, as `:9443`. An app that wants to pin it can use the fingerprint shown on the Hosts page. That certificate names only the container's hostname, which a phone cannot validate for the address it types: set `WHARF_API_TLS_CERT_FILE` and `WHARF_API_TLS_KEY_FILE` (PEM files, both or neither) to give the API a certificate of its own, with the names the app uses. The agents and the web UI keep the controller identity.
- **Authentication:** `Authorization: Bearer …`, with a *device token* obtained by signing in (below), or one made for a [script](#scripts-and-tools). Cookies are ignored and a device token is worth nothing on the UI.
- **No CSRF token:** nothing here uses a cookie, so there is nothing for a forged request to ride on.
- Every response is `Cache-Control: no-store`. Bodies are JSON, at most 64 KiB (1 MiB where a compose file or secrets come in). Times are RFC 3339.
- The API only grows: a new field or endpoint does not change `api_version` (`1`). A change an installed app could not follow would.

## Errors

```json
{"error": {"code": "invalid_credentials", "message": "invalid username or password"}}
```

Branch on `code`, show `message`. Codes: `invalid_request` 400 · `invalid_grant` 400 · `unauthorized` 401 · `invalid_credentials` 401 · `forbidden` 403 · `local_auth_disabled` 403 · `password_change_required` 403 · `insufficient_scope` 403 · `not_found` 404 · `conflict` 409 · `too_many_devices` 409 · `rate_limited` 429 (with `Retry-After`) · `agent_offline` 503 · `agent_error` 502/504 · `internal` 500.

## What a "device" is

Nothing is registered ahead of time. Signing in from the app creates one *device*: a name (`device_name`, the app's choice), a list of **scopes**, and a token. Only the token's SHA-256 is stored; the clear value is in the sign-in response and nowhere else.

- **Scopes** are chosen by the app at sign-in ([below](#scopes)). They never give more than the account's role allows.
- **Lifetime:** 90 days after its last use (sliding). A phone nobody uses stops working by itself. An SSO account's token ends 30 days after the sign-in, used or not: the identity provider is only asked at a sign-in.
- **Rights follow the account.** The role is read on every request. Deleting an account, or changing or resetting its password, removes its devices: they sign in again.
- At most 20 devices per account.
- Every sign-in, sign-out and revocation is in the audit log (`device.login`, `device.logout`, `device.revoke`), and so are the actions a device makes (`container.restart`, …, with the device's name in the detail).

## Scopes

An app asks for the ones it needs and no more: they bound what a stolen token can do. They do not bound the app itself, which sees the password at a password sign-in and can ask for any of them.

| scope | opens | by default |
|---|---|---|
| `hosts:read` | hosts and their figures | yes |
| `hosts:write` | [enroll, approve and name hosts](#hosts-git-connections-and-registries) | never at a sign-in |
| `stacks:read` | stacks, deployments, per-stack figures | yes |
| `stacks:write` | [create, change and delete stacks](#stacks), and read their definition | never at a sign-in |
| `stacks:deploy` | deploy, undeploy, and turn on a webhook or polling trigger | never at a sign-in |
| `containers:read` | containers and their figures | yes |
| `containers:logs` | logs, apart because they can hold secrets | yes |
| `events:read` | the events journal | yes |
| `backups:read` | [what the backups did, their destinations, jobs and snapshots](#volume-backups) (administrators) | yes |
| `backups:write` | [change, run and restore volume backups](#volume-backups) (administrators) | never at a sign-in |
| `containers:operate` | restart and stop | no |
| `notifications:read`, `scans:read`, `secret-providers:read` | [the settings](#settings), never the webhook URL nor a credential (administrators) | yes |
| `notifications:write`, `scans:write`, `secret-providers:write` | [change them](#settings) (administrators) | never at a sign-in |
| `containers:write` | [remove a stopped container](#images-volumes-networks-and-clean-up) | never at a sign-in |
| `images:read`, `volumes:read`, `networks:read` | what each host holds | yes |
| `images:write`, `volumes:write`, `networks:write` | remove them (administrators) | never at a sign-in |
| `git:read` | the shared Git connections, never their keys or passwords | yes |
| `git:write` | change them (administrators) | never at a sign-in |
| `registries:read` | the registry credentials, never the passwords (administrators) | yes |
| `registries:write` | change them (administrators) | never at a sign-in |

- **Asking.** `scopes` in the sign-in body (a list), or `scopes=` on the SSO start URL (separated by spaces). Left out, the token gets every scope marked *yes*: it can only read.
- **Answer.** `device.scopes` is what the token holds. A scope this controller does not know is left out, so a newer app still signs in to an older controller; asking only for unknown ones is `400 invalid_request`.
- **What it can do today** is `scopes` in `GET /api/v1/me`: the token's, less those the account's role does not reach. A promotion or a demotion shows there without signing in again.
- **A new scope** needs a new sign-in: a token never gains one.
- There is no consent screen: at an SSO sign-in the scopes are the ones in the URL the app opened. That is why no `:write` or `:deploy` scope is **given by a sign-in**, password or SSO: they configure the controller, and `stacks:write` with `stacks:deploy` is root on the hosts. Asked for there, they are left out like a scope the controller does not know. Make a [personal access token or an API client](#scripts-and-tools) instead, where somebody ticks them.

`/me` and `logout` need no scope. A route asked without its scope answers `403 insufficient_scope`.

The API signs its own device out (`logout`) and nothing more: listing and disconnecting the other phones and browsers is the web page *Sessions & devices*.

## Signing in

### `GET /api/v1/info` (no token)

What the app needs to draw its sign-in screen. Nothing about the fleet, no version.

```json
{"api_version": 1, "local_auth": true, "sso": {"enabled": true, "display_name": "Authelia"}}
```

### Password: `POST /api/v1/auth/login`

```json
{"username": "alice", "password": "…", "device_name": "Alice's iPhone",
 "scopes": ["hosts:read", "containers:read", "containers:operate"]}
```

`201`:

```json
{"token": "wdt_…", "device": {"id": "…", "name": "Alice's iPhone",
   "scopes": ["hosts:read", "containers:read", "containers:operate"], "created_at": "…", "expires_at": "…"},
 "user": {"username": "alice", "role": "operator"}}
```

Refusals: `401 invalid_credentials` (a wrong password and an unknown user look the same), `403 local_auth_disabled` (SSO-only controller), `403 password_change_required` (right password, but the account must change it on the web first — no token is issued), `429 rate_limited`. Failed attempts are counted **with the web form's**, per username: the two are one budget.

### SSO

Three parties and a custom URL scheme, so it is PKCE-bound: a different app that registered `wharf://` and caught the redirect has the code but not the verifier, which never leaves your app.

1. The app makes a random `code_verifier` (43–128 characters of `A-Z a-z 0-9 - . _ ~`) and its `code_challenge` = `base64url(sha256(verifier))`, no padding.
2. It opens, in an `ASWebAuthenticationSession` with callback scheme `wharf`:

   `GET /api/v1/auth/oidc/start?code_challenge=…&code_challenge_method=S256&device_name=…&scopes=hosts:read%20containers:read&redirect_uri=wharf://auth`

   `redirect_uri` is optional and must use the `wharf` scheme; any other is refused (a redirect target the caller picks is an open redirect).
3. Wharf sends the sheet to the identity provider. It keeps nothing for a login in progress: what it needs on the way back rides in a cookie of the sheet, signed with a key that lives only as long as the process (a restart in the middle of a login means starting over). **Register this redirect URI at the provider, next to the UI's own:** `https://<controller>:9444/api/v1/auth/oidc/callback` (the host and port the app uses).
4. Back from the provider, Wharf resolves the account by the same rules as the web sign-in (groups, admin/operator mapping, the allowlist when a group is named, first-login provisioning) and redirects the sheet to `wharf://auth?code=…`, or to `wharf://auth?error=<code>&error_description=…` (`access_denied`, `sso_failed`, `sso_unavailable`, `busy`).
5. The app trades the code:

   `POST /api/v1/auth/token` `{"code": "…", "code_verifier": "…"}` → `201`, same body as the password sign-in.

   The code is good once, for two minutes, and lives in memory. **A wrong verifier burns it**: start over.

### `POST /api/v1/auth/logout`

Revokes the device the call came from. `204`.

## Scripts and tools

Neither needs anybody's password, and both take the [scopes](#scopes) ticked one by one when they are made, the `:write` and `:deploy` ones included. The clear secret is shown once; only its SHA-256 is kept.

| | Personal access token | API client |
|---|---|---|
| For | your own scripts | what is nobody's in particular: CI, monitoring |
| Made on | *Sessions & devices* | *Settings → API clients* (admins) |
| Belongs to | your account, and follows its role | the controller: every admin sees it |
| Sent as | `Authorization: Bearer wpat_…` on each call | id and secret traded for a one-hour `wct_…` token |
| Ends | at the expiry chosen (30, 90, 365 days or never; 30 days at most with SSO), on revocation, with a new password, or with the account | when deleted |

An API client asks for its token with OAuth 2.0 client credentials:

```http
POST /api/v1/oauth/token
Content-Type: application/x-www-form-urlencoded
Authorization: Basic base64(client_id:client_secret)

grant_type=client_credentials
```

```json
{"access_token": "wct_…", "token_type": "Bearer", "expires_in": 3600, "scope": "hosts:read containers:read"}
```

An admin can give a client a **new secret** without recreating it: its id, name and scopes stay, and the old secret and the tokens it bought stop at once. Do it when somebody who saw the secret should no longer have it.

`scope=` asks for fewer than the client has. In the audit log the client appears as `client:<name>`.

A wrong secret does not lock a client out: the secret is 32 random bytes, and a lockout would let anyone who knows the id stop your scripts.

## Endpoints

All need a token, and most a [scope](#scopes).

| | |
|---|---|
| `GET /api/v1/me` | `{user, device, scopes}` |
| `GET /api/v1/hosts` | `{hosts: [{id, name, status, online, address, agent_version, last_seen_at}]}` — `online`: its agent has its tunnel open now |
| `GET /api/v1/stacks` | `{stacks: [{id, name, host, trigger, last_deployment_status, state, state_label, running, total}]}` — `state`: `ok` `warn` `bad` `muted` |
| `GET /api/v1/containers` | `{containers: […]}`, filters `host`, `stack`, `state` |
| `GET /api/v1/containers/{id}` | one container (`id` is the Docker container id) |
| `GET /api/v1/containers/{id}/logs?tail=N` | `{container, tail, lines: […]}`; `tail` is `100`, `200`, `500` (default), `1000` or `2000`; unlike the web page there is no `all` |
| `GET /api/v1/deployments` | the latest deployments across every stack, newest first (the dashboard's feed). `limit` (≤ 100, default 20) |
| `GET /api/v1/deployments/{id}` | one of them: `status` is `queued`, `running`, `succeeded` or `failed` |
| `GET /api/v1/events` | the events journal, newest first. Filters `host`, `kind`, `stack`; `limit` (≤ 200, default 100); page with `before=<time_nano of the last item>` |
| `GET /api/v1/hosts/{id}/stats` | `{cpu_percent, cpu_cores, mem_used_bytes, mem_total_bytes, containers}`: every container added up |
| `GET /api/v1/containers/{id}/stats` | `{cpu_percent, mem_used_bytes, mem_limit_bytes}` |
| `GET /api/v1/stats/stacks` | `{stacks: [{stack_id, state, message, cpu_percent, mem_used_bytes}]}`, one measure shared for three seconds |
| `GET /api/v1/backups` | `{controller, jobs}`, each with its latest runs. Administrators only (`403 forbidden`) |
| `POST /api/v1/containers/{id}/restart` | needs `containers:operate`. `204`. `503 agent_offline` when the host's agent is not connected |
| `POST /api/v1/containers/{id}/stop` | same |

Nothing here returns what the UI hides: no environment variables, and no secret is ever read back. Users, sign-in and the controller's other settings are not in the API; of the backups, the controller's own backup can only be read.

## Stacks

The same operations as the web's forms, under the same rules (`openapi.yaml` has the fields). **`stacks:write` with `stacks:deploy` is root on every host**: give the two only to what you would give a root shell.

| | scope | |
|---|---|---|
| `POST /api/v1/stacks` | write | create; nothing is deployed |
| `GET /api/v1/stacks/{id}` | write | the definition: compose file, source, secret **names**, public and deploy keys |
| `DELETE /api/v1/stacks/{id}` | write | refused while deployed or deploying |
| `PUT /api/v1/stacks/{id}/compose` | write | local stacks; the former file becomes a revision |
| `GET /api/v1/stacks/{id}/revisions`, `POST …/revisions/{n}/restore` | write | |
| `PUT /api/v1/stacks/{id}/secrets`, `DELETE …` | write | local stacks; all of them at once |
| `POST /api/v1/stacks/{id}/rename` | write | |
| `POST /api/v1/stacks/{id}/trigger` | write, and deploy for `webhook` or `polling` | Git stacks |
| `POST /api/v1/stacks/{id}/source` | write, admins | branch and compose paths |
| `POST /api/v1/stacks/{id}/deploy`, `…/undeploy` | deploy | `202 {deployment_id}` |

A script that creates a stack and deploys it, with a personal access token holding `hosts:read`, `stacks:read`, `stacks:write` and `stacks:deploy`:

```bash
api() { curl -sS --fail-with-body -H "Authorization: Bearer $WHARF_TOKEN" -H "Content-Type: application/json" "$WHARF_URL/api/v1$1" "${@:2}"; }

host=$(api /hosts | jq -r '.hosts[] | select(.name=="nas") | .id')
jq -n --arg host "$host" --rawfile compose docker-compose.yml \
  '{name: "whoami", source: "local", host: $host, compose_content: $compose}' | api /stacks -d @-
dep=$(api /stacks/whoami/deploy -X POST | jq -r .deployment_id)
until api "/deployments/$dep" | jq -e '.status == "succeeded" or .status == "failed"' >/dev/null; do sleep 3; done
api "/deployments/$dep" | jq -r .status
```

The controller's certificate is its own unless you gave the API one: pass it to `curl` with `--cacert` rather than turning verification off.

The `stats` figures are measured by the host's agent when asked, and nothing is stored: poll them only while they are on screen. CPU is in percent of one core, so it can exceed 100.

## Hosts, Git connections and registries

What a fleet needs before its first stack. The rules are the web's: an operator may approve and name hosts, the rest is for administrators. A private key or a password goes in and never comes out.

| | scope | |
|---|---|---|
| `POST /api/v1/hosts/enrollment-token` | `hosts:write`, admins | `201 {token, expires_at, controller_fingerprint}`: one agent, within the hour |
| `POST /api/v1/hosts/{id}/approve`, `…/reject` | `hosts:write` | a `pending` host |
| `POST /api/v1/hosts/{id}/rename`, `…/address` | `hosts:write` | `{name}`, `{address}` |
| `GET /api/v1/git-connections` | `git:read` | `{connections: […]}`, with each public key or user name |
| `POST /api/v1/git-connections`, `DELETE …/{id}` | `git:write`, admins | the SSH key is generated unless `private_key` is given |
| `POST …/{id}/rename`, `PUT …/{id}/credential`, `POST …/{id}/regenerate-key` | `git:write`, admins | |
| `GET /api/v1/registries` | `registries:read`, admins | `{registries: [{host, name, type, username}]}` |
| `PUT /api/v1/registries/{host}`, `DELETE …` | `registries:write`, admins | one credential per host name |

A script that prepares a host and its accesses, with an administrator's token holding `hosts:read`, `hosts:write`, `git:write` and `registries:write`, and the `api` function of the script above:

```bash
# A token for the agent: give both values to its `docker run` (the command is on the Hosts page).
api /hosts/enrollment-token -X POST | jq -r '"--controller-fingerprint=\(.controller_fingerprint) --enrollment-token=\(.token)"'

# Once the agent has started, it waits to be let in.
until host=$(api /hosts | jq -re '.hosts[] | select(.name=="nas" and .status=="pending") | .id'); do sleep 3; done
api "/hosts/$host/approve" -X POST
api "/hosts/$host/address" -d '{"address":"192.0.2.10"}'

# Git: add this public key to the repositories, then use "forge" as a stack's git_connection_id.
api /git-connections -d '{"name":"forge","auth_kind":"ssh_key"}' | jq -r .public_key

# A private registry.
jq -n --arg p "$REGISTRY_TOKEN" '{username: "me", password: $p}' | api /registries/ghcr.io -X PUT -d @-
```

## Images, volumes, networks and clean-up

The lists are what each host's agent last reported; `?host=<id>` narrows them to one host. The rules are the web's: an operator removes stopped containers, an administrator the rest.

| | scope | |
|---|---|---|
| `GET /api/v1/images` | `images:read` | `{images: [{id, host_id, host_name, repository, tag, size, used_by}]}` |
| `GET /api/v1/volumes` | `volumes:read` | `{volumes: [{name, host_id, host_name, driver, fs_type, used_by}]}` |
| `GET /api/v1/networks` | `networks:read` | `{networks: [{name, host_id, host_name, driver, scope, containers}]}` |
| `DELETE /api/v1/images/{host}/{id}` | `images:write`, admins | |
| `DELETE /api/v1/volumes/{host}/{name}` | `volumes:write`, admins | **the data goes with it** |
| `DELETE /api/v1/networks/{host}/{name}` | `networks:write`, admins | |
| `DELETE /api/v1/containers/{id}` | `containers:write` | stopped, and not part of a stack |

Each removal is `204`. Docker's refusal of something still in use is `502 agent_error`, with its own words, and a host whose agent is not connected is `503 agent_offline`.

A script that removes a host's images that no container runs:

```bash
api "/images?host=$host" | jq -r '.images[] | select(.used_by == []) | .id' | sort -u |
  while read -r id; do api "/images/$host/$id" -X DELETE || true; done
```

## Settings

Notifications, vulnerability scanning and secret providers are an administrator's, as on the web. The webhook URL and
a provider's credentials go in and never come out.

| Route | Scope | Does |
|---|---|---|
| `GET /api/v1/notifications` | `notifications:read` | `{configured, kind, alerts: {oom, unhealthy, crash_loop, heal}}` |
| `PUT` / `DELETE /api/v1/notifications/target` | `notifications:write` | `{kind, url}`: `slack`, `discord`, `ntfy` or `generic`; no `url` keeps the stored one |
| `POST /api/v1/notifications/test` | `notifications:write` | waits for the webhook's answer |
| `PUT /api/v1/notifications/alerts` | `notifications:write` | the four container alerts together: one left out is turned off |
| `GET /api/v1/vulnerability-scanning` | `scans:read` | the scanner, the task running (`busy`, `phase`, `task_error`), the last pass, the exploitation data |
| `PUT /api/v1/vulnerability-scanning` | `scans:write` | `{enabled, scanner}`: `202` while the scanner is set up |
| `POST …/scan`, `…/update-database` | `scans:write` | `202`; follow `busy` |
| `DELETE …/data` | `scans:write` | turns scanning off and deletes what was downloaded |
| `PUT …/threat-intel`, `POST …/threat-intel/refresh` | `scans:write` | `{enabled}`; the CISA KEV and FIRST EPSS data |
| `GET /api/v1/secret-providers` | `secret-providers:read` | `{providers, types}`; `types` says which fields each type takes |
| `POST /api/v1/secret-providers` | `secret-providers:write` | `{type, name, settings, credentials}` |
| `PUT` / `DELETE /api/v1/secret-providers/{id}` | `secret-providers:write` | a connection still used by a stack is not deleted |
| `POST /api/v1/secret-providers/{id}/test` | `secret-providers:write` | signs in with the default credentials |
| `GET /api/v1/stacks/{id}/secret-bindings` | `secret-providers:read` | how a Git stack connects to each provider |
| `PUT` / `DELETE …/secret-bindings/{type}` | `secret-providers:write` | `{mode, connection_id, prefixes, settings, credentials}`; `mode` is `shared`, `own` or `separate` |
| `POST …/secret-bindings/{type}/test` | `secret-providers:write` | signs in as the stack would |

One rule is stricter than the web's: **stored credentials are never carried over to other settings.** Changing a
connection's address means sending its credentials again, and a connection that stacks sign in to with their own
credentials has its settings changed on the web. A token cannot send a password to another server that way.

The Bitwarden tool is installed from the web: it means accepting Bitwarden's licence.

## Update policies

What a stack does about a newer image or a renewed certificate. As on the web, an operator may.

| Route | Scope | Does |
|---|---|---|
| `GET /api/v1/stacks/{id}/updates` | `stacks:read` | `{images: […], certificates: […]}`: each policy, and whether an update waits |
| `PUT /api/v1/stacks/{id}/images/{service}/policy` | `stacks:write` | `{policy, window, block}`; a field left out stays |
| `POST /api/v1/stacks/{id}/images/{service}/apply` | `stacks:deploy` | `202 {deployment_id}` |
| `PUT /api/v1/stacks/{id}/certificates/policy` | `stacks:write` | `{application, common_name, policy}` |
| `POST /api/v1/stacks/{id}/certificates/apply` | `stacks:deploy` | `202 {deployment_id}` |

Setting a policy to `auto` also needs `stacks:deploy`, since updates then deploy by themselves. A setting the compose
file declares (`wharf.update.*`, `wharf.cert.policy`) is refused with `409`: change it in the file.

## Volume backups

For administrators, by the rules of the web pages. A password or secret key goes in and never comes out. The repository password is generated with the destination and **is not returned**: show it from the destination's page and keep a copy, restoring without this controller needs it. Browsing the files of a snapshot and the controller's own backup are not in the API.

| | scope | |
|---|---|---|
| `GET /api/v1/backup-destinations` | `backups:read` | `{destinations: […]}` |
| `POST /api/v1/backup-destinations` | `backups:write` | `type` `smb` or `s3`, then its fields |
| `PUT` / `DELETE /api/v1/backup-destinations/{id}` | `backups:write` | a blank password or secret key keeps the stored one, unless the server or endpoint changes |
| `POST /api/v1/backup-destinations/{id}/test` | `backups:write` | `{host_id}` → `{message}` |
| `GET /api/v1/backup-jobs` | `backups:read` | `{jobs: […]}`, with `covers` and `repository` |
| `POST /api/v1/backup-jobs`, `PUT` / `DELETE …/{id}` | `backups:write` | |
| `POST /api/v1/backup-jobs/{id}/init` | `backups:write` | once, before the first run |
| `POST /api/v1/backup-jobs/{id}/unlock` | `backups:write` | `{all}`; stale locks unless true |
| `POST /api/v1/backup-jobs/{id}/run` | `backups:write` | `202` and the run |
| `GET /api/v1/backup-jobs/{id}/snapshots?volume=` | `backups:read` | newest first |
| `POST /api/v1/backup-jobs/{id}/restore` | `backups:write` | `{volume, snapshot, new_volume}`, `202` and the run |
| `GET /api/v1/backup-runs/{id}` | `backups:read` | `status`: `running`, `success`, `warning` or `error` |

A run that cannot start is refused with the reason (`409`, `502` or `503`) and stays in the job's history, as on the web.

A script that backs up, then restores the latest snapshot of a volume into a new one:

```bash
follow() {
  while :; do
    run=$(api "/backup-runs/$1"); status=$(jq -r .status <<<"$run")
    [ "$status" != running ] && break; sleep 10
  done
  jq -r '"\(.status) \(.message // "")"' <<<"$run"; [ "$status" = success ]
}

id=$(api "/backup-jobs/$job/run" -X POST | jq -r .id) && follow "$id"

snapshot=$(api "/backup-jobs/$job/snapshots?volume=$volume" | jq -r '.snapshots[0].id')
id=$(api "/backup-jobs/$job/restore" -d "{\"volume\":\"$volume\",\"snapshot\":\"$snapshot\"}" | jq -r .id) && follow "$id"
```

## Running it behind a proxy

The API does not read `X-Forwarded-*`: it takes the scheme from its own TLS and the host from the request, as the UI does. That is what the SSO redirect URI above is built from, so the host and port the app is given must be the ones that reach the controller. Rate limits are per username, not per address (the same choice as the web sign-in).

If the controller is reachable from outside, prefer a VPN, or publish only this port and none of the UI's.
