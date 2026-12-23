# wharf-server

[![CI](https://github.com/forgelab-me/wharf-server/actions/workflows/server.yml/badge.svg)](https://github.com/forgelab-me/wharf-server/actions/workflows/server.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

The controller: serves the UI and API, holds all persistent state, custodies every private key/secret, and talks to enrolled agents over a pinned-mTLS WebSocket tunnel. Wharf is a self-hosted GitOps deployment controller and agent for Docker standalone and Compose — deliberately not Swarm, not Kubernetes. See [wharf-agent](https://github.com/forgelab-me/wharf-agent) for the other half of the picture.

**[Documentation](https://wharf.forgelab.me/)**

## Screenshots

| | |
|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) | ![A stack](docs/screenshots/stack-view.png) |
| ![Containers](docs/screenshots/containers.png) | ![A host](docs/screenshots/host-detail.png) |

More in the [screenshot gallery](docs/screenshots.md) (sample data).

## Building and running

Pull the published image, or build the same thing locally — no local Go toolchain needed either way:

```bash
docker build -t wharf-server:latest .   # or: docker pull ghcr.io/forgelab-me/wharf-server:latest
```

The controller needs two things to start: an admin bootstrap account (`WHARF_ADMIN_USER` / `WHARF_ADMIN_PASSWORD`, only used the very first time — see `EnsureFirstUser` in `internal/store`) and a place to keep its state (`/data`, expected to be a persistent volume):

```yaml
services:
  controller:
    image: ghcr.io/forgelab-me/wharf-server:latest
    restart: unless-stopped
    ports:
      - "8080:8080"   # UI (HTTP)
      - "8443:8443"   # agent enrollment/command channel
      - "9443:9443"   # UI (HTTPS)
    environment:
      WHARF_ADMIN_USER: ${WHARF_ADMIN_USER:?WHARF_ADMIN_USER must be set}
      WHARF_ADMIN_PASSWORD: ${WHARF_ADMIN_PASSWORD:?WHARF_ADMIN_PASSWORD must be set}
    volumes:
      - wharf-data:/data
      # optional: the vulnerability scanners (gigabytes) and the Bitwarden tool, downloaded on demand (see the docs)
      - wharf-cache:/cache

volumes:
  wharf-data:
  wharf-cache:
```

### Agent enrollment settings

All optional, set as environment variables of the controller:

| Variable | Default | Purpose |
|---|---|---|
| `WHARF_PENDING_TTL` | `24h` | How long an unapproved agent stays in the pending list (`0` = forever) |
| `WHARF_MAX_PENDING` | `50` | Maximum pending agents at once; further ones get a 429 (`0` = no limit) |
| `WHARF_REQUIRE_ENROLLMENT_TOKEN` | `false` | `true` refuses any new agent that doesn't present a valid single-use enrollment token (generated on the Hosts page) |

### Ports

| Port | Purpose |
|---|---|
| `8080` | UI, plain HTTP |
| `9443` | UI, HTTPS (self-signed) |
| `8443` | Agent enrollment + command channel (mTLS, fingerprint-pinned) |
| `9444` | Mobile app API, HTTPS only (same certificate as `9443`); not published unless you map it — see [`docs/api-v1.md`](docs/api-v1.md) |

### Which doors to open

| Variable | Default | Purpose |
|---|---|---|
| `WHARF_ENABLE_UI` | `true` | `false` stops serving the web UI (`8080`, `9443`) |
| `WHARF_ENABLE_API` | `true` | `false` stops serving the mobile API |
| `WHARF_API_ADDR` | `:9444` | Listen address of the mobile API |
| `WHARF_API_TLS_CERT_FILE` / `WHARF_API_TLS_KEY_FILE` | _(controller certificate)_ | PEM files for a certificate of the API alone, e.g. one that names the address or DNS name phones use. Both or neither; re-read within a minute when renewed. Agents and the web UI are not affected |

Anything that is not a boolean is refused at start, and so is turning both off. With the UI off, the API port also answers `POST /hooks/{id}` (Git webhooks), which the UI would otherwise serve. The agent channel (`8443`) is always on.

`GET /healthz` on the UI ports (`8080`, `9443`) answers `200 ok` when both databases respond and `503 unhealthy` otherwise, without a login and without saying more; the image's `HEALTHCHECK` calls it. See [Health checks](https://wharf.forgelab.me/guide/monitoring).

## Layout

```
server/
├── main.go              route registration, stack/host handlers, render() helper
├── auth.go               session cookies, login, forced password change
├── oidc.go                OIDC relying-party flow (login, callback, group→role sync)
├── settings.go            authentication settings page (OIDC, local-auth toggle)
├── registries.go          private registry credential CRUD
├── users.go               user management (admin-only)
├── containers.go          container list/detail, env-var masking, port parsing
├── images.go, volumes.go, networks.go   Docker resource list/detail pages
├── stacks.go, stacks_overview.go, stackstats.go   stack pages, the live overview of the stacks list and its per-container figures
├── graph.go, graph_host.go, graph_pages.go        the topology graph of a stack and of a host
├── agent_resolve.go       the agent's request to resolve secrets.refs.yaml
├── secret_connections.go, stack_secrets.go, secret_tools.go   secret providers: connections, a stack's bindings, the Bitwarden tool download
├── imagepolicies.go       pin/auto/propose image-update tracking
├── imagepoller.go         background digest-check scheduler
├── certpolicies.go        pin/auto/propose tracking of the certificates a stack reads (ref+infisicalcert://): what a deployment used, the panel, its handlers
├── certpoller.go          the hourly check of those certificates (search only, never a key), the redeploy and the two notifications
├── vulnscan.go, vulnscan_ui.go   optional image vulnerability scanning (engine, pages, badges)
├── poller.go              Git polling-trigger scheduler
├── stats.go               live CPU/mem/disk stats (container + host)
├── tunnel.go              the agent-facing WebSocket protocol
├── health.go              GET /healthz, the controller's health check
├── volume_backups.go, volume_backup_runs.go, volume_backup_destinations.go, volume_backup_views.go, backup_protocol.go   volume backups: jobs and their pages, starting and scheduling runs, SMB destinations, what the pages show, the agent protocol
├── internal/
│   ├── store/             main application database (SQLite) — stacks, hosts,
│   │                      deployments, users, sessions
│   ├── keys/               the secrets custodian — a *separate* SQLite database
│   │                      holding every age/SSH private key, registry and OIDC
│   │                      secrets. Never imports internal/store.
│   ├── scanner/            Trivy and Grype as subprocesses: pinned download, scan, normalized findings
│   ├── secrets/            secrets.refs.yaml: parsing, path rules and {stack}, and one file per provider
│   ├── registry/           generic Docker Registry v2 client (WWW-Authenticate
│   │                      discovery — no per-vendor hardcoding beyond docker.io's
│   │                      own domain quirk)
│   └── identity/           the controller's self-signed TLS identity
└── web/
    ├── templates/          html/template views, one file per page
    └── static/             a single stylesheet, no build step, no CDN
```

## Design notes worth knowing before changing something

- **Secret providers never run in the agent.** The agent sends `secrets.refs.yaml` to the controller, which resolves it with credentials that stay in `internal/keys`, checks every path against the connection's rules and the stack's allowed paths first, and returns only the variables asked for. Bitwarden is read through its own `bws` tool, downloaded on demand into `/cache` because its licence forbids bundling it.
- **Two physically separate databases.** `internal/store` is the main application database; `internal/keys` is an isolated custodian that's the only code path ever holding a private key or a credential in plaintext. Keeping this boundary intact is the whole point — don't reach into one from the other.
- **Server-rendered, no build step.** Views are `html/template` + `embed`, no Node, no client-side framework. JavaScript in `web/static` is hand-written and small on purpose.
- **The agent tunnel is push, not poll.** The controller never reaches out to an agent for routine state (container lists, image inventory, etc.) — an agent pushes snapshots over its own persistent connection. On-demand actions (restart, logs, inspect, live stats) use the same tunnel as a request/reply.
- **Every DB schema change needs a migration.** `internal/store` and `internal/keys` both run idempotent `ALTER TABLE ... ADD COLUMN` migrations on startup (see `isDuplicateColumn`) — `CREATE TABLE IF NOT EXISTS` alone only covers a fresh database, not one that's been running in production.

Most non-trivial functions in this package carry a comment explaining *why*, not just what — that's the primary source of design rationale here.

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE).
