# OTMC Dashboard

Separate dashboard stack for OTMC. It serves the static setup/monitoring UI over
HTTPS/HTTP3 and exposes a small local signing API over a Unix socket. It is not
part of the root broker stack and does not share its sockets: the broker uses
`/dev/shm/otmc`, while the dashboard uses `/dev/shm/otmc-dashboard`.

## Layout

```text
dashboard/
├── docker-compose.yml        # nginx + SpaceService
├── nginx/
│   ├── nginx.conf
│   └── conf.d/default.conf   # :10443 TLS/QUIC + /api/v1/space proxy
├── www/                      # deployed UI, served directly, no build step
│   ├── index.html            # MQTT-over-WebSocket monitoring dashboard
│   └── setup/
│       ├── index.html        # role selection
│       ├── browser/{leader,follower}/index.html
│       └── edge/{leader,follower}/index.html
└── SpaceService/
    ├── server.mjs            # Express signing API on space.api.sock
    ├── package.json
    └── run.x.bash            # node:26 helper with required mounts
```

`www/` is the source of truth for the deployed UI. Pages are hand-written
standalone HTML using Vue and Ant Design Vue from a CDN; there is no Vite build
and nothing is generated into `www/`.

## Quick start

### 1. Start the stack

```bash
docker compose -f Dashboard/docker-compose.yml up -d
docker compose -f Dashboard/docker-compose.yml config -q
```

nginx listens on `:10443` (TLS, HTTP/2, HTTP/3/QUIC) and serves `www/`. It also
proxies `/api/v1/space/*` to the SpaceService socket, stripping the
`/api/v1/space` prefix. The container uses `network_mode: host`, so `10443` is a
literal host port.

The TLS certificate is mounted from `/watorvapor/ecdsa-cert/certbot/etc` at
`/etc/cert`; the compose file expects `/etc/cert/live/wator.xyz/{fullchain,privkey}.pem`.

Compose starts both `dash-nginx` and `dash-space`. They share the
`otmc-dashboard` tmpfs volume at `/var/run/otmc`, so nginx can reach
`/var/run/otmc/space.api.sock` created by SpaceService. The `client_cert`
directory is mounted read-write because signing updates the CA serial and may
create temporary extension files. SpaceService installs its npm dependencies
on startup if `node_modules/express` is missing.

### 2. Run SpaceService with the helper instead (optional)

`server.mjs` uses absolute paths for certificates and the socket, and its
signing call needs the `client_cert` directory writable (it can create the CA
serial). Use the helper, which mounts the cert directory and
`/dev/shm/otmc-dashboard` on `node:26`:

```bash
cd Dashboard/SpaceService
./run.x.bash            # interactive shell
npm install             # first run; use npm install, not npm ci
npm run dev             # removes the old socket, then runs server.mjs
```

The service listens on `/var/run/otmc/space.api.sock` inside the helper, which
is host `/dev/shm/otmc-dashboard/space.api.sock`. Do not run this helper at the
same time as Compose's `dash-space` unless only one process owns the socket.

## HTTP surface

| Path | Purpose |
| --- | --- |
| `/` | MQTT-over-WebSocket monitoring dashboard |
| `/setup/` | Role selection |
| `/setup/browser/leader/`, `/setup/browser/follower/` | Browser leader/follower setup |
| `/setup/edge/leader/`, `/setup/edge/follower/` | Edge leader/follower setup |
| `GET /api/v1/space/pow/challenge` | Issue a one-time proof-of-work challenge |
| `POST /api/v1/space/sign/client/space-1st-level` | Sign a Space 1st-level CSR |

nginx maps the public route to the service's real route
`/sign/client/space-1st-level`. Only the `space-1st-level` profile exists; the
CSR CN must match `^OTMC-Client_Intermediate_4_Space_1st_level_Cert$`. Signing
uses `client_cert/client-broker-inter.{crt,key}` with
`client-space-top.{ext,srl}`.

The machine-readable API contract is `SpaceService/openapi.yaml` (OpenAPI
3.0.3). It documents `GET /pow/challenge` and
`POST /sign/client/space-1st-level` (service paths; prefix with
`/api/v1/space` when calling through nginx) for non-JavaScript clients.

The signing route is protected by a Bitcoin-style proof of work to deter
malicious or automated registration. `GET /api/v1/space/pow/challenge` returns
`{ algorithm, challenge, difficulty, expiresAt, expiresIn }` with `algorithm`
set to `sha256`, 18 leading zero bits of `difficulty` by default, and a
5-minute TTL. The signing request must carry
`pow: { challenge, nonce }` such that SHA-256 of
`"<challenge>:<nonce>"` has at least `difficulty` leading zero bits. A solved
challenge is consumed once; unsolved challenges live in memory, are capped at
10,000 entries, and reset on service restart. `www/setup/browser/leader/`
fetches and solves the challenge before POSTing the CSR.

`authenticateBearer` is currently a no-op and `SIGN_TOKEN` is unused, so the
HTTP API has no real authentication. Do not expose it beyond the local nginx.

## Static UI

- `www/index.html` connects by default to
  `wss://mqtt-browser.wator.xyz/mqtt`.
- Before connecting it reads three certificates and a non-exportable leaf key
  from IndexedDB, then adds a base64url token to the WebSocket subprotocol list:

  ```text
  Sec-WebSocket-Protocol: mqtt, auth.<base64url token>
  ```

  The token contains the DER chain (leaf, 2nd-level CA, 1st-level CA), a
  timestamp, the client ID, and an ECDSA P-384/SHA-384 signature. Each connect
  re-signs `<clientId>|<timestamp>`. Reading from IndexedDB prefers the leader
  store and falls back to the follower store.

- `www/setup/browser/leader/` posts CSRs to
  `POST /api/v1/space/sign/client/space-1st-level`, solving the proof-of-work
  challenge first. The other setup pages
  generate keys and CSRs locally; follower pages can import a leaf and chain
  into IndexedDB.

IndexedDB database: `omtc-mtls-keystore` (note the spelling). Stores:
`browser_leader_cert_and_keys`, `browser_follower_cert_and_keys`. Keys:
`client-space-top`, `client-space-inter`, `client-space-leaf`.

The repository's `WebSocket_Gate/` implements the `auth.<token>` subprotocol.
It is included in the root `docker-compose.yml` as `websocket-to-broker` and
`websocket-nginx-gate`; it verifies the certificate chain and token before
routing to a broker backend. `ProxyWSS/` is a separate, simpler prototype and
is not used by this gateway.

## Configuration and secrets

`SpaceService/server.mjs` hardcodes:

```text
/usr/local/etc/certs/client_cert   # CA key/cert/serial/ext
/var/run/otmc                      # temp CSR/work dir and space.api.sock
```

On the host the certs come from
`/opt/otmc-deploy/otmc.secret/broker/client_cert`; the helper mounts them. The
service creates a per-CSR work directory under `/var/run/otmc` named by the
SHA-256 of the CSR and removes the temporary CSR/cert afterward.

There are no environment-variable overrides apart from the unused
`SIGN_TOKEN`. Edit the compose files and `server.mjs` for another environment.

## Known traps

- Both `dash-nginx` and `dash-space` must mount the `otmc-dashboard` volume;
  without it the API route returns 502/bad gateway because
  `space.api.sock` is not visible in nginx.
- The compose stack binds host port `10443`; stop any other service using that
  port before starting `dash-nginx`.
- `npm run dev` deletes the socket before starting. If the process dies, the
  socket may remain stale until the next start.
- The helper opens an interactive shell and mounts `$(pwd)`; run it from
  `Dashboard/SpaceService`.
- The nginx container needs `/watorvapor/ecdsa-cert/certbot/etc` to exist on the
  host, otherwise TLS fails to load.
- `SpaceService` uses `-CAcreateserial`; the `client_cert` mount must be
  writable or signing fails.
- `Dashboard/www` is committed and served directly. Do not expect a build step
  to pick up changes elsewhere.
