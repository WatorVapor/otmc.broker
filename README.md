# otmc.broker

OTMC MQTT 5 broker deployment: a Node.js broker behind HAProxy and an internal
TLS nginx, with a three-node Valkey cluster for service discovery and
cross-broker pub/sub. A separate dashboard stack issues client certificates and
serves a browser UI, and `WebSocket_Gate` bridges browser MQTT-over-WebSocket
clients to the broker backends.

## Architecture

### Data path

```mermaid
flowchart TD
    C[Client TCP<br/>mTLS certificate chain] -->|MQTT 5 TCP :8883| H[HAProxy Gate]

    H -->|Lua DHT routing<br/>cert-hash distance| NA[Nginx Broker :18883<br/>TLS + mTLS]
    H -->|Lua DHT routing<br/>cert-hash distance| NB[Nginx Broker :18883<br/>TLS + mTLS]

    C2[Browser WebSocket<br/>auth token + cert protocols] -->|WSS :11443| WG[WebSocket Gate nginx]
    WG -->|UDS websocket.mqtt.sock| WSB[WebSocketToBroker]
    WSB -->|Node.js DHT routing<br/>cert-hash distance| NA
    WSB -->|Node.js DHT routing<br/>cert-hash distance| NB

    NA -->|UDS /var/run/otmc/mqtt.sock| BA[Node.js Broker A]
    NB -->|UDS /var/run/otmc/mqtt.sock| BB[Node.js Broker B]

    BA -.->|QoS 0 local delivery| SA[Local subscribers]
    BB -.->|QoS 0 local delivery| SB[Local subscribers]

    BA <-->|endpoint advertisement + pub/sub| V[(Valkey cluster<br/>3 nodes, TLS 1.3)]
    BB <-->|endpoint advertisement + pub/sub| V
    V -->|endpoints| D[dynamic-backend]
    D -->|write cfg + HUP| H

    DB[Browser UI<br/>Dashboard/www] -->|HTTPS/HTTP3 :10443| DN[Dashboard nginx]
    DN -->|/api/v1/space/*| SS[SpaceService<br/>space.api.sock]
```

Core services use `network_mode: host`, so the ports above are host ports, not
published container ports.

### Components

| Path | Role | Status |
| --- | --- | --- |
| `Nodejs_Broker/` | Real MQTT 5 server; parses `mqtt-packet` packets directly, certchain AUTH, ACL, UNSUBSCRIBE, cross-broker pub/sub | Active |
| `HAProxy_Gate/` | Public mTLS ingress on `:8883`, certificate-hash routing, backend reload | Active |
| `Nginx_Broker/` | Internal TLS endpoint on `:18883` to the broker UDS | Active |
| `ValKey-Cluster/` | Three host-specific Valkey deployments for discovery and pub/sub | Active |
| `Dashboard/` | Static browser UI on `:10443` plus the OpenSSL signing API | Active |
| `WebSocket_Gate/` | WebSocket-to-MQTT bridge with token/certificate verification and cert-hash backend selection | Active |
| `CXX_Broker/` | C++26/`async_mqtt` prototype | Prototype, not in compose |
| `OutTest/client_mtls/` | End-to-end reference/test MQTT clients | Reference |

## Repository layout

```text
Nodejs_Broker/                 MQTT 5 broker process, UDS listener, pub/sub bridge
HAProxy_Gate/                  HAProxy config, Lua routing, dynamic backend sync
Nginx_Broker/                   TLS stream proxy to the broker UDS
ValKey-Cluster/                Per-host Valkey TLS cluster deployments
Dashboard/                     nginx + static www + SpaceService
WebSocket_Gate/                WebSocket bridge + nginx gate
OutTest/client_mtls/           mTLS MQTT reference/test clients
CXX_Broker/                    C++26 prototype
docker-compose.yml             Core ingress stack
AGENTS.md                      Operational notes for coding agents
```

There is no root `package.json` or workspace. Each service is its own package
and has an ignored `package-lock.json`.

## Quick start

### Prerequisites

- Docker with Compose.
- Certificates at `/opt/otmc-deploy/otmc.secret/broker/` on the host. They are
  mounted into containers at `/usr/local/etc/certs/`.
- Reachable Valkey cluster nodes. `Nodejs_Broker/index.mjs` connects to Valkey
  and subscribes to the cross-broker channels before it starts listening;
  without the cluster the broker exits.
- A `tailscale0` interface with a global IPv6 address on the broker host.
  `Nodejs_Broker/config.mjs` derives `config.mqtt.host` from it; if the
  interface is missing the advertised host is `undefined`.
- Node.js is usually not installed on the host. Use the `run.x.bash` helpers,
  which start a `node:26` container with the required mounts.

### 1. Start the core ingress

```bash
docker compose up -d --build --no-deps haproxy-gate mqtt-broker-terminator
```

Use `--no-deps`. `haproxy-gate` declares `depends_on: mqtt-broker-nodejs`, and the
committed `mqtt-broker-nodejs` service runs `node ./index.mjs` without running
`npm install`, so on a clean checkout it exits because `node_modules` is
missing. Do not run a bare `docker compose up -d`: it also starts the broken
`mqtt-broker-nodejs`, `haproxy-syncbackend`, and the stale `valkey` service.

### 2. Start the broker

```bash
cd Nodejs_Broker
./run.x.bash       # interactive node:26 shell
npm install        # first run only
node index.mjs
```

The helper mounts all four certificate directories and `/dev/shm/otmc`.
`index.mjs` listens on `/var/run/otmc/mqtt.sock` (host:
`/dev/shm/otmc/mqtt.sock`), advertises the endpoint in Valkey, and subscribes
to the cross-broker pub/sub channels.

### 3. Start dynamic backend discovery

A clean checkout only has `HAProxy_Gate/backends/empty.cfg`. HAProxy has no
`mqtt_backend_*` target until the broker has advertised itself in Valkey and
`dynamic-backend` has written cfg files.

```bash
cd HAProxy_Gate/dynamic-backend
./run.x.bash       # interactive node:26 shell
npm install        # first run only
node index.mjs
```

This helper mounts `/var/run/docker.sock` and `/usr/bin/docker`, which the
process needs in order to run `docker kill -s HUP otmc-haproxy` after writing a
new backend file. The compose `haproxy-syncbackend` service has no Docker
socket or CLI and therefore cannot reload HAProxy.

### 4. Start the Dashboard stack

```bash
docker compose -f Dashboard/docker-compose.yml up -d
```

The compose stack defines `dash-nginx` and `dash-space` (SpaceService). nginx
serves `Dashboard/www` over HTTPS and HTTP/3 on `:10443` and proxies
`/api/v1/space/*` to `space.api.sock`. `dash-space` mounts `client_cert`
read-write (so `openssl` can update the CA serial file) and runs
`npm install --omit=dev` on first start if `node_modules/express` is missing
before starting `node ./server.mjs`. For interactive development, the helper
is still available:

```bash
cd Dashboard/SpaceService
./run.x.bash       # interactive node:26 shell
npm install        # first run only
npm run dev
```

The helper also mounts `/dev/shm/otmc-dashboard` at `/var/run/otmc`.

### 5. Start WebSocket_Gate (optional)

```bash
docker compose up -d --build --no-deps websocket-to-broker websocket-nginx-gate
```

`WebSocket_Gate` is not a separate compose stack; both services are in the root
`docker-compose.yml`. This starts `websocket-to-broker` and `websocket-nginx-gate`. The nginx gate
listens on `:11443` (TLS, HTTP/2) and proxies WebSocket upgrades to
`/var/run/otmc/websocket.mqtt.sock`. `websocket-to-broker` reads
`HAProxy_Gate/backends` read-only at startup, so restart it after
`dynamic-backend` adds a new backend. For an interactive shell:

```bash
cd WebSocket_Gate/WebSocketToBroker
./run.x.bash
npm install
node server.mjs
```

### Validation commands

All compose files parse:

```bash
docker compose config -q
docker compose -f Dashboard/docker-compose.yml config -q
```

`Nodejs_Broker`, `HAProxy_Gate/dynamic-backend`, and
`Dashboard/SpaceService` have `node:test` suites. Run them inside `node:26`
with `./run.test.bash` or `npm test` in the package directory. They use
`--experimental-test-module-mocks` and mock certificates, Valkey, HAProxy,
sockets, and `openssl` (SpaceService also has a real-`openssl` end-to-end case
that is skipped when `openssl` is unavailable). The other packages' `npm test`
scripts intentionally exit 1. There is no lint, typecheck, or CI.

## Authentication

TLS client certificates are terminated at `HAProxy_Gate`, but they are not the
only authentication step. MQTT clients must also complete MQTT 5 enhanced
authentication:

1. Client connects with mTLS to `:8883`.
2. Broker responds to `CONNECT` with `AUTH` reason code `0x18`, method
   `certchain`, and a random challenge.
3. Client sends an `AUTH` packet whose `authenticationData` is JSON:

   ```json
   {
     "cert": "-----BEGIN CERTIFICATE----- ...",
     "challenges": [
       {
         "data": { "challenge": "...", "timeStamp": "2026-11-04T..." },
         "signature": "base64 signature",
         "algorithm": "SHA256",
         "keyAddress": "base58(sha256(spki))"
       }
     ]
   }
   ```

4. The broker treats the first PEM in `cert` as the leaf, rebuilds the chain
   root-first using the configured trusted root and intermediate bundle,
   requires a trusted self-signed root, verifies expiry and each link, and
   requires the last certificate to be the supplied leaf.
5. For each challenge, the broker checks that `challenge` matches the pending
   value for that client, that the timestamp is within five minutes of now, and
   that the signature verifies over the exact
   `JSON.stringify({challenge,timeStamp})` bytes. `keyAddress` is Base58 of
   SHA-256 over the signer certificate's SPKI DER. Only keys that actually
   signed a challenge are treated as signers. The pending challenge is
   single-use: it is consumed after each `AUTH` attempt (whether it succeeds or
   fails), so a replayed response is rejected.

`OutTest/client_mtls/index.js` and `follower.js` are the current reference/test
clients. `index.js` hardcodes `mqtts://mqtt-edge.wator.xyz:8883` and reads
`./server_cert/server-root.crt`, `./client_cert/client.space.chain.ca.crt`, and
`./client_cert/client-space-leaf.key`; `follower.js` reads the checked-in
`client-follower-leaf.{crt,key}` and `server-root.crt`. Use
`OutTest/client_mtls/tc-lua_client_certs.bash` to run them with the host
certificate directories mounted.

### ACLs

The broker explicitly identifies the Space Top, Intermediate, and Leaf
certificates in the verified root-first chain. The chain must have a parent
above Top, the CA/end-entity BasicConstraints must match the roles, and the
broker rechecks that Top issued Intermediate and Intermediate issued Leaf.
T/I/L are derived from the Base58 SHA-256 SPKI hashes of those exact
certificates; a chain that cannot provide this `T→I→L` binding is rejected.
Topics are cumulative:

```text
<h1>/#
<h1>/<h2>/#
<h1>/<h2>/<h3>/#
```

- When the Space top-level certificate has no certificate ACL extension, the
  broker applies the default ceiling ACL
  `{ version: 1, type: "ceiling", namespace: "{T}", pub: ["{T}/{I}/{L}/#"], sub: ["{T}/#"] }`.
  Publishing is still bounded by the signature-challenge layer ceiling.
- Subscriptions must match the certificate `sub` rules (default `{T}/#` when
  no extension is present).
- The effective ACL is returned in the CONNACK as `userProperties.acl` (JSON).

Typical topics are therefore based on Base58 public-key hashes, for example
`<space-hash>/<room-hash>/#`, not on certificate subject names.

The setup pages also embed an MQTT ACL rule template as certificate extension
OID `1.3.6.1.4.1.99999.1.1` (UTF8 JSON) in the Space 1st-Level CA certificate.
`Dashboard/SpaceService` detects that OID in a CSR, strips the same OID from the
base extension file, and signs with `-copy_extensions copy` so the CSR
extension is copied into the issued certificate.

On `AUTH`, `Nodejs_Broker` reads this extension from the Space Top certificate,
validates `version`, `type`, `namespace`, `pub`, and `sub`, and expands `{T}` /
`{I}` / `{L}` (legacy `{{top}}` / `{{intermediate}}` / `{{leaf}}` placeholders
are also accepted) from the explicit T/I/L binding. `namespace` must equal T and
every rule must remain inside the `{T}` namespace. When no extension is present,
or an embedded extension is unreadable, malformed, or escapes `{T}`, the default
ACL above is used. The broker uses the `sub` rules for `SUBSCRIBE` (defaulting
to `{T}/#` when `sub` is absent), intersects the `pub` rules with the
signature-challenge layer ceiling for `PUBLISH`, and enforces the `{T}`
namespace boundary on publish, subscribe, and local delivery so messages cannot
cross Spaces. The certificate extension can therefore only narrow permissions.

## Routing and service discovery

- `HAProxy_Gate/haproxy.cfg` terminates client mTLS on `:::8883` and runs
  `tcp-request content lua.match_backend_by_dht`.
- `lua/mqtt_route.lua` hashes the public key of every certificate presented
  (leaf first, then the chain as sent), takes the **last** hash, and selects the
  `mqtt_backend_<nodeId>` with the smallest XOR distance. Distance is computed
  over the entire Base58-decoded hash value.
- `Nodejs_Broker/redis_config.mjs` derives `nodeId` as Base58 of SHA-256 over
  the SPKI PEM of `internal_cert/internal-server.crt`. That same value is the
  HAProxy backend suffix and the Valkey key suffix.
- `Nodejs_Broker/config.mjs` advertises `config.mqtt` (`host`, `port`) into
  Valkey. `HAProxy_Gate/dynamic-backend/` reads those records, writes
  `HAProxy_Gate/backends/mqtt_backend_<nodeId>.cfg`, then reloads HAProxy.
- HAProxy backend files are the source of truth. Backends added through the
  runtime API (`socat ... add backend/server`) are lost on the next reload.

### WebSocket_Gate routing

`WebSocket_Gate` implements the browser `Sec-WebSocket-Protocol` authentication
format used by `Dashboard/www`:

```text
Sec-WebSocket-Protocol: mqtt, auth.<base64url token>, cert-leaf.<base64url DER>, cert-ca2.<base64url DER>, cert-ca1.<base64url DER>
```

- `CertAuth.mjs` parses `auth.<base64url(json)>` and `cert-<label>.<base64url(der)>`
  subprotocols. The token contains `alg: ECDSA-P384-SHA384`, `ts`, `cid`,
  `payload` (`<cid>|<ts>`), `sig`, and the DER chain.
- It rebuilds the chain to a trusted anchor from
  `client_cert/client-root.crt` and `client_cert/ca_inter_bundle.crt`, checks
  certificate validity and links, verifies the ECDSA P-384/SHA-384 signature
  over `payload`, and rejects timestamps more than five minutes from now.
  Accepted tokens are recorded in a bounded in-memory replay cache until their
  timestamp window expires, so a token cannot be reused in the same process.
- `calculateMqttBackendId()` hashes the SPKI DER of the top non-self-signed
  intermediate certificate with SHA-256 and Base58-encodes it, using the chain
  returned by authentication rather than unverified subprotocol certificates.
- `MqttBackEnd.mjs` reads all `mqtt_backend_*.cfg` files from
  `/usr/local/etc/haproxy/backends` at startup and selects the backend with the
  smallest XOR distance over the entire decoded Base58 hash.
- `MqttProxy.mjs` opens a TCP/TLS connection to the selected backend's first
  `server` entry and relays raw WebSocket binary frames in both directions. For
  TLS backends it verifies the certificate chain against the configured CA and
  checks that the peer certificate's derived nodeId matches the backend suffix;
  `verify none` disables verification only when explicitly configured.

### Cross-broker delivery

`Nodejs_Broker` now uses Valkey pub/sub to fan out messages across broker
processes:

- On a successful publish, `client_session.mjs` forwards to local subscribers
  and publishes an envelope to `otmc:broker:message:forward` containing the
  topic, base64 payload, QoS, retain/dup flags, and source `nodeId`.
- Every broker subscribes to that channel. A broker ignores its own `nodeId`
  echo and delivers the message to its local subscribers at QoS 0 using
  `ClientTopic`/`ClientCollector`.
- Subscribe, unsubscribe, and disconnect events are published to
  `otmc:broker:subscription:update`. Brokers maintain a `remoteSubscriptions`
  registry (with wildcard matching helpers) for inspection and future targeted
  routing; delivery currently broadcasts every message to all brokers and each
  broker filters locally.
- The broker still has no retained messages, persistence, wills, or offline
  sessions. Forwarded publishes are always QoS 0.

## Valkey

Production uses the three host-specific deployments under `ValKey-Cluster/`,
not the root compose `valkey` service. Each deployment is intended for a
different host (all three use `container_name: valkey-dts`).

Create the cluster once with the `valkey-cli --cluster create` command in
`ValKey-Cluster/REDAME.MD` (the filename is misspelled). Each node's
`cluster-announce-hostname` must match its directory/domain. Nodes serve TLS
only on `6379` (`port 0`), TLS 1.3 with client certificates.

Keys and channels used by the broker and dynamic-backend:

| Key / channel | Purpose | TTL / refresh |
| --- | --- | --- |
| `otmc:broker:store:endpoints` | List of advertised broker endpoints, deduplicated by `host:port` | 24 h / 100 s |
| `otmc:broker:store:endpoint:<nodeId>` | Per-node endpoint details and client count | 60 s / 10 s |
| `otmc:broker:endpoint:update` | Pub/sub notification consumed by `dynamic-backend` | on each 10 s refresh |
| `otmc:broker:subscription:update` | Pub/sub subscription/unsubscription/disconnect events | on each event |
| `otmc:broker:message:forward` | Pub/sub cross-broker message fan-out | on each publish |

The root compose `valkey` service is stale: its bind source
`./valkey/valkey.conf` is a directory, so it cannot start as configured.

## Configuration and secrets

- Services read certificates from absolute paths under
  `/usr/local/etc/certs/{client_cert,server_cert,internal_cert,valkey-cluster}`.
  On the host these come from `/opt/otmc-deploy/otmc.secret/broker/...`.
- Dashboard nginx also needs `/watorvapor/ecdsa-cert/certbot/etc` for
  `wator.xyz`.
- `Nodejs_Broker/config.mjs` derives `config.mqtt.host` from the global IPv6
  address of `tailscale0` (via `os.networkInterfaces()`), uses port `18883`,
  and hardcodes the Valkey DNS names and TLS options (including
  `insecure: true` / `rejectUnauthorized: false`). It defines both a
  Glide-style `config.valkey` (currently unused by `redis_config.mjs`) and the
  node-redis `config.redis` cluster config that is actually used. There are no
  environment-variable overrides.
- `HAProxy_Gate/dynamic-backend/config.mjs` hardcodes the same Valkey hosts/TLS
  plus HAProxy's admin socket and backend path.
- `WebSocket_Gate/WebSocketToBroker` hardcodes `/usr/local/etc/certs/client_cert`
  trust anchors, `/usr/local/etc/haproxy/backends`, and the UDS
  `/var/run/otmc/websocket.mqtt.sock`. `OTMC_DUMP_CERTS=1` enables verbose
  certificate dumps.
- `Dashboard/SpaceService` hardcodes `/usr/local/etc/certs/client_cert` and
  `/var/run/otmc`; the signing API is open for anyone to register a Space and
  is protected against abuse by PoW (no Bearer token is required).
- The `config.mqtt` address is what other nodes dial on `:18883`, so it must be
  reachable from the other nodes.

## Dashboard

### Static UI (`Dashboard/www`)

`Dashboard/www` is the deployed UI and the source of truth. It is served
directly by nginx; there is no Vite build step. Pages are hand-written
standalone HTML using Vue and Ant Design Vue from a CDN:

- `www/index.html` — MQTT-over-WebSocket dashboard.
- `www/setup/index.html` — role selection.
- `www/setup/browser/{leader,follower}/index.html`
- `www/setup/edge/{leader,follower}/index.html`

`www/setup/browser/leader/` posts CSRs to
`POST /api/v1/space/sign/client/space-1st-level`. It generates keys and CSRs
in the browser, including the MQTT ACL extension for the Space 1st-Level CA.
The edge leader pages generate `openssl` commands using `-addext` and
`-copy_extensions copy`. The other setup pages generate keys and CSRs locally,
and the follower pages can import a leaf and chain into IndexedDB.

The main dashboard connects to `wss://mqtt-browser.wator.xyz/mqtt` by default.
Before connecting, it reads three certificates and a non-exportable leaf key
from IndexedDB (leader store first, then follower store) and adds these
subprotocols:

```text
Sec-WebSocket-Protocol: mqtt, auth.<base64url token>, cert-leaf.<base64url DER>, cert-ca2.<base64url DER>, cert-ca1.<base64url DER>
```

The token is JSON with `v`, `alg: ECDSA-P384-SHA384`, `ts`, `cid`, `payload`
(`<cid>|<ts>`), `sig` (base64url raw ECDSA signature), and `chain` (DER
certificates leaf → 2nd-level CA → 1st-level CA). Each connect re-signs
`<clientId>|<timestamp>`. The dashboard also handles the broker's MQTT 5
`certchain` AUTH challenge by signing `JSON.stringify({challenge,timeStamp})`
with the leaf key.

`WebSocket_Gate` implements this token format and routes the connection to the
selected broker backend. Its nginx gate listens on `:11443`; the default
dashboard URL has no port and relies on external DNS/reverse-proxy mapping.

### Signing API (`Dashboard/SpaceService`)

`SpaceService/server.mjs` listens on `/var/run/otmc/space.api.sock`; in the
dashboard helper this is host `/dev/shm/otmc-dashboard`. Dashboard nginx
proxies `/api/v1/space/*` to it after stripping `/api/v1/space`.

- Only the `space-1st-level` profile exists (Space Top CA signed by
  `client-broker-inter`). Intermediate/Leaf certificates are signed locally
  by their parent CA private keys held by the Space owner, not by SpaceService.
- The CSR CN must match
  `^OTMC-Client_Intermediate_4_Space_1st_level_Cert$`.
- It signs with `client_cert/client-broker-inter.{crt,key}` and
  `client-space-top.{ext,srl}`.
- If the CSR contains MQTT ACL OID `1.3.6.1.4.1.99999.1.1`, it strips that OID
  from the base extension file and passes `-copy_extensions copy` to `openssl`.
- The real route inside the service is `/sign/client/space-1st-level`.
- `GET /pow/challenge` issues an in-memory, single-use, 5-minute SHA-256
  proof-of-work challenge (default 18 leading zero bits; cap 10,000). Signing
  requires `pow: { challenge, nonce }` with
  `SHA-256("<challenge>:<nonce>")` having at least `difficulty` leading zero
  bits; the browser leader setup page solves this automatically.
- Per-request work directories are named by the CSR SHA-256 and temporary
  CSR/cert/ext files are removed afterward.
- The HTTP API intentionally has no authentication (`authenticateBearer` and
  `SIGN_TOKEN` have been removed): anyone may create a Space, protected by PoW.

## Known limitations

Broker process:

- QoS 0 is the only delivery QoS. CONNACK advertises `maximumQoS: 0`; QoS 1/2
  SUBSCRIBE requests are granted QoS 0, and QoS 1/2 PUBLISH packets are
  forwarded at QoS 0 (with `PUBACK`/`PUBREC` and `PUBREL`/`PUBCOMP` completed
  so clients do not hang).
- Retained messages, wills, persistence, and offline sessions are not
  supported. CONNACK advertises `retainAvailable: false`; a CONNECT carrying a
  will is rejected, and a PUBLISH with the retain flag is not forwarded (QoS
  1/2 receive a negative PUBACK/PUBREC with reason string `Retain is not
  supported`, QoS 0 is dropped). `UNSUBSCRIBE` returns `UNSUBACK` reason codes
  `0x00` (success) or `0x11` (no subscription existed).
- `ClientSession` creates its parser with `protocolVersion: 5`, so AUTH packets
  parse correctly.
- `ClientTopic.getSubscriptions()` returns only exact-topic subscribers when an
  exact subscription exists, so wildcard subscribers miss messages in that
  case. Overlapping wildcard patterns can deliver duplicates, and a shorter
  literal subscription is treated as a prefix match. Cross-broker delivery uses
  the same method, though it deduplicates client IDs before writing.
- `ClientAcl`, `ClientTopic`, and `ClientCollector` store state in module-level
  maps. Separate instances share it.
- `ClientSession.delete()` catches cleanup errors and logs them, so a failed
  cleanup no longer throws out of the socket close handler.
- `RedisConfig.getConfig()` is a placeholder, and the periodic endpoint refresh
  timers are not cleared on shutdown.
- Cross-broker delivery broadcasts every message to all brokers; the
  `remoteSubscriptions` registry is not used for targeted routing.

HAProxy:

- `dynamic-backend` only adds backends. `deleteBackend()` exists but is never
  called. A decommissioned node keeps its `mqtt_backend_*.cfg` and remains a
  routing candidate until the file is removed and HAProxy is reloaded. A nodeId
  that already exists in HAProxy is skipped, so an endpoint address change for
  the same node is not written to its cfg.
- `mqtt_route.lua`'s `REDIS_HOST`/`REDIS_PORT` constants
  (`127.0.0.1:16379`) are unused and stale. Routing only sees backends currently
  in `core.backends`.
- Generated backend files are ignored by `HAProxy_Gate/backends/.gitignore`.
  Never commit them; keep only `empty.cfg`.
- The `haproxy-syncbackend` compose service cannot reload HAProxy because it has
  no Docker socket or CLI.
- `backend_redis.mjs` and `pubsub_redis.mjs` each create their own Valkey
  cluster connection and both subscribe to `otmc:broker:endpoint:update`, so
  each endpoint update causes two Redis reads; only the `pubsub_redis.mjs`
  callback runs the HAProxy sync.

WebSocket_Gate:

- Backend cfg files are read once at module import; restart the bridge after
  `dynamic-backend` adds a backend. Startup throws if no
  `mqtt_backend_*.cfg` exists (a clean checkout only has `empty.cfg`), so the
  bridge requires at least one discovered backend to start.
- The replay cache in `CertAuth.mjs` is in-memory and per process; a bridge
  restart clears it, and multiple bridge processes do not share it.
- `server.mjs` contains an unused `isValidToken()` check for
  `your-secret-token`; real authentication is the `auth.`/`cert-*` subprotocol
  verification.
- Its `npm test` script exits 1.

Dashboard / SpaceService:

- PoW challenges are stored in an in-memory per-process map; a restart drops
  outstanding challenges and multiple SpaceService processes would not share
  them.
- Registration is intentionally open without Bearer auth; PoW is the anti-abuse
  mechanism. PoW challenges are stored in process memory (see above).
- `npm run dev` and `server.mjs` remove the socket path before listening; a
  crash can leave a stale socket until the next start.
- The nginx container needs `/watorvapor/ecdsa-cert/certbot/etc` on the host.
- `Dashboard/www` is committed and served directly; there is no build step.

Tests:

- `Nodejs_Broker/test/index.mjs` is only a UDS smoke test. It connects to
  `mqtt+unix:///var/run/otmc/mqtt.sock` without the `certchain` AUTH exchange,
  so it never reaches a successful CONNACK.
- The manual smoke/reference clients under `Nodejs_Broker/test` and
  `OutTest/client_mtls` have their own `package.json`; run `npm install` there
  before running them.
- `Nodejs_Broker/test/README.md`, `HAProxy_Gate/dynamic-backend/test/README.md`,
  and `Dashboard/SpaceService/test/README.md` document the mocked modules and
  behavior locked in by the tests.

## Prototypes and planned work

### `CXX_Broker`

A C++26 MQTT server using `async_mqtt`, Boost.Asio, and Clang modules. It is not
started by compose. It requires CMake `4.2.0` (use the `ubuntu:26.04` build
image), Boost, and fetches `async_mqtt` 10.3.0 from GitHub:

```bash
cmake -S CXX_Broker -B build
cmake --build build -j
```

The binary listens on hardcoded `/dev/shm/mqtt/async_mqtt_broker.sock`.
`main()` takes no arguments, so the `--socket` flag in `entrypoint.bash` is
ignored. Root `build/` is an ignored CMake/FetchContent tree; do not treat it as
repository source.

## License

Peaceful MIT License (PML). See `LICENSE`.
