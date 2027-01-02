# AGENTS.md

OTMC MQTT broker deployment: several independently started services plus a separate dashboard stack. Root `docker-compose.yml` is what actually runs; root `README.md` describes a planned Envoy/QUIC + C++26 design that compose does **not** start. Trust compose files and `run.x.bash` helpers over README prose.

Repo layout: `Nodejs_Broker/` is the real broker; `HAProxy_Gate/` + `Nginx_Broker/` are the ingress; `Dashboard/` is a separate stack; `CXX_Broker/` and `ProxyWSS/` are prototypes; `ValKey-Cluster/` is the production store.

## Active data path

Client mTLS `:8883` -> `HAProxy_Gate` -> `Nginx_Broker` TLS `:18883` -> `Nodejs_Broker` on UDS `/var/run/otmc/mqtt.sock` (host `/dev/shm/otmc/mqtt.sock`). Core compose services use `network_mode: host`, so these are literal host ports, not published container ports.

- `Nodejs_Broker/` is the real MQTT 5 server. It uses `mqtt-packet` directly, not a broker library: `client_session.mjs` handles CONNECT/AUTH/PUBLISH/SUBSCRIBE/UNSUBSCRIBE/PUBREL/PINGREQ/DISCONNECT. QoS 0 is the only delivery QoS: QoS 1/2 subscriptions are granted QoS 0 and QoS 1/2 publishes are forwarded at QoS 0 with the QoS 1/2 acknowledgements completed. Retained messages, wills, persistence, and offline sessions are unsupported: CONNECT with a will is rejected, retain publishes are rejected/dropped, and CONNACK advertises `maximumQoS: 0` and `retainAvailable: false`.
- **Delivery is local to one broker process.** `client_session.mjs` forwards only to the `ClientCollector`/`ClientTopic` maps in that process; Valkey is used only to advertise endpoints. HAProxy routes each connection by its certificate chain, not by topic, so clients that land on different backends do not see each other's messages.
- Auth is MQTT 5 enhanced auth, not just TLS: CONNECT -> AUTH `0x18` with method `certchain` -> client returns `{cert, challenges:[{data:{challenge,timeStamp},signature,algorithm,keyAddress}]}`. The broker treats the first PEM in `cert` as the leaf, rebuilds the chain root-first, and requires a trusted root; `challenge` must match the single-use value from the preceding AUTH (consumed after each AUTH attempt, so replay is rejected), and the signature is over the exact `JSON.stringify({challenge,timeStamp})` bytes, timestamped within 5 minutes. `keyAddress` is Base58 of SHA-256 over a signer cert's SPKI DER. `OutTest/client_mtls/index.js` is the reference client.
- `HAProxy_Gate/` terminates client certificates; `lua/mqtt_route.lua` picks the `mqtt_backend_<nodeId>` with the smallest XOR distance between the last cert in the presented chain (leaf first, then chain order, so the root-most cert sent) and the backend ID. The XOR distance covers the entire Base58-decoded hash.
- `Nodejs_Broker/redis_config.mjs` derives `nodeId` as Base58 of SHA-256 over the SPKI PEM of `internal_cert/internal-server.crt`. That same ID is the HAProxy backend suffix and the DHT key.
- `Nodejs_Broker/config.mjs` advertises `config.mqtt` (`host`/`port`) into Valkey; `HAProxy_Gate/dynamic-backend/` reads `otmc:broker:store:endpoints` plus `otmc:broker:store:endpoint:<nodeId>` (pub/sub `otmc:broker:endpoint:update`), writes `HAProxy_Gate/backends/mqtt_backend_<nodeId>.cfg`, then reloads HAProxy.
- `Dashboard/` is a separate compose stack. `SpaceService/` is an OpenSSL signing API on `/var/run/otmc/space.api.sock` (host `/dev/shm/otmc-dashboard`, not the broker's `/dev/shm/otmc`); `app.mjs` holds the express app and `server.mjs` only owns the unix-socket listener, so the app is importable by tests. `WebPageService/` is a Vue/Vite app. Its nginx serves `Dashboard/www` on `:10443` and proxies `/api/v1/space/*` to `space.api.sock`.
- `CXX_Broker/` and `ProxyWSS/` are prototypes, not in any compose file. `ProxyWSS/index.mjs` uses CommonJS `require` in `.mjs` and has no manifest; do not wire it in without fixing it.

## Commands

There is no lint, typecheck, or CI. `HAProxy_Gate/dynamic-backend` and `dashboard/SpaceService` have `node:test` suites: run `npm test` inside `node:26` (or `./run.test.bash`); both use experimental module mocks, so no certs, Valkey, HAProxy socket or unix socket are needed. `SpaceService`'s suite includes a real-`openssl` end-to-end case (auto-skipped if `openssl` is missing) that generates a throwaway CA in a temp dir. The other packages' `npm test` scripts deliberately exit 1; do not treat that as a broken suite. Each service is its own package with an ignored `package-lock.json`; there is no root manifest or workspace. Use `npm install`, not `npm ci`.

Both compose files parse:

```bash
docker compose config -q
docker compose -f Dashboard/docker-compose.yml config -q
```

Core stack (use `--no-deps`; `haproxy-gate` declares `depends_on: mqtt-broker-nodejs`, and the committed broker service exits immediately because it mounts only `Nodejs_Broker`, `valkey-cluster`, and `/dev/shm/otmc`, not the client/internal cert dirs):

```bash
docker compose up -d --build --no-deps haproxy-gate mqtt-broker-terminator
```

Do not run bare `docker compose up -d`; it also starts the broken `mqtt-broker-nodejs`, `haproxy-syncbackend`, and `valkey` services.

Even via the helper, `index.mjs` awaits the production three-node Valkey cluster before it starts listening, so the broker will not start without reachable Valkey nodes. Run the broker from its helper, which mounts all four cert dirs:

```bash
cd Nodejs_Broker && ./run.x.bash   # interactive node:26 shell
npm install                        # first run
node index.mjs
```

A clean checkout has only `HAProxy_Gate/backends/empty.cfg`, so HAProxy has no DHT target and MQTT connects fail until `dynamic-backend` writes a `mqtt_backend_*` file. Run `HAProxy_Gate/dynamic-backend/run.x.bash` and then `node index.mjs` inside it. The compose `haproxy-syncbackend` service can read Valkey and write cfg files, but it has no Docker socket/CLI, so it cannot reload HAProxy.

Dashboard stack (nginx serves `Dashboard/www` on `:10443`; compose starts `dash-nginx` and `dash-space`, not `WebPageService`):

```bash
docker compose -f Dashboard/docker-compose.yml up -d
```

Then start `SpaceService` from inside its helper, because `server.mjs` reads absolute cert/socket paths and its `openssl x509 -CAcreateserial` call writes the CA serial into the mounted `client_cert` directory (the helper mounts it read-write):

```bash
cd Dashboard/SpaceService && ./run.x.bash   # interactive shell
npm install && npm run dev                  # inside the shell
```

Node is often unavailable on the host. Use the `run.x.bash` helpers, which run `node:26` with the required cert/socket mounts. Run each helper from its own directory — they mount `$(pwd)` and relative paths such as `../backends`, and they open an interactive shell.

Manual checks:
- `Nodejs_Broker/test/index.mjs` is only a UDS smoke test: it connects to `mqtt+unix:///var/run/otmc/mqtt.sock` without the `certchain` AUTH exchange, so it never reaches a successful CONNACK.
- The test dirs have their own `package.json` (`mqtt` is not in the broker's manifest); run `npm install` there before `node ...`.
- `HAProxy_Gate/README.md` has `openssl s_client` and `socat` admin-socket commands; `Nginx_Broker/README.md` has internal TLS checks on `:18883`.

## Configuration and secrets

- Services read certs from absolute `/usr/local/etc/certs/{client_cert,server_cert,internal_cert,valkey-cluster}`. On the host these come from `/opt/otmc-deploy/otmc.secret/broker/...`; dashboard nginx additionally needs `/watorvapor/ecdsa-cert/certbot/etc` for `wator.xyz`. They cannot start correctly outside the compose/helper mounts.
- `Nodejs_Broker/config.mjs` hardcodes the public IPv6 address, Valkey DNS names, and TLS options (including `rejectUnauthorized: false`); `HAProxy_Gate/dynamic-backend/config.mjs` hardcodes the same Valkey hosts/TLS plus HAProxy's socket and backends path. There are no env-var overrides; edit those files for another environment. The `config.mqtt` address is also what other nodes dial on `:18883`, so it must be reachable.
- The broker explicitly identifies Top/Intermediate/Leaf as the deepest three certs of the verified root-first chain, requires a parent above Top, validates CA/end-entity BasicConstraints, rechecks Top→Intermediate→Leaf issuance, and derives T/I/L from those exact certificates; chains without a valid binding are rejected. Topics are cumulative (`<h1>/#`, `<h1>/<h2>/#`, `<h1>/<h2>/<h3>/#`). Chain keys that signed the challenge get `all`; the rest get `read`. `write` is never assigned, so signing is required to publish. The certificate ACL extension is read from the Space Top cert; namespace `{T}` bounds pub/sub rules and publish, subscribe, and local delivery reject topics outside `{T}`. A missing, unreadable, malformed, or out-of-namespace ACL extension falls back to the default ceiling ACL (`sub: {T}/#`, `pub: {T}/{I}/{L}/#`) rather than rejecting the connection. The broker returns the effective ACL as JSON in CONNACK `userProperties.acl`.
- `SpaceService` only has the `space-1st-level` profile by design: Space Top CA is signed by `client-broker-inter`, while Intermediate/Leaf are signed locally by the Space owner's parent CA keys. The CSR CN must match `^OTMC-Client_Intermediate_4_Space_1st_level_Cert$`, signed with `client_cert/client-broker-inter.{crt,key}` using `client-space-top.{ext,srl}`. Its real route is `/sign/client/space-1st-level`; dashboard nginx strips `/api/v1/space` before proxying. The signing API is intentionally open for anyone to register a Space and is protected by PoW (`authenticateBearer`/`SIGN_TOKEN` were removed).

## Dashboard UI

- `Dashboard/www` is committed and served directly by nginx; it is the deployed UI. The pages are hand-written standalone HTML (Vue + antdv loaded from CDN, no build step): `www/setup/{browser,edge}/{leader,follower}/index.html`, linked from `www/setup/index.html`. `browser/*` uses `antdv-next@1.7.0`, `edge/*` uses `ant-design-vue@4.2.6`; do not assume shared components or versions. In `www`, only `browser/leader` calls SpaceService (`POST /api/v1/space/sign/client/space-1st-level`); the other pages generate keys/CSRs locally, and `browser/follower` can import a leaf/chain into IndexedDB.
- `dashboard/WebPageService` is a separate Vite source tree. `npm run build` emits Vite's default `dist/` from `index.html` plus `setup/**/index.html`, never `www/`. Its inputs are `setup/{edge,leader,follower}/index.html` (there is no `browser` tree) and `setup/follower/index.html` imports `src/setup/fellower/` (misspelled), so it does not mirror the deployed `www` layout; edit `www` for deployed changes. Its `npm run dev` serves over a UDS (`/var/run/otmc/dashboard.sock` in the dashboard shm) with HMR pointed at `otmc-dashboard.wator.xyz:443`, so localhost:5173 does not behave like a normal dev server.

## Valkey cluster

Production uses the three host-specific deployments under `ValKey-Cluster/`, not the root compose `valkey` service. Create the cluster once with the `valkey-cli --cluster create` command in `ValKey-Cluster/REDAME.MD` (note the misspelling); each node's `cluster-announce-hostname` must match its directory/domain. Nodes serve TLS only on `6379` (`port 0`), TLS 1.3 with client certs. All three compose files use `container_name: valkey-dts`, so they are meant for three different hosts — do not start more than one on the same machine.

The root `valkey` service is stale: its bind source `./valkey/valkey.conf` is a directory, so it cannot start as configured. Prefer `ValKey-Cluster/`.

## Known traps

- `haproxy-syncbackend` in the root compose has no Docker socket or CLI, yet `backend_in_haproxy.mjs` calls `docker kill -s HUP otmc-haproxy`. For dynamic reloads use `HAProxy_Gate/dynamic-backend/run.x.bash` (mounts `/var/run/docker.sock` and `/usr/bin/docker`; opens a shell, then run `node index.mjs`), or reload manually.
- Backends added through the HAProxy runtime API (`socat ... add backend/server`) are lost on the next reload. The files in `HAProxy_Gate/backends/` are the real source of truth.
- `dynamic-backend` only adds backends; `BackendOfHaproxy.deleteBackend()` exists but is never called. A decommissioned node keeps its `mqtt_backend_*.cfg` and stays a routing candidate until you remove the file and reload.
- `mqtt_route.lua`'s `REDIS_HOST`/`REDIS_PORT` constants (`127.0.0.1:16379`) are unused/stale; routing only sees backends currently in `core.backends`, i.e. generated cfg files after a reload.
- Generated backend files are ignored by `HAProxy_Gate/backends/.gitignore`; never commit them. Keep only `empty.cfg` (the compose command points HAProxy at the whole `backends/` directory).
- `ClientTopic.getSubscriptions()` returns only exact-topic subscribers when an exact subscription exists, so wildcard subscribers miss messages in that case; overlapping wildcard patterns can also deliver duplicates.
- `ClientAcl`, `ClientTopic`, and `ClientCollector` store state in module-level Maps, so separate instances share it; don't rely on per-session isolation.
- Root `build/` is an ignored CMake FetchContent tree (async_mqtt sources plus `mqtt_uds_broker`); don't edit or commit it as repo source.
- `CXX_Broker` builds with Clang and C++26 modules: `cmake -S CXX_Broker -B build && cmake --build build -j`. `CMakeLists.txt` requires CMake `4.2.0` (use the `ubuntu:26.04` build image), needs Boost, and fetches `async_mqtt` 10.3.0 from GitHub. The binary listens on hardcoded `/dev/shm/mqtt/async_mqtt_broker.sock`; `main()` takes no arguments, so the `--socket` flag in `entrypoint.bash` is ignored.
