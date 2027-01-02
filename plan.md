# OTMC Broker Development Plan

> Basis: `Whitepaper-zh.md` (kept in sync with `Whitepaper.md` / `Whitepaper-ja.md`) and the current repository implementation as of 2026-12-29.
> Structure: four phases of roughly one month each. Phase 1 has the highest priority and Phase 4 the lowest; all lower-priority work is collected into Phase 4.

## 1. Current Baseline

### What already exists

- **Ingress path**: `HAProxy_Gate` terminates client mTLS on `:8883` and routes by certificate-chain public-key hash via DHT distance; `Nginx_Broker` terminates internal TLS on `:18883`; `Nodejs_Broker` listens on a Unix socket; `WebSocket_Gate` provides the browser WebSocket entry; `SpaceService` provides a certificate signing API.
- **Three-layer identity**: the broker rebuilds the certificate chain root-first, takes the three deepest certificates, computes `Base58(SHA-256(SPKI_DER))` for `T/I/L`, derives publish ACL from the MQTT 5 `AUTH` reason code `0x18` signature challenge, and returns the ACL in `CONNACK` `userProperties.acl`.
- **Space certificate embedded ACL**: Dashboard/SpaceService can already copy the OID `1.3.6.1.4.1.99999.1.1` (UTF-8 JSON) extension into a Space certificate during signing.
- **Intra-node cluster basics**: brokers advertise endpoints in Valkey; `dynamic-backend` supports adding, updating, and deleting backend configs; brokers exchange messages and subscription events over Valkey Pub/Sub.

### Main gaps against the whitepaper

| Gap | Current implementation | Target | Phase |
|---|---|---|---|
| Certificate-embedded ACL enforcement | Extension is issued but the broker never reads or enforces it | Enforce `SUBSCRIBE`/`PUBLISH` from the certificate extension; default subscription `{T}/#` | Phase 1 |
| Three-layer binding and Space isolation | Only the deepest three hashes are used; Top/Intermediate/Leaf mapping and Space boundary are not explicitly validated | Strictly validate `T→I→L` binding and Space namespace boundary | Phase 1 |
| Session state and matching correctness | Exact subscription hides wildcard subscribers; overlapping wildcards duplicate delivery; module-level shared Maps; parser lacks `protocolVersion: 5` | Correct MQTT wildcard matching, deduplication, per-instance state, standalone `AUTH` parsing | Phase 1 |
| Delegation and re-authentication | No delegation token; no `AUTH 0x19 Re-authenticate` ACL refresh | Delegation token validation, temporary ACL with expiry, re-authentication flow | Phase 2 |
| Delegation tooling and SpaceService cleanup | `SpaceService` signing only `space-1st-level` (Space Top) is by design; unused `authenticateBearer`/`SIGN_TOKEN` remains in code; local Intermediate delegation-signing tooling is missing | Remove Bearer leftovers (keep open registration + PoW abuse protection); provide local delegation issuance/submission tooling | Phase 2 |
| Cross-broker routing and isolation | All messages are broadcast on one global channel; no Space isolation; remote subscription table unused | Space-isolated channels / targeted routing, zero cross-Space leakage | Phase 3 |
| Ingress consistency | HAProxy and `WebSocket_Gate` choose backends using different hash targets; WebSocket gate reads backends once at startup and needs a restart | Unify Space Top hash routing; dynamically refresh backends | Phase 3 |
| Operations and configuration | Hardcoded host/cert/Valkey settings; some TLS verification is loose; stale/broken compose services; no CI/conformance tests | Externalized configuration, stricter TLS, compose fixes, basic CI and E2E tests | Phase 3 |
| Other low-priority capabilities | Half-implemented QoS 2, no observability/rate limiting, no compatibility certification/federation spec, C++ prototype not wired in | Protocol boundary cleanup, observability, conformance, optional federation | Phase 4 |

## 2. Phase Overview

| Phase | Duration | Priority | Theme | Key deliverable |
|---|---|---|---|---|
| Phase 1 | ~1 month | Highest (P0) | Trust root, certificate-embedded ACL, three-layer enforcement | Broker strictly enforces Space certificate ACL and three-layer boundaries; protocol/session bugs fixed |
| Phase 2 | ~1 month | High (P1) | Delegation signing, `AUTH 0x19` re-authentication, delegation tooling | Leaf can temporarily elevate and lose permissions; Intermediate can sign delegation tokens locally |
| Phase 3 | ~1 month | Medium (P2) | Multi-node cluster routing, Space isolation, ingress consistency | Cross-broker Space isolation and targeted routing; consistent ingress routing; dynamic backend sync |
| Phase 4 | ~1 month | Lowest (P3) | Low-priority backlog: protocol cleanup, observability, ecosystem, compatibility certification, optional federation | All remaining low-priority work, prioritized individually |

## 3. Phase Details

### Phase 1 (Month 1, highest priority): Certificate-Embedded ACL and Three-Layer Identity Enforcement

> **P0 fixed date: 2026-12-31**

**Goal**: make the broker conform fully to the whitepaper's Space certificate, three-layer identity, and ACL model, closing the security/correctness gaps caused by "extension written but never read" and broken subscription matching.

**Work items**

1. **Read and enforce the Space certificate embedded ACL**
   - Parse the OID `1.3.6.1.4.1.99999.1.1` UTF-8 JSON from the Space certificate in the chain; validate `version`, `type`, `namespace`, `pub`, and `sub`.
   - Expand `{T}` / `{I}` / `{L}` placeholders from the current connection's certificate chain. A missing, unreadable, malformed, unsupported, or out-of-namespace extension must not widen permissions or be accepted as-is: log the reason and fall back to the default ceiling ACL (matching the whitepaper and README).
   - Subscription uses the certificate's embedded `sub` rules; when absent, default to `{T}/#`. Publish remains bounded by the layer signature-challenge result; certificate `pub` rules may only narrow, never exceed, the layer ceiling.
   - Return `SUBACK 0x87` for unauthorized `SUBSCRIBE`; reject unauthorized `PUBLISH` according to MQTT 5; return the effective ACL in `CONNACK`.
   - Unify the extension schema with `SpaceService` / Dashboard templates and update documentation.
2. **Strict three-layer binding and Space boundary**
   - Explicitly identify Top / Intermediate / Leaf certificates in the chain and verify their `Base58(SHA-256(SPKI_DER))` equals `T/I/L`, with Top issuing Intermediate and Intermediate issuing Leaf.
   - Validate that publish, subscribe, and local delivery topics stay within the current Space `{T}`; prohibit cross-Space delivery.
   - Keep the signature-challenge time window unified at 5 minutes across code, docs, and spec, and preserve single-use nonce consumption plus `clientId` binding.
3. **Fix broker session and protocol correctness**
   - Set `protocolVersion: 5` on the parser so standalone `AUTH` packets after connect parse correctly; fix `AUTH` error paths and socket closing.
   - Fix `ClientTopic.getSubscriptions()`: wildcard subscribers must not be missed when an exact subscription exists; overlapping wildcard patterns must not duplicate delivery; shorter literal subscriptions must not act as prefix matches.
   - Remove module-level shared state in `ClientAcl` / `ClientTopic` / `ClientCollector`; use injectable per-process/per-session stores; complete disconnect cleanup (endpoint refresh timer shutdown is handled by the Phase 3 graceful-shutdown item).
   - Clearly reject or downgrade features the whitepaper excludes (QoS 1/2, wills, retained messages) so half-implemented paths do not mislead clients.
4. **Testing**
   - Add `node:test` unit and integration tests for embedded ACL parsing and fallback-on-invalid behavior, escalation rejection, three-layer chain binding, wildcard matching/deduplication, cross-Space rejection, single-use challenge consumption, and challenge time windows.
   - Use a generated temporary CA/certificate chain (real `openssl`) for E2E tests; do not depend on production certificates.

**Acceptance criteria**

- A Space certificate with a custom `sub` ACL can subscribe only within the allowed scope after connecting; without the extension, default `{T}/#` applies.
- Escalating/malformed/cross-Space certificate extensions never widen access: the broker falls back to the default ceiling ACL (same as a missing extension), and `PUBLISH` cannot exceed layer or certificate ACL limits.
- Messages are neither lost nor duplicated when exact and wildcard subscriptions coexist; standalone `AUTH` packets are parsed correctly.
- All new tests pass; interfaces needed by Phase 2 (e.g., delegation policy fields) are reserved.

---

### Phase 2 (Month 2, high priority): Delegation, Re-authentication, and Delegation Tooling

**Goal**: implement the whitepaper's delegation authorization when a Leaf lacks the Intermediate private key, plus `AUTH 0x19` permission refresh, and provide local delegation issuance/usage tooling (keeping SpaceService open for registration and limited to signing the Space 1st-level CA).

**Work items**

1. **Delegation token v1 validation**
   - Implement whitepaper token fields: `version = "otmc-acl-delegation/v1"`, `audience`, `top`, `intermediate`, `subjectLeaf`, `clientId`, `scope`, `nonce`, `issuedAt`, `expiresAt`, `purpose`.
   - Broker validates: `H(pubI)==I` and `I` belongs to `T`; `H(pubLeaf)==L` and `L` belongs to `I`; valid Intermediate signature; `audience` matches the current broker/node; token binds the current `clientId` and Leaf public-key fingerprint; `scope` does not exceed `{T}/{I}/#`; `nonce` matches a broker challenge and is single-use; validity period and clock skew checks; only one delegation hop (no Leaf re-delegation).
   - Read the "Intermediate may delegate to this Leaf" policy from the Space certificate extension or Space policy.
2. **MQTT 5 `AUTH 0x19 Re-authenticate`**
   - Accept client-initiated `AUTH` reason code `0x19` on an established connection, requiring the same `Authentication Method` as the initial `CONNECT`.
   - Support submitting a new signature-challenge response or delegation token; on success atomically refresh the connection's publish ACL (including temporary `scope` and expiry) and return `AUTH Success`.
   - On failure send `DISCONNECT` with the proper reason code and close the connection; revoke temporary ACL on expiry, disconnect, or downgrade, restoring baseline permissions.
   - Prevent re-authentication from expanding permissions beyond the certificate ACL / layer ceiling.
3. **Delegation issuance and client reference implementations**
   - Provide a reference implementation/CLI for an Intermediate node to issue delegation tokens (signed with the Intermediate private key), plus a Leaf request/submission flow example.
   - Update `OutTest/client_mtls` and `Client_Mqtt/Javascript_Client` reference clients to support `AUTH 0x19`, delegation submission, and error handling.
   - Document token JSON examples, nonce/validity rules, and security constraints.
4. **Delegation tooling and SpaceService cleanup**

   > **Clarification on the withdrawn "certificate lifecycle" proposal**:
   > - **Only `space-1st-level` belongs in SpaceService**: only the Space Top CA is signed by the broker-trusted CA (`client-broker-inter`). Intermediate CAs are signed by the Space Top private key and Leaves by the Intermediate private key; those parent CA keys are held by the Space owner / Intermediate nodes and signing happens locally (Dashboard `edge/leader` generates openssl commands locally with `remote: false`). Remote signing by SpaceService would require handing over private keys and is unnecessary because the Broker verifies the `T→I→L` chain.
   > - **Open registration instead of `authenticateBearer`**: anyone may create a new Space with its own independent `{T}` namespace; abuse protection is PoW. Therefore remove leftover `authenticateBearer` and `allowedBearer`/`SIGN_TOKEN` code rather than adding JWT/Bearer auth.
   > - **No "escalating ACL" rejection at signing**: a Space Top certificate defines its own `{T}` namespace, and its owner chooses its ceiling ACL; the Broker already validates schema/namespace at connect time and falls back to the default ceiling ACL on invalid input.

   **Actual work in this phase**:
   - Delete `authenticateBearer`, `allowedBearer` and `SIGN_TOKEN` leftovers in SpaceService and update `openapi.yaml`, tests, and README (keep open registration + PoW). Multi-process/restart PoW storage sharing is only an optional operational enhancement, not an authentication requirement.
   - Provide a local CLI/script for an Intermediate node to sign delegation tokens with its Intermediate private key, plus an example of a Leaf importing its chain/token and submitting `AUTH 0x19` (aligned with work item 3).
   - Keep Dashboard's local Intermediate/Leaf generation, ACL template editing, and chain import/export (`Dashboard/www` static pages); document the delegation flow without requiring intermediate private keys to be sent to SpaceService.
   - Update/add `node:test` cases (e.g. signing succeeds with valid PoW and no `Authorization` header).

**Acceptance criteria**

- A Leaf without the Intermediate private key obtains a short-lived Intermediate-signed delegation token, gains `{T}/{I}/#` (or narrower) temporary publish permission via `AUTH 0x19` without disconnecting, and loses it on expiry/disconnect/downgrade.
- Forged signatures, wrong `clientId`, expired/future timestamps, scope escalation, reused nonces, and Leaf-to-Leaf re-delegation are rejected with the proper disconnect/error code.
- `SpaceService` remains open for registration (PoW abuse protection) with no `authenticateBearer`/`SIGN_TOKEN` leftovers in code or docs; locally Intermediate-signed delegation tokens work for Leaf `AUTH 0x19` submission; unit and E2E tests pass.

---

### Phase 3 (Month 3, medium priority): Multi-Node Cluster Routing, Space Isolation, and Ingress Consistency

**Goal**: upgrade the current "broadcast to all brokers + static ingress config" into the whitepaper's intra-node cluster and consistent ingress: the same Space routes to the same backend, zero cross-Space leakage, and backend changes require no manual restart.

**Work items**

1. **Cross-broker Space isolation and targeted routing**
   - Partition cross-broker messages into Space `T`-scoped channels (or at least validate the envelope and forward only to brokers serving the target Space), ensuring no message reaches another Space.
   - Use the existing `remoteSubscriptions` registry in `broker_pubsub.mjs` for targeted publishing/filtering; expire subscription-change and disconnect events with TTLs; avoid full broadcast per message.
   - Verify envelope source `nodeId`, topic Space, and publisher Space match; add multi-broker integration tests.
2. **Unify ingress routing rules**
   - Define and document the routing key: `Base58(SHA-256(SPKI_DER(Top Space certificate)))` XOR distance against `mqtt_backend_<nodeId>` over the full decoded value; share the same rule and test vectors across HAProxy Lua, `WebSocket_Gate`, broker, and docs.
   - Fix `WebSocket_Gate` `calculateMqttBackendId()`, which currently selects a different target certificate than HAProxy; make results independent of chain ordering.
   - Add shared test vectors to guarantee Lua and Node.js produce identical routing results.
3. **Ingress reliability**
   - `WebSocket_Gate`: watch/poll backend cfg files for hot refresh; do not crash at startup when no backend exists; define multi-process/restart-safe replay semantics (shared cache or stronger single-use token); remove unused `isValidToken()` logic; add its own `node:test` suite.
   - `HAProxy_Gate/dynamic-backend`: debounce/batch add/update/delete changes into a single reload, write cfg files atomically, reduce repeated HUP; define TTL/probe semantics for offline nodes; fix the compose `haproxy-syncbackend` service that cannot reload HAProxy; add tests.
   - Fix stale/broken `mqtt-broker-nodejs` and `valkey` service definitions in the root compose so the documented startup flow works.
4. **Configuration and security baseline**
   - Replace hardcoded host IPv6, ports, Valkey addresses/TLS options, certificate paths, HAProxy socket, etc. with environment/config overrides; preserve compatible defaults.
   - Tighten TLS: enable CA verification where possible and remove default `rejectUnauthorized: false` / `insecure: true`; document secret mounting clearly.
   - Fix graceful shutdown: clear endpoint refresh timers, close sockets and Valkey connections, safely clean stale Unix sockets on startup.
5. **End-to-end verification**
   - Start a two-broker + Valkey test environment and verify cross-node same-Space publish/subscribe, cross-Space isolation, ingress routing consistency, and backend removal after node shutdown.

**Acceptance criteria**

- Between two broker nodes, clients in the same Space communicate and different Spaces have zero message leakage; cross-broker forwarding is no longer unconditional broadcast to all nodes.
- The same Space selects the same target backend via both HAProxy TCP and WebSocket ingress; routing test vectors match between Lua and Node.js.
- Backend add/update/delete take effect without manually restarting ingress; compose config validates and docs match reality.
- Configuration is externalizable and key TLS checks are on by default; unit and E2E tests pass.

---

### Phase 4 (Month 4, lowest priority / backlog): Protocol Boundary Cleanup, Observability, Ecosystem, and Optional Federation

**Goal**: handle all low-priority, long-term improvement, and ecosystem work; re-prioritize each item by community need and risk; do not block Phases 1–3.

**Work items**

1. **Protocol boundary and implementation cleanup**
   - State and enforce whitepaper non-goals: QoS 0 only; QoS 1/2, wills, retained messages, persistence, offline sessions, ownership transfer/key recovery are unsupported or explicitly rejected.
   - Clean up half-implemented paths: QoS 2 `PUBREC`/`PUBREL`/`PUBCOMP` must not leave clients hanging—either reject/downgrade clearly or implement the full state machine; remove misleading retain/dup handling; align README and whitepaper limitation text.
2. **Observability and operations**
   - Structured logging, log levels, health checks, and basic metrics (connections, publish/deny counts, cross-broker forwarding, Valkey status, certificate auth failure reasons).
   - Rate limiting, quota, and backpressure hooks (configured and published by node operators themselves); large-message/slow-consumer protection; stress tests and security scanning.
   - Basic CI: install dependencies, run each package's `node:test`, validate compose configs, static checks/formatting (if adopted).
3. **Compatibility certification and ecosystem governance**
   - Provide an OTMC conformance/interoperability test suite and `OTMC Compatible` certification checklist/tooling covering certificate chains, ACL extension, delegation tokens, re-authentication, and QoS 0 behavior.
   - Optional node registry schema/spec (voluntary registration of Broker ID, public key, capabilities, contacts, interop results); registration is not required.
   - Node operator guide and policy templates, security disclosure/CVE process, RFC and TSC/working-group document templates, multi-language documentation sync process.
4. **Optional federation (experimental)**
   - After Phases 1–3 stabilize, draft and implement an explicit optional federation spec and reference implementation: federation charter, cross-node Space routing, cross-node delegation and ACL expression, blacklist sharing, dispute/exit mechanisms, Space certificate and ACL export/migration.
   - Off by default; does not change the default "independent deployment, unrelated, no automatic federation" state.
5. **Clients, Dashboard, and prototype cleanup**
   - Improve JavaScript client/SDK docs and examples (three-layer certificates, embedded ACL, delegation, re-authentication); improve Dashboard UX and error messages.
   - Decide the fate of the `CXX_Broker` prototype: align it with the new protocol and keep it, or explicitly archive it; unify test scripts across `WebSocket_Gate` and other packages.
   - Clarify non-goals and scale boundaries (typically 10 devices per Space, recommended ceiling 100); add deployment, backup, monitoring, and migration guides.

**Acceptance criteria**

- Every backlog item has its own issue, priority, and acceptance criteria; items affecting core security do not start before Phases 1–3 are complete.
- Protocol behavior matches the whitepaper: unsupported MQTT features are predictably rejected/downgraded and never silently hang.
- Basic CI, metrics/health checks, and a conformance suite exist; optional federation remains an explicitly enabled experimental capability.
- Documentation and implementation stay in sync; README/whitepaper/plan remain consistent across all three languages.

## 4. Cross-Phase Dependencies and Risks

- **Phase dependencies**: Phase 1 certificate parsing, three-layer binding, and per-instance state refactoring are prerequisites for Phase 2 delegation/re-authentication; Phase 1's extension schema underpins Phase 2's delegation policy fields; Phase 3 cross-broker Space isolation depends on Phase 1's Space boundary definition.
- **Compatibility**: existing certificates may lack the ACL extension; Phase 1 must preserve fallback default subscription `{T}/#`; the ACL extension schema needs a version and migration notes.
- **Security regressions**: provide deployment examples before tightening MQTT ingress TLS verification so existing deployments do not break after upgrade (SpaceService HTTP stays open for registration with no auth changes).
- **Performance**: cross-broker targeted routing and file hot refresh need concurrency/load tests to avoid broadcast storms and frequent HAProxy reloads.
- **Non-goals reminder**: no public Broker/Valkey hosting, no public SLA, no ownership transfer/key recovery, no large-scale IoT; these are not planned deliverables.
