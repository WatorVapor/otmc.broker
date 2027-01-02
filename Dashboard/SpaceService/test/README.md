# SpaceService tests

Run inside `node:26` (the host usually has no Node):

```bash
npm install   # first run
npm test      # or ./run.test.bash
```

| File | What it covers |
| --- | --- |
| `app.test.mjs` | Route/validation/error behaviour of `app.mjs` over a real HTTP server and real temp dirs, including PoW challenge issuance, verification, single-use replay rejection, expiry and the in-memory cap. `node:child_process` is mocked, so `openssl` is never executed and no certs/CA key/serial file are needed. |
| `sign_openssl.test.mjs` | End-to-end signing with the real `openssl` binary against a throwaway CA generated in a temp dir. Skipped automatically when `openssl` is unavailable. |

The suite needs the `--experimental-test-module-mocks` flag (already set in
`package.json`) because `app.test.mjs` mocks `node:child_process`.

## Deployed REST API tests (Python/pytest)

`test-space.py` runs against the deployed dashboard API
(`https://otmc-dashboard.wator.xyz/api/v1/space`) using `requests` and
`pytest`, and uses `cryptography` to generate a fresh CSR and verify the issued
certificate. Run it with the `dash-space-test` service (image
`python:3.11-slim-bullseye`) from this directory (or use `-f` from anywhere):

```bash
docker compose run --rm dash-space-test
```

Override the target with `SPACE_API_BASE_URL`, for example:

```bash
SPACE_API_BASE_URL=https://example.test/api/v1/space \
  docker compose run --rm dash-space-test
```

## GitHub Actions CI

`.github/workflows/spaceservice-test.yml` runs on pushes/PRs touching
`Dashboard/SpaceService/**` (and via manual `workflow_dispatch`):

- `node-tests`: `npm install` + `npm test` in `Dashboard/SpaceService`
  (`app.test.mjs` and `sign_openssl.test.mjs`, Node 26 on `ubuntu-26.04`).
- `rest-api-tests`: generates a throwaway `client-broker-inter` CA in a temp
  dir, starts a local `createApp()` HTTP server on `127.0.0.1`, and runs
  `pytest -v -p no:cacheprovider test-space.py` against it with
  `SPACE_API_BASE_URL` set automatically (no production server is touched).
  To run the Python tests against a deployed URL instead, trigger the
  workflow manually and fill in `space_api_base_url`.
