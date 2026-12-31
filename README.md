# MyScoutee Registry

The Registry lets independent, compatible applications join a shared operator
network without surrendering their brand, infrastructure, community, business,
or data. It records participation and deployment contributions, providing an
accounting basis if participants pursue a future acquisition, merger, or other
exit. Participation is optional, and clients need only implement the Registry
protocol—not use MyScoutee.

## Downloads

### Manuals

| Manual | Document version | Applies to | PDF |
|---|---:|---:|---|
| Operations Manual | 1.0.0 | MyScoutee 1.0.0 | [PDF](guides/publication/manuals/MyScoutee_Registry_Operations_Manual_v1.0.0_EN.pdf) |
| Protocol Developer Manual | 1.0.0 | MyScoutee 1.0.0 | [PDF](guides/publication/manuals/MyScoutee_Registry_Protocol_Developer_Manual_v1.0.0_EN.pdf) |
| MCP User Guide | 1.0.0 | MyScoutee MCP / client 1.6.0 · MSC-119 | [PDF](https://raw.githubusercontent.com/fssrepository/myscoutee/master/guides/manuals/MyScoutee_MCP_User_Guide_v1.0.0_EN.pdf) |

The Registry source/container release is
[**1.3.0**](https://github.com/users/fssrepository/packages/container/myscoutee-registry/1304038403).
The Registry manuals retain their own document versions. The MCP User Guide
covers the MyScoutee application's AI connections and operator statistics;
its software scope is separate from the Registry protocol.

## Source layout

The module root contains the executable entry point, `main.go`. Application
packages live under `registry/`: `cli` handles commands, `app` assembles the
runtime, `httpapi` exposes HTTP, `service` owns business operations, and
`store/sqlite` implements persistence. Protocol and identity packages remain
separate packages in the same hierarchy.

Build or run from the repository root:

```sh
go build -o build/registry .
go run . version
go test ./...
```

## Compose environments

The standalone development/demo Registry starts explicitly and does not restart
on host boot or container failure:

```sh
docker compose -f compose.dev.yaml up -d --build
```

Plain `docker compose` uses the same development model through `compose.yaml`.
The demo scope, demo database/key paths and existing `registry-demo-data` volume
are preserved. A provisioned development key can still be supplied with:

```sh
REGISTRY_PROVISIONED_KEY_PATH=/absolute/path/registry-signing-key.pem \
  docker compose -f compose.dev.yaml -f compose.provisioned-key.yaml up -d --build
```

For standalone E2E, use the disposable project with its own database, signing
key, VOPRF keyring and volume:

```sh
docker compose -f compose.e2e.yaml up -d --build
# Only this disposable E2E project's state is removed:
docker compose -f compose.e2e.yaml down --volumes
```

E2E uses `myscoutee-registry:1.3.0-e2e` (`REGISTRY_E2E_IMAGE` override),
`restart: "no"`, and loopback port 18081 (`REGISTRY_E2E_PORT` override).
It requires Docker Compose 2.24.4 or later for the explicit port-list override.
Its `myscoutee-registry-e2e_registry-e2e-data` volume is separate from the dev
volume and production bind mount. The repository entrypoints use separate
projects: existing `myscoutee-registry` for dev, `myscoutee-registry-e2e` for
E2E, and `myscoutee-registry-prod` for production.

Production uses the existing packaged Registry + Nginx model, with demo seeding
disabled, its production state/TLS configuration and `restart: unless-stopped`:

```sh
docker compose --env-file /etc/myscoutee-registry/registry.env \
  -f compose.prod.yaml up -d
```

`compose.prod.yaml` includes `config/packaging/compose/compose.yaml`; it does not define
a second production stack. Prepare the packaged images, production environment
and TLS material using the [production packaging instructions](guides/development/reference/packaging.md).
Do not use the development `.env.example` as production configuration. Installed
packages continue to use their existing `systemctl`/`registry-compose.sh` route.
Use the same environment file and `-f` selection for later lifecycle commands.
The backend's integrated dev/E2E stack continues to use its own Compose files.

Shared release and client mechanisms are pinned under `config/packaging`.

```sh
npm --prefix config/packaging ci --ignore-scripts
npm --prefix config/packaging run release -- build-production
npm --prefix config/packaging run release -- package-production
npm --prefix config/packaging test -- --list
```

Public configuration and Docker build contexts stay in `config/packaging`;
release artifacts use `build/build/packaging/dist`. The application repository owns the
[Registry process and operator flows](../myscoutee/tests/e2e/README.md#local-service-restarts).
