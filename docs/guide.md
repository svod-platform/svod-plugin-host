# Dynamic plugin integration and operations

## First package

This example declares a read-only query that returns one field. Match the query implementation to the manifest; the manifest by itself cannot implement the RPC.

```json
{
  "package": "example",
  "version": "0.1.0",
  "protocol": 3,
  "queries": [
    {
      "name": "records",
      "variant": "list",
      "version": 1,
      "inputs": {},
      "fields": {"label": "string"},
      "publish": true
    }
  ]
}
```

The executable implements the `Plugin` service from [the protocol](https://github.com/svod-platform/svod-plugin-protocol) and answers `records/list`, version 1, with a JSON array, for example `[{"label":"Sample"}]`. It must be executable on the host's target OS/architecture. Use the same package and release identifiers in the SDK handshake. A private query sets `publish: false`; its availability in other authorized contexts does not make it an HTTP extension route.

For a trusted preinstalled package put the files under `<root>/example/0.1.0/`. For an administrator-mediated ZIP install, ZIP the two files at archive root (and any declared event-schema JSON files, not a zip of the surrounding directory). The host limits ZIP requests to 128 MiB and uncompressed plugin binaries to 256 MiB. The administrator API only installs archives whose SHA-256 digest is allow-listed in the host-side file specified by `SVOD_PLUGIN_TRUST_FILE` (first whitespace-separated token on each line). Review the build and its digest before adding an entry; inspection may report an untrusted archive but installation rejects it. A known digest is not in itself proof that a package is safe.

| Administrator request | Effect |
|---|---|
| `POST /api/v1/plugin-host/archives/inspect` | Send ZIP bytes as `application/octet-stream`; inspect package, ZIP digest, required capabilities and optional permissions. |
| `PUT /api/v1/plugin-host/archives/{digest}?approve=host.native` | Send the **same ZIP** and explicitly approve the inspected capabilities/permissions. The minimal example above needs only `host.native`; additional capabilities must be approved when declared. |
| `GET /api/v1/plugin-host/packages/example/0.1.0/approval` | Read package digest and installation approval. |
| `PUT /api/v1/plugin-host/connections/demo` | Activate a connection with JSON body `{"package":"example","version":"0.1.0","settings":{}}`. |

Use an authenticated administrator session with the product's documented CSRF transport where applicable. These are HTTP request shapes, not a replacement for authentication. When upgrading, inspect the new version and preserve the previous package for rollback; do not overwrite running version files.

For an authorized user, `GET /api/v1/queries` discovers connection contracts and their revisions. `POST /api/v1/extensions/demo/records/list` accepts `{}` as the body; send `X-Svod-Revision` with the current connection contract revision from discovery. Handle `200` with result rows, `202` with a tracked job receipt, and `429` with `Retry-After`. Refetch discovery on a revision conflict instead of replaying a write blindly.

## Settings and process scope

A manifest's optional `config` contains `schema` (an object JSON Schema), `defaults`, `secrets`, `hot_reload`, `runtime_schema`, and optional `ui_form`. If omitted, the settings schema allows an empty object only. Keep real secret values out of the manifest and repository. Supply only editable non-secret settings through administrator endpoints; mount each declared secret as a nonempty regular file at `<root>/.secrets/<package>/<connection-id>/<secret-name>`. The runtime reads the exact file contents (no trimming). Update settings through the current UUID revision, for example `{"revision":"<current UUID>","settings":{"label":"New value"},"reset":[]}`.

Each host replica needs the same immutable package versions and secret mounts. PostgreSQL stores the connection state and revision; Redis supplies quota enforcement, not a substitute for PostgreSQL. The SDK clears the child environment, provides private socket variables, and runs in a temporary directory, so do not depend on inherited working-directory or environment settings. Its optional Linux cgroups control memory, task count and CPU but do not prevent filesystem or network access. Use an operating-system isolation boundary for untrusted workloads instead of native plugins.

The detailed API and deployment contracts below complement the example. Source entry points are [lib.rs](../src/lib.rs), [api.rs](../src/api.rs), [manifest.rs](../src/manifest.rs), [settings.rs](../src/settings.rs), and [archive.rs](../src/registry/archive.rs).

## Reference

Dynamic plugin management and query registry without a UI.

`PluginHost::core(root)` enables packages, gRPC, settings, process management, the registry, HTTP proxy, and OpenAPI. For files, add `svod_plugin_host::ObjectStoreGateway` (`object-store-gateway`). For iframes, connect `svod-plugin-host-ui` independently of the gateway.

Register `Box::new(svod_plugin_host::PluginHost::core(root))` after Auth, RBAC, Jobs PG, and EventBus. Use PostgreSQL. The host validates the manifest in `<root>/<package>/<version>` and launches the process via the SDK. The manifest must contain `"protocol": 3`; the binary must implement `svod.plugin.v3`.

`GET /plugin-host/packages` lists installed versions. `PUT /plugin-host/connections/{id}` creates a connection. `POST` is supported for `start`, `stop`, `restart`, `update`, `rollback`, and `reinstall`, and `DELETE` for the connection itself. For hot settings, send `PATCH` to `settings` with the revision from `GET`.

The host provides `LiveOpenApi`: `svod-host` adds the product document’s user-accessible operations and DTOs for active connections. Use `Connection::call` for interactive calls: it checks permissions against the registered contract. Packages run as the host user. Deploy only trusted builds.

## Trusted providers

Enable the `providers` Cargo feature and append `svod_plugin_host::providers::plugins("APP")` after the host. Replace `APP` with the product's environment prefix. Each pin has the form `connection_id@package_digest` using the installation receipt, not the ZIP checksum.

* `APP_OIDC_PROVIDER` requires `APP_OIDC_ISSUER`. The adapter supplies the OIDC configuration to the authentication module only while the issuer and pin match.
* `APP_MAIL_PROVIDER` requires `APP_MAIL_FROM` and `APP_MAIL_SMTP_HOST`. The email adapter passes letters to the private `deliver_mail` handler. It does not open SMTP connections.
* `APP_NOTIFICATION_PROVIDERS` accepts comma-separated pins. The package must declare `services.notification_sink: true`, require `host.notification_sink` at installation and report a private `deliver_notification` command over gRPC. Do not publish queries or commands. The system sends `{recipient, text}` and expects `null`. Jobs PG workers recheck the package, installation, revision and settings before delivery. A rejected job is never redirected to another channel.

Use the same pins and mounted secrets on all replicas. Keep login recovery available before changing the OIDC pin.

## Package permissions

Declare `permissions` in the manifest root, for example `[{"key":"integrations.stats.read","description":"Read reports"}]` for the `stats` package. Specify keys in the relevant operations. The server requires **all** listed permissions for the connection ID, in addition to the base permission.

| Operation | Base permission | Where to specify additional keys |
|---|---|---|
| Query variant | `queries.execute` | `queries[].required_permissions` |
| `refresh` command | `commands.execute` | `command_permissions.refresh` |
| UI | `plugin.ui` | `ui_permissions` |
| Object read | `blobs.read` | `blob_permissions["blobs.read"]`, likewise for `blobs.write` and `blobs.delete` |

An undeclared key, foreign prefix, or duplicate rejects the entire manifest. Without a permissions list, only an administrator can invoke the command. For other operations, no additional requirements means the base check still applies. Event publishing is checked separately. `GET /plugin-host/connections/{id}/services` shows an administrator the requirements for commands, UI, and objects.

The required ports are `Quotas` (Redis), `TrackedJobs` (Jobs PG), and `Directory`. Replicas compare the connection revision against PostgreSQL. Access to inherited jobs is separate from access to the user-request queue. Per-user, per-connection, and shared-resource limits are checked atomically in Redis. An administrator reads and changes them using `GET` and `PUT /plugin-host/limits/{connection}`. `*` sets values for connections without individual configuration.

A public request returns rows (`200`) or a job ID (`202`) if it cannot be executed immediately. If the queue is full or the source responds with `429`, the host returns `429` and `Retry-After` in seconds. The plugin passes the delay through `svod_plugin_sdk::rate_limited`. `ResourceExhausted` by itself does not mean the source rate-limited the calls.

`POST /plugin-host/jobs` runs a saved query. For pagination, declare `cursor` as an optional string and return one row with an `items` array and a `next` field of type `{"nullable":"string"}`. End iteration with an explicit `null`. For batch loading, declare `query_batch: true`. The owner receives progress through `jobs.changed` and reads the status using `GET /plugin-host/jobs/{id}`. Pages at `/pages/{page}` are numbered from zero. Cancel and retry using `POST /cancel` and `POST /retry` relative to the same job.

`ingest_command` specifies a command from `services.commands` that accepts pages from another connection. The handler must distinguish retries by `job` and `page`: the worker may lose its lease between receiving a page and writing the checkpoint. The sender passes `source`, `rows`, `last`, and user-defined `context`. Read and write permissions are checked independently.

With `object_store: true`, keys are available at `/plugin-host/connections/{id}/blobs/{key}` with separate `blobs.read`, `blobs.write`, and `blobs.delete` permissions. The write limit is 1,046,528 bytes.

## Integration services

A read-only plugin may omit `services`. Example for a plugin with commands and handlers:

```json
{
  "services": {
    "requires": {"local": {"package": "runtime_info", "version": "^0.2"}},
    "consumes": [{"connection": "local", "name": "runtime", "variant": "by_label", "version": 1}],
    "commands": ["submit"],
    "command_contracts": {
      "submit": {
        "version": 1,
        "input": {"type":"object","required":["id"],"properties":{"id":{"type":"string"}},"additionalProperties":false},
        "output": {"type":"object","required":["accepted"],"properties":{"accepted":{"type":"boolean"}},"additionalProperties":false}
      }
    },
    "jobs": ["index"],
    "storage": {"migrations": [{"version": 1, "create": ["records"]}]}
  }
}
```

Each command needs a versioned input and output schema in `services.command_contracts`. The host validates inputs before dispatch and results before returning them. A result validation failure does not undo a write. Do not retry a write solely because its response failed validation. For an existing package, publish a new version with its contracts rather than editing a pinned installation.

`requires` checks the package and version range; `consumes` authorizes calls to a specific contract. Install the provider first. It cannot be stopped or replaced in a way that breaks an active consumer. A subscription to its own event may be declared at activation. The host rejects cycles in required dependencies.

For a replaceable dependency, declare `services.imports` instead. For example, `"processor":{"package":"transform","version":"^0.1","queries":["transforms.apply"],"commands":["apply"]}` imports a provider whose `services.exports` includes those queries and commands. An administrator reads `GET /plugin-host/connections/{id}/bindings` and replaces the map with `PUT` and `{"revision":0,"bindings":{"processor":"primary"}}`. Use the latest revision. A newly installed target with the same name needs a fresh binding. A package that imports operations requires `host.invoke` at installation.

Grant the caller's `plugin:<instance UUID>` subject `queries.execute` or `commands.execute` on the target and the permissions listed by the operation. For interactive calls the initiating user needs those grants too. Event and job callbacks run only with the installed service's grants. A query handler cannot submit a command.

`GET /operations` and `GET /operations/providers` list authorized command contracts and providers. Append `/{connection}/{name}/{version}` to `/operations` to describe a command. POST `/validate` with `payload` to check the input schema, or `/dry-run` with `payload`, `revision` and `idempotency_key` to prepare an execution without calling the plugin. For `services.exports.confirm` commands a person must approve the preview. Send the returned `confirmation` with the same inputs to `/execute` or `/submit` within five minutes. The direct command route rejects those operations.

`/submit` returns a tracked Jobs PG ID. Use `GET /operations/runs/{id}` or `POST /operations/runs/{id}/cancel`. Reuse the same key and mode after a lost response. An identical completed call returns the previous result. A conflicting request returns HTTP 409. An ambiguous delivery cannot safely be retried: reconcile the external state first. Cancellation does not roll back external side effects.

An administrator can opt their workflow version into an interval or a root event with `PUT /plugin-host/automations/{uuid}`. The owner and workflow revision are checked on dispatch and continuation. `GET /plugin-host/automations` lists the owner's rules and latest job IDs. Workers execute through the workflow queue. To fire intervals, register the `plugin-host.automation.tick.v1` schedule in the product and run a scheduler.

`services.workflow: true` gives a trusted orchestrator access to the registry and GraphQL on behalf of the operator. Enable it only for packages with their own storage and commands. Personal results from these packages must not be published to the shared history. A query can inspect the owner’s context, but only a user command can call the source or write data.

A snapshot receiver declares `services.snapshot_sink: true`, `ingest_command: "ingest"`, and the `begin`, `ingest`, `publish`, and `abort` commands. The host checks the operator’s permissions and does not accept other commands through this channel. Changes to permissions or connection revisions change `access`: previously prepared data cannot be written in the new context.

An administrator can inspect `GET /plugin-host/connections/{id}/services` and execute `POST /plugin-host/connections/{id}/commands/{name}` with JSON. Internal reads from a command or query run with the initiator's permissions. Background handlers do not receive these permissions. Jobs can use their own collections. An event handler can additionally publish the next typed event with an idempotency key and a separate permission. The command and handlers require the SDK's `Handlers` service.

`GET /events/definitions` returns sources and contracts available through `events.subscribe`. The `services.publishes` and `services.subscribes` fields are rejected. Declare a top-level `events` block and pass a version and non-empty idempotency key to `publish_event`.

```json
{
  "events": {
    "publishes": [
      {"type":"user.indexed","version":1,"schema":{"type":"object","required":["uid"],"properties":{"uid":{"type":"string"}}}}
    ],
    "subscribes": [
      {"source":"svod.auth","type":"user.created","version":1,"handler":"on_user_created"}
    ]
  }
}
```

`source` specifies a connection ID or the name of a static `svod.*` source. In `schema`, you can specify the name of a JSON file in the package root. Nested paths, symbolic links, and external `$ref` are prohibited. Schema files may total up to 256 KiB and are included in the package checksum. To change a schema, increment the event version. If you changed files in a stopped installation and the old schema can no longer be validated, publish a new package version and update it while preserving the previous version.

To subscribe, assign the `plugin:<installation UUID>` role with `events.subscribe` on the source. Publishing the next event from a handler requires `events.publish` on its own connection. A new installation gets a different UUID and does not inherit assignments. Access is checked when selecting a recipient and before RPC. The chain allows eight hops.

The PostgreSQL schema is tied to the installation UUID, not the connection name. `create` declares collections; `rename` changes their logical names. For example, append `{"version":2,"rename":[{"from":"records","to":"entries"}]}` to `migrations`. Start at 1 with no gaps. Applied steps cannot be changed. Reverting to a previous list does not delete data. When a connection is deleted, its schema remains in the database; a new connection with the same name gets a different schema.

The key must be 1 to 256 bytes; the JSON value can be up to 32 KiB. `list` returns up to 100 rows and may shorten the page to meet the gRPC limit. Use a cursor to continue, not the number of rows returned. Do not pass PostgreSQL connection parameters or SQL to execute to the plugin.

The host limits the call tree to one budget of 64 callback RPCs and eight hops between plugins. When changing the argument type, result, or relationship, change the request version. For dependent clients, publish the new variant alongside the old one first.

## Integration testing

See [build prerequisites](../README.md#develop) for the default test suite. PostgreSQL-backed tests marked `#[ignore]` need a disposable test database (set `SVOD_TEST_DATABASE_URL`; some tests also accept `TEST_DATABASE_URL`). Some require CREATE SCHEMA permission, and process/settings integration tests require a compatible `runtime_info` fixture under `SVOD_PLUGIN_ROOT`. The upgrade test additionally needs `SVOD_TEST_RUNTIME_INFO_UPGRADE`. The repository does not include that binary fixture. Do not direct these tests at a deployed product database or run all ignored tests before provisioning their fixtures.
