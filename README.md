# SVOD Plugin Host

Run native integration plugins as separate processes, discover their versioned query and command contracts, and expose authorized operations through a product's HTTP API. This is the headless dynamic-plugin runtime for [SVOD](https://github.com/svod-platform). It is not the Axum application host itself.

## What it provides

- Installation, validation, activation, update, rollback and health supervision of versioned native packages.
- A live query registry, per-connection authorization, settings revisions and OpenAPI contributions.
- Tracked query jobs, typed commands, inter-plugin callbacks, events and installation-scoped PostgreSQL storage.
- Optional object-store gateway and optional adapters for trusted identity, mail and notification providers.

The host starts one process per active connection on a private Unix-domain socket. Packages are trusted native executables, not sandboxed code. The optional [Plugin Host UI](https://github.com/svod-platform/svod-plugin-host-ui) supplies a browser runtime independently of object storage.

## Integrate into a product

Use compatible source checkouts in adjacent directories, as recorded in [Cargo.toml](Cargo.toml). The current package uses kernel 0.4, RBAC 0.1, SDK and protocol 0.2 (wire protocol v3). Optional feature `providers` also uses Auth 0.5 and Notifications 0.4.

```toml
svod-plugin-host = { version = "0.1", path = "../svod-plugin-host" }
```

Append the following to the `Vec<Box<dyn Plugin>>` in your product's `plugins()` implementation, alongside the plugins providing the required ports:

```rust
Box::new(svod_plugin_host::PluginHost::core("/srv/svod/plugins"))
```

The runtime needs PostgreSQL-backed `HostStorage`, `Session`, `JobQueue`, `TrackedJobs`, `EventBus`, `Quotas` and `Directory`, plus RBAC. Register and configure Auth, RBAC, Jobs PG, EventBus and Redis quotas in the product; the storage pool is not optional. Add `Box::new(svod_plugin_host::ObjectStoreGateway)` only if you need the object API.

## Install a package

Build an actual [SDK](https://github.com/svod-platform/svod-plugin-sdk) implementation. Place the executable named `plugin` and `manifest.json` in the versioned directory, or submit the ZIP archive through the administrator installation API:

```text
/srv/svod/plugins/
  example/
    0.1.0/
      manifest.json
      plugin
```

The package ID, semantic version, and protocol in the manifest must match the binary's handshake. See the [integration and operational guide](docs/guide.md) for a manifest and request example, API paths, capability approvals, settings, authorization, and callback contracts.

## Develop

From a parent directory, check out sibling repositories at compatible revisions. Include `svod-kernel`, `svod-tracing`, `svod-plugin-rbac`, `svod-plugin-sdk`, `svod-plugin-protocol`, `svod-plugin-auth`, and `svod-plugin-notifications`; these are local path dependencies, including the optional provider dependencies. Use Rust stable (edition 2024), the native PostgreSQL development libraries required by the dependency graph, and `protoc`.

```sh
cargo test --manifest-path svod-plugin-host/Cargo.toml --locked
cargo test --manifest-path svod-plugin-host/Cargo.toml --locked --features providers
```

## Documentation

- [Installation, configuration, authorization, and runtime reference](docs/guide.md)
- [Protocol](https://github.com/svod-platform/svod-plugin-protocol)
- [SDK](https://github.com/svod-platform/svod-plugin-sdk)
- [Application host](https://github.com/svod-platform/svod-host)

See the [SVOD workspace setup and dependency map](https://github.com/svod-platform/.github/blob/main/docs/workspace.md) for the full source checkout.

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.

Applications built on SVOD may optionally include the attribution **Powered by SVOD**.
