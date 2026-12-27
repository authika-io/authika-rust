# Authika event filter SDK

Use this crate in a Rust 2021 cdylib. From a checkout of authika-rust, set
`authika-plugin = { path = "../authika-rust/plugin" }` in your guest's
dependencies. Cargo fetches the pinned Authika contract source and builds
only the dependency-free contract and guest adapter. No server is required.

Implement `Filter` as in [minimal.rs](examples/minimal.rs), then export one
`Guest`. A projection exposes the event kind and existing text attributes.
Replace or remove values only. Propagate rejection with `?`. Never log an
event or retain it between calls. Use synthetic values in native tests.

Run from this directory with Rust 1.100.1 and Node 22 or newer.

```sh
cargo test --locked
rustup target add wasm32-unknown-unknown
cargo build --locked --release --example minimal --target wasm32-unknown-unknown
node verify.mjs
```

The check loads only the example built here. It requires API 1, schema 1,
zero imported capabilities and a 4096-byte limit. It tests failure followed
by recovery and exact redacted output for two synthetic realms. Native tests
cover rejected attribute creation and concurrent projections.

Do not pass third-party modules to this check. Production isolation requires
the [reviewed host](https://github.com/authika-io/authika/blob/main/docs/plugin-runtime.md)
to authorize each event, verify signatures, enforce quotas and discard failed
outputs. No registry approval, package publication or deployment is implied.
