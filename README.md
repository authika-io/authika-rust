# Authika Rust backend SDK

This pre-release crate supports the
[synthetic Authika issuer](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md)
on an isolated developer machine ([#154](https://github.com/authika-io/authika/issues/154)).
Use Rust 1.88 or newer with a C toolchain. Anyone with local access can obtain
a demo identity, so never use these identities for real access control.

```toml
[dependencies]
authika = { path = "../authika-rust" }
```

## Sign-in

```rust,no_run
# fn example(nonce: &str, id_token: &str, access_token: &str) -> Result<(), authika::Error> {
use authika::Client;

// Once per realm. Clones share the key cache.
let client = Client::demo("http://127.0.0.1:8081/east", "east-web")?;

// At authorization start. Keep it with the server-side transaction.
let login = client.login(nonce)?;

// In the callback, after checking state, issuer and PKCE.
let identity = login.complete(id_token, access_token)?;
println!("{} at {}", identity.subject(), identity.issuer());
# Ok(())
# }
```

`complete` consumes the login, so reusing it does not compile. Creating a new
login from an old nonce defeats this. Replicas need a shared store that
consumes each transaction atomically.

The client checks RS256, key ID, issuer, the sole audience, nonce, subject,
issue time and a lifetime of at most 120 seconds. Only then does it send the
access token to the realm's UserInfo route and require the same subject.
`Client::user_info` repeats that check for a live session. `Error::Denied`
means the sign-in is invalid and `Error::Unavailable` that the issuer gave no
usable answer. Start a new authorization after either.

Keys are cached for 60 seconds. Lookups start at most every five
seconds, also for unknown key IDs, and concurrent callers share one. Both keys
of a rotation are accepted. An outage leaves unexpired keys usable, and an
empty or malformed key set clears the cache at once, so sign-in fails closed.
A revoked key can stay trusted for up to 60 seconds when nothing triggers a
lookup.

Calls block for up to three seconds per request. Use your runtime's blocking
pool, such as `tokio::task::spawn_blocking`, from asynchronous code.

## Admin client

The client manages users and clients of one realm in the
[administration example](https://github.com/authika-io/authika/blob/main/docs/m1-admin.md)
on port 8082. Read the credential from a protected file and never log it.

```rust,no_run
# fn example(credential: &str) -> Result<(), authika::AdminError> {
use authika::Admin;

let users = Admin::new("east", credential)?.users();
let record = users.create("alice", "demo")?;
users.disable("alice", &record.version)?;
for user in users.all(100) {
    println!("{}", user?.id);
}
# Ok(())
# }
```

- Use the narrowest credential. `east-view` can only read. The platform
  operator and credentials of other realms are refused before any request.
- Pages hold up to 100 records in ID order. A page that does not advance is
  rejected, so iteration always ends.
- Reads and listings are tried at most three times with a short backoff.
  Writes are sent once. After `unavailable` a write may
  have been applied, so read the record before trying again.
- `AdminError::code` is `invalid`, `unauthorized`, `denied`, `not_found`, `conflict`,
  `unavailable` or `invalid_response`.

Endpoint, limits and error codes come from the generated contract file. Change
the [specification](https://github.com/authika-io/authika/tree/main/api)
and regenerate it instead of editing that file.

## Dependencies

- `jsonwebtoken` 12 with AWS-LC verifies signatures, as in the Authika issuer.
- `ureq` 3 sends requests, without TLS, proxies, pooling or redirects.
- `serde` and `serde_json` read the answers.

## Tests and limits

Run `cargo test` and `cargo clippy --all-targets -- -D warnings`. Tests need
OpenSSL on PATH to generate disposable keys. `cargo run --example live` and
`cargo run --example live_admin` read synthetic input from the Authika runner.

Production issuers, TLS, durable transactions and human security review are
outside this demo.

## Plugin developers

Use the separate [guest crate](plugin/README.md) to build WebAssembly event
filters. It has its own manifest and lockfile, independent of the HTTP client.
