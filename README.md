# Authika Rust backend SDK

This crate checks sign-ins of one Authika realm. Use Rust 1.88 or newer with a C
toolchain. It is a pre-release without a human security review, so do not use it
for real identities yet.

```toml
[dependencies]
authika = { path = "../authika-rust" }
```

## Sign in

```rust,no_run
# fn example(handle: &str, query: &str) -> Result<(), authika::Error> {
use authika::Client;

// Once per realm, from trusted configuration. Clones share the key cache.
let client = Client::new("https://login.example.com/realms/demo", "web")?;
let app = client.sign_in("https://app.example.com/callback").build()?;

// Login route: remember the handle for this browser and redirect to the URL.
let start = app.start()?;

// Callback route: pass the handle and the raw query of the request.
let session = app.finish(handle, query)?;
println!("{} at {}", session.identity().subject(), session.identity().issuer());

let access_token = session.refresh()?;
session.sign_out()?;
# Ok(())
# }
```

- Keep the handle in an `HttpOnly`, `Secure`, `SameSite=Lax` cookie or in the server-side
  session. It ties the callback to the browser that started it.
- `finish` uses up the sign-in, even when it fails. Start again after any error.
- A failed refresh ends the session, because the issuer may already have used up
  the token. Simultaneous calls share one request.
- Save the session on the server after every refresh and protect it like a
  password. Only one process may refresh it at a time.
- Sign-out ends local access at once. `Error::Unavailable` then means that the issuer
  did not confirm it.
- `store` takes a shared store with an atomic `take` when several processes run.
  The default `MemoryStore` keeps up to 10000 pending sign-ins for ten minutes.
- `client_secret` authenticates an application that has a secret. `scope` starts
  with `openid`, the default.

## Check tokens yourself

Use this when other code handles the redirect and the code exchange.

```rust,no_run
# fn example(nonce: &str, id_token: &str, access_token: &str) -> Result<(), authika::Error> {
use authika::Client;

// Once per realm, from trusted configuration. Clones share the key cache.
let client = Client::new("https://login.example.com/realms/demo", "web")?;

// At authorization start. Keep it with the server-side transaction.
let login = client.login(nonce)?;

// In the callback, after checking state, issuer and PKCE.
let identity = login.complete(id_token, access_token)?;
println!("{} at {}", identity.subject(), identity.issuer());
# Ok(())
# }
```

Use both the issuer and the subject for the account key. `complete` checks the ID
token first. Only then does it send the access token to the issuer and require
the same person. `Client::user_info` checks again later that the session is alive.

- `Error::Denied` means that the sign-in is invalid, `Error::Unavailable` that
  the issuer gave no usable answer. Start a new authorization after either.
- `complete` consumes the login, so reusing it does not compile. Creating a new
  login from an old nonce defeats this. Replicas need a shared store that
  consumes each transaction atomically.

| `Client::builder` option | Meaning |
| --- | --- |
| `timeout` | Limit for each whole request, three seconds by default and at most ten |
| `trusted_keys` | JWKS with one to three keys, which replaces the lookup at the issuer |

The issuer needs HTTPS with a certificate from a public authority. HTTP works
only on `127.0.0.1` and `[::1]`. The endpoints come from the discovery document.
They are read once and must lie below the issuer. Requests use no redirects,
proxies or retries.

ID tokens need RS256, the exact issuer, a sole audience, the nonce, a subject and
a lifetime of at most 300 seconds. Issue times up to 60 seconds ahead are
accepted, because clocks differ. The shared rules are in the
[SDK contract](https://github.com/authika-io/authika/blob/main/docs/sdk-contract.md).

Keys are cached for 60 seconds. Lookups start at most every five seconds, also
for unknown key IDs, and concurrent callers share one. All keys of a rotation
are accepted. An outage leaves unexpired keys usable, and an empty or malformed
key set clears the cache at once, so sign-in fails closed. A revoked key can stay
trusted for up to 60 seconds when nothing triggers a lookup.

`Client::demo` accepts only the two
[synthetic issuers](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md)
on port 8081 with their web clients.

## Machine clients

A service without a person gets its own access tokens, and an API checks the
tokens of its callers. In both cases the audience is the client ID of your own
service. So far only the
[synthetic issuer](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md)
offers this, not the sign-in service.

```rust,no_run
# fn example(issuer: &str, client_secret: &str, api_secret: &str, header: &str) -> Result<(), authika::Error> {
use authika::Client;

let service = Client::new(issuer, "east-service")?;
let tokens = service.service_tokens(client_secret, "demo.read")?;
let access_token = tokens.get()?;

let inspector = Client::new(issuer, "east-inspector")?.inspector(api_secret)?;
let caller = inspector.authorize(header, "demo.read")?;
println!("{:?}", caller.client_id);
# Ok(())
# }
```

- `get` keeps the token until 30 seconds before it expires, or half of a
  shorter life. Simultaneous calls share one request. An outage leaves an unexpired token usable, and a
  failed request is repeated after five seconds at the earliest.
- `authorize` checks the `Authorization` header and one scope. `inspect` only
  returns what the issuer says about a token: active, client ID and scopes.
- `Error::Denied` means that the token or scope is missing. `Error::Unavailable` means that
  the issuer gave no clear answer, so grant nothing. Refused credentials of the
  API itself also count as unavailable.
- Inspections are never cached, so a revocation counts at once.

## Tokio

Calls block. With the `async` feature, use the same operations from Tokio.

```rust,no_run
# async fn example(nonce: &str, id: &str, access: &str) -> Result<(), Box<dyn std::error::Error>> {
use authika::{asynchronous, Client};

let client = Client::new("https://login.example.com/realms/demo", "web")?;
let client = asynchronous::Client::from(client);
let identity = client.login(nonce)?.complete(id, access).await?;
# Ok(())
# }
```

`asynchronous::Admin` is made from an `Admin` in the same way, and
`users.all(100).next().await` walks over the records. Requests run on Tokio's
blocking pool. Dropping a future does not stop work that has started: a key lookup
still serves others, and an admin write may have been applied.

## axum

The `axum` feature adds routes and an extractor for signed-in people.

```rust,no_run
# fn example(sign_in: authika::SignIn) -> Result<axum::Router, authika::Error> {
use authika::axum::{Options, SignedIn, WebSignIn};
use axum::{routing::get, Router};

async fn home(SignedIn(session): SignedIn) -> String {
    session.identity().subject().to_owned()
}

let auth = WebSignIn::new(sign_in, Options::default())?;
let app = Router::new().route("/", get(home)).merge(auth.routes()).with_state(auth);
# Ok(app)
# }
```

- The routes are `/login`, the path of the redirect URI and `/logout`, which accepts only POST.
  An application with its own state implements `FromRef` for `WebSignIn`.
- `SignedIn` sends browsers without a session to `/login` and answers everyone
  else with 401. A refused sign-in is 403, an unavailable issuer 503.
- The browser gets a new random ID for every session. The cookies are `HttpOnly` and
  `SameSite=Lax`, and with an HTTPS redirect URI also `Secure` and bound to the host.
- Sessions with their tokens stay on the server for one hour at most (`lifetime`).
  A sign-out elsewhere takes effect here only after that. `user_info` checks at once.
- Do not refresh the session of the extractor, because other requests can use the same one.
- Several processes need a shared `SessionStore` and a shared `TransactionStore`.
- Sites below the same domain can still send a sign-out for a visitor, because
  `SameSite` does not separate them.

A complete server is in `examples/web.rs`.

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
- `Admin::builder` takes a `timeout` and a `retry_delay`. They default to three
  seconds per request and 100 ms before the second attempt.
- `AdminError::code` is `invalid`, `unauthorized`, `denied`, `not_found`, `conflict`,
  `unavailable` or `invalid_response`.

Endpoint, limits and error codes come from the generated contract file. Change
the [specification](https://github.com/authika-io/authika/tree/main/api)
and regenerate it instead of editing that file.

## Dependencies

- `jsonwebtoken` 12 with AWS-LC verifies signatures, as in the Authika issuer.
- `ureq` 3 with rustls and AWS-LC sends requests.
- `base64` decodes token headers and key sizes.
- `tokio` is used only with the `async` feature and `axum` only with its own.
- `serde` and `serde_json` read the answers.

## Tests and limits

Run `cargo test --all-features` and
`cargo clippy --all-targets --all-features -- -D warnings`. Tests need
OpenSSL on PATH to generate disposable keys. `cargo run --example live` and
`cargo run --example live_admin` read synthetic input from the Authika runner.

`cases` runs the cases that all backend SDKs share, and `flow` whole sign-ins.

A human security review remains a prerequisite for broader use.

## Plugin developers

Use the separate [guest crate](plugin/README.md) to build WebAssembly event
filters. It has its own manifest and lockfile, independent of the HTTP client.
