use crate::{
    contract,
    http::{Failure, Reply, Request, Transport},
    Admin, AdminError, Client, Entry, Error, Identity,
};
use jsonwebtoken::{encode, jwk::Jwk, Algorithm, EncodingKey, Header};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    process::Command,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const EAST: &str = "http://127.0.0.1:8081/east";
const VERSION: &str = "00000000-0000-4000-8000-000000000001";

type Handler = dyn FnMut(&Request) -> Result<Reply, Failure> + Send;

/// Answers through a replaceable closure and records every request.
#[derive(Clone)]
struct Fixture {
    handler: Arc<Mutex<Box<Handler>>>,
    log: Arc<Mutex<Vec<Request>>>,
}

impl Fixture {
    fn new(handler: impl FnMut(&Request) -> Result<Reply, Failure> + Send + 'static) -> Self {
        Self {
            handler: Arc::new(Mutex::new(Box::new(handler))),
            log: Arc::default(),
        }
    }
    fn answer(&self, handler: impl FnMut(&Request) -> Result<Reply, Failure> + Send + 'static) {
        *self.handler.lock().unwrap() = Box::new(handler);
    }
    fn count(&self, suffix: &str) -> usize {
        let log = self.log.lock().unwrap();
        log.iter().filter(|r| r.url.ends_with(suffix)).count()
    }
}

impl Transport for Fixture {
    fn send(&self, request: Request) -> Result<Reply, Failure> {
        let reply = (self.handler.lock().unwrap())(&request);
        self.log.lock().unwrap().push(request);
        reply
    }
}

fn ok(body: impl ToString) -> Result<Reply, Failure> {
    Ok(Reply {
        status: 200,
        body: body.to_string().into_bytes(),
    })
}

struct Signer {
    kid: &'static str,
    key: EncodingKey,
    jwk: Value,
}

fn signer(kid: &'static str) -> Signer {
    let pem = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .expect("OpenSSL required")
        .stdout;
    let key = EncodingKey::from_rsa_pem(&pem).unwrap();
    let mut jwk = Jwk::from_encoding_key(&key, Algorithm::RS256).unwrap();
    jwk.common.key_id = Some(kid.into());
    let jwk = serde_json::to_value(jwk).unwrap();
    Signer { kid, key, jwk }
}

fn unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

impl Signer {
    fn token(&self, change: Value) -> String {
        let mut claims = json!({"iss": EAST, "aud": "east-web", "sub": "east-alice",
            "nonce": "nonce", "iat": unix(), "exp": unix() + 120});
        for (name, value) in change.as_object().unwrap() {
            claims[name] = value.clone();
        }
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(self.kid.into());
        encode(&header, &claims, &self.key).unwrap()
    }
}

fn access() -> String {
    "a".repeat(43)
}

/// Serve a key set and a matching subject.
fn issuer(keys: Value) -> impl FnMut(&Request) -> Result<Reply, Failure> + Send {
    move |request| match request.url.strip_prefix(EAST) {
        Some("/keys") => {
            assert!(request.bearer.is_none());
            ok(&keys)
        }
        Some("/userinfo") => {
            assert_eq!(request.bearer.as_deref(), Some(access().as_str()));
            ok(json!({"sub": "east-alice"}))
        }
        _ => panic!("unexpected route"),
    }
}

struct Setup {
    client: Client,
    http: Fixture,
    now: Arc<Mutex<Instant>>,
}

impl Setup {
    fn new(keys: Value) -> Self {
        let http = Fixture::new(issuer(keys));
        let now = Arc::new(Mutex::new(Instant::now()));
        let clock = now.clone();
        let client = Client::with(EAST, "east-web", http.clone(), move || {
            *clock.lock().unwrap()
        })
        .unwrap();
        Self { client, http, now }
    }
    fn login(&self, token: &str) -> Result<Identity, Error> {
        self.client.login("nonce")?.complete(token, &access())
    }
    fn advance(&self, seconds: u64) {
        *self.now.lock().unwrap() += Duration::from_secs(seconds);
    }
}

#[test]
fn verifies_a_login_and_shares_keys_between_threads() {
    let key = signer("one");
    let setup = Setup::new(json!({"keys": [key.jwk]}));
    let token = key.token(json!({}));
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                let identity = setup.login(&token).unwrap();
                assert_eq!(
                    (identity.issuer(), identity.subject()),
                    (EAST, "east-alice")
                );
            });
        }
    });
    assert_eq!(setup.http.count("/keys"), 1);
    assert_eq!(setup.http.count("/userinfo"), 8);
}

#[test]
fn rejects_bad_tokens_before_sending_the_bearer() {
    let (key, other) = (signer("one"), signer("one"));
    let setup = Setup::new(json!({"keys": [key.jwk]}));
    let now = unix();
    for change in [
        json!({"iss": "http://127.0.0.1:8081/west"}),
        json!({"aud": "west-web"}),
        json!({"aud": ["east-web"]}),
        json!({"nonce": "other"}),
        json!({"sub": "west-alice"}),
        json!({"exp": now}),
        json!({"iat": now + 60}),
        json!({"exp": now + 500}),
        json!({"exp": null}),
        json!({"extra": true}),
    ] {
        assert_eq!(setup.login(&key.token(change)), Err(Error::Denied));
    }
    let valid = key.token(json!({}));
    let unsigned = format!("{}.AAAA", valid.rsplit_once('.').unwrap().0);
    let mut hmac = Header::new(Algorithm::HS256);
    hmac.kid = Some("one".into());
    let hmac = encode(&hmac, &json!({}), &EncodingKey::from_secret(b"x").unwrap()).unwrap();
    for token in [
        other.token(json!({})),
        unsigned,
        hmac,
        "bad".into(),
        "a".repeat(8193),
    ] {
        assert_eq!(setup.login(&token), Err(Error::Denied));
    }
    for bearer in ["", "short", "a\r\nX: b", &"!".repeat(43)] {
        let login = setup.client.login("nonce").unwrap();
        assert_eq!(login.complete(&valid, bearer), Err(Error::Denied));
    }
    assert_eq!(setup.http.count("/userinfo"), 0);
}

#[test]
fn configuration_cannot_cross_realms() {
    for (issuer, audience) in [
        (EAST, "west-web"),
        ("http://127.0.0.1:8081/other", "other-web"),
        ("http://127.0.0.1:8081/east/", "east-web"),
        ("https://example.invalid/east", "east-web"),
    ] {
        assert!(Client::demo(issuer, audience).is_err());
    }
    let client = Client::demo(EAST, "east-web").unwrap();
    assert!(client.login("").is_err() && client.login(&"n".repeat(257)).is_err());
}

#[test]
fn rollover_refreshes_once_and_keeps_both_keys() {
    let (old, next) = (signer("old"), signer("next"));
    let setup = Setup::new(json!({"keys": [old.jwk]}));
    let pending = setup.client.login("nonce").unwrap();
    setup.login(&old.token(json!({}))).unwrap();
    setup
        .http
        .answer(issuer(json!({"keys": [next.jwk, old.jwk]})));
    assert_eq!(setup.login(&next.token(json!({}))), Err(Error::Denied));
    assert_eq!(setup.http.count("/keys"), 1);
    setup.advance(5);
    pending.complete(&next.token(json!({})), &access()).unwrap();
    setup.login(&old.token(json!({}))).unwrap();
    assert_eq!(setup.http.count("/keys"), 2);
}

#[test]
fn outage_keeps_keys_until_they_expire() {
    let (old, next) = (signer("old"), signer("next"));
    let setup = Setup::new(json!({"keys": [old.jwk]}));
    setup.login(&old.token(json!({}))).unwrap();
    setup
        .http
        .answer(|request| match request.url.ends_with("/keys") {
            true => Err(Failure::Unavailable),
            false => ok(json!({"sub": "east-alice"})),
        });
    setup.advance(59);
    assert_eq!(setup.login(&next.token(json!({}))), Err(Error::Unavailable));
    setup.login(&old.token(json!({}))).unwrap();
    setup.advance(5);
    for _ in 0..2 {
        assert_eq!(setup.login(&old.token(json!({}))), Err(Error::Unavailable));
    }
    assert_eq!(setup.http.count("/keys"), 3);
}

#[test]
fn revoked_or_invalid_sets_clear_the_cache() {
    let (old, next) = (signer("old"), signer("next"));
    let with = |name: &str, value: Value| {
        let mut jwk = next.jwk.clone();
        jwk[name] = value;
        jwk
    };
    for keys in [
        json!({"keys": []}),
        json!({}),
        json!([]),
        json!({"keys": [old.jwk, old.jwk]}),
        json!({"keys": [old.jwk, next.jwk, with("kid", json!("third"))]}),
        json!({"keys": [old.jwk, with("d", json!("private"))]}),
        json!({"keys": [old.jwk, with("use", json!("enc"))]}),
        json!({"keys": [old.jwk, with("alg", json!("RS512"))]}),
        json!({"keys": [old.jwk, with("n", json!("AQAB"))]}),
    ] {
        let setup = Setup::new(json!({"keys": [old.jwk]}));
        setup.login(&old.token(json!({}))).unwrap();
        setup.http.answer(issuer(keys));
        setup.advance(5);
        assert_eq!(setup.login(&next.token(json!({}))), Err(Error::Denied));
        assert_eq!(setup.login(&old.token(json!({}))), Err(Error::Denied));
    }
}

#[test]
fn userinfo_distinguishes_denial_from_outage() {
    let client = |status, body: &'static str| {
        let http = Fixture::new(move |_| {
            Ok(Reply {
                status,
                body: body.into(),
            })
        });
        Client::with(EAST, "east-web", http, Instant::now).unwrap()
    };
    for (status, body, expected) in [
        (401, "", Error::Denied),
        (200, r#"{"sub":"west-alice"}"#, Error::Denied),
        (200, "[]", Error::Denied),
        (302, "", Error::Unavailable),
        (429, "", Error::Unavailable),
        (503, "", Error::Unavailable),
    ] {
        assert_eq!(client(status, body).user_info(&access()), Err(expected));
    }
}

fn secret() -> String {
    format!("east-admin:{}", "s".repeat(43))
}

fn admin(replies: Vec<Result<Reply, Failure>>) -> (Admin, Fixture) {
    let mut replies = replies.into_iter().peekable();
    let mut last = None;
    let http = Fixture::new(move |request| {
        assert_eq!(request.url, "http://127.0.0.1:8082/api");
        if let Some(reply) = replies.next() {
            last = Some(reply);
        }
        last.clone().unwrap()
    });
    let admin = Admin::with("east", &secret(), http.clone(), Duration::ZERO).unwrap();
    (admin, http)
}

fn status(status: u16) -> Result<Reply, Failure> {
    Ok(Reply {
        status,
        body: secret().into_bytes(),
    })
}

fn record() -> Value {
    json!({"label": "demo", "enabled": true, "version": VERSION})
}

fn entry(id: &str) -> Value {
    let mut value = record();
    value["id"] = json!(id);
    value
}

#[test]
fn admin_operations_carry_the_configured_scope() {
    let mut extended = record();
    extended["note"] = json!("ignored");
    let (admin, http) = admin(vec![
        ok(extended),
        ok(record()),
        ok(record()),
        ok(record()),
        ok(record()),
        ok("null"),
    ]);
    let users = admin.users();
    let read = users.read("alice").unwrap();
    assert_eq!(
        (read.label.as_str(), read.enabled, read.version.as_str()),
        ("demo", true, VERSION)
    );
    users.create("alice", "demo").unwrap();
    users.update("alice", "demo", VERSION).unwrap();
    users.disable("alice", VERSION).unwrap();
    users.enable("alice", VERSION).unwrap();
    users.delete("alice", VERSION).unwrap();
    let expected = [
        ("read", vec![]),
        ("create", vec![("label", "demo")]),
        ("update", vec![("label", "demo"), ("version", VERSION)]),
        ("disable", vec![("version", VERSION)]),
        ("enable", vec![("version", VERSION)]),
        ("delete", vec![("version", VERSION)]),
    ];
    let log = http.log.lock().unwrap();
    assert_eq!(log.len(), expected.len());
    for (request, (operation, extra)) in log.iter().zip(expected) {
        let credential = secret();
        let mut fields = BTreeMap::from([
            ("credential", credential.as_str()),
            ("realm", "east"),
            ("kind", "user"),
            ("id", "alice"),
            ("operation", operation),
        ]);
        fields.extend(extra);
        let form = request.form.as_ref().unwrap();
        let form: BTreeMap<_, _> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        assert_eq!(form, fields);
    }
}

#[test]
fn admin_pages_are_ordered_and_terminate() {
    let (client, http) = admin(vec![
        ok(json!({"items": [entry("a"), entry("b")], "next": "b"})),
        ok(json!({"items": [entry("c")], "next": null})),
    ]);
    let ids: Result<Vec<_>, _> = client
        .clients()
        .all(2)
        .map(|e: Result<Entry, _>| e.map(|e| e.id))
        .collect();
    assert_eq!(ids.unwrap(), ["a", "b", "c"]);
    let second = http.log.lock().unwrap()[1].form.clone().unwrap();
    assert!(
        second.contains(&("cursor", "b".into())) && second.contains(&("kind", "client".into()))
    );
    for page in [
        json!({"items": [entry("b"), entry("a")], "next": null}),
        json!({"items": [entry("a")], "next": "z"}),
        json!({"items": [], "next": "a"}),
        json!({"items": []}),
        json!({"next": null}),
        json!({"items": [{"id": "a"}], "next": null}),
        json!({"items": [entry("a"), entry("b"), entry("c")], "next": null}),
        json!(null),
    ] {
        let (client, http) = admin(vec![ok(&page)]);
        assert_eq!(
            client.users().list(2, None),
            Err(AdminError::InvalidResponse),
            "{page}"
        );
        // An iterator stops at its first error instead of repeating it.
        assert_eq!(client.users().all(2).count(), 1);
        assert_eq!(http.log.lock().unwrap().len(), 2);
    }
    let (client, _) = admin(vec![ok(json!({"items": [entry("a")], "next": "a"}))]);
    assert_eq!(
        client.users().list(2, Some("a")),
        Err(AdminError::InvalidResponse)
    );
}

#[test]
fn admin_denials_are_final_and_only_reads_are_retried() {
    for (code, name) in contract::ERRORS
        .into_iter()
        .chain([(302, "invalid_response")])
    {
        if name == "unavailable" {
            continue;
        }
        let (client, http) = admin(vec![status(code)]);
        let error = client.users().read("alice").unwrap_err();
        assert_eq!(error.code(), name);
        assert!(!format!("{error} {error:?}").contains("sss"));
        assert_eq!(http.log.lock().unwrap().len(), 1);
    }
    let (client, http) = admin(vec![status(503), Err(Failure::Unavailable), ok(record())]);
    client.users().read("alice").unwrap();
    assert_eq!(http.log.lock().unwrap().len(), 3);
    for outage in [status(503), Err(Failure::Unavailable)] {
        let (client, http) = admin(vec![outage.clone()]);
        assert_eq!(client.users().list(1, None), Err(AdminError::Unavailable));
        assert_eq!(http.log.lock().unwrap().len(), 3);
        let (client, http) = admin(vec![outage]);
        assert_eq!(
            client.users().create("alice", "demo"),
            Err(AdminError::Unavailable)
        );
        assert_eq!(http.log.lock().unwrap().len(), 1);
    }
}

#[test]
fn admin_input_is_checked_locally_and_credentials_stay_hidden() {
    let secret = "s".repeat(43);
    for (realm, credential) in [
        ("east", format!("west-admin:{secret}")),
        ("east", format!("platform:{secret}")),
        ("east", secret.clone()),
        ("east", format!("east-admin:{secret}\n")),
        ("east", format!("east-:x:{secret}")),
        ("East", format!("East-admin:{secret}")),
        ("west", format!("east-admin:{secret}")),
        ("", format!("-admin:{secret}")),
    ] {
        assert_eq!(
            Admin::new(realm, &credential).unwrap_err(),
            AdminError::Invalid
        );
    }
    let (client, http) = admin(vec![ok(record())]);
    let users = client.users();
    let long = "a".repeat(64);
    for id in ["../east", "", "-a", "a-", "A", "alice\n", &long] {
        assert_eq!(users.read(id), Err(AdminError::Invalid));
    }
    assert_eq!(users.create("alice", "Not"), Err(AdminError::Invalid));
    for version in ["stale", "", "00000000-0000-4000-8000-00000000000G"] {
        assert_eq!(users.delete("alice", version), Err(AdminError::Invalid));
    }
    for (limit, cursor) in [(0, None), (101, None), (1, Some(""))] {
        assert_eq!(users.list(limit, cursor), Err(AdminError::Invalid));
    }
    assert!(http.log.lock().unwrap().is_empty());
    assert!(!format!("{client:?} {users:?}").contains(&secret));
}

#[test]
fn transport_refuses_redirects_oversized_bodies_and_timeouts() {
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };
    let serve = |reply: Option<String>| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/path", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.read(&mut [0; 4096]);
            match reply {
                Some(reply) => stream.write_all(reply.as_bytes()).unwrap(),
                None => std::thread::sleep(Duration::from_millis(400)),
            }
            listener.set_nonblocking(true).unwrap();
            assert!(listener.accept().is_err(), "request was repeated");
        });
        let result = crate::http::Loopback::new(Duration::from_millis(200)).send(Request {
            url,
            bearer: Some(access()),
            form: None,
            limit: 10,
        });
        server.join().unwrap();
        result
    };
    let head = |status: &str, length: usize| {
        format!("HTTP/1.1 {status}\r\nContent-Length: {length}\r\nLocation: /next\r\nConnection: close\r\n\r\n")
    };
    assert_eq!(serve(Some(head("200 OK", 2) + "ok")).unwrap().body, b"ok");
    assert_eq!(serve(Some(head("302 Found", 0))).unwrap().status, 302);
    assert_eq!(
        serve(Some(head("200 OK", 11) + "12345678901")),
        Err(Failure::TooLarge)
    );
    assert_eq!(serve(None), Err(Failure::Unavailable));
}
