//! Whole sign-ins against an issuer with one-use codes and rotating refresh tokens.
use super::*;
use crate::{
    expiring::Expiring, MemoryStore, Pending, SavedSession, Session, SignIn, Start,
    TransactionStore,
};
use aws_lc_rs::digest::{digest, SHA256};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use percent_encoding::percent_decode_str;
use std::{collections::HashMap, thread};

const ISSUER: &str = "https://login.example.test/realms/demo";
const CALLBACK: &str = "https://app.example.test/callback";

type Fields = BTreeMap<String, String>;

#[derive(Default)]
pub(super) struct Issuer {
    grants: HashMap<String, Fields>,
    serial: usize,
    pub(super) status: u16,
    delay: Duration,
    change: Value,
    missing: Option<&'static str>,
}

pub(super) struct Flow {
    issuer: Arc<Mutex<Issuer>>,
    pub(super) http: Fixture,
    pub(super) client: Client,
    pub(super) app: SignIn,
}

fn fields(url: &str) -> Fields {
    let query = url.split_once('?').map_or(url, |(_, query)| query);
    let pairs = query.split('&').map(|pair| pair.split_once('=').unwrap());
    pairs
        .map(|(name, value)| {
            let value = percent_decode_str(value).decode_utf8().unwrap();
            (name.to_owned(), value.into_owned())
        })
        .collect()
}

fn status(status: u16) -> Result<Reply, Failure> {
    let body = b"private".to_vec();
    Ok(Reply { status, body })
}

impl Issuer {
    fn answer(&mut self, key: &Signer, request: &Request) -> Result<Reply, Failure> {
        let path = request.url.strip_prefix(ISSUER).unwrap();
        match path {
            "/.well-known/openid-configuration" => {
                let mut document = json!({"issuer": ISSUER});
                for (name, path) in [
                    ("jwks_uri", "keys"),
                    ("userinfo_endpoint", "userinfo"),
                    ("authorization_endpoint", "authorize"),
                    ("token_endpoint", "token"),
                    ("revocation_endpoint", "revoke"),
                    ("end_session_endpoint", "logout"),
                ] {
                    document[name] = json!(format!("{ISSUER}/{path}"));
                }
                if let Some(name) = self.missing {
                    document[name] = json!("https://other.example.test/token");
                }
                return ok(document);
            }
            "/keys" => return ok(json!({"keys": [key.jwk]})),
            "/userinfo" => return ok(json!({"sub": "east-alice"})),
            _ => thread::sleep(self.delay),
        }
        match self.status {
            0 => {}
            1 => return Err(Failure::Unavailable),
            other => return status(other),
        }
        if path == "/revoke" {
            return ok("");
        }
        let form: HashMap<_, _> = request.form.clone().unwrap().into_iter().collect();
        let credential = form.get("code").or(form.get("refresh_token")).unwrap();
        let Some(grant) = self.grants.remove(credential) else {
            return status(400);
        };
        self.serial += 1;
        let refresh = format!("refresh{}", self.serial);
        let mut answer = json!({"token_type": "bearer", "refresh_token": refresh,
            "access_token": format!("access{}", self.serial)});
        if let Some(verifier) = form.get("code_verifier") {
            let proof = URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()));
            assert_eq!(proof, grant["code_challenge"]);
            let claims = json!({"iss": ISSUER, "aud": "web", "nonce": grant["nonce"]});
            answer["id_token"] = json!(key.token(claims));
        }
        self.grants.insert(refresh, grant);
        for (name, value) in self.change.as_object().into_iter().flatten() {
            answer[name] = value.clone();
        }
        ok(answer)
    }
}

impl Flow {
    pub(super) fn new() -> Self {
        let issuer = Arc::new(Mutex::new(Issuer::default()));
        let (state, key) = (issuer.clone(), signer("local"));
        let http = Fixture::new(move |request| state.lock().unwrap().answer(&key, request));
        let client = Client::builder(ISSUER, "web")
            .with(http.clone(), Instant::now)
            .unwrap();
        let app = client.sign_in(CALLBACK).build().unwrap();
        Self {
            issuer,
            http,
            client,
            app,
        }
    }

    pub(super) fn set(&self, change: impl FnOnce(&mut Issuer)) {
        change(&mut self.issuer.lock().unwrap());
    }

    /// Act as the browser and return the query of the callback.
    pub(super) fn approve(&self, start: &Start, change: &[(&str, &str)]) -> String {
        let request = fields(&start.url);
        let mut issuer = self.issuer.lock().unwrap();
        issuer.serial += 1;
        let code = format!("code{}", issuer.serial);
        let mut answer = Fields::from([
            ("code".into(), code.clone()),
            ("state".into(), request["state"].clone()),
            ("iss".into(), ISSUER.into()),
        ]);
        issuer.grants.insert(code, request);
        for (name, value) in change {
            answer.insert((*name).into(), (*value).into());
        }
        let pairs: Vec<_> = answer.iter().map(|(n, v)| format!("{n}={v}")).collect();
        pairs.join("&")
    }

    fn session(&self) -> Result<Session, Error> {
        let start = self.app.start()?;
        self.app.finish(&start.handle, &self.approve(&start, &[]))
    }

    fn sent(&self) -> Vec<Request> {
        let log = self.http.log.lock().unwrap();
        log.iter().filter(|r| r.form.is_some()).cloned().collect()
    }
}

fn value(request: &Request, name: &str) -> Option<String> {
    let form = request.form.as_ref()?;
    form.iter()
        .find(|(n, _)| *n == name)
        .map(|(_, v)| v.clone())
}

#[test]
fn signs_in_refreshes_and_signs_out() {
    let flow = Flow::new();
    let start = flow.app.start().unwrap();
    let request = fields(&start.url);
    for (name, expected) in [
        ("client_id", "web"),
        ("redirect_uri", CALLBACK),
        ("response_type", "code"),
        ("scope", "openid"),
        ("code_challenge_method", "S256"),
    ] {
        assert_eq!(request[name], expected);
    }
    assert!(!start.url.contains(&start.handle));
    let query = flow.approve(&start, &[]);
    let session = flow.app.finish(&start.handle, &query).unwrap();
    assert_eq!(session.identity().subject(), "east-alice");
    assert_eq!(value(&flow.sent()[0], "client_id").unwrap(), "web");
    let first = session.access_token().unwrap();
    let second = session.refresh().unwrap();
    assert_ne!(first, second);
    assert_eq!(session.access_token(), Some(second));

    let json = serde_json::to_string(&session.save().unwrap()).unwrap();
    let saved: SavedSession = serde_json::from_str(&json).unwrap();
    for shown in [
        format!("{session:?}"),
        format!("{saved:?}"),
        format!("{start:?}"),
    ] {
        assert!(!shown.contains(&saved.refresh_token) && !shown.contains(&start.handle));
    }
    let resumed = flow.app.resume(saved.clone()).unwrap();
    let address = resumed
        .sign_out_url(Some("https://app.example.test/bye"))
        .unwrap();
    assert!(address.starts_with(&format!("{ISSUER}/logout?id_token_hint=")));
    assert_eq!(fields(&address)["id_token_hint"], saved.id_token);
    assert_eq!(
        fields(&address)["post_logout_redirect_uri"],
        "https://app.example.test/bye"
    );
    resumed.sign_out().unwrap();
    resumed.sign_out().unwrap();
    let sent = flow.sent();
    assert_eq!(sent.len(), 3);
    assert_eq!(value(&sent[2], "token"), Some(saved.refresh_token.clone()));
    assert_eq!(resumed.access_token(), None);
    assert_eq!(resumed.refresh(), Err(Error::Denied));
    assert_eq!(resumed.save().unwrap_err(), Error::Denied);
    let foreign = SavedSession {
        issuer: format!("{ISSUER}2"),
        ..saved
    };
    assert_eq!(flow.app.resume(foreign).unwrap_err(), Error::Denied);
}

#[test]
fn simultaneous_refreshes_share_one_request() {
    let flow = Flow::new();
    let session = flow.session().unwrap();
    flow.set(|issuer| issuer.delay = Duration::from_millis(300));
    let tokens: Vec<_> = thread::scope(|scope| {
        let calls: Vec<_> = (0..4).map(|_| scope.spawn(|| session.refresh())).collect();
        calls.into_iter().map(|c| c.join().unwrap()).collect()
    });
    assert!(tokens
        .iter()
        .all(|t| t.as_ref().ok() == session.access_token().as_ref()));
    assert_eq!(flow.sent().len(), 2);
}

#[test]
fn sign_out_during_a_refresh_ends_the_new_session() {
    let flow = Flow::new();
    let session = flow.session().unwrap();
    flow.set(|issuer| issuer.delay = Duration::from_millis(300));
    thread::scope(|scope| {
        let refresh = scope.spawn(|| session.refresh());
        thread::sleep(Duration::from_millis(100));
        let end = scope.spawn(|| session.sign_out());
        thread::sleep(Duration::from_millis(100));
        assert_eq!(session.access_token(), None);
        assert_eq!(refresh.join().unwrap(), Err(Error::Denied));
        assert_eq!(end.join().unwrap(), Ok(()));
    });
    let revoked = value(&flow.sent()[2], "token").unwrap();
    assert!(flow.issuer.lock().unwrap().grants.contains_key(&revoked));
}

#[test]
fn refuses_forged_and_repeated_callbacks() {
    let flow = Flow::new();
    let foreign = fields(&flow.app.start().unwrap().url)["state"].clone();
    let other = format!("{ISSUER}2");
    for change in [
        ("state", "forged"),
        ("state", &foreign),
        ("state", "%C3%A9"),
        ("state", "%FF"),
        ("iss", &other),
        ("iss", ""),
        ("code", ""),
        ("error", "access_denied"),
        ("code", "a&code=b"),
    ] {
        let start = flow.app.start().unwrap();
        for query in [flow.approve(&start, &[change]), flow.approve(&start, &[])] {
            let result = flow.app.finish(&start.handle, &query);
            assert_eq!(result.unwrap_err(), Error::Denied, "{change:?}");
        }
    }
    let start = flow.app.start().unwrap();
    let query = flow.approve(&start, &[]);
    for handle in ["", "x", &format!("{}\n", start.handle)] {
        assert_eq!(flow.app.finish(handle, &query).unwrap_err(), Error::Denied);
    }
    assert!(flow.sent().is_empty());
    let accepted = thread::scope(|scope| {
        let attempt = || flow.app.finish(&start.handle, &query).is_ok();
        let calls: Vec<_> = (0..8).map(|_| scope.spawn(attempt)).collect();
        calls
            .into_iter()
            .map(|c| c.join().unwrap())
            .filter(|ok| *ok)
            .count()
    });
    assert_eq!((accepted, flow.sent().len()), (1, 1));
}

#[test]
fn a_lost_refresh_ends_the_session() {
    let flow = Flow::new();
    for status in [1, 302, 404, 429, 503, 400, 401] {
        let session = flow.session().unwrap();
        let before = flow.sent().len();
        flow.set(|issuer| issuer.status = status);
        let expected = match status {
            400 | 401 => Error::Denied,
            _ => Error::Unavailable,
        };
        assert_eq!(session.refresh(), Err(expected));
        flow.set(|issuer| issuer.status = 0);
        assert_eq!(session.refresh(), Err(Error::Denied));
        assert_eq!(session.access_token(), None);
        assert_eq!(flow.sent().len(), before + 1);
    }
    let missing = Flow::new();
    missing.set(|issuer| issuer.missing = Some("token_endpoint"));
    assert_eq!(missing.session().unwrap_err(), Error::Unavailable);
    assert!(missing.sent().is_empty());
}

#[test]
fn checks_token_answers_and_authenticates_the_application() {
    let mut flow = Flow::new();
    for name in ["token_type", "access_token", "refresh_token", "id_token"] {
        for wrong in [Value::Null, json!(1), json!("a b")] {
            flow.set(|issuer| issuer.change = json!({name: wrong}));
            assert_eq!(flow.session().unwrap_err(), Error::Denied);
        }
    }
    flow.set(|issuer| issuer.change = Value::Null);
    let session = flow.session().unwrap();
    let same = session.save().unwrap().refresh_token;
    flow.set(|issuer| issuer.change = json!({"refresh_token": same}));
    assert_eq!(session.refresh(), Err(Error::Denied));

    flow.set(|issuer| issuer.change = Value::Null);
    let secret = "s".repeat(43);
    let app = flow.client.sign_in(CALLBACK);
    let app = app.client_secret(&secret).scope("openid profile");
    assert!(!format!("{app:?}").contains(&secret));
    flow.app = app.build().unwrap();
    flow.session().unwrap();
    let last = flow.sent().pop().unwrap();
    let expected = format!("Basic {}", STANDARD.encode(format!("web:{secret}")));
    assert_eq!(last.authorization, Some(expected));
    assert_eq!(value(&last, "client_id"), None);
}

#[test]
fn accepts_only_safe_options() {
    let client = Flow::new().client;
    for uri in [
        "",
        "/callback",
        "http://app.example.test/",
        "http://localhost/",
        "http://127.0.0.1.example.test/",
        "https://app.example.test/#x",
        "https://u@app.example.test/",
        "https://app.example.test/\n",
        "https://",
        "https:///x",
        "https:app",
    ] {
        assert!(client.sign_in(uri).build().is_err(), "{uri:?}");
    }
    for uri in [
        "http://127.0.0.1:9000/callback?from=login",
        "http://[::1]:9000/callback",
        "https://app.example.test",
    ] {
        assert!(client.sign_in(uri).build().is_ok(), "{uri:?}");
    }
    let long = format!("openid {}", "a".repeat(256));
    for scope in ["", "profile", "openid  profile", "openid Profile", &long] {
        assert!(client.sign_in(CALLBACK).scope(scope).build().is_err());
    }
    assert!(client
        .sign_in(CALLBACK)
        .client_secret("a b")
        .build()
        .is_err());
}

#[test]
fn the_memory_store_is_bounded_and_forgets() {
    let store = MemoryStore::default();
    let pending = Pending {
        state: "state".into(),
        nonce: "nonce".into(),
        verifier: "verifier".into(),
    };
    assert!(!format!("{pending:?}").contains("verifier\""));
    let minute = Duration::from_secs(60);
    store.put("old", pending.clone(), Duration::ZERO).unwrap();
    assert_eq!(store.take("old"), Ok(None));
    for i in 0..=10000 {
        store
            .put(&format!("key{i}"), pending.clone(), minute)
            .unwrap();
    }
    assert_eq!(store.take("key0"), Ok(None));
    assert_eq!(store.take("key10000"), Ok(Some(pending)));
    assert_eq!(store.take("key10000"), Ok(None));
}

#[cfg(feature = "async")]
#[tokio::test]
async fn tokio_shares_the_flow() {
    let flow = Flow::new();
    let app = crate::asynchronous::SignIn::from(flow.app.clone());
    let start = app.start().await.unwrap();
    let query = flow.approve(&start, &[]);
    let session = app.finish(&start.handle, &query).await.unwrap();
    let (first, second) = tokio::join!(session.refresh(), session.refresh());
    assert!(first.is_ok() && second.is_ok());
    let session = app.resume(session.save().unwrap()).unwrap();
    assert!(session.sign_out_url(None).await.is_ok());
    session.sign_out().await.unwrap();
    assert_eq!(session.access_token(), None);
}

#[test]
fn removed_entries_do_not_evict_live_ones() {
    let mut entries = Expiring::default();
    let minute = Duration::from_secs(60);
    entries.put("kept", 1, minute, 2);
    for _ in 0..10 {
        entries.put("short", 2, minute, 2);
        assert_eq!(entries.take("short"), Some(2));
    }
    assert_eq!(entries.get("kept"), Some(&1));
    entries.put("second", 2, minute, 2);
    entries.put("third", 3, minute, 2);
    assert_eq!(
        (entries.get("kept"), entries.get("second")),
        (None, Some(&2))
    );
    entries.put("old", 4, Duration::ZERO, 2);
    assert_eq!(entries.take("old"), None);
}
