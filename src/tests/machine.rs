//! Machine clients and token inspection against an issuer whose clock the test moves.
use super::*;
use crate::{Inspection, Inspector, ServiceTokens};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::thread;

const ISSUER: &str = "https://login.example.test/realms/demo";

#[derive(Default)]
struct State {
    serial: usize,
    status: u16,
    change: Value,
    answer: String,
    foreign: bool,
}

struct Machine {
    state: Arc<Mutex<State>>,
    http: Fixture,
    now: Arc<Mutex<Instant>>,
}

fn secret() -> String {
    "s".repeat(43)
}

impl Machine {
    fn new() -> Self {
        let state = Arc::new(Mutex::new(State::default()));
        let shared = state.clone();
        let http = Fixture::new(move |request| {
            let mut state = shared.lock().unwrap();
            if request.form.is_none() {
                let base = if state.foreign {
                    "https://other.test"
                } else {
                    ISSUER
                };
                return ok(
                    json!({"issuer": ISSUER, "jwks_uri": format!("{ISSUER}/keys"),
                    "userinfo_endpoint": format!("{ISSUER}/userinfo"),
                    "token_endpoint": format!("{ISSUER}/token"),
                    "introspection_endpoint": format!("{base}/introspect")}),
                );
            }
            match state.status {
                0 => {}
                1 => return Err(Failure::Unavailable),
                status => {
                    let body = b"private".to_vec();
                    return Ok(Reply { status, body });
                }
            }
            if request.url.ends_with("/introspect") {
                return ok(&state.answer);
            }
            state.serial += 1;
            let mut answer = json!({"token_type": "Bearer", "expires_in": 120, "scope": "demo.read",
                "access_token": format!("token{}", state.serial)});
            for (name, value) in state.change.as_object().into_iter().flatten() {
                answer[name] = value.clone();
            }
            ok(answer)
        });
        let now = Arc::new(Mutex::new(Instant::now()));
        Self { state, http, now }
    }
    fn client(&self, audience: &str) -> Client {
        let now = self.now.clone();
        Client::builder(ISSUER, audience)
            .with(self.http.clone(), move || *now.lock().unwrap())
            .unwrap()
    }
    fn tokens(&self) -> ServiceTokens {
        let client = self.client("service");
        client.service_tokens(&secret(), "demo.read").unwrap()
    }
    fn inspector(&self) -> Inspector {
        self.client("api").inspector(&secret()).unwrap()
    }
    fn set(&self, change: impl FnOnce(&mut State)) {
        change(&mut self.state.lock().unwrap());
    }
    fn wait(&self, seconds: u64) {
        *self.now.lock().unwrap() += Duration::from_secs(seconds);
    }
    fn sent(&self) -> Vec<Request> {
        let log = self.http.log.lock().unwrap();
        log.iter().filter(|r| r.form.is_some()).cloned().collect()
    }
}

#[test]
fn service_tokens_are_shared_and_renewed() {
    let issuer = Machine::new();
    let tokens = issuer.tokens();
    thread::scope(|scope| {
        for call in [(); 4].map(|()| scope.spawn(|| tokens.get())) {
            assert_eq!(call.join().unwrap().as_deref(), Ok("token1"));
        }
    });
    let sent = issuer.sent();
    assert_eq!(sent.len(), 1);
    let form = vec![
        ("grant_type", "client_credentials".to_owned()),
        ("scope", "demo.read".to_owned()),
    ];
    assert_eq!(sent[0].form, Some(form));
    let expected = format!("Basic {}", STANDARD.encode(format!("service:{}", secret())));
    assert_eq!(sent[0].authorization, Some(expected));
    assert!(!format!("{tokens:?}").contains("token1"));
    issuer.wait(89);
    assert_eq!(tokens.get().as_deref(), Ok("token1"));
    issuer.wait(1);
    assert_eq!(tokens.get().as_deref(), Ok("token2"));
    issuer.set(|state| state.change = json!({"expires_in": 10}));
    for (step, token) in [(90, "token3"), (4, "token3"), (1, "token4")] {
        issuer.wait(step);
        assert_eq!(tokens.get().as_deref(), Ok(token));
    }
}

#[test]
fn an_outage_keeps_an_unexpired_service_token() {
    let issuer = Machine::new();
    let tokens = issuer.tokens();
    tokens.get().unwrap();
    issuer.set(|state| state.status = 503);
    issuer.wait(90);
    for _ in 0..2 {
        assert_eq!(tokens.get().as_deref(), Ok("token1"));
    }
    assert_eq!(issuer.sent().len(), 2);
    for (step, status, error) in [(30, 1, Error::Unavailable), (5, 401, Error::Denied)] {
        issuer.wait(step);
        issuer.set(|state| state.status = status);
        let before = issuer.sent().len();
        assert_eq!(tokens.get(), Err(error));
        assert_eq!(tokens.get(), Err(error));
        assert_eq!(issuer.sent().len(), before + 1);
    }
    issuer.set(|state| state.status = 0);
    issuer.wait(5);
    assert_eq!(tokens.get().as_deref(), Ok("token2"));
}

#[test]
fn refuses_unusable_service_tokens_and_options() {
    let issuer = Machine::new();
    for change in [
        json!({"token_type": "mac"}),
        json!({"access_token": "a b"}),
        json!({"access_token": null}),
        json!({"expires_in": 0}),
        json!({"expires_in": "120"}),
        json!({"expires_in": 1.5}),
        json!({"expires_in": null}),
        json!({"scope": "other"}),
        json!({"scope": 1}),
    ] {
        issuer.set(|state| state.change = change.clone());
        assert_eq!(issuer.tokens().get(), Err(Error::Denied), "{change}");
    }
    issuer.set(|state| state.change = json!({"scope": null}));
    assert!(issuer.tokens().get().is_ok());
    let client = issuer.client("service");
    let good = secret();
    for (secret, scope) in [
        ("", "a"),
        ("a b", "a"),
        (&good, ""),
        (&good, "a  b"),
        (&good, "a\"b"),
        (&good, "a\n"),
    ] {
        assert!(client.service_tokens(secret, scope).is_err());
    }
    assert!(client.inspector("").is_err());
}

#[test]
fn inspects_every_request() {
    let issuer = Machine::new();
    let inspector = issuer.inspector();
    issuer.set(|state| {
        state.answer = json!({"active": true, "client_id": "service", "sub": "ignored",
            "scope": "demo.read demo.write"})
        .to_string();
    });
    let expected = Inspection {
        active: true,
        client_id: Some("service".into()),
        scopes: vec!["demo.read".into(), "demo.write".into()],
    };
    for _ in 0..2 {
        assert_eq!(inspector.inspect("token").as_ref(), Ok(&expected));
    }
    let allowed = inspector.authorize("bearer token", "demo.write");
    assert_eq!(allowed.as_ref(), Ok(&expected));
    assert_eq!(issuer.sent().len(), 3);
    for (header, scope) in [
        ("Bearer token", "demo"),
        ("token", "demo.read"),
        ("Basic token", "demo.read"),
        ("Bearer  token", "demo.read"),
        ("", "demo.read"),
        ("Bearer token\n", "demo.read"),
    ] {
        assert_eq!(inspector.authorize(header, scope), Err(Error::Denied));
    }
    issuer.set(|state| state.answer = r#"{"active":false,"client_id":"a"}"#.into());
    assert_eq!(inspector.inspect("token"), Ok(Inspection::default()));
    let refused = inspector.authorize("Bearer token", "demo.read");
    assert_eq!(refused, Err(Error::Denied));
    let before = issuer.sent().len();
    for token in ["", "a b", &"a".repeat(257)] {
        assert_eq!(inspector.inspect(token), Ok(Inspection::default()));
    }
    assert_eq!(issuer.sent().len(), before);
}

#[test]
fn unclear_inspections_are_outages() {
    let issuer = Machine::new();
    let inspector = issuer.inspector();
    for status in [1, 302, 400, 401, 403, 404, 429, 503] {
        issuer.set(|state| state.status = status);
        assert_eq!(inspector.inspect("token"), Err(Error::Unavailable));
        let request = inspector.authorize("Bearer token", "demo.read");
        assert_eq!(request, Err(Error::Unavailable));
    }
    issuer.set(|state| state.status = 0);
    for answer in [
        "",
        "null",
        "[]",
        "{}",
        r#"{"active":"true"}"#,
        r#"{"active":true}"#,
        r#"{"active":true,"client_id":""}"#,
        r#"{"active":true,"client_id":"a","scope":1}"#,
    ] {
        issuer.set(|state| state.answer = answer.into());
        assert_eq!(inspector.inspect("token"), Err(Error::Unavailable));
    }
    let foreign = Machine::new();
    foreign.set(|state| state.foreign = true);
    let result = foreign.inspector().inspect("token");
    assert_eq!(result, Err(Error::Unavailable));
    assert!(foreign.sent().is_empty());
}

#[cfg(feature = "async")]
#[tokio::test]
async fn tokio_shares_machine_clients() {
    let issuer = Machine::new();
    let tokens = crate::asynchronous::ServiceTokens::from(issuer.tokens());
    let (first, second) = tokio::join!(tokens.get(), tokens.get());
    assert_eq!((first, issuer.sent().len()), (second, 1));
    issuer.set(|state| state.answer = r#"{"active":true,"client_id":"a","scope":"b"}"#.into());
    let inspector = crate::asynchronous::Inspector::from(issuer.inspector());
    assert!(inspector.inspect("token").await.unwrap().active);
    assert!(inspector.authorize("Bearer token", "b").await.is_ok());
}

#[test]
fn client_ids_are_form_encoded_in_the_header() {
    let issuer = Machine::new();
    let client = issuer.client("a-b_c+d:e f");
    let tokens = client.service_tokens(&secret(), "demo.read").unwrap();
    tokens.get().unwrap();
    let expected = STANDARD.encode(format!("a-b_c%2Bd%3Ae%20f:{}", secret()));
    let sent = issuer.sent()[0].authorization.clone();
    assert_eq!(sent, Some(format!("Basic {expected}")));
}
