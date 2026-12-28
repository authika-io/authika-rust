//! Endpoints and bounded key cache of one realm.
use crate::{
    http::{Failure, Reply, Request, Transport},
    Error,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::DecodingKey;
use serde_json::Value;
use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock, PoisonError},
    time::{Duration, Instant},
};

const LIFETIME: Duration = Duration::from_secs(60);
const COOLDOWN: Duration = Duration::from_secs(5);
const MAX_KEYS: usize = 3;

pub(crate) type Keys = HashMap<String, DecodingKey>;

#[derive(Clone)]
pub(crate) struct Endpoints {
    pub keys: String,
    pub user_info: String,
    /// The endpoints for whole sign-ins are absent when the issuer names none below itself.
    pub authorization: Option<String>,
    pub token: Option<String>,
    pub revocation: Option<String>,
    pub end_session: Option<String>,
    pub introspection: Option<String>,
}

#[derive(Default)]
struct State {
    keys: Keys,
    fetched: Option<Instant>,
    attempted: Option<Instant>,
    probed: Option<Instant>,
}

pub(crate) struct KeyCache {
    issuer: String,
    endpoints: OnceLock<Endpoints>,
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
    state: Mutex<State>,
}

/// Return the body of a 200 answer, or nothing when it is too large.
fn fetch(url: &str, http: &dyn Transport) -> Result<Vec<u8>, Error> {
    let reply = http.send(Request {
        url: url.into(),
        authorization: None,
        form: None,
        limit: 16384,
    });
    match reply {
        Ok(Reply { status: 200, body }) => Ok(body),
        Err(Failure::TooLarge) => Ok(Vec::new()),
        _ => Err(Error::Unavailable),
    }
}

impl KeyCache {
    /// Without endpoints they come from the discovery document of the issuer.
    pub fn new(
        issuer: String,
        endpoints: Option<Endpoints>,
        clock: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Self {
        Self {
            issuer,
            endpoints: endpoints.map(OnceLock::from).unwrap_or_default(),
            clock: Box::new(clock),
            state: Mutex::default(),
        }
    }

    /// The lock is held during the bounded request, so concurrent callers share its result.
    pub fn find(&self, kid: &str, http: &dyn Transport) -> Result<DecodingKey, Error> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = (self.clock)();
        let fresh = within(state.fetched, now, LIFETIME);
        if let Some(key) = state.keys.get(kid).filter(|_| fresh) {
            return Ok(key.clone());
        }
        if within(state.attempted, now, COOLDOWN) {
            return Err(if fresh {
                Error::Denied
            } else {
                Error::Unavailable
            });
        }
        state.attempted = Some(now);
        let endpoints = self.locate(&mut state, http)?;
        // An outage leaves unexpired keys usable. Any answer replaces them, so an
        // empty or invalid set takes effect at once.
        let answer = fetch(&endpoints.keys, http)?;
        state.keys = import(&answer).unwrap_or_default();
        state.fetched = Some(now);
        state.keys.get(kid).cloned().ok_or(Error::Denied)
    }

    pub fn now(&self) -> Instant {
        (self.clock)()
    }

    pub fn endpoints(&self, http: &dyn Transport) -> Result<Endpoints, Error> {
        if let Some(known) = self.endpoints.get() {
            return Ok(known.clone());
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        self.locate(&mut state, http)
    }

    /// Ask a configured issuer once and accept only endpoints below it.
    fn locate(&self, state: &mut State, http: &dyn Transport) -> Result<Endpoints, Error> {
        if let Some(known) = self.endpoints.get() {
            return Ok(known.clone());
        }
        let now = (self.clock)();
        if within(state.probed, now, COOLDOWN) {
            return Err(Error::Unavailable);
        }
        state.probed = Some(now);
        let url = format!("{}/.well-known/openid-configuration", self.issuer);
        let document: Value =
            serde_json::from_slice(&fetch(&url, http)?).map_err(|_| Error::Unavailable)?;
        let text = |name: &str| document.get(name).and_then(Value::as_str);
        let below = |name: &str| {
            let url = text(name)?;
            let path = url.strip_prefix(&self.issuer)?.strip_prefix('/')?;
            path.split('/').all(is_segment).then(|| url.to_owned())
        };
        if text("issuer") != Some(&self.issuer) {
            return Err(Error::Unavailable);
        }
        let found = Endpoints {
            keys: below("jwks_uri").ok_or(Error::Unavailable)?,
            user_info: below("userinfo_endpoint").ok_or(Error::Unavailable)?,
            authorization: below("authorization_endpoint"),
            token: below("token_endpoint"),
            revocation: below("revocation_endpoint"),
            end_session: below("end_session_endpoint"),
            introspection: below("introspection_endpoint"),
        };
        Ok(self.endpoints.get_or_init(|| found).clone())
    }
}

fn within(at: Option<Instant>, now: Instant, span: Duration) -> bool {
    at.is_some_and(|at| now.saturating_duration_since(at) < span)
}

/// A path segment that needs no escaping and is not a dot segment.
pub(crate) fn is_segment(value: &str) -> bool {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    !value.is_empty() && value.bytes().all(plain)
}

/// Accept up to three distinct keys, as published during a rotation, and reject the
/// whole set otherwise.
pub(crate) fn import(body: &[u8]) -> Option<Keys> {
    let answer: Value = serde_json::from_slice(body).ok()?;
    let set = answer.get("keys")?.as_array()?;
    if set.len() > MAX_KEYS {
        return None;
    }
    let mut keys = Keys::new();
    for value in set {
        let text = |name: &str| value.get(name).and_then(Value::as_str);
        let optional = |name: &str, expected: &str| {
            value.get(name).is_none_or(|v| v.as_str() == Some(expected))
        };
        let verifies = value.get("key_ops").is_none_or(|operations| {
            let listed = operations.as_array();
            listed.is_some_and(|all| all.iter().any(|v| v.as_str() == Some("verify")))
        });
        let private = ["d", "p", "q", "dp", "dq", "qi", "oth"];
        if text("kty") != Some("RSA")
            || text("e") != Some("AQAB")
            || !optional("alg", "RS256")
            || !optional("use", "sig")
            || !verifies
            || private.iter().any(|name| value.get(name).is_some())
        {
            return None;
        }
        let kid = text("kid").filter(|kid| (1..=256).contains(&kid.len()))?;
        let modulus = text("n")?;
        let bytes = URL_SAFE_NO_PAD.decode(modulus).ok()?;
        let bits = (bytes.len() * 8).checked_sub(bytes.first()?.leading_zeros() as usize)?;
        // A leading zero byte would hide a shorter key.
        if bytes[0] == 0 || !(2048..=4096).contains(&bits) {
            return None;
        }
        let key = DecodingKey::from_rsa_components(modulus, "AQAB").ok()?;
        if keys.insert(kid.into(), key).is_some() {
            return None;
        }
    }
    Some(keys)
}
