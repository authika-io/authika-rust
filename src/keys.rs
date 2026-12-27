//! Bounded cache for one realm's public signing keys.
use crate::{
    http::{Failure, Reply, Request, Transport},
    Error,
};
use jsonwebtoken::{
    jwk::{AlgorithmParameters, Jwk, KeyAlgorithm, PublicKeyUse},
    DecodingKey,
};
use serde_json::Value;
use std::{
    collections::HashMap,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

const LIFETIME: Duration = Duration::from_secs(60);
const COOLDOWN: Duration = Duration::from_secs(5);

type Keys = HashMap<String, DecodingKey>;

#[derive(Default)]
struct State {
    keys: Keys,
    fetched: Option<Instant>,
    attempted: Option<Instant>,
}

pub(crate) struct KeyCache {
    url: String,
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
    state: Mutex<State>,
}

impl KeyCache {
    pub fn new(url: String, clock: impl Fn() -> Instant + Send + Sync + 'static) -> Self {
        Self {
            url,
            clock: Box::new(clock),
            state: Mutex::default(),
        }
    }

    /// The lock is held during the bounded request, so concurrent callers share its result.
    pub fn find(&self, kid: &str, http: &dyn Transport) -> Result<DecodingKey, Error> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = (self.clock)();
        let within = |at: Option<Instant>, span| {
            at.is_some_and(|at| now.saturating_duration_since(at) < span)
        };
        let fresh = within(state.fetched, LIFETIME);
        if let Some(key) = state.keys.get(kid).filter(|_| fresh) {
            return Ok(key.clone());
        }
        if within(state.attempted, COOLDOWN) {
            return Err(if fresh {
                Error::Denied
            } else {
                Error::Unavailable
            });
        }
        state.attempted = Some(now);
        let reply = http.send(Request {
            url: self.url.clone(),
            bearer: None,
            form: None,
            limit: 16384,
        });
        // An outage leaves unexpired keys usable. Any answer replaces them, so an
        // empty or invalid set takes effect at once.
        let keys = match reply {
            Ok(Reply { status: 200, body }) => import(&body).unwrap_or_default(),
            Err(Failure::TooLarge) => Keys::new(),
            _ => return Err(Error::Unavailable),
        };
        state.keys = keys;
        state.fetched = Some(now);
        state.keys.get(kid).cloned().ok_or(Error::Denied)
    }
}

/// Accept at most two distinct keys and reject the whole set otherwise.
fn import(body: &[u8]) -> Option<Keys> {
    let answer: Value = serde_json::from_slice(body).ok()?;
    let set = answer.get("keys")?.as_array().filter(|k| k.len() <= 2)?;
    let mut keys = Keys::new();
    for value in set {
        let private = ["d", "p", "q", "dp", "dq", "qi", "oth"];
        if private.iter().any(|name| value.get(name).is_some()) {
            return None;
        }
        let jwk: Jwk = serde_json::from_value(value.clone()).ok()?;
        let AlgorithmParameters::RSA(rsa) = &jwk.algorithm else {
            return None;
        };
        let signs = matches!(
            jwk.common.public_key_use,
            None | Some(PublicKeyUse::Signature)
        ) && jwk.common.key_algorithm == Some(KeyAlgorithm::RS256);
        // Unpadded base64url of 2048 to 4096 bits.
        if !signs || !(342..=683).contains(&rsa.n.len()) || rsa.e != "AQAB" {
            return None;
        }
        let kid = jwk.common.key_id.clone().filter(|kid| !kid.is_empty())?;
        let key = DecodingKey::from_jwk(&jwk).ok()?;
        if keys.insert(kid, key).is_some() {
            return None;
        }
    }
    Some(keys)
}
