//! Machine clients and the inspection of their access tokens.
use crate::{
    sender::{is_opaque, Sender},
    Client, Error,
};
use serde_json::{Map, Value};
use std::{
    fmt,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

const COOLDOWN: Duration = Duration::from_secs(5);
const MARGIN: Duration = Duration::from_secs(30);
const LONGEST: u64 = 86400;

/// Split a list of scopes, or return nothing when it is malformed.
fn split(value: &str) -> Option<Vec<String>> {
    let plain = |b: u8| b.is_ascii_graphic() && b != b'"' && b != b'\\';
    let mut scopes = value.split(' ');
    let valid = value.len() <= 1024 && scopes.all(|s| !s.is_empty() && s.bytes().all(plain));
    valid.then(|| value.split(' ').map(Into::into).collect())
}

/// Read the optional scopes of an answer.
fn granted(answer: &Map<String, Value>) -> Option<Option<Vec<String>>> {
    match answer.get("scope") {
        None | Some(Value::Null) => Some(None),
        Some(scope) => split(scope.as_str()?).map(Some),
    }
}

struct Token {
    value: String,
    until: Instant,
    renew: Instant,
}

#[derive(Default)]
struct State {
    token: Option<Token>,
    failure: Option<(Error, Instant)>,
}

struct Source {
    sender: Sender,
    scope: String,
    requested: Vec<String>,
    /// Held during a request, so that simultaneous callers wait for its result.
    state: Mutex<State>,
}

/// Access tokens of a machine client. Clones share the token.
///
/// Create it with [`Client::service_tokens`].
#[derive(Clone)]
pub struct ServiceTokens(Arc<Source>);

impl fmt::Debug for ServiceTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceTokens")
            .field("scope", &self.0.scope)
            .finish_non_exhaustive()
    }
}

impl ServiceTokens {
    pub(crate) fn new(client: Client, secret: &str, scope: &str) -> Result<Self, Error> {
        let requested = split(scope)
            .filter(|_| is_opaque(secret))
            .ok_or(Error::Denied)?;
        Ok(Self(Arc::new(Source {
            sender: Sender {
                client,
                secret: Some(secret.into()),
            },
            scope: scope.into(),
            requested,
            state: Mutex::default(),
        })))
    }

    /// Return a live access token. Simultaneous callers share one request.
    ///
    /// [`Error::Denied`] means that the issuer refused the client or the scope.
    pub fn get(&self) -> Result<String, Error> {
        let source = &self.0;
        let mut state = source.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = source.sender.client.now();
        if let Some(token) = state.token.as_ref().filter(|token| now < token.renew) {
            return Ok(token.value.clone());
        }
        let error = match state.failure {
            Some((error, retry)) if now < retry => error,
            _ => match source.request(now) {
                Ok(token) => {
                    let value = token.value.clone();
                    *state = State {
                        token: Some(token),
                        failure: None,
                    };
                    return Ok(value);
                }
                Err(error) => {
                    state.failure = Some((error, now + COOLDOWN));
                    error
                }
            },
        };
        if error == Error::Denied {
            state.token = None;
        }
        // An outage leaves an unexpired token usable.
        let now = source.sender.client.now();
        let token = state.token.as_ref().filter(|token| now < token.until);
        token.map(|token| token.value.clone()).ok_or(error)
    }
}

impl Source {
    fn request(&self, now: Instant) -> Result<Token, Error> {
        let form = vec![
            ("grant_type", "client_credentials".into()),
            ("scope", self.scope.clone()),
        ];
        let url = self.sender.endpoint(|found| found.token)?;
        let body = self.sender.post(url, form)?;
        let answer = serde_json::from_slice(&body).map_err(|_| Error::Denied)?;
        self.accept(&answer, now).ok_or(Error::Denied)
    }

    fn accept(&self, answer: &Map<String, Value>, now: Instant) -> Option<Token> {
        let text = |name: &str| answer.get(name).and_then(Value::as_str);
        let value = text("access_token").filter(|token| is_opaque(token))?;
        let life = answer.get("expires_in").and_then(Value::as_u64)?;
        let covered = match granted(answer)? {
            Some(scopes) => self.requested.iter().all(|scope| scopes.contains(scope)),
            None => true,
        };
        if !text("token_type")?.eq_ignore_ascii_case("bearer") || life == 0 || !covered {
            return None;
        }
        let life = Duration::from_secs(life.min(LONGEST));
        Some(Token {
            value: value.into(),
            until: now + life,
            renew: now + life - MARGIN.min(life / 2),
        })
    }
}

/// What the issuer says about an access token. An inactive one has no other data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inspection {
    /// Whether the token is valid right now.
    pub active: bool,
    /// The client that received the token.
    pub client_id: Option<String>,
    /// What the token allows.
    pub scopes: Vec<String>,
}

/// Checks tokens of requests to an API. Results are never cached, so a revocation
/// counts at once.
///
/// Create it with [`Client::inspector`].
#[derive(Clone)]
pub struct Inspector(Arc<Sender>);

impl fmt::Debug for Inspector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inspector").finish_non_exhaustive()
    }
}

impl Inspector {
    pub(crate) fn new(client: Client, secret: &str) -> Result<Self, Error> {
        if !is_opaque(secret) {
            return Err(Error::Denied);
        }
        let secret = Some(secret.into());
        Ok(Self(Arc::new(Sender { client, secret })))
    }

    /// Ask the issuer about a token. An unclear answer is [`Error::Unavailable`].
    pub fn inspect(&self, token: &str) -> Result<Inspection, Error> {
        if !is_opaque(token) {
            return Ok(Inspection::default());
        }
        let url = self.0.endpoint(|found| found.introspection)?;
        // Refused credentials say nothing about the token.
        let body = self.0.post(url, vec![("token", token.into())]);
        let body = body.map_err(|_| Error::Unavailable)?;
        let answer: Map<String, Value> =
            serde_json::from_slice(&body).map_err(|_| Error::Unavailable)?;
        let client = answer.get("client_id").and_then(Value::as_str);
        let client = client.filter(|client| (1..=256).contains(&client.len()));
        match (answer.get("active"), client, granted(&answer)) {
            (Some(Value::Bool(false)), ..) => Ok(Inspection::default()),
            (Some(Value::Bool(true)), Some(client), Some(scopes)) => Ok(Inspection {
                active: true,
                client_id: Some(client.into()),
                scopes: scopes.unwrap_or_default(),
            }),
            _ => Err(Error::Unavailable),
        }
    }

    /// Check the Authorization header of a request and one required scope.
    ///
    /// [`Error::Denied`] means that the token or the scope is missing.
    pub fn authorize(&self, header: &str, scope: &str) -> Result<Inspection, Error> {
        let (kind, token) = header.split_once(' ').ok_or(Error::Denied)?;
        if !kind.eq_ignore_ascii_case("bearer") || !is_opaque(token) {
            return Err(Error::Denied);
        }
        let found = self.inspect(token)?;
        if !found.scopes.iter().any(|name| name == scope) {
            return Err(Error::Denied);
        }
        Ok(found)
    }
}
