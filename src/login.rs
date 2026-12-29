use crate::{
    flow::SignInBuilder,
    http::{acceptable, Failure, Network, Reply, Request, Transport, TIMEOUT},
    keys::{import, is_segment, Endpoints, KeyCache, Keys},
    machine::{Inspector, ServiceTokens},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{decode, Algorithm, Validation};
use serde_json::{Map, Value};
use std::{
    fmt,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_LIFETIME: i64 = 300;
const CLOCK_SKEW: i64 = 60;

/// Why a sign-in or session check failed. Carries no credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The configuration, token or session was rejected.
    Denied,
    /// The issuer gave no usable answer, or key lookups are cooling down.
    Unavailable,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Denied => "sign-in rejected",
            Self::Unavailable => "issuer unavailable",
        })
    }
}

impl std::error::Error for Error {}

/// A verified subject. Use issuer and subject together as the account key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Identity {
    issuer: String,
    subject: String,
}

impl Identity {
    /// The realm's issuer URL.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    /// The subject within that issuer.
    pub fn subject(&self) -> &str {
        &self.subject
    }
}

struct Shared {
    issuer: String,
    audience: String,
    pinned: Option<Keys>,
    keys: KeyCache,
    http: Box<dyn Transport>,
}

/// Verifies sign-ins for one realm. Clones share the key cache.
///
/// Issuer and audience must come from trusted configuration.
#[derive(Clone)]
pub struct Client(Arc<Shared>);

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("issuer", &self.0.issuer)
            .finish_non_exhaustive()
    }
}

/// Options for a [`Client`].
#[derive(Debug)]
#[must_use]
pub struct ClientBuilder {
    issuer: String,
    audience: String,
    demo: bool,
    timeout: Duration,
    trusted_keys: Option<String>,
}

impl ClientBuilder {
    /// Limit each whole request. Three seconds by default and at most ten.
    pub fn timeout(mut self, limit: Duration) -> Self {
        self.timeout = limit;
        self
    }

    /// Trust exactly the one to three keys of this JWKS instead of looking them up.
    pub fn trusted_keys(mut self, jwks: &str) -> Self {
        self.trusted_keys = Some(jwks.into());
        self
    }

    /// Refuse an unsupported issuer, audience or option with [`Error::Denied`].
    pub fn build(self) -> Result<Client, Error> {
        let http = Network::new(self.timeout);
        self.with(http, Instant::now)
    }

    pub(crate) fn with(
        self,
        http: impl Transport + 'static,
        clock: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Result<Client, Error> {
        let demo = ["east", "west"].into_iter().any(|realm| {
            self.issuer == format!("http://127.0.0.1:8081/{realm}")
                && self.audience == format!("{realm}-web")
        });
        if !is_issuer(&self.issuer)
            || !is_text(&self.audience)
            || !acceptable(self.timeout)
            || self.demo && !demo
        {
            return Err(Error::Denied);
        }
        let pinned = match self.trusted_keys {
            Some(jwks) => {
                let keys = import(jwks.as_bytes()).filter(|keys| !keys.is_empty());
                Some(keys.ok_or(Error::Denied)?)
            }
            None => None,
        };
        let endpoints = self.demo.then(|| Endpoints {
            keys: format!("{}/keys", self.issuer),
            user_info: format!("{}/userinfo", self.issuer),
            authorization: Some(format!("{}/authorize", self.issuer)),
            token: Some(format!("{}/token", self.issuer)),
            revocation: Some(format!("{}/revoke", self.issuer)),
            end_session: None,
            introspection: None,
        });
        Ok(Client(Arc::new(Shared {
            keys: KeyCache::new(self.issuer.clone(), endpoints, clock),
            issuer: self.issuer,
            audience: self.audience,
            pinned,
            http: Box::new(http),
        })))
    }
}

/// HTTPS, or HTTP to a literal loopback address. No query, dot segment or trailing slash.
fn is_issuer(value: &str) -> bool {
    let (scheme, rest) = match value.split_once("://") {
        Some(parts) if value.len() <= 512 => parts,
        _ => return false,
    };
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, Some(path)),
        None => (rest, None),
    };
    // The colons of an IPv6 address are inside its brackets.
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.ends_with(']') => (host, Some(port)),
        _ => (authority, None),
    };
    let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let host = match scheme {
        "http" => host == "127.0.0.1" || host == "[::1]",
        "https" => {
            host.bytes().all(|b| plain(b) || b == b'.' || b == b'-')
                && host.bytes().next().is_some_and(plain)
                && host.bytes().next_back().is_some_and(plain)
        }
        _ => false,
    };
    let port = port.is_none_or(|port| {
        (1..=5).contains(&port.len()) && port.bytes().all(|b| b.is_ascii_digit())
    });
    host && port && path.is_none_or(|path| path.split('/').all(is_segment))
}

fn is_text(value: &str) -> bool {
    (1..=256).contains(&value.len())
}

impl Client {
    /// Look up endpoints and keys at the issuer, which needs HTTPS except on a literal
    /// loopback address.
    pub fn new(issuer: &str, audience: &str) -> Result<Self, Error> {
        Self::builder(issuer, audience).build()
    }

    /// Like [`Client::new`], with options.
    pub fn builder(issuer: &str, audience: &str) -> ClientBuilder {
        ClientBuilder {
            issuer: issuer.into(),
            audience: audience.into(),
            demo: false,
            timeout: TIMEOUT,
            trusted_keys: None,
        }
    }

    /// Accept one of the two synthetic issuers with its own web client.
    pub fn demo(issuer: &str, audience: &str) -> Result<Self, Error> {
        Self::demo_builder(issuer, audience).build()
    }

    /// Like [`Client::demo`], with options.
    pub fn demo_builder(issuer: &str, audience: &str) -> ClientBuilder {
        ClientBuilder {
            demo: true,
            ..Self::builder(issuer, audience)
        }
    }

    /// Handle whole sign-ins. The redirect URI must equal the registered one.
    pub fn sign_in(&self, redirect_uri: &str) -> SignInBuilder {
        SignInBuilder::new(self.clone(), redirect_uri)
    }

    /// Get access tokens for this machine client. The audience is its client ID.
    pub fn service_tokens(&self, client_secret: &str, scope: &str) -> Result<ServiceTokens, Error> {
        ServiceTokens::new(self.clone(), client_secret, scope)
    }

    /// Check access tokens of requests to this API. The audience is its client ID.
    pub fn inspector(&self, client_secret: &str) -> Result<Inspector, Error> {
        Inspector::new(self.clone(), client_secret)
    }

    pub(crate) fn now(&self) -> Instant {
        self.0.keys.now()
    }

    pub(crate) fn issuer(&self) -> &str {
        &self.0.issuer
    }

    pub(crate) fn audience(&self) -> &str {
        &self.0.audience
    }

    pub(crate) fn transport(&self) -> &dyn Transport {
        self.0.http.as_ref()
    }

    pub(crate) fn endpoints(&self) -> Result<Endpoints, Error> {
        self.0.keys.endpoints(self.transport())
    }

    /// Bind a fresh, unpredictable nonce to one pending authorization.
    pub fn login(&self, nonce: &str) -> Result<Login, Error> {
        if !is_text(nonce) {
            return Err(Error::Denied);
        }
        Ok(Login {
            client: self.clone(),
            nonce: nonce.into(),
        })
    }

    /// Check that an opaque access token still belongs to a live session.
    pub fn user_info(&self, access_token: &str) -> Result<Identity, Error> {
        if access_token.len() > 256 || !is_segment(access_token) {
            return Err(Error::Denied);
        }
        let http = self.0.http.as_ref();
        let reply = http.send(Request {
            url: self.0.keys.endpoints(http)?.user_info,
            authorization: Some(format!("Bearer {access_token}")),
            form: None,
            limit: 16384,
        });
        let body = match reply {
            Ok(Reply { status: 200, body }) => body,
            Ok(Reply {
                status: 401 | 403, ..
            }) => return Err(Error::Denied),
            Err(Failure::TooLarge) => return Err(Error::Denied),
            _ => return Err(Error::Unavailable),
        };
        let profile: Value = serde_json::from_slice(&body).map_err(|_| Error::Denied)?;
        let subject = profile.get("sub").and_then(Value::as_str);
        self.identity(subject.ok_or(Error::Denied)?)
    }

    pub(crate) fn identity(&self, subject: &str) -> Result<Identity, Error> {
        if !is_text(subject) {
            return Err(Error::Denied);
        }
        Ok(Identity {
            issuer: self.0.issuer.clone(),
            subject: subject.into(),
        })
    }
}

/// One pending sign-in. Completing it consumes the value, so it cannot be replayed.
pub struct Login {
    client: Client,
    nonce: String,
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Login").finish_non_exhaustive()
    }
}

impl Login {
    /// Verify the ID token, then confirm its subject with the access token.
    ///
    /// Check state, callback issuer and PKCE before calling this. Restart
    /// authorization after any error.
    pub fn complete(self, id_token: &str, access_token: &str) -> Result<Identity, Error> {
        let identity = self.check(id_token)?;
        if self.client.user_info(access_token)? != identity {
            return Err(Error::Denied);
        }
        Ok(identity)
    }

    /// Check everything except the session.
    fn check(&self, id_token: &str) -> Result<Identity, Error> {
        let shared = &self.client.0;
        if id_token.len() > 8192 {
            return Err(Error::Denied);
        }
        // Untrusted until the signature is checked. The key ID only selects a published key.
        let header = header(id_token).ok_or(Error::Denied)?;
        let text = |name: &str| header.get(name).and_then(Value::as_str);
        let kid = text("kid").filter(|kid| is_text(kid));
        let (3, Some("RS256"), Some("JWT"), Some(kid)) =
            (header.len(), text("alg"), text("typ"), kid)
        else {
            return Err(Error::Denied);
        };
        let key = match &shared.pinned {
            Some(keys) => keys.get(kid).cloned().ok_or(Error::Denied)?,
            None => shared.keys.find(kid, shared.http.as_ref())?,
        };
        // The library checks the signature. All claims are checked below.
        let mut rules = Validation::new(Algorithm::RS256);
        rules.required_spec_claims.clear();
        rules.validate_exp = false;
        rules.validate_aud = false;
        let claims = decode::<Map<String, Value>>(id_token, &key, &rules)
            .map_err(|_| Error::Denied)?
            .claims;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|now| i64::try_from(now.as_secs()).ok())
            .ok_or(Error::Denied)?;
        let text = |name: &str| claims.get(name).and_then(Value::as_str);
        let time = |name: &str| claims.get(name).and_then(Value::as_i64);
        let audience = match claims.get("aud") {
            Some(Value::Array(all)) if all.len() == 1 => all[0].as_str(),
            Some(one) => one.as_str(),
            None => None,
        };
        let (Some(issued), Some(expires), Some(subject)) = (time("iat"), time("exp"), text("sub"))
        else {
            return Err(Error::Denied);
        };
        // Absent is fine, but a present value must be a time that has come.
        let started = claims
            .get("nbf")
            .is_none_or(|starts| starts.as_i64().is_some_and(|at| at <= now + CLOCK_SKEW));
        let lifetime = expires.checked_sub(issued);
        if text("iss") != Some(&shared.issuer)
            || audience != Some(&shared.audience)
            || text("nonce") != Some(&self.nonce)
            || issued > now + CLOCK_SKEW
            || expires <= now
            || !started
            || !lifetime.is_some_and(|span| (1..=MAX_LIFETIME).contains(&span))
        {
            return Err(Error::Denied);
        }
        self.client.identity(subject)
    }
}

fn header(token: &str) -> Option<Map<String, Value>> {
    let bytes = URL_SAFE_NO_PAD.decode(token.split('.').next()?).ok()?;
    serde_json::from_slice(&bytes).ok()
}
