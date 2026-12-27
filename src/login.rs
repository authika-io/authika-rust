use crate::{
    http::{Loopback, Reply, Request, Transport},
    keys::KeyCache,
};
use jsonwebtoken::{decode, decode_header, Algorithm, Validation};
use serde::Deserialize;
use serde_json::Value;
use std::{
    fmt,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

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
    subject: String,
    keys: KeyCache,
    http: Box<dyn Transport>,
}

/// Verifies sign-ins for one realm. Clones share the key cache.
#[derive(Clone)]
pub struct Client(Arc<Shared>);

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("issuer", &self.0.issuer)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Accept one of the two synthetic issuers with its own web client.
    pub fn demo(issuer: &str, audience: &str) -> Result<Self, Error> {
        let http = Loopback::new(Duration::from_secs(3));
        Self::with(issuer, audience, http, Instant::now)
    }

    pub(crate) fn with(
        issuer: &str,
        audience: &str,
        http: impl Transport + 'static,
        clock: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        let realm = ["east", "west"]
            .into_iter()
            .find(|realm| issuer == format!("http://127.0.0.1:8081/{realm}"))
            .filter(|realm| audience == format!("{realm}-web"))
            .ok_or(Error::Denied)?;
        Ok(Self(Arc::new(Shared {
            issuer: issuer.into(),
            audience: audience.into(),
            subject: format!("{realm}-alice"),
            keys: KeyCache::new(format!("{issuer}/keys"), clock),
            http: Box::new(http),
        })))
    }

    /// Bind a fresh, unpredictable nonce to one pending authorization.
    pub fn login(&self, nonce: &str) -> Result<Login, Error> {
        if nonce.is_empty() || nonce.len() > 256 {
            return Err(Error::Denied);
        }
        Ok(Login {
            client: self.clone(),
            nonce: nonce.into(),
        })
    }

    /// Check that an opaque access token still belongs to a live session.
    pub fn user_info(&self, access_token: &str) -> Result<Identity, Error> {
        let opaque = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        if access_token.len() != 43 || !access_token.bytes().all(opaque) {
            return Err(Error::Denied);
        }
        let reply = self.0.http.send(Request {
            url: format!("{}/userinfo", self.0.issuer),
            bearer: Some(access_token.into()),
            form: None,
            limit: 4096,
        });
        let body = match reply {
            Ok(Reply { status: 200, body }) => body,
            Ok(Reply {
                status: 401 | 403, ..
            }) => return Err(Error::Denied),
            _ => return Err(Error::Unavailable),
        };
        let profile: Value = serde_json::from_slice(&body).map_err(|_| Error::Denied)?;
        if profile.get("sub").and_then(Value::as_str) != Some(&self.0.subject) {
            return Err(Error::Denied);
        }
        Ok(Identity {
            issuer: self.0.issuer.clone(),
            subject: self.0.subject.clone(),
        })
    }
}

// A string audience rejects tokens issued for several clients.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    iss: String,
    aud: String,
    sub: String,
    nonce: String,
    iat: u64,
    exp: u64,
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
        let shared = &self.client.0;
        if id_token.len() > 8192 {
            return Err(Error::Denied);
        }
        let header = decode_header(id_token).map_err(|_| Error::Denied)?;
        if header.alg != Algorithm::RS256 || header.typ.as_deref() != Some("JWT") {
            return Err(Error::Denied);
        }
        let kid = header.kid.ok_or(Error::Denied)?;
        let key = shared.keys.find(&kid, shared.http.as_ref())?;
        let mut rules = Validation::new(Algorithm::RS256);
        rules.leeway = 0;
        rules.set_issuer(&[&shared.issuer]);
        rules.set_audience(&[&shared.audience]);
        let claims = decode::<Claims>(id_token, &key, &rules)
            .map_err(|_| Error::Denied)?
            .claims;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Denied)?
            .as_secs();
        if claims.iss != shared.issuer
            || claims.aud != shared.audience
            || claims.sub != shared.subject
            || claims.nonce != self.nonce
            || claims.iat > now
            || claims.exp <= now
            || claims.exp - claims.iat > 120
        {
            return Err(Error::Denied);
        }
        self.client.user_info(access_token)
    }
}
