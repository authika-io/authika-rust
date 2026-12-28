//! Whole sign-ins: authorization with PKCE, code exchange, refresh and sign-out.
use crate::{
    http::{Failure, Reply, Request},
    keys::{is_segment, Endpoints},
    Client, Error, Identity,
};
use aws_lc_rs::{
    constant_time::verify_slices_are_equal,
    digest::{digest, SHA256},
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

const LIFETIME: Duration = Duration::from_secs(600);
const CAPACITY: usize = 10000;

type Form = Vec<(&'static str, String)>;

/// A started sign-in. Treat it as a secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    /// Expected in the callback.
    pub state: String,
    /// Expected in the ID token.
    pub nonce: String,
    /// Proves to the issuer that this application started the sign-in.
    pub verifier: String,
}

impl fmt::Debug for Pending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pending").finish_non_exhaustive()
    }
}

/// Keeps pending sign-ins between two requests. Several processes need a shared store.
pub trait TransactionStore: Send + Sync {
    /// Keep the value for the given time.
    fn put(&self, key: &str, value: Pending, lifetime: Duration) -> Result<(), Error>;

    /// Return and remove the value in one atomic step, or nothing when it is missing or
    /// expired.
    fn take(&self, key: &str) -> Result<Option<Pending>, Error>;
}

/// Keeps up to 10000 pending sign-ins of one process and drops the oldest beyond that.
#[derive(Default)]
pub struct MemoryStore(Mutex<Entries>);

#[derive(Default)]
struct Entries {
    values: HashMap<String, (Pending, Instant)>,
    order: VecDeque<String>,
}

impl fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryStore").finish_non_exhaustive()
    }
}

impl TransactionStore for MemoryStore {
    fn put(&self, key: &str, value: Pending, lifetime: Duration) -> Result<(), Error> {
        let mut entries = lock(&self.0);
        let now = Instant::now();
        // Entries expire in insertion order because every one has the same lifetime.
        while let Some(oldest) = entries.order.front() {
            let live = entries.values.get(oldest).is_some_and(|(_, at)| *at > now);
            if live && entries.order.len() < CAPACITY {
                break;
            }
            let oldest = entries.order.pop_front().unwrap_or_default();
            entries.values.remove(&oldest);
        }
        entries.values.insert(key.into(), (value, now + lifetime));
        entries.order.push_back(key.into());
        Ok(())
    }

    fn take(&self, key: &str) -> Result<Option<Pending>, Error> {
        let entry = lock(&self.0).values.remove(key);
        Ok(entry
            .filter(|(_, until)| *until > Instant::now())
            .map(|(value, _)| value))
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Options for a [`SignIn`].
#[must_use]
pub struct SignInBuilder {
    client: Client,
    redirect_uri: String,
    client_secret: Option<String>,
    scope: String,
    store: Box<dyn TransactionStore>,
}

impl fmt::Debug for SignInBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignInBuilder").finish_non_exhaustive()
    }
}

impl SignInBuilder {
    pub(crate) fn new(client: Client, redirect_uri: &str) -> Self {
        Self {
            client,
            redirect_uri: redirect_uri.into(),
            client_secret: None,
            scope: "openid".into(),
            store: Box::<MemoryStore>::default(),
        }
    }

    /// Authenticate an application that has a secret.
    pub fn client_secret(mut self, secret: &str) -> Self {
        self.client_secret = Some(secret.into());
        self
    }

    /// Ask for more than the default scope `openid`, which must stay the first one.
    pub fn scope(mut self, scope: &str) -> Self {
        self.scope = scope.into();
        self
    }

    /// Replace the default [`MemoryStore`].
    pub fn store(mut self, store: impl TransactionStore + 'static) -> Self {
        self.store = Box::new(store);
        self
    }

    /// Refuse an unsafe redirect URI or an invalid option with [`Error::Denied`].
    pub fn build(self) -> Result<SignIn, Error> {
        let mut scopes = self.scope.split(' ');
        let plain = |b: u8| b.is_ascii_lowercase() || b == b'_';
        if !is_redirect(&self.redirect_uri)
            || self.scope.len() > 256
            || scopes.next() != Some("openid")
            || !scopes.all(|scope| !scope.is_empty() && scope.bytes().all(plain))
            || self.client_secret.as_deref().is_some_and(|s| !is_opaque(s))
        {
            return Err(Error::Denied);
        }
        Ok(SignIn(Arc::new(self)))
    }
}

/// HTTPS, or HTTP to a literal loopback address. No credentials or fragment.
fn is_redirect(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if !port.ends_with(']') => host,
        _ => authority,
    };
    let secure = scheme == "https" && !host.is_empty();
    let loopback = scheme == "http" && (host == "127.0.0.1" || host == "[::1]");
    value.len() <= 2048
        && value.bytes().all(|b| b.is_ascii_graphic())
        && !value.contains(['#', '\\'])
        && !authority.contains('@')
        && (secure || loopback)
}

fn is_opaque(value: &str) -> bool {
    value.len() <= 256 && is_segment(value)
}

fn random() -> Result<String, Error> {
    let mut bytes = [0; 32];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| Error::Unavailable)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn encode(url: &str, fields: &[(&'static str, &str)]) -> String {
    let mut result = url.to_owned();
    for (index, (name, value)) in fields.iter().enumerate() {
        result.push(if index == 0 { '?' } else { '&' });
        result.push_str(name);
        result.push('=');
        result.extend(utf8_percent_encode(value, NON_ALPHANUMERIC));
    }
    result
}

fn parse(query: &str) -> Vec<(String, String)> {
    let decode = |text: &str| {
        let text = text.replace('+', " ");
        // An invalid sequence matches no expected value.
        percent_decode_str(&text).decode_utf8_lossy().into_owned()
    };
    let pairs = query.split('&');
    pairs
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
        .map(|(name, value)| (decode(name), decode(value)))
        .collect()
}

/// Return the value of a parameter that must occur exactly once.
fn only<'a>(fields: &'a [(String, String)], name: &str) -> Result<&'a str, Error> {
    let mut found = fields.iter().filter(|(n, _)| n == name);
    match (found.next(), found.next()) {
        (Some((_, value)), None) if (1..=2048).contains(&value.len()) => Ok(value),
        _ => Err(Error::Denied),
    }
}

/// Handles whole sign-ins of one application. Clones share the store.
///
/// Create it with [`Client::sign_in`].
#[derive(Clone)]
pub struct SignIn(Arc<SignInBuilder>);

impl fmt::Debug for SignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignIn")
            .field("client", &self.0.client)
            .finish_non_exhaustive()
    }
}

/// A sign-in for one browser.
#[derive(Clone)]
pub struct Start {
    /// Redirect the browser to this address.
    pub url: String,
    /// Keep this in an HttpOnly, SameSite=Lax cookie or in the server-side session.
    pub handle: String,
}

impl fmt::Debug for Start {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Start").finish_non_exhaustive()
    }
}

struct Tokens {
    access: String,
    refresh: String,
    id: Option<String>,
}

impl SignIn {
    /// Create a sign-in for one browser.
    pub fn start(&self) -> Result<Start, Error> {
        let url = self.endpoint(|found| found.authorization)?;
        let (handle, state) = (random()?, random()?);
        let (nonce, verifier) = (random()?, random()?);
        let challenge = URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()));
        let url = encode(
            &url,
            &[
                ("client_id", self.0.client.audience()),
                ("redirect_uri", &self.0.redirect_uri),
                ("response_type", "code"),
                ("scope", &self.0.scope),
                ("state", &state),
                ("nonce", &nonce),
                ("code_challenge_method", "S256"),
                ("code_challenge", &challenge),
            ],
        );
        let pending = Pending {
            state,
            nonce,
            verifier,
        };
        self.0.store.put(&handle, pending, LIFETIME)?;
        Ok(Start { url, handle })
    }

    /// Finish with the handle of this browser and the raw query of the callback.
    ///
    /// It uses up the sign-in even when it fails.
    pub fn finish(&self, handle: &str, query: &str) -> Result<Session, Error> {
        if !is_opaque(handle) {
            return Err(Error::Denied);
        }
        // Consumed before anything else, so that a failed callback cannot be repeated.
        let pending = self.0.store.take(handle)?.ok_or(Error::Denied)?;
        if query.len() > 8192 {
            return Err(Error::Denied);
        }
        let fields = parse(query);
        let state = only(&fields, "state")?;
        verify_slices_are_equal(state.as_bytes(), pending.state.as_bytes())
            .map_err(|_| Error::Denied)?;
        if only(&fields, "iss")? != self.0.client.issuer()
            || fields.iter().any(|(name, _)| name == "error")
        {
            return Err(Error::Denied);
        }
        let tokens = self.exchange(vec![
            ("grant_type", "authorization_code".into()),
            ("code", only(&fields, "code")?.into()),
            ("code_verifier", pending.verifier),
            ("redirect_uri", self.0.redirect_uri.clone()),
        ])?;
        let id = tokens.id.as_deref().ok_or(Error::Denied)?;
        let login = self.0.client.login(&pending.nonce)?;
        let identity = login.complete(id, &tokens.access)?;
        Ok(self.session(identity, tokens))
    }

    /// Continue with data from [`Session::save`]. Only one holder may refresh at a time.
    pub fn resume(&self, saved: SavedSession) -> Result<Session, Error> {
        let client = &self.0.client;
        if saved.issuer != client.issuer()
            || saved.audience != client.audience()
            || !is_opaque(&saved.access_token)
            || !is_opaque(&saved.refresh_token)
        {
            return Err(Error::Denied);
        }
        let tokens = Tokens {
            access: saved.access_token,
            refresh: saved.refresh_token,
            id: Some(saved.id_token),
        };
        Ok(self.session(client.identity(&saved.subject)?, tokens))
    }

    fn session(&self, identity: Identity, tokens: Tokens) -> Session {
        Session(Arc::new(Inner {
            app: self.clone(),
            identity,
            id_token: tokens.id.unwrap_or_default(),
            turn: Mutex::new(()),
            state: Mutex::new(State {
                access: tokens.access,
                refresh: tokens.refresh,
                renewals: 0,
                ended: false,
            }),
        }))
    }

    fn endpoint(&self, choose: impl Fn(Endpoints) -> Option<String>) -> Result<String, Error> {
        choose(self.0.client.endpoints()?).ok_or(Error::Unavailable)
    }

    fn exchange(&self, form: Form) -> Result<Tokens, Error> {
        let body = self.post(self.endpoint(|found| found.token)?, form)?;
        let answer: Map<String, Value> =
            serde_json::from_slice(&body).map_err(|_| Error::Denied)?;
        let text = |name: &str| answer.get(name).and_then(Value::as_str);
        let token = |name: &str| text(name).filter(|token| is_opaque(token));
        let bearer = text("token_type").is_some_and(|kind| kind.eq_ignore_ascii_case("bearer"));
        match (bearer, token("access_token"), token("refresh_token")) {
            (true, Some(access), Some(refresh)) => Ok(Tokens {
                access: access.into(),
                refresh: refresh.into(),
                id: text("id_token").map(Into::into),
            }),
            _ => Err(Error::Denied),
        }
    }

    /// Send a form once. A lost answer may have used up the code or token.
    fn post(&self, url: String, mut form: Form) -> Result<Vec<u8>, Error> {
        let audience = self.0.client.audience();
        let authorization = match &self.0.client_secret {
            Some(secret) => {
                let credential = STANDARD.encode(format!("{audience}:{secret}"));
                Some(format!("Basic {credential}"))
            }
            None => {
                form.push(("client_id", audience.into()));
                None
            }
        };
        let reply = self.0.client.transport().send(Request {
            url,
            authorization,
            form: Some(form),
            limit: 16384,
        });
        match reply {
            Ok(Reply { status: 200, body }) => Ok(body),
            Ok(Reply {
                status: 400 | 401, ..
            }) => Err(Error::Denied),
            Err(Failure::TooLarge) => Err(Error::Denied),
            _ => Err(Error::Unavailable),
        }
    }
}

/// Plain data for a server-side session store. Protect it like a password.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct SavedSession {
    pub issuer: String,
    pub audience: String,
    pub subject: String,
    pub id_token: String,
    pub access_token: String,
    pub refresh_token: String,
}

impl fmt::Debug for SavedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SavedSession")
            .field("issuer", &self.issuer)
            .field("subject", &self.subject)
            .finish_non_exhaustive()
    }
}

struct State {
    access: String,
    refresh: String,
    renewals: u64,
    ended: bool,
}

struct Inner {
    app: SignIn,
    identity: Identity,
    id_token: String,
    /// Held during a request, so that simultaneous callers wait for its result.
    turn: Mutex<()>,
    state: Mutex<State>,
}

/// A signed-in person. Clones share the tokens.
#[derive(Clone)]
pub struct Session(Arc<Inner>);

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("identity", &self.0.identity)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// The verified person.
    pub fn identity(&self) -> &Identity {
        &self.0.identity
    }

    /// The current access token, or nothing after the session ended.
    pub fn access_token(&self) -> Option<String> {
        let state = lock(&self.0.state);
        (!state.ended).then(|| state.access.clone())
    }

    /// Return a new access token. Simultaneous callers share one request.
    ///
    /// Any failure ends the session, because the issuer may have used up the token. Save
    /// the session again afterwards.
    pub fn refresh(&self) -> Result<String, Error> {
        let seen = lock(&self.0.state).renewals;
        let _turn = lock(&self.0.turn);
        let old = {
            let state = lock(&self.0.state);
            if state.ended {
                return Err(Error::Denied);
            }
            if state.renewals != seen {
                return Ok(state.access.clone());
            }
            state.refresh.clone()
        };
        let renewed = self.0.app.exchange(vec![
            ("grant_type", "refresh_token".into()),
            ("refresh_token", old.clone()),
        ]);
        let renewed = renewed.and_then(|tokens| {
            let changed = tokens.refresh != old;
            changed.then_some(tokens).ok_or(Error::Denied)
        });
        let mut state = lock(&self.0.state);
        let tokens = renewed.inspect_err(|_| state.ended = true)?;
        state.access = tokens.access;
        state.refresh = tokens.refresh;
        state.renewals += 1;
        // A sign-out may have started meanwhile. It revokes the new token next.
        if state.ended {
            return Err(Error::Denied);
        }
        Ok(state.access.clone())
    }

    /// End local access at once, then the session at the issuer. A second call does nothing.
    ///
    /// [`Error::Unavailable`] means that the issuer did not confirm it.
    pub fn sign_out(&self) -> Result<(), Error> {
        if std::mem::replace(&mut lock(&self.0.state).ended, true) {
            return Ok(());
        }
        let _turn = lock(&self.0.turn);
        let token = lock(&self.0.state).refresh.clone();
        let url = self.0.app.endpoint(|found| found.revocation)?;
        self.0.app.post(url, vec![("token", token)]).map(drop)
    }

    /// Address that also ends the browser session at the issuer. It can return to a
    /// registered address.
    pub fn sign_out_url(&self, return_to: Option<&str>) -> Result<String, Error> {
        let url = self.0.app.endpoint(|found| found.end_session)?;
        let mut fields = vec![("id_token_hint", self.0.id_token.as_str())];
        if let Some(address) = return_to {
            if !is_redirect(address) {
                return Err(Error::Denied);
            }
            fields.push(("post_logout_redirect_uri", address));
        }
        Ok(encode(&url, &fields))
    }

    /// Data to continue later with [`SignIn::resume`].
    pub fn save(&self) -> Result<SavedSession, Error> {
        let state = lock(&self.0.state);
        if state.ended {
            return Err(Error::Denied);
        }
        Ok(SavedSession {
            issuer: self.0.identity.issuer().into(),
            audience: self.0.app.0.client.audience().into(),
            subject: self.0.identity.subject().into(),
            id_token: self.0.id_token.clone(),
            access_token: state.access.clone(),
            refresh_token: state.refresh.clone(),
        })
    }
}
