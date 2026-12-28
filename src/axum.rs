//! Sign-in routes and an extractor for axum, with the `axum` feature.
use crate::{
    asynchronous,
    flow::{is_redirect, lock, random},
    Error, SavedSession,
};
use ::axum::{
    extract::{FromRef, FromRequestParts, RawQuery},
    http::{header, request::Parts, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::task::spawn_blocking;

const PENDING: Duration = Duration::from_secs(600);
const CAPACITY: usize = 100_000;

/// Keeps signed-in sessions on the server. It holds tokens, so protect it like a password.
///
/// Calls may block. Several processes need a shared store.
pub trait SessionStore: Send + Sync {
    /// Keep the session for the given time.
    fn put(&self, id: &str, session: SavedSession, lifetime: Duration) -> Result<(), Error>;

    /// Return nothing for a missing or expired session.
    fn get(&self, id: &str) -> Result<Option<SavedSession>, Error>;

    /// Forget the session.
    fn delete(&self, id: &str) -> Result<(), Error>;
}

/// Keeps up to 100000 sessions of one process and drops the oldest beyond that.
#[derive(Default)]
pub struct MemorySessions(Mutex<Entries>);

#[derive(Default)]
struct Entries {
    values: HashMap<String, (SavedSession, Instant)>,
    order: VecDeque<String>,
}

impl fmt::Debug for MemorySessions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemorySessions").finish_non_exhaustive()
    }
}

impl SessionStore for MemorySessions {
    fn put(&self, id: &str, session: SavedSession, lifetime: Duration) -> Result<(), Error> {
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
        entries.values.insert(id.into(), (session, now + lifetime));
        entries.order.push_back(id.into());
        Ok(())
    }

    fn get(&self, id: &str) -> Result<Option<SavedSession>, Error> {
        let entries = lock(&self.0);
        let live = entries
            .values
            .get(id)
            .filter(|(_, at)| *at > Instant::now());
        Ok(live.map(|(session, _)| session.clone()))
    }

    fn delete(&self, id: &str) -> Result<(), Error> {
        lock(&self.0).values.remove(id);
        Ok(())
    }
}

/// Settings of [`WebSignIn`].
#[derive(Clone)]
pub struct Options {
    /// Where browsers without a session go. The default is `/login`.
    pub login_path: String,
    /// Ends the session and accepts only POST. The default is `/logout`.
    pub logout_path: String,
    /// Follows a sign-in and a sign-out. The default is `/`.
    pub home_path: String,
    /// Registered address. When set, a sign-out also ends the browser session at the
    /// issuer and returns there.
    pub sign_out_url: Option<String>,
    /// Limits a session, one hour by default. A sign-out elsewhere takes effect here only
    /// after it.
    pub lifetime: Duration,
    /// The default is [`MemorySessions`].
    pub sessions: Arc<dyn SessionStore>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            login_path: "/login".into(),
            logout_path: "/logout".into(),
            home_path: "/".into(),
            sign_out_url: None,
            lifetime: Duration::from_secs(3600),
            sessions: Arc::<MemorySessions>::default(),
        }
    }
}

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Options")
            .field("login_path", &self.login_path)
            .field("logout_path", &self.logout_path)
            .field("home_path", &self.home_path)
            .field("sign_out_url", &self.sign_out_url)
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

/// Accept only a path of this application, because browsers read `//` and `/\` as another
/// host. Braces would be parameters of a route.
fn is_local(path: &str) -> bool {
    let plain = |b: u8| b.is_ascii_graphic() && !b"\\#?{}".contains(&b);
    let mut parts = path.split('/');
    parts.next() == Some("")
        && parts.next().is_some()
        && !path.starts_with("//")
        && path.bytes().all(plain)
        && !path.contains("/:")
        && !path.contains("/*")
}

/// The path of a redirect URI, which has a scheme and a host.
fn path_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or("", |(_, rest)| rest);
    let rest = rest.split('?').next().unwrap_or_default();
    rest.find('/').map_or("/", |start| &rest[start..])
}

struct App {
    sign_in: asynchronous::SignIn,
    callback_path: String,
    secure: bool,
    options: Options,
}

/// Signs people in at an axum application. Clones share the sessions.
///
/// Merge [`routes`](Self::routes) into the router and make this value reachable from its
/// state, so that handlers can use [`SignedIn`].
#[derive(Clone)]
pub struct WebSignIn(Arc<App>);

impl fmt::Debug for WebSignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSignIn")
            .field("options", &self.0.options)
            .finish_non_exhaustive()
    }
}

impl WebSignIn {
    /// Refuse foreign or equal paths and other invalid options with [`Error::Denied`].
    pub fn new(sign_in: crate::SignIn, options: Options) -> Result<Self, Error> {
        let callback = path_of(sign_in.redirect_uri()).to_owned();
        let (login, logout) = (&options.login_path, &options.logout_path);
        let paths = [&callback, login, logout, &options.home_path];
        if !paths.into_iter().all(|path| is_local(path))
            || (callback == *login || callback == *logout || login == logout)
            || options.lifetime < Duration::from_secs(1)
            || options
                .sign_out_url
                .as_deref()
                .is_some_and(|url| !is_redirect(url))
        {
            return Err(Error::Denied);
        }
        Ok(Self(Arc::new(App {
            secure: sign_in.redirect_uri().starts_with("https:"),
            sign_in: sign_in.into(),
            callback_path: callback,
            options,
        })))
    }

    /// The login path, the path of the redirect URI and the logout path.
    pub fn routes<S: Clone + Send + Sync + 'static>(&self) -> Router<S> {
        let (login, callback, logout) = (self.clone(), self.clone(), self.clone());
        let options = &self.0.options;
        Router::new()
            .route(
                &options.login_path,
                get(|| async move { login.login().await }),
            )
            .route(
                &self.0.callback_path,
                get(|headers: HeaderMap, RawQuery(query): RawQuery| async move {
                    let query = query.unwrap_or_default();
                    callback.callback(&headers, &query).await
                }),
            )
            .route(
                &options.logout_path,
                post(|headers: HeaderMap| async move { logout.logout(&headers).await }),
            )
    }

    /// Return the session of a request, for example for its access token.
    ///
    /// Do not refresh it, because other requests can use the same one.
    pub async fn session(&self, headers: &HeaderMap) -> Option<asynchronous::Session> {
        let id = read(headers, &self.name("authika-session"))?;
        let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        if id.len() != 43 || !id.bytes().all(plain) {
            return None;
        }
        let saved = self.store(move |store| store.get(&id)).await.ok()??;
        self.0.sign_in.resume(saved).ok()
    }

    async fn store<T: Send + 'static>(
        &self,
        work: impl FnOnce(&dyn SessionStore) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        let sessions = self.0.options.sessions.clone();
        spawn_blocking(move || work(&*sessions))
            .await
            .unwrap_or(Err(Error::Unavailable))
    }

    /// Browsers accept the prefix only from the same host over HTTPS.
    fn name(&self, name: &str) -> String {
        let prefix = if self.0.secure { "__Host-" } else { "" };
        format!("{prefix}{name}")
    }

    fn cookie(&self, name: &str, value: &str, lifetime: Duration) -> String {
        let (name, seconds) = (self.name(name), lifetime.as_secs());
        let secure = if self.0.secure { "; Secure" } else { "" };
        format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={seconds}{secure}")
    }

    async fn login(&self) -> Response {
        match self.0.sign_in.start().await {
            Ok(start) => {
                let cookie = self.cookie("authika-pending", &start.handle, PENDING);
                answer(StatusCode::SEE_OTHER, Some(&start.url), &[cookie])
            }
            Err(error) => answer(status(error), None, &[]),
        }
    }

    async fn callback(&self, headers: &HeaderMap, query: &str) -> Response {
        let handle = read(headers, &self.name("authika-pending"));
        let mut cookies = Vec::new();
        if handle.is_some() {
            cookies.push(self.cookie("authika-pending", "", Duration::ZERO));
        }
        match self
            .finish(headers, &handle.unwrap_or_default(), query)
            .await
        {
            Ok(id) => {
                let options = &self.0.options;
                cookies.push(self.cookie("authika-session", &id, options.lifetime));
                answer(StatusCode::SEE_OTHER, Some(&options.home_path), &cookies)
            }
            Err(error) => answer(status(error), None, &cookies),
        }
    }

    async fn finish(
        &self,
        headers: &HeaderMap,
        handle: &str,
        query: &str,
    ) -> Result<String, Error> {
        let saved = self.0.sign_in.finish(handle, query).await?.save()?;
        // A new ID for every sign-in, so that nobody can fix it in advance.
        let id = random()?;
        let (key, lifetime) = (id.clone(), self.0.options.lifetime);
        let old = read(headers, &self.name("authika-session"));
        self.store(move |store| {
            store.put(&key, saved, lifetime)?;
            old.map_or(Ok(()), |old| store.delete(&old))
        })
        .await?;
        Ok(id)
    }

    async fn logout(&self, headers: &HeaderMap) -> Response {
        let mut address = self.0.options.home_path.clone();
        if let Some(session) = self.session(headers).await {
            let id = read(headers, &self.name("authika-session")).unwrap_or_default();
            if let Err(error) = self.store(move |store| store.delete(&id)).await {
                return answer(status(error), None, &[]);
            }
            if let Some(url) = self.0.options.sign_out_url.as_deref() {
                address = session.sign_out_url(Some(url)).await.unwrap_or(address);
            }
            // The local session is gone, also when the issuer does not answer.
            let _ = session.sign_out().await;
        }
        let cookie = self.cookie("authika-session", "", Duration::ZERO);
        answer(StatusCode::SEE_OTHER, Some(&address), &[cookie])
    }
}

/// Lets only signed-in people reach a handler.
///
/// It sends browsers to the login path and answers everyone else with 401.
#[derive(Clone, Debug)]
pub struct SignedIn(pub asynchronous::Session);

impl<S: Send + Sync> FromRequestParts<S> for SignedIn
where
    WebSignIn: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Response> {
        let app = WebSignIn::from_ref(state);
        if let Some(session) = app.session(&parts.headers).await {
            return Ok(Self(session));
        }
        let accept = parts.headers.get(header::ACCEPT);
        let page = accept.is_some_and(|value| {
            let value = String::from_utf8_lossy(value.as_bytes());
            value.contains("text/html")
        });
        Err(
            if page && (parts.method == Method::GET || parts.method == Method::HEAD) {
                answer(StatusCode::SEE_OTHER, Some(&app.0.options.login_path), &[])
            } else {
                answer(StatusCode::UNAUTHORIZED, None, &[])
            },
        )
    }
}

/// Return a cookie that occurs exactly once.
fn read(headers: &HeaderMap, name: &str) -> Option<String> {
    let lines = headers.get_all(header::COOKIE).iter();
    let mut values = lines
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(found, _)| *found == name);
    match (values.next(), values.next()) {
        (Some((_, value)), None) => Some(value.into()),
        _ => None,
    }
}

fn status(error: Error) -> StatusCode {
    match error {
        Error::Denied => StatusCode::FORBIDDEN,
        Error::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
    }
}

fn answer(status: StatusCode, location: Option<&str>, cookies: &[String]) -> Response {
    let body = match status {
        StatusCode::FORBIDDEN => "Sign-in failed",
        StatusCode::UNAUTHORIZED => "Sign-in required",
        StatusCode::SERVICE_UNAVAILABLE => "Sign-in is unavailable",
        _ => "",
    };
    let mut response = (status, body).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let lines = cookies.iter().map(|cookie| (header::SET_COOKIE, &**cookie));
    for (name, value) in lines.chain(location.map(|address| (header::LOCATION, address))) {
        match HeaderValue::from_str(value) {
            Ok(value) => headers.append(name, value),
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
    }
    response
}
