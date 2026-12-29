//! The same operations for Tokio, with the `async` feature.
//!
//! Each call runs the blocking client on Tokio's blocking pool, so both clients share
//! one implementation of all checks. Dropping a future does not stop work that has
//! started: a key lookup still serves others, and an admin write may have been applied.
use crate::{AdminError, Entry, Error, Identity, Inspection, Page, Record, SavedSession, Start};
use std::{collections::VecDeque, fmt};
use tokio::task::spawn_blocking;

/// Verifies sign-ins for one realm. Clones share the key cache.
///
/// Create it from a configured [`crate::Client`].
#[derive(Clone, Debug)]
pub struct Client(crate::Client);

impl From<crate::Client> for Client {
    fn from(client: crate::Client) -> Self {
        Self(client)
    }
}

impl Client {
    /// Bind a fresh, unpredictable nonce to one pending authorization.
    pub fn login(&self, nonce: &str) -> Result<Login, Error> {
        self.0.login(nonce).map(Login)
    }

    /// Check that an opaque access token still belongs to a live session.
    pub async fn user_info(&self, access_token: &str) -> Result<Identity, Error> {
        let (client, token) = (self.0.clone(), access_token.to_owned());
        spawn_blocking(move || client.user_info(&token))
            .await
            .unwrap_or(Err(Error::Unavailable))
    }
}

/// One pending sign-in. Completing it consumes the value, so it cannot be replayed.
#[derive(Debug)]
pub struct Login(crate::Login);

impl Login {
    /// See [`crate::Login::complete`].
    pub async fn complete(self, id_token: &str, access_token: &str) -> Result<Identity, Error> {
        let (id, access) = (id_token.to_owned(), access_token.to_owned());
        spawn_blocking(move || self.0.complete(&id, &access))
            .await
            .unwrap_or(Err(Error::Unavailable))
    }
}

/// Handles whole sign-ins of one application.
///
/// Create it from a configured [`crate::SignIn`].
#[derive(Clone, Debug)]
pub struct SignIn(crate::SignIn);

impl From<crate::SignIn> for SignIn {
    fn from(app: crate::SignIn) -> Self {
        Self(app)
    }
}

impl SignIn {
    /// See [`crate::SignIn::start`].
    pub async fn start(&self) -> Result<Start, Error> {
        let app = self.0.clone();
        spawn_blocking(move || app.start())
            .await
            .unwrap_or(Err(Error::Unavailable))
    }

    /// See [`crate::SignIn::finish`].
    pub async fn finish(&self, handle: &str, query: &str) -> Result<Session, Error> {
        let (app, handle, query) = (self.0.clone(), handle.to_owned(), query.to_owned());
        spawn_blocking(move || app.finish(&handle, &query))
            .await
            .unwrap_or(Err(Error::Unavailable))
            .map(Session)
    }

    /// See [`crate::SignIn::resume`].
    pub fn resume(&self, saved: SavedSession) -> Result<Session, Error> {
        self.0.resume(saved).map(Session)
    }
}

/// A signed-in person. Clones share the tokens.
#[derive(Clone, Debug)]
pub struct Session(crate::Session);

impl Session {
    /// The verified person.
    pub fn identity(&self) -> &Identity {
        self.0.identity()
    }

    /// The current access token, or nothing after the session ended.
    pub fn access_token(&self) -> Option<String> {
        self.0.access_token()
    }

    /// See [`crate::Session::refresh`].
    pub async fn refresh(&self) -> Result<String, Error> {
        let session = self.0.clone();
        spawn_blocking(move || session.refresh())
            .await
            .unwrap_or(Err(Error::Unavailable))
    }

    /// See [`crate::Session::sign_out`].
    pub async fn sign_out(&self) -> Result<(), Error> {
        let session = self.0.clone();
        spawn_blocking(move || session.sign_out())
            .await
            .unwrap_or(Err(Error::Unavailable))
    }

    /// See [`crate::Session::sign_out_url`].
    pub async fn sign_out_url(&self, return_to: Option<&str>) -> Result<String, Error> {
        let (session, address) = (self.0.clone(), return_to.map(str::to_owned));
        spawn_blocking(move || session.sign_out_url(address.as_deref()))
            .await
            .unwrap_or(Err(Error::Unavailable))
    }

    /// See [`crate::Session::save`].
    pub fn save(&self) -> Result<SavedSession, Error> {
        self.0.save()
    }
}

/// Access tokens of a machine client. Clones share the token.
///
/// Create it from a configured [`crate::ServiceTokens`].
#[derive(Clone, Debug)]
pub struct ServiceTokens(crate::ServiceTokens);

impl From<crate::ServiceTokens> for ServiceTokens {
    fn from(tokens: crate::ServiceTokens) -> Self {
        Self(tokens)
    }
}

impl ServiceTokens {
    /// See [`crate::ServiceTokens::get`].
    pub async fn get(&self) -> Result<String, Error> {
        let tokens = self.0.clone();
        spawn_blocking(move || tokens.get())
            .await
            .unwrap_or(Err(Error::Unavailable))
    }
}

/// Checks tokens of requests to an API.
///
/// Create it from a configured [`crate::Inspector`].
#[derive(Clone, Debug)]
pub struct Inspector(crate::Inspector);

impl From<crate::Inspector> for Inspector {
    fn from(inspector: crate::Inspector) -> Self {
        Self(inspector)
    }
}

impl Inspector {
    /// See [`crate::Inspector::inspect`].
    pub async fn inspect(&self, token: &str) -> Result<Inspection, Error> {
        let (inspector, token) = (self.0.clone(), token.to_owned());
        spawn_blocking(move || inspector.inspect(&token))
            .await
            .unwrap_or(Err(Error::Unavailable))
    }

    /// See [`crate::Inspector::authorize`].
    pub async fn authorize(&self, header: &str, scope: &str) -> Result<Inspection, Error> {
        let (inspector, header, scope) = (self.0.clone(), header.to_owned(), scope.to_owned());
        spawn_blocking(move || inspector.authorize(&header, &scope))
            .await
            .unwrap_or(Err(Error::Unavailable))
    }
}

/// One realm and one of its service credentials.
///
/// Create it from a configured [`crate::Admin`].
#[derive(Clone, Debug)]
pub struct Admin(crate::Admin);

impl From<crate::Admin> for Admin {
    fn from(admin: crate::Admin) -> Self {
        Self(admin)
    }
}

impl Admin {
    /// Manage the realm's users.
    pub fn users(&self) -> Records {
        Records(self.0.users())
    }

    /// Manage the realm's clients.
    pub fn clients(&self) -> Records {
        Records(self.0.clients())
    }
}

/// Users or clients of the realm.
#[derive(Clone, Debug)]
pub struct Records(crate::Records);

impl Records {
    async fn run<T: Send + 'static, const N: usize>(
        &self,
        arguments: [&str; N],
        operation: impl FnOnce(&crate::Records, [&str; N]) -> Result<T, AdminError> + Send + 'static,
    ) -> Result<T, AdminError> {
        let (records, owned) = (self.0.clone(), arguments.map(str::to_owned));
        spawn_blocking(move || operation(&records, owned.each_ref().map(String::as_str)))
            .await
            .unwrap_or(Err(AdminError::Unavailable))
    }

    /// Read one record.
    pub async fn read(&self, id: &str) -> Result<Record, AdminError> {
        self.run([id], |records, [id]| records.read(id)).await
    }

    /// Create an enabled record.
    pub async fn create(&self, id: &str, label: &str) -> Result<Record, AdminError> {
        self.run([id, label], |records, [id, label]| {
            records.create(id, label)
        })
        .await
    }

    /// Replace the label.
    pub async fn update(&self, id: &str, label: &str, version: &str) -> Result<Record, AdminError> {
        self.run([id, label, version], |records, [id, label, version]| {
            records.update(id, label, version)
        })
        .await
    }

    /// Disable the record.
    pub async fn disable(&self, id: &str, version: &str) -> Result<Record, AdminError> {
        self.run([id, version], |records, [id, version]| {
            records.disable(id, version)
        })
        .await
    }

    /// Enable the record.
    pub async fn enable(&self, id: &str, version: &str) -> Result<Record, AdminError> {
        self.run([id, version], |records, [id, version]| {
            records.enable(id, version)
        })
        .await
    }

    /// Delete the record. Its ID stays reserved.
    pub async fn delete(&self, id: &str, version: &str) -> Result<(), AdminError> {
        self.run([id, version], |records, [id, version]| {
            records.delete(id, version)
        })
        .await
    }

    /// Return up to `limit` records with an ID after the cursor.
    pub async fn list(&self, limit: usize, cursor: Option<&str>) -> Result<Page, AdminError> {
        match cursor {
            Some(cursor) => {
                self.run([cursor], move |records, [cursor]| {
                    records.list(limit, Some(cursor))
                })
                .await
            }
            None => {
                self.run([], move |records, []| records.list(limit, None))
                    .await
            }
        }
    }

    /// Walk over every record, one page at a time.
    pub fn all(&self, limit: usize) -> Entries {
        Entries {
            records: self.clone(),
            limit,
            cursor: Some(None),
            page: VecDeque::new(),
        }
    }
}

/// A listing that loads its pages only when needed.
pub struct Entries {
    records: Records,
    limit: usize,
    cursor: Option<Option<String>>,
    page: VecDeque<Entry>,
}

impl fmt::Debug for Entries {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entries").finish_non_exhaustive()
    }
}

impl Entries {
    /// Return the next record, or none after the last one or an error.
    ///
    /// Dropping this future loses no records.
    pub async fn next(&mut self) -> Option<Result<Entry, AdminError>> {
        if self.page.is_empty() {
            // Keep the cursor until the answer is here, so a dropped call can be repeated.
            let cursor = self.cursor.as_ref()?.as_deref();
            match self.records.list(self.limit, cursor).await {
                Ok(page) => {
                    self.cursor = page.next.map(Some);
                    self.page = page.items.into();
                }
                Err(error) => {
                    self.cursor = None;
                    return Some(Err(error));
                }
            }
        }
        self.page.pop_front().map(Ok)
    }
}
