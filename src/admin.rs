use crate::{
    contract::{ENDPOINT, ERRORS, MAX_PAGE, RETRYABLE},
    http::{acceptable, Failure, Network, Reply, Request, Transport, TIMEOUT},
};
use serde::{de::DeserializeOwned, Deserialize};
use std::{fmt, sync::Arc, thread, time::Duration};

const ATTEMPTS: u32 = 3;

/// Why an admin operation failed. Carries no request data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdminError {
    /// Malformed input, rejected locally or by the server.
    Invalid,
    /// Unknown credential.
    Unauthorized,
    /// The credential lacks access, or the realm is disabled.
    Denied,
    /// No such record.
    NotFound,
    /// Stale version or reserved ID.
    Conflict,
    /// No usable answer. A write may still have been applied.
    Unavailable,
    /// The answer did not match the API contract.
    InvalidResponse,
}

impl AdminError {
    /// The code shared by every Authika SDK.
    pub fn code(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::Unauthorized => "unauthorized",
            Self::Denied => "denied",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::Unavailable => "unavailable",
            Self::InvalidResponse => "invalid_response",
        }
    }

    fn from_status(status: u16) -> Self {
        let name = ERRORS.iter().find(|(s, _)| *s == status).map(|(_, n)| *n);
        [
            Self::Invalid,
            Self::Unauthorized,
            Self::Denied,
            Self::NotFound,
            Self::Conflict,
            Self::Unavailable,
        ]
        .into_iter()
        .find(|error| Some(error.code()) == name)
        .unwrap_or(Self::InvalidResponse)
    }
}

impl fmt::Display for AdminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "admin request failed: {}", self.code())
    }
}

impl std::error::Error for AdminError {}

/// The state of a user or client.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Record {
    /// Display label.
    pub label: String,
    /// Whether the record is active.
    pub enabled: bool,
    /// Guards the next change.
    pub version: String,
}

/// A listed record.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Entry {
    /// Identifier within the realm.
    pub id: String,
    /// Current state.
    #[serde(flatten)]
    pub record: Record,
}

/// Records in ID order.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Page {
    /// At most the requested number of records.
    pub items: Vec<Entry>,
    /// Cursor for the following page, or none on the last one.
    #[serde(deserialize_with = "Option::deserialize")]
    pub next: Option<String>,
}

struct Shared {
    realm: String,
    credential: String,
    http: Box<dyn Transport>,
    backoff: Duration,
}

/// One realm and one of its service credentials. No call can select another realm.
///
/// Only reads and listings are retried. After [`AdminError::Unavailable`] a write may
/// have been applied, so read the record before trying again.
#[derive(Clone)]
pub struct Admin(Arc<Shared>);

impl fmt::Debug for Admin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Admin")
            .field("realm", &self.0.realm)
            .finish_non_exhaustive()
    }
}

/// Options for an [`Admin`].
#[must_use]
pub struct AdminBuilder {
    realm: String,
    credential: String,
    timeout: Duration,
    retry_delay: Duration,
}

impl AdminBuilder {
    /// Limit each whole request. Three seconds by default and at most ten.
    pub fn timeout(mut self, limit: Duration) -> Self {
        self.timeout = limit;
        self
    }

    /// Wait before the second attempt of a read, and twice as long before the third.
    /// 100 milliseconds by default and at most one second.
    pub fn retry_delay(mut self, delay: Duration) -> Self {
        self.retry_delay = delay;
        self
    }

    /// Refuse options out of range and credentials of another realm.
    pub fn build(self) -> Result<Admin, AdminError> {
        check(
            acceptable(self.timeout) && self.retry_delay <= Duration::from_secs(1),
            AdminError::Invalid,
        )?;
        Admin::with(
            &self.realm,
            &self.credential,
            Network::new(self.timeout),
            self.retry_delay,
        )
    }
}

impl fmt::Debug for AdminBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminBuilder")
            .field("realm", &self.realm)
            .finish_non_exhaustive()
    }
}

/// Users or clients of the realm.
#[derive(Clone, Debug)]
pub struct Records {
    admin: Admin,
    kind: &'static str,
}

fn check(condition: bool, error: AdminError) -> Result<(), AdminError> {
    condition.then_some(()).ok_or(error)
}

fn is_slug(value: &str) -> bool {
    let inner = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    (1..=63).contains(&value.len())
        && value.bytes().all(inner)
        && !value.starts_with('-')
        && !value.ends_with('-')
}

fn is_version(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, b)| match index {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

fn valid(record: &Record) -> bool {
    is_slug(&record.label) && is_version(&record.version)
}

impl Admin {
    /// Accept a realm credential. Least privilege excludes the platform operator.
    pub fn new(realm: &str, credential: &str) -> Result<Self, AdminError> {
        Self::builder(realm, credential).build()
    }

    /// Like [`Admin::new`], with options.
    pub fn builder(realm: &str, credential: &str) -> AdminBuilder {
        AdminBuilder {
            realm: realm.into(),
            credential: credential.into(),
            timeout: TIMEOUT,
            retry_delay: Duration::from_millis(100),
        }
    }

    pub(crate) fn with(
        realm: &str,
        credential: &str,
        http: impl Transport + 'static,
        backoff: Duration,
    ) -> Result<Self, AdminError> {
        let secret = |s: &str| {
            s.len() == 43
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        };
        let scoped = credential.split_once(':').is_some_and(|(name, value)| {
            let role = name.strip_prefix(realm).and_then(|r| r.strip_prefix('-'));
            role.is_some_and(is_slug) && secret(value)
        });
        check(is_slug(realm) && scoped, AdminError::Invalid)?;
        Ok(Self(Arc::new(Shared {
            realm: realm.into(),
            credential: credential.into(),
            http: Box::new(http),
            backoff,
        })))
    }

    /// Manage the realm's users.
    pub fn users(&self) -> Records {
        self.records("user")
    }

    /// Manage the realm's clients.
    pub fn clients(&self) -> Records {
        self.records("client")
    }

    fn records(&self, kind: &'static str) -> Records {
        Records {
            admin: self.clone(),
            kind,
        }
    }
}

type Fields<'a> = &'a [(&'static str, &'a str)];

impl Records {
    /// Read one record.
    pub fn read(&self, id: &str) -> Result<Record, AdminError> {
        self.change("read", id, &[])
    }

    /// Create an enabled record.
    pub fn create(&self, id: &str, label: &str) -> Result<Record, AdminError> {
        self.change("create", id, &[("label", label)])
    }

    /// Replace the label.
    pub fn update(&self, id: &str, label: &str, version: &str) -> Result<Record, AdminError> {
        self.change("update", id, &[("label", label), ("version", version)])
    }

    /// Disable the record.
    pub fn disable(&self, id: &str, version: &str) -> Result<Record, AdminError> {
        self.change("disable", id, &[("version", version)])
    }

    /// Enable the record.
    pub fn enable(&self, id: &str, version: &str) -> Result<Record, AdminError> {
        self.change("enable", id, &[("version", version)])
    }

    /// Delete the record. Its ID stays reserved.
    pub fn delete(&self, id: &str, version: &str) -> Result<(), AdminError> {
        self.send("delete", id, &[("version", version)])
    }

    /// Return up to `limit` records with an ID after the cursor.
    pub fn list(&self, limit: usize, cursor: Option<&str>) -> Result<Page, AdminError> {
        check(
            (1..=MAX_PAGE).contains(&limit) && cursor.is_none_or(is_slug),
            AdminError::Invalid,
        )?;
        let count = limit.to_string();
        let mut fields = vec![("limit", count.as_str())];
        fields.extend(cursor.map(|c| ("cursor", c)));
        let page: Page = self.call("list", &fields)?;
        // Strictly increasing IDs guarantee that paging terminates.
        let mut last = cursor.unwrap_or_default();
        for entry in &page.items {
            check(
                is_slug(&entry.id) && entry.id.as_str() > last && valid(&entry.record),
                AdminError::InvalidResponse,
            )?;
            last = &entry.id;
        }
        let next = page.next.as_deref();
        check(
            page.items.len() <= limit
                && next.is_none_or(|next| !page.items.is_empty() && next == last),
            AdminError::InvalidResponse,
        )?;
        Ok(page)
    }

    /// Iterate over every record, one page at a time. Stops after an error.
    pub fn all(&self, limit: usize) -> impl Iterator<Item = Result<Entry, AdminError>> + '_ {
        let mut cursor = Some(None::<String>);
        std::iter::from_fn(move || {
            let page = self.list(limit, cursor.take()?.as_deref());
            Some(match page {
                Ok(page) => {
                    cursor = page.next.map(Some);
                    page.items.into_iter().map(Ok).collect::<Vec<_>>()
                }
                Err(error) => vec![Err(error)],
            })
        })
        .flatten()
    }

    fn change(
        &self,
        operation: &'static str,
        id: &str,
        fields: Fields,
    ) -> Result<Record, AdminError> {
        let record = self.send(operation, id, fields)?;
        check(valid(&record), AdminError::InvalidResponse)?;
        Ok(record)
    }

    fn send<T: DeserializeOwned>(
        &self,
        operation: &'static str,
        id: &str,
        fields: Fields,
    ) -> Result<T, AdminError> {
        let accepted = fields.iter().all(|(name, value)| match *name {
            "version" => is_version(value),
            _ => is_slug(value),
        });
        check(is_slug(id) && accepted, AdminError::Invalid)?;
        self.call(operation, &[&[("id", id)], fields].concat())
    }

    fn call<T: DeserializeOwned>(
        &self,
        operation: &'static str,
        fields: Fields,
    ) -> Result<T, AdminError> {
        let shared = &self.admin.0;
        let scope = [
            ("credential", shared.credential.as_str()),
            ("realm", shared.realm.as_str()),
            ("kind", self.kind),
            ("operation", operation),
        ];
        let form: Vec<_> = scope
            .iter()
            .chain(fields)
            .map(|(name, value)| (*name, value.to_string()))
            .collect();
        let attempts = if RETRYABLE.contains(&operation) {
            ATTEMPTS
        } else {
            1
        };
        let mut attempt = 1;
        loop {
            let reply = shared.http.send(Request {
                url: ENDPOINT.into(),
                authorization: None,
                form: Some(form.clone()),
                limit: 65536,
            });
            let error = match reply {
                Ok(Reply { status: 200, body }) => {
                    return serde_json::from_slice(&body).map_err(|_| AdminError::InvalidResponse)
                }
                Ok(Reply { status, .. }) => AdminError::from_status(status),
                Err(Failure::TooLarge) => AdminError::InvalidResponse,
                Err(Failure::Unavailable) => AdminError::Unavailable,
            };
            if error != AdminError::Unavailable || attempt == attempts {
                return Err(error);
            }
            thread::sleep(shared.backoff * 2u32.pow(attempt - 1));
            attempt += 1;
        }
    }
}
