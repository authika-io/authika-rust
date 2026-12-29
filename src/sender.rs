//! Authenticated forms of one application.
use crate::{
    http::{Failure, Reply, Request},
    keys::{is_segment, Endpoints},
    Client, Error,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};

/// Forms leave these characters as they are.
const FORM: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'*')
    .remove(b'-')
    .remove(b'.')
    .remove(b'_');

pub(crate) type Form = Vec<(&'static str, String)>;

/// Sends forms to the issuer. A public client has no secret.
pub(crate) struct Sender {
    pub client: Client,
    pub secret: Option<String>,
}

pub(crate) fn is_opaque(value: &str) -> bool {
    value.len() <= 256 && is_segment(value)
}

impl Sender {
    pub fn endpoint(&self, choose: impl Fn(Endpoints) -> Option<String>) -> Result<String, Error> {
        choose(self.client.endpoints()?).ok_or(Error::Unavailable)
    }

    /// Send a form once. A lost answer may have used up the code or token.
    pub fn post(&self, url: String, mut form: Form) -> Result<Vec<u8>, Error> {
        let audience = self.client.audience();
        let authorization = match &self.secret {
            Some(secret) => {
                // Form-encoded before joining (RFC 6749 section 2.3.1). Secrets need no encoding.
                let audience = utf8_percent_encode(audience, FORM);
                let credential = STANDARD.encode(format!("{audience}:{secret}"));
                Some(format!("Basic {credential}"))
            }
            None => {
                form.push(("client_id", audience.into()));
                None
            }
        };
        let reply = self.client.transport().send(Request {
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
