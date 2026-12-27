//! Loopback requests without redirects, proxies, pooling or retries.
use std::time::Duration;

#[derive(Clone)]
pub(crate) struct Request {
    pub url: String,
    pub bearer: Option<String>,
    /// Sent as a form POST when present.
    pub form: Option<Vec<(&'static str, String)>>,
    pub limit: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    TooLarge,
    Unavailable,
}

pub(crate) trait Transport: Send + Sync {
    fn send(&self, request: Request) -> Result<Reply, Failure>;
}

pub(crate) struct Loopback(ureq::Agent);

impl Loopback {
    pub fn new(timeout: Duration) -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .max_redirects(0)
            .http_status_as_error(false)
            .proxy(None)
            .max_idle_connections(0)
            .build();
        Self(config.into())
    }
}

impl Transport for Loopback {
    fn send(&self, request: Request) -> Result<Reply, Failure> {
        let bearer = request.bearer.map(|b| format!("Bearer {b}"));
        let sent = match request.form {
            Some(form) => self.0.post(&request.url).send_form(form),
            None => {
                let mut get = self.0.get(&request.url);
                if let Some(bearer) = bearer {
                    get = get.header("Authorization", bearer);
                }
                get.call()
            }
        };
        // Transport errors can describe the request. Drop them.
        let mut response = sent.map_err(|_| Failure::Unavailable)?;
        let status = response.status().as_u16();
        let body = response
            .body_mut()
            .with_config()
            .limit(request.limit)
            .read_to_vec()
            .map_err(|error| match error {
                ureq::Error::BodyExceedsLimit(_) => Failure::TooLarge,
                _ => Failure::Unavailable,
            })?;
        Ok(Reply { status, body })
    }
}
