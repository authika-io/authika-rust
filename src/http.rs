//! Requests with one deadline each, without redirects, proxies, pooling or retries.
use std::time::Duration;

/// Default limit for a whole request.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(3);

/// Whether a limit is positive and at most ten seconds.
pub(crate) fn acceptable(timeout: Duration) -> bool {
    !timeout.is_zero() && timeout <= Duration::from_secs(10)
}

#[derive(Clone)]
pub(crate) struct Request {
    pub url: String,
    /// The whole header value.
    pub authorization: Option<String>,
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

pub(crate) struct Network(ureq::Agent);

impl Network {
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

impl Transport for Network {
    fn send(&self, request: Request) -> Result<Reply, Failure> {
        let sent = match request.form {
            Some(form) => {
                let mut post = self.0.post(&request.url);
                if let Some(value) = request.authorization {
                    post = post.header("Authorization", value);
                }
                post.send_form(form)
            }
            None => {
                let mut get = self.0.get(&request.url);
                if let Some(value) = request.authorization {
                    get = get.header("Authorization", value);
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
