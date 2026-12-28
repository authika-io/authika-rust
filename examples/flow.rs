//! Runs sign-ins and machine clients for the shared live tests. One JSON command and one answer per line.
use authika::{Client, Error, Inspector, ServiceTokens, Session, SignIn};
use serde_json::{json, Value};
use std::{io::BufRead, thread};

#[derive(Default)]
struct Runner {
    app: Option<SignIn>,
    session: Option<Session>,
    tokens: Option<ServiceTokens>,
    inspector: Option<Inspector>,
}

impl Runner {
    fn run(&mut self, input: &Value) -> Result<Value, Error> {
        let text = |name: &str| input[name].as_str().expect("missing field");
        let app = || self.app.as_ref().expect("not configured");
        let session = || self.session.as_ref().expect("not signed in");
        Ok(match text("command") {
            "configure" => {
                let client = Client::new(text("issuer"), text("audience"))?;
                let mut options = client.sign_in(text("redirect_uri"));
                if let Some(secret) = input["client_secret"].as_str() {
                    options = options.client_secret(secret);
                }
                self.app = Some(options.build()?);
                json!({})
            }
            "start" => {
                let start = app().start()?;
                json!({"url": start.url, "handle": start.handle})
            }
            "finish" => {
                let session = app().finish(text("handle"), text("query"))?;
                let person = session.identity();
                let answer = json!({"issuer": person.issuer(), "sub": person.subject(),
                    "access_token": session.access_token()});
                self.session = Some(session);
                answer
            }
            "refresh" => json!({"access_token": session().refresh()?}),
            "sign_out" => {
                session().sign_out()?;
                json!({})
            }
            "service" => {
                let client = Client::new(text("issuer"), text("audience"))?;
                self.tokens = Some(client.service_tokens(text("client_secret"), text("scope"))?);
                json!({})
            }
            "get" => {
                let tokens = self.tokens.as_ref().expect("not configured");
                twice(|| tokens.get())?
            }
            "inspector" => {
                let client = Client::new(text("issuer"), text("audience"))?;
                self.inspector = Some(client.inspector(text("client_secret"))?);
                json!({})
            }
            command => {
                let inspector = self.inspector.as_ref().expect("not configured");
                let found = match command {
                    "inspect" => inspector.inspect(text("token"))?,
                    _ => inspector.authorize(text("header"), text("scope"))?,
                };
                json!({"active": found.active, "client_id": found.client_id, "scopes": found.scopes})
            }
        })
    }
}

/// Two callers must get the same token.
fn twice(call: impl Fn() -> Result<String, Error> + Sync) -> Result<Value, Error> {
    let (first, second) = thread::scope(|scope| {
        let other = scope.spawn(&call);
        (call(), other.join().expect("call panicked"))
    });
    let token = first?;
    Ok(json!({"shared": second.as_ref() == Ok(&token), "access_token": token}))
}

fn main() {
    let mut runner = Runner::default();
    for line in std::io::stdin().lock().lines() {
        let input = serde_json::from_str(&line.expect("invalid input")).expect("invalid input");
        let answer = runner.run(&input).unwrap_or_else(|error| {
            let denied = error == Error::Denied;
            json!({"error": if denied { "denied" } else { "unavailable" }})
        });
        println!("{answer}");
    }
}
