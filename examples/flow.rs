//! Runs one sign-in at a time for the shared flow test. One JSON command and one answer per line.
use authika::{Client, Error, Session, SignIn};
use serde_json::{json, Value};
use std::{io::BufRead, thread};

#[derive(Default)]
struct Runner {
    app: Option<SignIn>,
    session: Option<Session>,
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
            "refresh" => {
                let (first, second) = thread::scope(|scope| {
                    let other = scope.spawn(|| session().refresh());
                    (session().refresh(), other.join().expect("refresh panicked"))
                });
                let token = first?;
                json!({"shared": second.as_ref() == Ok(&token), "access_token": token})
            }
            _ => {
                session().sign_out()?;
                json!({})
            }
        })
    }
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
