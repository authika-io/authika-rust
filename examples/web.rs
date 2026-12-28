//! Example server. It needs AUTHIKA_ISSUER and AUTHIKA_CLIENT and serves http://127.0.0.1:9000.
use authika::{
    axum::{Options, SignedIn, WebSignIn},
    Client,
};
use axum::{routing::get, Router};
use std::{env, error::Error};

async fn home(SignedIn(session): SignedIn) -> String {
    let person = session.identity();
    format!("Signed in as {} at {}", person.subject(), person.issuer())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let client = Client::new(&env::var("AUTHIKA_ISSUER")?, &env::var("AUTHIKA_CLIENT")?)?;
    let sign_in = client.sign_in("http://127.0.0.1:9000/callback").build()?;
    let auth = WebSignIn::new(sign_in, Options::default())?;
    let app = Router::new()
        .route("/", get(home))
        .merge(auth.routes())
        .with_state(auth);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:9000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
