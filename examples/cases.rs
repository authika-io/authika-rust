//! Reads sign-ins from the shared case runner on stdin and prints their outcomes.
use authika::{Client, Error};
use serde_json::Value;
use std::{thread, time::Duration};

fn main() {
    let input: Value = serde_json::from_reader(std::io::stdin()).expect("invalid input");
    let text = |value: &Value, name: &str| value[name].as_str().expect("missing field").to_owned();
    let client =
        Client::new(&text(&input, "issuer"), &text(&input, "audience")).expect("invalid client");
    let mut outcomes = Vec::new();
    for (index, item) in input["logins"].as_array().unwrap().iter().enumerate() {
        if index == 1 {
            thread::sleep(Duration::from_secs_f64(input["pause"].as_f64().unwrap()));
        }
        let login = client.login(&text(item, "nonce")).expect("invalid nonce");
        let outcome = login.complete(&text(item, "id_token"), &text(item, "access_token"));
        outcomes.push(match outcome {
            Ok(_) => "ok",
            Err(Error::Unavailable) => "unavailable",
            Err(_) => "denied",
        });
    }
    println!("{}", Value::from(outcomes));
}
