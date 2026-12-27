//! Reads one synthetic transaction from the Authika test runner on stdin.
use authika::Client;
use serde_json::Value;

fn main() {
    let data: Value = serde_json::from_reader(std::io::stdin()).expect("invalid input");
    let field = |name: &str| data[name].as_str().expect("missing field");
    let client = Client::demo(field("issuer"), field("audience")).expect("unsupported realm");
    let login = client.login(field("nonce")).expect("invalid nonce");
    let identity = login
        .complete(field("id_token"), field("access_token"))
        .expect("sign-in failed");
    // Reuse of the consumed login does not compile. A different nonce must fail.
    let replay = client.login("other").expect("invalid nonce");
    assert!(replay
        .complete(field("id_token"), field("access_token"))
        .is_err());
    assert_eq!(client.user_info(field("access_token")), Ok(identity));
    println!("Rust verification, UserInfo and nonce checks passed");
}
