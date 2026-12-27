//! Reads {realm, admin, viewer, foreign} from the Authika test runner on stdin.
use authika::{Admin, AdminError};
use serde_json::Value;

fn main() -> Result<(), AdminError> {
    let data: Value = serde_json::from_reader(std::io::stdin()).expect("invalid input");
    let field = |name: &str| data[name].as_str().expect("missing field");
    let open = |name: &str| Admin::new(field("realm"), field(name));
    assert_eq!(open("foreign").unwrap_err(), AdminError::Invalid);
    let (users, reader) = (open("admin")?.users(), open("viewer")?.users());
    let names = ["rust-a", "rust-b", "rust-c"];
    for name in names {
        users.create(name, "demo")?;
    }
    let mut seen = Vec::new();
    for entry in reader.all(2) {
        seen.push(entry?.id);
    }
    seen.retain(|id| id.starts_with("rust-"));
    assert_eq!(seen, names);
    let version = reader.read("rust-a")?.version;
    let denied = reader.update("rust-a", "other", &version);
    assert_eq!(denied, Err(AdminError::Denied));
    let updated = users.update("rust-a", "other", &version)?;
    let stale = users.disable("rust-a", &version);
    assert_eq!(stale, Err(AdminError::Conflict));
    let disabled = users.disable("rust-a", &updated.version)?;
    let enabled = users.enable("rust-a", &disabled.version)?;
    assert!(!disabled.enabled && enabled.enabled);
    users.delete("rust-a", &enabled.version)?;
    assert_eq!(users.read("rust-a"), Err(AdminError::NotFound));
    println!("Rust admin lifecycle, paging, denial and conflict passed");
    Ok(())
}
