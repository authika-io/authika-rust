#![forbid(unsafe_code)]
//! Guest SDK for Authika host API 1. No host imports are permitted.
pub use plugin_contract::{
    export_transform, Event, Kind, Rejected, EVENT_SCHEMA, HOST_API, MAX_EVENT,
};
use std::marker::PhantomData;

/// A borrowed projection with no constructor or access to the underlying event.
pub struct Projection<'a>(&'a mut Event);

impl Projection<'_> {
    pub fn kind(&self) -> Kind {
        self.0.kind()
    }
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name)
    }
    pub fn replace(&mut self, name: &str, value: &str) -> Result<(), Rejected> {
        self.0.set(name, value)
    }
    pub fn remove(&mut self, name: &str) -> bool {
        self.0.remove(name)
    }
}

/// Edit only existing attributes. Returning an error discards all edits.
pub trait Filter {
    fn apply(event: &mut Projection<'_>) -> Result<(), Rejected>;
}

/// Export with `export_transform!(Guest<MyFilter>);` once per guest.
pub struct Guest<F>(PhantomData<F>);

impl<F: Filter> plugin_contract::Transform for Guest<F> {
    fn transform(mut event: Event) -> Result<Event, Rejected> {
        F::apply(&mut Projection(&mut event))?;
        Ok(event)
    }
}

/// Run the same validation as the guest entry point against a synthetic input.
/// The sandbox separately enforces import, memory, time and capability limits.
pub fn simulate<F: Filter>(api: u16, bytes: &[u8]) -> Result<Event, Rejected> {
    if api != HOST_API {
        return Err(Rejected);
    }
    Event::decode(&plugin_contract::run::<Guest<F>>(bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Mask;
    impl Filter for Mask {
        fn apply(event: &mut Projection<'_>) -> Result<(), Rejected> {
            event.remove("address");
            event.replace("client", "masked")
        }
    }

    #[test]
    fn rejects_unknown_versions_malformed_inputs_and_added_attributes() {
        let wire = b"\x01\x02\x01\x06client\x03\x00web";
        assert_eq!((HOST_API, EVENT_SCHEMA), (1, 1));
        assert_eq!(simulate::<Mask>(2, wire), Err(Rejected));
        let mut future = wire.to_vec();
        future[0] = 2;
        for bad in [
            &future[..],
            b"private",
            b"\x01\x01\x00",
            &[0; MAX_EVENT + 1],
        ] {
            let error = simulate::<Mask>(1, bad).unwrap_err();
            assert_eq!(format!("{error:?}"), "Rejected");
        }
        let output = simulate::<Mask>(1, wire).unwrap();
        assert_eq!(output.kind(), Kind::LoginFailed);
        assert_eq!(output.get("client"), Some("masked"));
    }

    #[test]
    fn parallel_calls_keep_independent_projections() {
        let jobs = ["east", "west"].map(|realm| {
            std::thread::spawn(move || {
                let input = Event::new(
                    Kind::LoginSucceeded,
                    &[("realm", realm), ("address", "private"), ("client", "web")],
                )
                .unwrap();
                let output = simulate::<Mask>(1, &input.encode()).unwrap();
                assert_eq!(output.get("realm"), Some(realm));
                assert_eq!(output.get("address"), None);
                assert_eq!(input.get("client"), Some("web"));
            })
        });
        for job in jobs {
            job.join().unwrap();
        }
    }
}
