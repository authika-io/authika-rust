use authika_plugin::{export_transform, Filter, Guest, Projection, Rejected};

struct DropAddress;

impl Filter for DropAddress {
    fn apply(event: &mut Projection<'_>) -> Result<(), Rejected> {
        event.remove("address");
        Ok(())
    }
}

export_transform!(Guest<DropAddress>);
