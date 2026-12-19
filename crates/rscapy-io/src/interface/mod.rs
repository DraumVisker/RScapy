#[derive(Debug, Clone)]
pub struct Interface {
    pub name: String,
    pub description: Option<String>,
}

pub fn list() -> Result<Vec<Interface>, String> {
    pcap::Device::list()
        .map(|devices| {
            devices
                .into_iter()
                .map(|device| Interface {
                    name: device.name,
                    description: device.desc,
                })
                .collect()
        })
        .map_err(|error| error.to_string())
}
