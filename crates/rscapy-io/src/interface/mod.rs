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

pub fn ipv4_address(interface: &str) -> Result<String, String> {
    let devices = pcap::Device::list().map_err(|error| error.to_string())?;

    let device = devices
        .into_iter()
        .find(|device| device.name == interface)
        .ok_or("Unknown interface")?;

    device
        .addresses
        .into_iter()
        .find(|address| address.addr.is_ipv4())
        .map(|address| address.addr.to_string())
        .ok_or_else(|| "Interface has no IPv4 address".into())
}

pub fn validate_interface_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 15
        || name == "any"
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, 45 | 46 | 95))
    {
        return Err("Invalid concrete interface name".into());
    }

    Ok(())
}

pub fn hardware_address(interface: &str) -> Result<String, String> {
    validate_interface_name(interface)?;

    let path = std::path::Path::new("/sys/class/net")
        .join(interface)
        .join("address");

    let value = std::fs::read_to_string(path).map_err(|error| error.to_string())?;

    let value = value.trim();

    let parts: Vec<_> = value.split(char::from(58)).collect();

    if parts.len() != 6
        || !parts
            .iter()
            .all(|part| part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return Err("Interface has no supported Ethernet MAC".into());
    }

    Ok(value.to_string())
}
