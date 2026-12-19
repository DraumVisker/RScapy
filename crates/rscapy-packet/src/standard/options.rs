use std::fmt::Write as _;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderOption {
    pub kind: u8,
    pub offset: usize,
    pub length: usize,
    pub data: Vec<u8>,
}

pub fn parse(bytes: &[u8]) -> Result<Vec<HeaderOption>, String> {
    if bytes.len() > 40 {
        return Err("Header options exceed 40 bytes".into());
    }

    let mut output = Vec::new();

    let mut offset = 0usize;

    while offset < bytes.len() {
        let kind = bytes[offset];

        if kind == 0 {
            output.push(HeaderOption {
                kind,
                offset,
                length: 1,
                data: Vec::new(),
            });

            break;
        }

        if kind == 1 {
            output.push(HeaderOption {
                kind,
                offset,
                length: 1,
                data: Vec::new(),
            });

            offset += 1;

            continue;
        }

        let length = usize::from(*bytes.get(offset + 1).ok_or("Missing option length")?);

        if length < 2 {
            return Err("Invalid option length".into());
        }

        let end = offset.checked_add(length).ok_or("Option length overflow")?;

        let data = bytes.get(offset + 2..end).ok_or("Truncated option")?;

        output.push(HeaderOption {
            kind,
            offset,
            length,
            data: data.to_vec(),
        });

        offset = end;
    }

    Ok(output)
}

pub fn tcp_name(kind: u8) -> String {
    match kind {
        0 => "End of option list".into(),
        1 => "No operation".into(),
        2 => "Maximum segment size".into(),
        3 => "Window scale".into(),
        4 => "SACK permitted".into(),
        5 => "Selective acknowledgment".into(),
        8 => "Timestamps".into(),
        19 => "TCP MD5 signature".into(),
        28 => "User timeout".into(),
        29 => "TCP authentication".into(),
        34 => "TCP Fast Open".into(),
        _ => format!("Unknown TCP option {kind}"),
    }
}

pub fn ipv4_name(kind: u8) -> String {
    match kind {
        0 => "End of option list".into(),
        1 => "No operation".into(),
        7 => "Record route".into(),
        68 => "Internet timestamp".into(),
        130 => "Security".into(),
        131 => "Loose source route".into(),
        137 => "Strict source route".into(),
        148 => "Router alert".into(),
        _ => format!("Unknown IPv4 option {kind}"),
    }
}

pub fn describe_tcp(option: &HeaderOption) -> String {
    let name = tcp_name(option.kind);

    match (option.kind, option.data.as_slice()) {
        (2, [high, low]) => {
            let mss = u16::from_be_bytes([*high, *low]);

            format!("{name}: {mss} bytes")
        }

        (3, [scale]) => {
            if *scale > 14 {
                format!("{name}: {scale} (out of range)")
            } else {
                format!("{name}: {scale}")
            }
        }

        (4, []) => name,

        (8, bytes) if bytes.len() == 8 => {
            let first = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);

            let second = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);

            format!("{name}: TSval={first}, TSecr={second}")
        }

        (5, bytes) if !bytes.is_empty() && bytes.len().is_multiple_of(8) => {
            let mut output = name;

            for block in bytes.as_chunks::<8>().0 {
                let left = u32::from_be_bytes([block[0], block[1], block[2], block[3]]);

                let right = u32::from_be_bytes([block[4], block[5], block[6], block[7]]);

                let _ = write!(output, " [{left}, {right})");
            }

            output
        }

        (2 | 3 | 4 | 5 | 8, _) => {
            format!("{name}: invalid option length")
        }

        _ => format!("{name}: {} bytes", option.length,),
    }
}

pub fn render(protocol: &str, bytes: &[u8]) -> Result<String, String> {
    let options = parse(bytes)?;

    let mut output = String::new();

    for option in &options {
        let description = match protocol {
            "tcp" => describe_tcp(option),
            "ipv4" => ipv4_name(option.kind),
            _ => return Err("Unsupported options protocol".into()),
        };

        let _ = writeln!(
            output,
            "Option {} at byte {}: {}",
            option.kind,
            option.offset + 20,
            description,
        );
    }

    Ok(output)
}
