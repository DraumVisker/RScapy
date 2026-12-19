pub const MAX_EXTENSIONS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtensionKind {
    HopByHop,
    Routing,
    Fragment,
    Destination,
}

impl ExtensionKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::HopByHop => "Hop-by-Hop Options",

            Self::Routing => "Routing Header",

            Self::Fragment => "Fragment Header",

            Self::Destination => "Destination Options",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionOption {
    pub code: u8,

    pub offset: usize,

    pub length: usize,

    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentInfo {
    pub offset_units: u16,

    pub more_fragments: bool,

    pub identification: u32,
}

impl FragmentInfo {
    pub fn offset_bytes(self) -> usize {
        usize::from(self.offset_units) * 8
    }

    pub fn requires_reassembly(self) -> bool {
        self.offset_units != 0 || self.more_fragments
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionHeader {
    pub kind: ExtensionKind,

    pub offset: usize,

    pub length: usize,

    pub next_header: u8,

    pub options: Vec<ExtensionOption>,

    pub routing_type: Option<u8>,

    pub segments_left: Option<u8>,

    pub fragment: Option<FragmentInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionChain {
    pub headers: Vec<ExtensionHeader>,

    pub upper_protocol: u8,

    pub upper_offset: usize,

    pub packet_end: usize,

    pub trailing_bytes: usize,

    pub requires_reassembly: bool,
}

impl ExtensionChain {
    pub fn upper_payload<'a>(&self, data: &'a [u8]) -> Result<&'a [u8], String> {
        if self.requires_reassembly {
            return Err("Fragment reassembly required".into());
        }

        if self.upper_protocol == 59 {
            return Ok(&[]);
        }

        data.get(self.upper_offset..self.packet_end)
            .ok_or_else(|| "Invalid upper-layer boundary".into())
    }
}

fn parse_options(data: &[u8], start: usize, end: usize) -> Result<Vec<ExtensionOption>, String> {
    let mut options = Vec::new();

    let mut position = start;

    while position < end {
        let code = data[position];

        if code == 0 {
            options.push(ExtensionOption {
                code,
                offset: position,
                length: 1,
                data: Vec::new(),
            });

            position += 1;

            continue;
        }

        if end - position < 2 {
            return Err("Truncated IPv6 option header".into());
        }

        let size = usize::from(data[position + 1]);

        let total = size + 2;

        if total > end - position {
            return Err("IPv6 option exceeds header boundary".into());
        }

        options.push(ExtensionOption {
            code,
            offset: position,
            length: total,
            data: data[position + 2..position + total].to_vec(),
        });

        position += total;
    }

    Ok(options)
}

pub fn parse(data: &[u8]) -> Result<ExtensionChain, String> {
    if data.len() < 40 {
        return Err("Truncated IPv6 base header".into());
    }

    if data[0] >> 4 != 6 {
        return Err("Invalid IPv6 version".into());
    }

    let payload_length = usize::from(u16::from_be_bytes([data[4], data[5]]));

    if payload_length == 0 && data[6] == 0 {
        return Err("IPv6 jumbograms are not supported".into());
    }

    let packet_end = 40 + payload_length;

    if packet_end > data.len() {
        return Err("Truncated IPv6 payload".into());
    }

    let mut headers = Vec::new();

    let mut position = 40;

    let mut next = data[6];

    let mut fragmented = false;

    let mut fragment_seen = false;

    loop {
        let kind = match next {
            0 => ExtensionKind::HopByHop,

            43 => ExtensionKind::Routing,

            44 => ExtensionKind::Fragment,

            60 => ExtensionKind::Destination,

            _ => break,
        };

        if headers.len() >= MAX_EXTENSIONS {
            return Err("IPv6 extension limit exceeded".into());
        }

        if kind == ExtensionKind::HopByHop && position != 40 {
            return Err("Hop-by-Hop header must follow IPv6 base header".into());
        }

        if packet_end - position < 2 {
            return Err("Truncated extension header".into());
        }

        let following = data[position];

        let length = if kind == ExtensionKind::Fragment {
            8
        } else {
            (usize::from(data[position + 1]) + 1) * 8
        };

        if length > packet_end - position {
            return Err("Extension header exceeds IPv6 payload".into());
        }

        let mut header = ExtensionHeader {
            kind,

            offset: position,

            length,

            next_header: following,

            options: Vec::new(),

            routing_type: None,

            segments_left: None,

            fragment: None,
        };

        match kind {
            ExtensionKind::HopByHop | ExtensionKind::Destination => {
                header.options = parse_options(data, position + 2, position + length)?;
            }

            ExtensionKind::Routing => {
                header.routing_type = Some(data[position + 2]);

                header.segments_left = Some(data[position + 3]);
            }

            ExtensionKind::Fragment => {
                if fragment_seen {
                    return Err("Duplicate fragment header".into());
                }

                fragment_seen = true;

                let value = u16::from_be_bytes([data[position + 2], data[position + 3]]);

                let fragment = FragmentInfo {
                    offset_units: value >> 3,

                    more_fragments: value & 1 != 0,

                    identification: u32::from_be_bytes([
                        data[position + 4],
                        data[position + 5],
                        data[position + 6],
                        data[position + 7],
                    ]),
                };

                fragmented = fragment.requires_reassembly();

                header.fragment = Some(fragment);
            }
        }

        headers.push(header);

        position += length;

        next = following;

        if fragmented {
            break;
        }
    }

    Ok(ExtensionChain {
        headers,

        upper_protocol: next,

        upper_offset: position,

        packet_end,

        trailing_bytes: data.len() - packet_end,

        requires_reassembly: fragmented,
    })
}

pub fn protocol_name(protocol: u8) -> &'static str {
    match protocol {
        6 => "TCP",

        17 => "UDP",

        41 => "IPv6",

        43 => "Routing",

        44 => "Fragment",

        47 => "GRE",

        50 => "ESP",

        51 => "AH",

        58 => "ICMPv6",

        59 => "No Next Header",

        60 => "Destination Options",

        132 => "SCTP",

        _ => "Unknown or unsupported",
    }
}

pub fn render(chain: &ExtensionChain) -> String {
    use std::fmt::Write as _;

    let mut output = String::new();

    let _ = writeln!(output, "IPv6 Extension Header Analysis");

    let _ = writeln!(output, "Extension headers: {}", chain.headers.len());

    for (index, header) in chain.headers.iter().enumerate() {
        let _ = writeln!(output, "[{}] {}", index, header.kind.name());

        let _ = writeln!(
            output,
            "    Offset: {} | Length: {} | Next: {}",
            header.offset, header.length, header.next_header
        );

        for option in &header.options {
            let _ = writeln!(
                output,
                "    Option {} | Offset {} | Length {}",
                option.code, option.offset, option.length
            );
        }

        if let Some(routing_type) = header.routing_type {
            let _ = writeln!(output, "    Routing type: {}", routing_type);
        }

        if let Some(segments_left) = header.segments_left {
            let _ = writeln!(output, "    Segments left: {}", segments_left);
        }

        if let Some(fragment) = header.fragment {
            let _ = writeln!(output, "    Fragment ID: 0x{:08x}", fragment.identification);

            let _ = writeln!(
                output,
                "    Fragment offset: {} bytes",
                fragment.offset_bytes()
            );

            let _ = writeln!(output, "    More fragments: {}", fragment.more_fragments);
        }
    }

    let _ = writeln!(
        output,
        "Next protocol: {} ({})",
        protocol_name(chain.upper_protocol),
        chain.upper_protocol
    );

    let _ = writeln!(output, "Upper-layer offset: {}", chain.upper_offset);

    let _ = writeln!(output, "Packet end: {}", chain.packet_end);

    let _ = writeln!(output, "Trailing bytes: {}", chain.trailing_bytes);

    if chain.requires_reassembly {
        let _ = writeln!(output, "[INFO] FRAGMENT_REASSEMBLY_REQUIRED");
    }

    output
}
