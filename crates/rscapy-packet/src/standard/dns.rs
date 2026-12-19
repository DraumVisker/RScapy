use std::collections::BTreeSet;
use std::fmt::Write as _;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub class: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMessage {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

impl DnsMessage {
    pub fn is_response(&self) -> bool {
        self.flags & 0x8000 != 0
    }

    pub fn response_code(&self) -> u16 {
        self.flags & 15
    }

    pub fn truncated(&self) -> bool {
        self.flags & 0x0200 != 0
    }
}

fn read_u16(data: &[u8], offset: &mut usize) -> Result<u16, String> {
    let end = offset.checked_add(2).ok_or("DNS offset overflow")?;

    let bytes = data.get(*offset..end).ok_or("Truncated DNS integer")?;

    *offset = end;

    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], offset: &mut usize) -> Result<u32, String> {
    let high = read_u16(data, offset)?;
    let low = read_u16(data, offset)?;

    Ok((u32::from(high) << 16) | u32::from(low))
}

pub fn read_name(data: &[u8], offset: &mut usize) -> Result<String, String> {
    let mut position = *offset;
    let mut resume = None;
    let mut visited = BTreeSet::new();
    let mut labels = Vec::new();
    let mut expanded = 1usize;

    for _ in 0..128 {
        if !visited.insert(position) {
            return Err("DNS compression loop detected".into());
        }

        let length = *data.get(position).ok_or("Truncated DNS name")?;

        if length == 0 {
            *offset = resume.unwrap_or(position + 1);

            return Ok(if labels.is_empty() {
                ".".into()
            } else {
                labels.join(".") + "."
            });
        }

        if length & 0xc0 == 0xc0 {
            let second = *data.get(position + 1).ok_or("Truncated DNS pointer")?;

            let pointer = (usize::from(length & 0x3f) << 8) | usize::from(second);

            if pointer >= position {
                return Err("Invalid DNS compression pointer".into());
            }

            if resume.is_none() {
                resume = Some(position + 2);
            }

            position = pointer;
            continue;
        }

        if length > 63 {
            return Err("Invalid DNS label length".into());
        }

        let start = position + 1;
        let end = start + usize::from(length);

        let label = data.get(start..end).ok_or("Truncated DNS label")?;

        expanded += usize::from(length) + 1;

        if expanded > 255 {
            return Err("DNS name exceeds 255 bytes".into());
        }

        let mut text = String::new();

        for byte in label {
            if byte.is_ascii_alphanumeric() || matches!(*byte, 45 | 95) {
                text.push(char::from(*byte));
            } else {
                text.push(char::from(92));
                let _ = write!(text, "{byte:03}");
            }
        }

        labels.push(text);
        position = end;
    }

    Err("DNS name traversal limit exceeded".into())
}

fn question(data: &[u8], offset: &mut usize) -> Result<Question, String> {
    Ok(Question {
        name: read_name(data, offset)?,
        qtype: read_u16(data, offset)?,
        class: read_u16(data, offset)?,
    })
}

fn record(data: &[u8], offset: &mut usize) -> Result<Record, String> {
    let name = read_name(data, offset)?;
    let rtype = read_u16(data, offset)?;
    let class = read_u16(data, offset)?;
    let ttl = read_u32(data, offset)?;

    let length = usize::from(read_u16(data, offset)?);

    let end = offset
        .checked_add(length)
        .ok_or("DNS record length overflow")?;

    let bytes = data.get(*offset..end).ok_or("Truncated DNS record data")?;

    *offset = end;

    Ok(Record {
        name,
        rtype,
        class,
        ttl,
        data: bytes.to_vec(),
    })
}

fn records(data: &[u8], offset: &mut usize, count: u16) -> Result<Vec<Record>, String> {
    let mut output = Vec::new();

    for _ in 0..count {
        output.push(record(data, offset)?);
    }

    Ok(output)
}

pub fn parse(data: &[u8]) -> Result<DnsMessage, String> {
    if data.len() < 12 || data.len() > 65535 {
        return Err("Invalid DNS message size".into());
    }

    let mut offset = 0usize;

    let id = read_u16(data, &mut offset)?;
    let flags = read_u16(data, &mut offset)?;

    let qd = read_u16(data, &mut offset)?;
    let an = read_u16(data, &mut offset)?;
    let ns = read_u16(data, &mut offset)?;
    let ar = read_u16(data, &mut offset)?;

    let total = u32::from(qd) + u32::from(an) + u32::from(ns) + u32::from(ar);

    if total > 1024 {
        return Err("DNS item count limit exceeded".into());
    }

    let mut questions = Vec::new();

    for _ in 0..qd {
        questions.push(question(data, &mut offset)?);
    }

    let answers = records(data, &mut offset, an)?;
    let authority = records(data, &mut offset, ns)?;
    let additional = records(data, &mut offset, ar)?;

    if offset != data.len() {
        return Err("Trailing bytes after DNS message".into());
    }

    Ok(DnsMessage {
        id,
        flags,
        questions,
        answers,
        authority,
        additional,
    })
}

pub fn type_name(value: u16) -> String {
    match value {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        41 => "OPT".into(),
        43 => "DS".into(),
        46 => "RRSIG".into(),
        48 => "DNSKEY".into(),
        65 => "HTTPS".into(),
        _ => format!("TYPE{value}"),
    }
}

pub fn render(message: &DnsMessage) -> String {
    let mut output = String::new();

    let kind = if message.is_response() {
        "Response"
    } else {
        "Query"
    };

    let _ = writeln!(output, "DNS {kind} | ID: 0x{:04x}", message.id,);

    let _ = writeln!(output, "Flags: 0x{:04x}", message.flags,);

    for question in &message.questions {
        let _ = writeln!(
            output,
            "Question: {} {} (class {})",
            question.name,
            type_name(question.qtype),
            question.class,
        );
    }

    for (section, records) in [
        ("Answer", &message.answers),
        ("Authority", &message.authority),
        ("Additional", &message.additional),
    ] {
        for record in records {
            let value = match (record.rtype, record.data.as_slice()) {
                (1, [a, b, c, d]) => {
                    format!("{a}.{b}.{c}.{d}")
                }

                (28, bytes) if bytes.len() == 16 => match <[u8; 16]>::try_from(bytes) {
                    Ok(octets) => std::net::Ipv6Addr::from(octets).to_string(),

                    Err(_) => "Invalid address".into(),
                },

                _ => format!("{} bytes of RDATA", record.data.len(),),
            };

            let _ = writeln!(
                output,
                "{section}: {} {} {} TTL={}",
                record.name,
                type_name(record.rtype),
                value,
                record.ttl,
            );
        }
    }

    if message.response_code() == 3 {
        let _ = writeln!(output, "[INFO] NXDOMAIN: name does not exist",);
    }

    if message.truncated() {
        let _ = writeln!(output, "[WARNING] DNS message has the TC flag set",);
    }

    output
}
