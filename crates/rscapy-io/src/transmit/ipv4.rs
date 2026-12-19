use std::{io, net::Ipv4Addr};

use super::validated::{WireKind, validate};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4SendPlan {
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
    pub bytes: usize,
}

pub fn prepare_ipv4(bytes: &[u8]) -> io::Result<Ipv4SendPlan> {
    validate(WireKind::Ipv4, bytes)
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;

    let source = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);

    let destination = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);

    if source.is_unspecified()
        || source.is_multicast()
        || source.is_broadcast()
        || destination.is_unspecified()
        || destination.is_multicast()
        || destination.is_broadcast()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Explicit unicast addresses required",
        ));
    }

    if u16::from_be_bytes([bytes[6], bytes[7]]) & 0xbfff != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Fragmented IPv4 unsupported by this backend",
        ));
    }

    Ok(Ipv4SendPlan {
        source,
        destination,
        bytes: bytes.len(),
    })
}

/// Linux routes the datagram and may rewrite IPv4 header fields.
/// Success means accepted by the kernel, not delivered to the peer.
pub fn send_ipv4(bytes: &[u8]) -> io::Result<Ipv4SendPlan> {
    let plan = prepare_ipv4(bytes)?;

    send_platform(bytes, plan)?;

    Ok(plan)
}

#[cfg(target_os = "linux")]
fn send_platform(bytes: &[u8], plan: Ipv4SendPlan) -> io::Result<()> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};

    use std::{net::SocketAddrV4, time::Duration};

    let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(255)))?;

    socket.set_header_included_v4(true)?;

    socket.set_write_timeout(Some(Duration::from_secs(1)))?;

    socket.bind(&SockAddr::from(SocketAddrV4::new(plan.source, 0)))?;

    let destination = SockAddr::from(SocketAddrV4::new(plan.destination, 0));

    let accepted = socket.send_to(bytes, &destination)?;

    if accepted != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "Incomplete datagram transmission",
        ));
    }

    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn send_platform(_bytes: &[u8], _plan: Ipv4SendPlan) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "IPv4 raw transmission currently requires Linux",
    ))
}
