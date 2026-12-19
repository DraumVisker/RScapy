
# Native Network I/O

Version: 0.7.0-alpha.6

RScapy reuses its existing TransmissionBackend,
MemoryBackend and libpcap LiveTransmitter.

## Default interface

Launch rscapy without arguments.

Network APIs are available in the existing TUI.

## Offline APIs

    send_preview(pkt)
    send_memory(pkt)

Neither operation transmits network traffic.

## Interface discovery

    get_if_list()
    get_if_addr(iface)
    get_if_hwaddr(iface)

IPv4 lookup returns the first matching address.
MAC lookup uses Linux sysfs.

## Live Ethernet transmission

    sendp(frame, iface)

Live transmission requires explicit F12 arming
inside the TUI before F5 execution.

Permission allows one call and expires at the
end of the submission, including errors.

The CLI scripting runtime remains unarmed.

The interface must have a compatible Ethernet
data-link type.

The operation reports backend acceptance,
not delivery to the destination.

Existing operating-system permissions apply.

## Limitations

Layer-three send remains planned.
PacketList live transmission remains pending.
Automatic routing and neighbor resolution remain
pending.

No automatic retransmission or replay is provided.

Wire validation checks structural length and
protocol consistency, not all semantic fields
or checksum correctness.

No live transmission is performed by tests.

## Theme

Dracula is the default TUI theme.

Rounded borders, editor line numbers,
cursor highlighting and colored status
indicators are enabled.

Full syntax highlighting, colored wire spans,
theme selection, mouse interaction and
responsive redesign remain pending.

## Linux IPv4 backend

send(packet) uses a native raw IPv4 socket with explicit source binding.

F12 authorizes one send or sendp call for the next submission.

The operating system requires appropriate raw-socket privileges.

No privilege elevation is performed by RScapy.

Linux can rewrite IPv4 length, checksum and zero identification.

The backend rejects fragments and unspecified or non-unicast endpoints.

Success means kernel acceptance, not delivery.

IPv6 and live SR remain pending.
