
# Layer Composition and PacketList

Version: 0.7.0-alpha.4

## Architecture

LayerSpec describes an independent protocol layer.

LayerStack stores an ordered composition.

The division operator creates a new stack without
modifying the original operands.

Build serializes supported layer combinations
using the existing native packet builders.

The resulting NativePacket supports existing
packet inspection and manipulation APIs.

## Constructors

    IP(src, dst)
    IPv6(src, dst)
    Ether(src, dst)
    UDP(sport, dport)
    TCP(sport, dport)
    Raw(text)
    Raw(bytes)

## Example

    let stack = IP(
        "192.0.2.1",
        "192.0.2.2"
    ) / UDP(49152, 9000) / Raw("Hello");

    let pkt = stack.build();

    print(pkt.show());

    pkt.set(0, "ttl", 32);

## PacketList

    let packets = PacketList();

    packets.push(pkt);

    let copy = packets.get(0);

    print(packets.summary());

    print(packets.length);

PacketList stores independent wire snapshots.

Each collection is limited to 32 packets.

Retrieval returns independent packet copies.

The list does not expose mutable shared references.

## Current support

Optional Ethernet, one IPv4 or IPv6 layer,
one TCP or UDP layer and optional raw payload.

Automatic supported length and checksum calculation
is delegated to the existing native builders.

## Current limitations

LayerSpec currently enumerates supported layers.

This is not yet a registry-driven generic
composition implementation.

ARP, ICMP, DNS, IPv6 extension stacking,
VLAN stacking and contrib constructors
remain pending.

Layer-specific option builders and arbitrary
nested encapsulation remain pending.

Ethernet constructors require explicit addresses.

TCP uses the existing default configuration.

LayerStack and NativePacket remain distinct types.

Generic typed field access and structured
payload replacement remain pending.

Network transmission is not introduced here.

No full Scapy compatibility is claimed.
