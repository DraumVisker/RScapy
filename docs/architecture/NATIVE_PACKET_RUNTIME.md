
# Native Packet Runtime

Version: 0.7.0-alpha.2

RScapy provides programmable native packet objects
through its Rhai scripting engine.

Packet crafting and packet manipulation are
primary architectural requirements.

## Native Packet API

- packet
- packet_hex
- ipv4_udp
- print
- println
- summary
- show
- hexdump
- to_hex
- to_bytes
- clone
- get
- set
- replace
- normalize
- resolve
- undo
- redo
- reset

Properties:

- length
- protocol
- modified

## Example

    let pkt = ipv4_udp(
        "192.0.2.1",
        "192.0.2.2",
        49152,
        9000,
        blob(4, 1)
    );

    print(pkt);
    println(pkt);
    print(pkt.show());
    print(pkt.hexdump());

    pkt.set(0, "ttl", 32);

    print(pkt.get(0, "ttl"));

    let copy = pkt.clone();

## Current limitations

Native packet scripting is available through
the existing Rhai engine and script-eval CLI.

Ratatui runtime integration is pending.

The println alias currently writes to stdout.

Unified bounded output capture is pending.

Protocol layer composition and PacketList
integration are pending.

Live network sending and receiving are not
implemented by this native scripting module.

See SCAPY_API_COMPATIBILITY.md for the staged
implementation roadmap.
