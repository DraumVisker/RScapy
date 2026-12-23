# RScapy workspace command inventory

173 registered entries: 74 implemented, 80 partial, 19 planned.

Generated with `cargo run --locked -q -p rscapy-script --example command_inventory`. These are local registry declarations, not a count of upstream Scapy features. Runtime availability depends on the interface, platform and permissions. Planned entries are not callable. See [feature inventory](FEATURES.md).

## implemented

| Entry | Category | Effect | Interface |
|---|---|---|---|
| `AsyncSniffer.count` | capture | offline | `sniffer.count` |
| `AsyncSniffer.results` | capture | offline | `sniffer.results` |
| `AsyncSniffer.running` | capture | offline | `sniffer.running` |
| `AsyncSniffer.status` | capture | offline | `sniffer.status()` |
| `CaptureCollection.summary` | capture | offline | `capture.summary()` |
| `Packet.dissection` | inspection | offline | `packet.dissection()` |
| `Packet.graph` | inspection | offline | `packet.graph([format])` |
| `Packet.link_type` | inspection | offline | `packet.link_type` |
| `Packet.original` | inspection | offline | `packet.original` |
| `Packet.time` | inspection | offline | `packet.time` |
| `Packet.time_micros` | inspection | offline | `packet.time_micros` |
| `Packet.wirelen` | inspection | offline | `packet.wirelen` |
| `PacketDraft` | construction | offline | `PacketDraft()` |
| `PacketList.bandwidth` | packet-list | offline | `list.bandwidth([interval_ms] [, format])` |
| `PacketList.clear` | packet-list | offline | `list.clear()` |
| `PacketList.filter` | packet-list | offline | `list.filter(predicate_or_protocol)` |
| `PacketList.get` | packet-list | offline | `list.get(index)` |
| `PacketList.histogram` | packet-list | offline | `list.histogram([width_bytes] [, format])` |
| `PacketList.protocols` | packet-list | offline | `list.protocols([format])` |
| `PacketList.push` | packet-list | offline | `list.push(packet)` |
| `PacketList.remove` | packet-list | offline | `list.remove(index)` |
| `PacketList.slice` | packet-list | offline | `list.slice(start, end)` |
| `PacketList.timeline` | packet-list | offline | `list.timeline([format])` |
| `ResponseSet.responses` | request-response | offline | `result.responses()` |
| `api_counts` | discovery | offline | `api_counts()` |
| `api_inventory` | discovery | offline | `api_inventory()` |
| `api_status` | discovery | offline | `api_status(name)` |
| `bytes_hex` | serialization | offline | `bytes_hex(packet_or_blob)` |
| `chexdump` | inspection | offline | `chexdump(packet_or_blob)` |
| `clone` | manipulation | offline | `clone(packet)` |
| `complete` | discovery | offline | `complete(prefix)` |
| `copy` | manipulation | offline | `copy(packet)` |
| `der2pem` | serialization | offline | `der2pem(blob [, label])` |
| `fletcher16_checkbytes` | utility | offline | `fletcher16_checkbytes(data, offset)` |
| `fletcher16_checksum` | utility | offline | `fletcher16_checksum(data)` |
| `get_if_list` | utility | reads-local-state | `get_if_list()` |
| `haslayer` | inspection | offline | `haslayer(packet, protocol)` |
| `help` | discovery | offline | `help() \| help(name)` |
| `hex_bytes` | serialization | offline | `hex_bytes(text_or_blob)` |
| `hexdiff` | inspection | offline | `hexdiff(first, second)` |
| `hexdump` | inspection | offline | `hexdump(packet)` |
| `hexstr` | serialization | offline | `hexstr(packet)` |
| `ipv4_bytes` | utility | offline | `ipv4_bytes(address)` |
| `ipv4_udp` | construction | offline | `ipv4_udp(src, dst, sport, dport, payload)` |
| `ipv6_bytes` | utility | offline | `ipv6_bytes(address)` |
| `layer_bytes` | inspection | offline | `layer_bytes(packet, index)` |
| `layers` | inspection | offline | `layers(packet)` |
| `linehexdump` | inspection | offline | `linehexdump(packet_or_blob [, onlyasc, onlyhex])` |
| `lsc` | discovery | offline | `lsc()` |
| `packet` | construction | offline | `packet(protocol, bytes)` |
| `packet_hex` | construction | offline | `packet_hex(protocol, hex)` |
| `payload_of` | inspection | offline | `packet.payload_of(index)` |
| `pem2der` | serialization | offline | `pem2der(text)` |
| `print` | inspection | offline | `print(value)` |
| `protocol_info` | discovery | offline | `protocol_info(name)` |
| `raw` | serialization | offline | `raw(packet)` |
| `redo` | manipulation | offline | `redo(packet)` |
| `remove_layer` | manipulation | offline | `remove_layer(draft, index)` |
| `remove_payload` | manipulation | offline | `remove_payload(draft)` |
| `replace` | manipulation | offline | `replace(packet, offset, length, bytes)` |
| `repr_hex` | serialization | offline | `repr_hex(packet_or_blob)` |
| `reset` | manipulation | offline | `reset(packet)` |
| `send_memory` | network-io | offline | `send_memory(packet)` |
| `send_preview` | network-io | offline | `send_preview(packet)` |
| `send_status` | network-io | offline | `send_status()` |
| `set_payload` | manipulation | offline | `set_payload(draft, bytes_or_text)` |
| `show` | inspection | offline | `show(packet)` |
| `slice_bytes` | manipulation | offline | `slice_bytes(packet, offset, length)` |
| `sniff_cancel` | capture | offline | `sniff_cancel()` |
| `sniff_status` | capture | offline | `sniff_status()` |
| `summary` | inspection | offline | `summary(packet)` |
| `to_bytes` | serialization | offline | `to_bytes(packet)` |
| `to_hex` | serialization | offline | `to_hex(packet)` |
| `undo` | manipulation | offline | `undo(packet)` |

## partial

| Entry | Category | Effect | Interface |
|---|---|---|---|
| `AsyncSniffer` | capture | network-capture | `AsyncSniffer(#{offline: path_or_capture}) or AsyncSniffer(#{iface: name, timeout_ms: ms}) or AsyncSniffer(iface, filter, count, timeout_ms)` |
| `AsyncSniffer.join` | capture | offline | `sniffer.join() or sniffer.join(timeout_ms)` |
| `AsyncSniffer.start` | capture | network-capture | `sniffer.start()` |
| `AsyncSniffer.stop` | capture | offline | `sniffer.stop() or sniffer.stop(false)` |
| `CaptureCollection.get` | capture | offline | `capture.get(index)` |
| `CaptureCollection.replace` | manipulation | offline | `capture.replace(index, packet)` |
| `Ether` | construction | offline | `Ether(src, dst)` |
| `IP` | construction | offline | `IP(src, dst)` |
| `IPID_count` | inspection | offline | `IPID_count(list)` |
| `IPv6` | construction | offline | `IPv6(src, dst)` |
| `Packet.payload` | inspection | offline | `packet.payload` |
| `Packet.pdfdump` | inspection | writes-files | `packet.pdfdump(path)` |
| `Packet.pngdump` | inspection | writes-files | `packet.pngdump(path)` |
| `Packet.psdump` | inspection | writes-files | `packet.psdump(path)` |
| `Packet.svgdump` | inspection | writes-files | `packet.svgdump(path)` |
| `PacketList` | packet-list | offline | `PacketList()` |
| `PacketList.afterglow` | packet-list | offline | `list.afterglow([format])` |
| `PacketList.conversations` | packet-list | offline | `list.conversations([format])` |
| `PacketList.diffplot` | packet-list | offline | `list.diffplot([field [, format]])` |
| `PacketList.getlayer` | packet-list | offline | `list.getlayer(protocol [, occurrence])` |
| `PacketList.hexdump` | packet-list | offline | `list.hexdump()` |
| `PacketList.multiplot` | packet-list | offline | `list.multiplot(fields [, format])` |
| `PacketList.nsummary` | packet-list | offline | `list.nsummary()` |
| `PacketList.plot` | packet-list | offline | `list.plot([field [, format]])` |
| `PacketList.sequence` | packet-list | offline | `list.sequence([format])` |
| `PacketList.show` | packet-list | offline | `list.show()` |
| `Raw` | construction | offline | `Raw(text\|bytes)` |
| `TCP` | construction | offline | `TCP(sport, dport)` |
| `UDP` | construction | offline | `UDP(sport, dport)` |
| `add_extension` | manipulation | offline | `add_extension(packet, name)` |
| `add_layer` | manipulation | offline | `add_layer(draft, protocol, fields)` |
| `answers` | request-response | offline | `answers(response, request)` |
| `apply_draft` | manipulation | offline | `apply_draft(packet, draft)` |
| `bind_layers` | protocol | offline | `bind_layers(parent, child, field, value)` |
| `build` | construction | offline | `build(stack)` |
| `build_wire` | serialization | offline | `build_wire(draft, mode)` |
| `corrupt_bits` | manipulation | offline | `corrupt_bits(data [, count_or_fraction])` |
| `corrupt_bytes` | manipulation | offline | `corrupt_bytes(data [, count_or_fraction])` |
| `defrag` | session | offline | `defrag(list)` |
| `defragment` | session | offline | `defragment(list)` |
| `explore` | discovery | offline | `explore([query])` |
| `firstlayer` | inspection | offline | `firstlayer(packet)` |
| `fragment` | manipulation | offline | `fragment(packet [, payload_size])` |
| `get` | inspection | offline | `get(packet, layer, field)` |
| `get_if_addr` | utility | reads-local-state | `get_if_addr(iface)` |
| `get_if_hwaddr` | utility | reads-local-state | `get_if_hwaddr(iface)` |
| `getfieldval` | inspection | offline | `getfieldval(packet, index, field)` |
| `getlayer` | inspection | offline | `getlayer(packet, index_or_name)` |
| `import_hexcap` | serialization | offline | `import_hexcap(text)` |
| `insert_bytes` | manipulation | offline | `insert_bytes(packet, offset, bytes)` |
| `insert_layer` | manipulation | offline | `insert_layer(draft, index, protocol, fields)` |
| `lastlayer` | inspection | offline | `lastlayer(packet)` |
| `ls` | discovery | offline | `ls()` |
| `normalize` | manipulation | offline | `normalize(packet)` |
| `packet_draft` | construction | offline | `packet_draft(packet)` |
| `println` | inspection | offline | `println(packet\|string\|integer)` |
| `rdpcap` | capture | reads-files | `rdpcap(path)` |
| `remove_bytes` | manipulation | offline | `remove_bytes(packet, offset, length)` |
| `remove_extension` | manipulation | offline | `remove_extension(packet, index)` |
| `replace_bytes` | manipulation | offline | `replace_bytes(packet, offset, length, bytes)` |
| `replace_layer` | manipulation | offline | `replace_layer(draft, index, protocol, fields)` |
| `resolve` | manipulation | offline | `resolve(packet)` |
| `rfc` | inspection | offline | `rfc(protocol)` |
| `send` | network-io | network-transmit | `send(packet)` |
| `send_async` | network-io | network-transmit | `send_async(packet)` |
| `sendp` | network-io | network-transmit | `sendp(packet, iface)` |
| `sendp_async` | network-io | network-transmit | `sendp_async(packet, iface)` |
| `set` | manipulation | offline | `set(packet, layer, field, value)` |
| `setfieldval` | manipulation | offline | `setfieldval(packet, index, field, value)` |
| `show2` | inspection | offline | `show2(packet_or_stack)` |
| `sniff` | capture | network-capture | `sniff(iface, filter, count, timeout_ms)` |
| `sniff_collect` | capture | offline | `sniff_collect()` |
| `sniff_start` | capture | network-capture | `sniff_start(interface, filter, count, timeout_ms)` |
| `split_layers` | protocol | offline | `split_layers(rules, parent, child, field, value)` |
| `sprintf` | inspection | offline | `sprintf(packet, template)` |
| `sr1_memory` | request-response | offline | `sr1_memory(request, candidates)` |
| `sr_memory` | request-response | offline | `sr_memory(request, candidates)` |
| `underlayer` | inspection | offline | `packet.underlayer(index)` |
| `wrpcap` | capture | writes-files | `wrpcap(path, capture)` |
| `wrpcapng` | capture | writes-files | `wrpcapng(path, capture)` |

## planned

| Entry | Category | Effect | Interface |
|---|---|---|---|
| `ARP` | construction | offline | — |
| `DNS` | construction | offline | — |
| `ICMP` | construction | offline | — |
| `PcapReader` | capture | reads-files | — |
| `PcapWriter` | capture | writes-files | — |
| `add_payload` | manipulation | offline | — |
| `bridge_and_sniff` | capture | network-transmit | — |
| `fragment6` | manipulation | offline | — |
| `fuzz` | utility | offline | — |
| `load_contrib` | protocol | offline | — |
| `load_layer` | protocol | offline | — |
| `sendpfast` | network-io | network-transmit | — |
| `sr` | request-response | network-transmit | — |
| `sr1` | request-response | network-transmit | — |
| `srloop` | request-response | network-transmit | — |
| `srp` | request-response | network-transmit | — |
| `srp1` | request-response | network-transmit | — |
| `srploop` | request-response | network-transmit | — |
| `wireshark` | utility | external-process | — |
