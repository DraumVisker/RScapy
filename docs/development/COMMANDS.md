# RScapy workspace command inventory

173 registered entries: 173 implemented, 0 partial, 0 planned.

Generated with `cargo run --locked -q -p rscapy-script --example command_inventory`. These are local registry declarations, not a count of upstream Scapy features. Runtime availability depends on the interface, platform and permissions. Planned entries are not callable. See [feature inventory](FEATURES.md).

## implemented

| Entry | Category | Effect | Interface |
|---|---|---|---|
| `ARP` | construction | offline | `ARP([pdst_or_fields])` |
| `AsyncSniffer` | capture | offline | `AsyncSniffer(#{offline: source, ...}) \| AsyncSniffer(#{iface: name, timeout_ms: ms, ...}) \| AsyncSniffer(iface, filter, count, timeout_ms)` |
| `AsyncSniffer.count` | capture | offline | `sniffer.count` |
| `AsyncSniffer.join` | capture | offline | `sniffer.join([timeout_ms])` |
| `AsyncSniffer.results` | capture | offline | `sniffer.results` |
| `AsyncSniffer.running` | capture | offline | `sniffer.running` |
| `AsyncSniffer.start` | capture | network-capture | `sniffer.start()` |
| `AsyncSniffer.status` | capture | offline | `sniffer.status()` |
| `AsyncSniffer.stop` | capture | offline | `sniffer.stop([join])` |
| `CaptureCollection.get` | capture | offline | `capture.get(index)` |
| `CaptureCollection.replace` | manipulation | offline | `capture.replace(index, packet)` |
| `CaptureCollection.summary` | capture | offline | `capture.summary()` |
| `DNS` | construction | offline | `DNS([qname_or_fields])` |
| `Ether` | construction | offline | `Ether() \| Ether(dst) \| Ether(src, dst) \| Ether(fields)` |
| `ICMP` | construction | offline | `ICMP([type_or_fields])` |
| `IP` | construction | offline | `IP() \| IP(dst) \| IP(src, dst) \| IP(fields)` |
| `IPID_count` | inspection | offline | `IPID_count(list [, gap])` |
| `IPv6` | construction | offline | `IPv6() \| IPv6(dst) \| IPv6(src, dst) \| IPv6(fields)` |
| `Packet.dissection` | inspection | offline | `packet.dissection()` |
| `Packet.graph` | inspection | offline | `packet.graph([format])` |
| `Packet.link_type` | inspection | offline | `packet.link_type` |
| `Packet.original` | inspection | offline | `packet.original` |
| `Packet.payload` | inspection | offline | `packet.payload` |
| `Packet.pdfdump` | inspection | writes-files | `packet.pdfdump(path [, "layers"])` |
| `Packet.pngdump` | inspection | writes-files | `packet.pngdump(path [, "masked"])` |
| `Packet.psdump` | inspection | writes-files | `packet.psdump(path [, "layers"])` |
| `Packet.svgdump` | inspection | writes-files | `packet.svgdump(path [, "masked"])` |
| `Packet.time` | inspection | offline | `packet.time` |
| `Packet.time_micros` | inspection | offline | `packet.time_micros` |
| `Packet.wirelen` | inspection | offline | `packet.wirelen` |
| `PacketDraft` | construction | offline | `PacketDraft()` |
| `PacketList` | packet-list | offline | `PacketList() \| PacketList(packet_or_array_or_list_or_capture)` |
| `PacketList.afterglow` | packet-list | offline | `list.afterglow([format_or_options])` |
| `PacketList.bandwidth` | packet-list | offline | `list.bandwidth([interval_ms] [, format])` |
| `PacketList.clear` | packet-list | offline | `list.clear()` |
| `PacketList.conversations` | packet-list | offline | `list.conversations([format_or_options])` |
| `PacketList.diffplot` | packet-list | offline | `list.diffplot([field [, format]]) \| list.diffplot([field,] options)` |
| `PacketList.filter` | packet-list | offline | `list.filter(predicate_or_protocol)` |
| `PacketList.get` | packet-list | offline | `list.get(index)` |
| `PacketList.getlayer` | packet-list | offline | `list.getlayer(protocol [, occurrence_or_options])` |
| `PacketList.hexdump` | packet-list | offline | `list.hexdump([limit_or_options]) \| list.hexdump(prn [, filter])` |
| `PacketList.histogram` | packet-list | offline | `list.histogram([width_bytes] [, format])` |
| `PacketList.multiplot` | packet-list | offline | `list.multiplot(fields [, format_or_options])` |
| `PacketList.nsummary` | packet-list | offline | `list.nsummary([options]) \| list.nsummary(prn [, filter])` |
| `PacketList.plot` | packet-list | offline | `list.plot([field [, format]]) \| list.plot([field,] options)` |
| `PacketList.protocols` | packet-list | offline | `list.protocols([format])` |
| `PacketList.push` | packet-list | offline | `list.push(packet) \| list.append(packet) \| list.extend(other_list)` |
| `PacketList.remove` | packet-list | offline | `list.remove(index) \| list.remove(packet)` |
| `PacketList.sequence` | packet-list | offline | `list.sequence([format_or_options])` |
| `PacketList.show` | packet-list | offline | `list.show([options]) \| list.show(prn [, filter])` |
| `PacketList.slice` | packet-list | offline | `list.slice(start, end [, step])` |
| `PacketList.timeline` | packet-list | offline | `list.timeline([format])` |
| `PcapReader` | capture | reads-files | `PcapReader(path [, max_packets, max_bytes])` |
| `PcapWriter` | capture | writes-files | `PcapWriter(path [, link_type [, snaplen]])` |
| `Raw` | construction | offline | `Raw() \| Raw(text_or_blob) \| Raw(#{load: text_or_blob})` |
| `ResponseSet.responses` | request-response | offline | `result.responses()` |
| `TCP` | construction | offline | `TCP() \| TCP(dport) \| TCP(sport, dport) \| TCP(fields)` |
| `UDP` | construction | offline | `UDP() \| UDP(dport) \| UDP(sport, dport) \| UDP(fields)` |
| `add_extension` | manipulation | offline | `add_extension(packet, name)` |
| `add_layer` | manipulation | offline | `add_layer(draft, protocol [, fields])` |
| `add_payload` | manipulation | offline | `add_payload(packet_or_draft, text_or_blob)` |
| `answers` | request-response | offline | `answers(response, request)` |
| `api_counts` | discovery | offline | `api_counts()` |
| `api_inventory` | discovery | offline | `api_inventory()` |
| `api_status` | discovery | offline | `api_status(name)` |
| `apply_draft` | manipulation | offline | `apply_draft(packet, draft [, rules])` |
| `bind_layers` | protocol | offline | `bind_layers(parent, child, field, value) \| rules.bind_layers(parent, child, field, value)` |
| `bridge_and_sniff` | capture | offline | `bridge_and_sniff(left, right) \| bridge_and_sniff(left, right, options)` |
| `build` | construction | offline | `build(stack_or_draft)` |
| `build_wire` | serialization | offline | `build_wire(draft [, mode [, rules]])` |
| `bytes_hex` | serialization | offline | `bytes_hex(packet_or_blob_or_stack_or_text)` |
| `chexdump` | inspection | offline | `chexdump(data [, dump])` |
| `clone` | manipulation | offline | `clone(packet)` |
| `complete` | discovery | offline | `complete(prefix)` |
| `copy` | manipulation | offline | `copy(packet_or_list)` |
| `corrupt_bits` | manipulation | offline | `corrupt_bits(data [, count_or_fraction]) \| corrupt_bits(data, count, seed)` |
| `corrupt_bytes` | manipulation | offline | `corrupt_bytes(data [, count_or_fraction]) \| corrupt_bytes(data, count, seed)` |
| `defrag` | session | offline | `defrag(list)` |
| `defragment` | session | offline | `defragment(list)` |
| `der2pem` | serialization | offline | `der2pem(blob [, label])` |
| `explore` | discovery | offline | `explore([query])` |
| `firstlayer` | inspection | offline | `firstlayer(packet)` |
| `fletcher16_checkbytes` | utility | offline | `fletcher16_checkbytes(data, offset)` |
| `fletcher16_checksum` | utility | offline | `fletcher16_checksum(data)` |
| `fragment` | manipulation | offline | `fragment(packet [, payload_size])` |
| `fragment6` | manipulation | offline | `fragment6(packet [, mtu [, id]])` |
| `fuzz` | utility | offline | `fuzz(stack[, seed])` |
| `get` | inspection | offline | `get(packet, [index_or_protocol,] field)` |
| `get_if_addr` | utility | reads-local-state | `get_if_addr(iface)` |
| `get_if_hwaddr` | utility | reads-local-state | `get_if_hwaddr(iface)` |
| `get_if_list` | utility | reads-local-state | `get_if_list()` |
| `getfieldval` | inspection | offline | `getfieldval(packet, [index,] field) \| getfieldval(packet, protocol, [occurrence,] field)` |
| `getlayer` | inspection | offline | `getlayer(packet, index) \| getlayer(packet, protocol [, occurrence])` |
| `haslayer` | inspection | offline | `haslayer(packet, protocol [, rules])` |
| `help` | discovery | offline | `help() \| help(name)` |
| `hex_bytes` | serialization | offline | `hex_bytes(text_or_blob)` |
| `hexdiff` | inspection | offline | `hexdiff(first, second [, algorithm [, autojunk]])` |
| `hexdump` | inspection | offline | `hexdump(packet_or_blob_or_stack_or_text [, dump])` |
| `hexstr` | serialization | offline | `hexstr(packet) \| hexstr(data [, onlyasc [, onlyhex [, color]]])` |
| `import_hexcap` | serialization | offline | `import_hexcap(text)` |
| `insert_bytes` | manipulation | offline | `insert_bytes(packet, offset, bytes)` |
| `insert_layer` | manipulation | offline | `insert_layer(draft, index, protocol [, fields])` |
| `ipv4_bytes` | utility | offline | `ipv4_bytes(address)` |
| `ipv4_udp` | construction | offline | `ipv4_udp(src, dst, sport, dport, payload)` |
| `ipv6_bytes` | utility | offline | `ipv6_bytes(address)` |
| `lastlayer` | inspection | offline | `lastlayer(packet)` |
| `layer_bytes` | inspection | offline | `layer_bytes(packet, index)` |
| `layers` | inspection | offline | `layers(packet [, include_raw\|"scapy"\|rules])` |
| `linehexdump` | inspection | offline | `linehexdump(data [, onlyasc [, onlyhex [, dump]]])` |
| `load_contrib` | protocol | offline | `load_contrib(name, fields[, profile])` |
| `load_layer` | protocol | offline | `load_layer(name[, profile])` |
| `ls` | discovery | offline | `ls() \| ls(name_or_packet) \| ls(query, details)` |
| `lsc` | discovery | offline | `lsc()` |
| `normalize` | manipulation | offline | `normalize(packet)` |
| `packet` | construction | offline | `packet(protocol, bytes)` |
| `packet_draft` | construction | offline | `packet_draft(packet [, rules])` |
| `packet_hex` | construction | offline | `packet_hex(protocol, hex)` |
| `payload_of` | inspection | offline | `packet.payload_of(index)` |
| `pem2der` | serialization | offline | `pem2der(text_or_blob)` |
| `print` | inspection | offline | `print(value)` |
| `println` | inspection | offline | `println([value])` |
| `protocol_info` | discovery | offline | `protocol_info(name)` |
| `raw` | serialization | offline | `raw(packet_or_blob_or_stack)` |
| `rdpcap` | capture | reads-files | `rdpcap(path [, count]) \| rdpcap(path, #{count: n})` |
| `redo` | manipulation | offline | `redo(packet)` |
| `remove_bytes` | manipulation | offline | `remove_bytes(packet, offset, length)` |
| `remove_extension` | manipulation | offline | `remove_extension(packet, index)` |
| `remove_layer` | manipulation | offline | `remove_layer(draft, index)` |
| `remove_payload` | manipulation | offline | `remove_payload(draft) \| remove_payload(packet [, index])` |
| `replace` | manipulation | offline | `replace(packet, offset, length, bytes)` |
| `replace_bytes` | manipulation | offline | `replace_bytes(packet, offset, length, bytes)` |
| `replace_layer` | manipulation | offline | `replace_layer(draft, index, protocol [, fields])` |
| `repr_hex` | serialization | offline | `repr_hex(packet_or_blob_or_stack_or_text)` |
| `reset` | manipulation | offline | `reset(packet)` |
| `resolve` | manipulation | offline | `resolve(packet)` |
| `rfc` | inspection | offline | `rfc(protocol)` |
| `send` | network-io | network-transmit | `send(packet) \| send(packet, #{memory:true})` |
| `send_async` | network-io | network-transmit | `send_async(packet) \| send_async(packet, #{memory:true})` |
| `send_memory` | network-io | offline | `send_memory(packet)` |
| `send_preview` | network-io | offline | `send_preview(packet)` |
| `send_status` | network-io | offline | `send_status()` |
| `sendp` | network-io | network-transmit | `sendp(packet, iface) \| sendp(packet, #{memory:true})` |
| `sendp_async` | network-io | network-transmit | `sendp_async(packet, iface) \| sendp_async(packet, #{memory:true})` |
| `sendpfast` | network-io | offline | `sendpfast(packets) \| sendpfast(frames, options)` |
| `set` | manipulation | offline | `set(packet, [index_or_protocol,] field, value)` |
| `set_payload` | manipulation | offline | `set_payload(draft, bytes_or_text)` |
| `setfieldval` | manipulation | offline | `setfieldval(packet, [index_or_protocol,] field, value) \| setfieldval(draft, index, field, value)` |
| `show` | inspection | offline | `show(packet [, true\|"scapy"]) \| show(stack)` |
| `show2` | inspection | offline | `show2(packet_or_stack)` |
| `slice_bytes` | manipulation | offline | `slice_bytes(packet, offset, length)` |
| `sniff` | capture | network-capture | `sniff(iface, filter, count, timeout_ms) \| sniff(count) \| sniff(#{offline: source, ...}) \| sniff(packet_or_list_or_capture [, count])` |
| `sniff_cancel` | capture | offline | `sniff_cancel()` |
| `sniff_collect` | capture | offline | `sniff_collect([timeout_ms])` |
| `sniff_start` | capture | network-capture | `sniff_start(interface, filter, count, timeout_ms) \| sniff_start(#{offline: source, ...}) \| sniff_start(capture, interval_ms)` |
| `sniff_status` | capture | offline | `sniff_status()` |
| `split_layers` | protocol | offline | `split_layers(rules, parent, child, field, value)` |
| `sprintf` | inspection | offline | `sprintf(packet, template)` |
| `sr` | request-response | offline | `sr(request, candidates) \| sr(requests, #{offline: replies, multi: false})` |
| `sr1` | request-response | offline | `sr1(request, candidates) \| sr1(request, #{offline: replies})` |
| `sr1_memory` | request-response | offline | `sr1_memory(request, candidates)` |
| `sr_memory` | request-response | offline | `sr_memory(request, candidates)` |
| `srloop` | request-response | offline | `srloop(request, rounds) \| srloop(requests, #{offline: sources})` |
| `srp` | request-response | offline | `srp(request, candidates) \| srp(requests, #{offline: replies, multi: false})` |
| `srp1` | request-response | offline | `srp1(request, candidates) \| srp1(request, #{offline: replies})` |
| `srploop` | request-response | offline | `srploop(request, rounds) \| srploop(requests, #{offline: sources})` |
| `summary` | inspection | offline | `summary(packet [, "scapy"]) \| summary(stack_or_draft_or_list_or_capture_or_result)` |
| `to_bytes` | serialization | offline | `to_bytes(packet)` |
| `to_hex` | serialization | offline | `to_hex(packet)` |
| `underlayer` | inspection | offline | `packet.underlayer(index)` |
| `undo` | manipulation | offline | `undo(packet)` |
| `wireshark` | utility | external-process | `wireshark(path) \| wireshark(packets)` |
| `wrpcap` | capture | writes-files | `wrpcap(path, capture_or_packet_or_list_or_array)` |
| `wrpcapng` | capture | writes-files | `wrpcapng(path, capture_or_packet_or_list_or_array)` |

## partial

| Entry | Category | Effect | Interface |
|---|---|---|---|

## planned

| Entry | Category | Effect | Interface |
|---|---|---|---|
