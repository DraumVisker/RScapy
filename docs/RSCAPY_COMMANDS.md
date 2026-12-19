# RScapy Command Reference

## Workspace

- raw NAME HEX
- let NAME HEX
- vars
- glance
- copy SOURCE TARGET
- unset NAME
- length NAME

## Offline binary inspection

- hex NAME
- checksum NAME

## Offline binary editing

- append NAME HEX
- patch NAME OFFSET HEX
- insert NAME OFFSET HEX
- remove NAME OFFSET LENGTH
- resize NAME LENGTH
- xor NAME OFFSET MASK

Offsets are zero-based.
Offsets can be decimal or hexadecimal with 0x prefix.
Raw bytes are preserved without automatic normalization.

## Rhai

- bytes("01 02 03")
- byte_length(packet)
- checksum(packet)
- hex(packet)

## Workbench

- F1 Help
- F2 History
- F3 Glance
- F4 Inspector
- F5 Execute
- F6 Select variable
- F7 Save
- F8 Restore
- F9 Clear editor
- F10 Exit

## Status

Raw editing and command sharing are implemented.
Protocol-specific policy enforcement is not implemented.
No live network transmission is provided by this upgrade.
