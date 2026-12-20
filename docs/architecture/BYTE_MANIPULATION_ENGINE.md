
# Byte Manipulation Engine

The library provides bounded immutable byte edits.

ByteEdit supports insert, remove and replace operations.

All operations validate offset arithmetic and output length.

Raw edits do not automatically update protocol lengths or checksums.

The scripting adapter reconstructs NativePacket and can reject
structurally invalid results.

The original packet is not modified.

The SDK exposes typed ByteEditError values.

Available inside Dracula TUI:

    insert_bytes(packet, offset, bytes)
    remove_bytes(packet, offset, length)
    replace_bytes(packet, offset, length, bytes)
    slice_bytes(packet, offset, length)

Generic typed layer composition remains pending.
