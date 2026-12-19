# Application Protocol Expansion

Version: 0.5.0-alpha.2

## Supported application protocols

- DNS
- BOOTP
- DHCPv4
- DHCPv6

The unified decoder selects UDP application protocols
through a bounded static binding table.

Supported messages become registered packet layers.

Malformed candidates remain raw payload.

Unknown DHCP options preserve their raw bytes.

## Limitations

This is not a dynamic plugin registry.

DHCP construction remains pending.

DHCPv6 relay messages are unsupported.

DHCPv4 option overload and full BOOTP vendor
interpretation remain pending.

Full DNS resource record construction is pending.

Legacy shell and TUI integration is pending.

No live network traffic is transmitted.
