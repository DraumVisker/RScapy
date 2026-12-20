
# Security Policy

RScapy is a packet manipulation framework.

The project is currently private and pre-release.

## Supported versions

Only the latest development branch receives fixes.

No stable security support guarantee is provided
until the first stable release.

## Reporting vulnerabilities

Do not publish working exploitation details,
private packet captures, credentials or sensitive
network information in public issues.

A private vulnerability reporting channel must
be configured before public publication.

Reports should include:

- Affected version and commit.
- Minimal offline reproduction.
- Expected and observed behavior.
- Relevant environment information.
- Sanitized test inputs.

## Security principles

- Unsafe Rust is forbidden in workspace-owned code.
- Resource use must remain bounded.
- Network transmission requires explicit intent.
- Capture data must not be uploaded automatically.
- Protocol parsing must handle malformed input.
- Credentials and private captures must not enter Git.
- Dependencies require regular security review.

Use RScapy only on authorized systems and networks.

A successful build or dependency scan is not a
guarantee that the framework is free from vulnerabilities.
