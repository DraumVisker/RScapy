
# Security Policy

RScapy is a packet manipulation framework.

RScapy 1.0.0 supports documented offline workflows. It is not a production-ready monitoring or enforcement tool.

## Supported versions

Only the latest development branch receives fixes.

There is no guaranteed backport or long-term support schedule for 1.0.x.

## Reporting vulnerabilities

Do not publish working exploitation details,
private packet captures, credentials or sensitive
network information in public issues.

If the repository's **Security** tab offers **Report a vulnerability**, use that private form. Otherwise, request a private reporting channel from the maintainers without disclosing technical details publicly. Do not attach real traffic or credentials.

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

Use RScapy only on authorized systems and networks. Run offline examples as a regular user without raw-socket privileges. Review Rhai scripts before execution: one-shot network permission is not a sandbox for local files.

Pausing the dashboard does not stop recording. Stop capture explicitly and protect the archive. Dissection SVG and PNG exports contain packet bytes. Charts and screenshots can disclose endpoints, timestamps and identifiers even when payloads are absent. Reproduce issues with synthetic data before sharing any output.

A successful build or dependency scan is not a
guarantee that the framework is free from vulnerabilities.
