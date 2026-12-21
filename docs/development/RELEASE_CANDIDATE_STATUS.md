# Release Candidate Status — historical snapshot

These results describe the initial RC run, not the current working tree. See the [current release plan](V1_RELEASE_PLAN.md) and [feature inventory](FEATURES.md).

```text

RScapy First Release Candidate
Version: 1.0.0-rc.1
Date: 2026-12-20T08:50:29.700445
Baseline: 0.9.0-beta.1
Baseline tests: 874
Validated tests: 877
Total: 117 | Implemented: 46 | Partial: 43 | Planned: 28
Registered protocols: 17
Workspace packages: 16
Formatting: PASS
Cargo check: PASS
Strict Clippy: PASS
Workspace tests: PASS
Documentation tests: PASS
Offline SDK: PASS
Individual SDK features: PASS
All SDK features: PASS
Standalone SDK example: PASS
Bounded parser regression: PASS
Package metadata: PASS
Release build: PASS
Cargo audit: PASS
Cargo deny: NOT CONFIGURED
Secret scan: NOT RUN
Sensitive historical paths: 0
Stable release: BLOCKED
Public publication: DISABLED

Remaining release gates:
- Dependency license policy not configured
- Full Git content secret scan not performed
- Project license approval and text required
- Normalized crates.io package verification pending
- Remote CI acceptance pending
- Authorized live network acceptance pending
- Live request-response must be completed or excluded from stable scope
- Comprehensive fuzzing and benchmark review pending
- Final stable API compatibility review pending
- Manual workspace acceptance pending
- Private vulnerability reporting channel pending
- Explicit public release approval pending

Log: .local/logs/release-candidate-20261220-084851-188112.log
```
