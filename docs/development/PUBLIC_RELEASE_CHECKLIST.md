
# Public release readiness

RScapy remains pre-release. The [first release scope](RELEASE_SCOPE.md) targets GitHub source and a Linux CLI binary. Use this checklist with the [stable release gates](STABLE_RELEASE_GATES.md). Neither a development push nor a Wiki update qualifies a stable release.

## Required before publication

- Verify capture, permission denial, cancellation, timeout and shutdown behavior on the release candidate. Keep unsupported live request/response outside the stable contract.
- Verify documented composition and typed edits, including errors and preservation of original bytes. Identify partial operations explicitly.
- Complete manual terminal acceptance for the supported workflows.
- Stabilize public SDK API and package dependency versions.
- Choose project license and check dependency compatibility.
- Audit full Git history for secrets and private packet data.
- Review dependency advisories and run fuzzing and benchmarks.
- Verify CI on the intended platforms. The Linux job installs the release build outside the checkout, checks its SHA-256 and version, and inspects a synthetic ARP capture. This tests the runner-built executable, not an independently packaged release archive.
- Test the release archive and binary, verify checksums and include license notices. If crates.io distribution is later approved, separately verify package contents, dependency order and name availability.
- Obtain explicit approval before GitHub visibility or crates.io changes.

A successful local foundation build is not public-release approval.
