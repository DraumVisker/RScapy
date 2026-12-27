
# Public release readiness

The [first release scope](RELEASE_SCOPE.md) targets GitHub source and a Linux CLI binary. Use this checklist with the [stable release gates](STABLE_RELEASE_GATES.md). Neither a development push nor a Wiki update qualifies a stable release.

## Required before publication

- Verify capture, permission denial, cancellation, timeout and shutdown behavior on the release candidate. Keep unsupported live request/response outside the stable contract.
- Verify documented composition and typed edits, including errors and preservation of original bytes. Identify partial operations explicitly.
- Complete manual terminal acceptance for the supported workflows.
- Stabilize public SDK API and package dependency versions.
- Choose project license and check dependency compatibility.
- Audit full Git history for secrets and private packet data.
- Review dependency advisories and run fuzzing and benchmarks.
- Verify CI on the intended platforms. Pushes to `main` and version tags starting with `v` package the tested Linux binary and source. A separate Ubuntu runner verifies the checksums, installs the archived executable without rebuilding it, and inspects a synthetic ARP capture. The temporary CI artifact expires after one day.
- Test the release archive and binary, verify checksums and include license notices. If crates.io distribution is later approved, separately verify package contents, dependency order and name availability.
- Obtain explicit approval before GitHub visibility or crates.io changes.

## GitHub publication

A successful local foundation build is not public-release approval. To rehearse packaging locally, run `cargo build --locked --workspace --release` followed by `bash scripts/package-linux.sh target/linux-review` on Linux x86-64. The output directory must not already exist. The script requires Bash, jq, GNU tar, coreutils and the locked Cargo registry cache.

Only after completing the gates, approving the release and validating the application version on `main`, push a new approved `vMAJOR.MINOR.PATCH` tag pointing at that exact commit. The version must match the `rscapy` application package in the source archive; prerelease and build suffixes are not accepted. The tag starts the same checks. Only the final job can publish: it requires the tag and `main` to resolve to the tested commit, and uses the verified archives without rebuilding. It does not create tags or publish crates. Verify the release assets and their checksums after publication; never move a published tag.
