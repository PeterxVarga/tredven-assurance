# Tredven Assurance — source of the local preview

Read MARKET_README.md for scope, reference catalogue, lookup and reproducibility. The source checkout contains the Python and JavaScript implementation, exact npm locks, public reference evidence and static site. For the quickest verified install, use the Linux x86-64 binary distribution in the release assets. This source-only export intentionally omits the pinned Rust executable and binary distribution checksum manifest. The Rust core's matching public source is in the accompanying source archive, or at https://github.com/PeterxVarga/tredven-upstream/tree/1c8a15ad84858bead99b88e655915975ceefb2e9 . Independently built binaries must be qualified and the pin updated; byte-for-byte reproducible core builds have not been established. No automatic updates, live deployment, telemetry or hosted service. Historical reference locks may contain known vulnerabilities; they are laboratory data, not recommended dependencies.

## Source-only development check

Run ./ci-source-check.sh directly in the source export to validate the saved catalogue, receipt binding, probe and lockfile digests, and the known lookup outcomes without installing the Rust binary. This is an offline source regression check only; it does not run the original corpus or Rust core, qualify a binary release, establish publisher authenticity, or replace ./ci-check.sh after installing the verified distribution.

## Shared-core candidate review

The released core pin and original corpus receipts remain unchanged. Run the
existing local demo with the released distribution, retain its baseline,
breaking and resolution receipts, then run `python3 -B ci-core-candidate.py
RELEASED_CORE CANDIDATE_CORE CANDIDATE_SHA256 DEMO_EVIDENCE_DIRECTORY`.
This reuses the original catalogue verifier and native gate implementation,
compares the original corpus decisions and fresh demo decision inputs, and
does not qualify a new public distribution or replace the original receipts.
