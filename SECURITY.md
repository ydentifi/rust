# Security

## Reporting a vulnerability

Vulnerabilities are to be reported to [security@ydentifi.io](mailto:security@ydentifi.io); for reference, see our [security policy](https://ydentifi.io/legal/security).

## Scan results for v0.2.1

Scanned on 17 December 2026, against the advisory databases of that day.

| Scan | Tool | Result |
|---|---|---|
| Vulnerabilities in the dependencies | [OSV-Scanner](https://google.github.io/osv-scanner/) v2.6.0 · [OSV.dev](https://osv.dev) | 🟢 No issues found in 121 crates |
| Licences of the dependencies | [SBOM](security/sbom.cdx.json) | 🟢 121 crates: MIT OR Apache-2.0 (70), MIT (26), Apache-2.0 OR MIT (9), Apache-2.0 (3), ISC (3), (MIT OR Apache-2.0) AND Unicode-3.0 (1), Apache-2.0 AND ISC (1), Apache-2.0 OR ISC OR MIT (1), Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT (1), BSD-3-Clause (1), CC0-1.0 OR MIT-0 OR Apache-2.0 (1), ISC AND (Apache-2.0 OR ISC) (1), ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0) (1), MIT OR Apache-2.0 OR LGPL-2.1-or-later (1), Unlicense OR MIT (1) |
| Secrets in the published files | [betterleaks](https://github.com/betterleaks/betterleaks) v1.9.0 | 🟢 No leaks found |
| Static analysis | [Clippy](https://doc.rust-lang.org/clippy/) 1.100 | 🟢 No warnings; the generated protobuf code is not linted |

🟢 Nothing found · 🟡 Found, and does not affect this release: the [VEX](security/vex.openvex.json) states why · 🔴 Found, and affects this release

## Files

- [`security/sbom.cdx.json`](security/sbom.cdx.json): the dependencies and their licences, as a CycloneDX 1.5 SBOM.
- [`security/vex.openvex.json`](security/vex.openvex.json): each known vulnerability found in a dependency, with why it does or does not affect this release, as OpenVEX. This release has none.
- [`security/security-record.json`](security/security-record.json): the table above, as JSON. Its `digest` identifies the files the scans ran on: every file of this release except `SECURITY.md` and `security/`, which were written after the scans. It is not the hash of any download: the files are verified with the signed tag, as below, and the crate with the checksum that crates.io records, which `Cargo.lock` keeps.

## Verifying this release

The tag `v0.2.1` is signed with Ydentifi's publishing key, which GitHub publishes for the account `ydentifi-engineering`. The signature covers this file and `security/`.

```sh
git clone --branch v0.2.1 https://github.com/ydentifi/rust ydentifi-rust && cd ydentifi-rust
curl -s https://api.github.com/users/ydentifi-engineering/ssh_signing_keys \
  | jq -r '.[] | "engineering@ydentifi.io " + .key' > ../allowed_signers
git -c gpg.ssh.allowedSignersFile=../allowed_signers verify-tag v0.2.1
```

A valid signature prints `Good "git" signature for engineering@ydentifi.io`.

The vulnerability scan runs again, against the current database, on the SBOM in the same checkout, with the OSV-Scanner v2.6.0 binary from its [releases](https://github.com/google/osv-scanner/releases):

```sh
osv-scanner scan source -L security/sbom.cdx.json
```

or with Go:

```sh
go run github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.6.0 scan source -L security/sbom.cdx.json
```
