# PQC Readiness Scout 0.1.0

**Licence:** [MIT](LICENSE)

**Credit:** Inspired by the *Post-Quantum Readiness Audit Agent Prompt*, published by **Cryptography Consulting LLC**, generated from map v0.5.0 (27 December 2026).
Original: https://pq.cryptography.consulting/AUDIT-PROMPT.md

This is an independently written, deliberately limited local evidence scanner, not an official Cryptography Consulting LLC product. Maintained under the ThomasThumb GitHub account. It does not reproduce the publisher's complete package matrix or claim their endorsement.

## Installation and quick start

Requirements: a trusted Python 3.10+ installation; no pip installs, API keys, administrator account, network connections during scanning, or third-party Python libraries needed. The scanner is a single script. Clone or download the repository once, then transfer the files to an offline host if needed. Run on systems and repositories you own or are authorised to assess.

### Obtain the source

With Git installed (internet required only for acquisition):

```bash
git clone https://github.com/ThomasThumb/PQ-Rediness-Scout.git
cd PQ-Rediness-Scout
```

Or use GitHub's **Code → Download ZIP**, extract the archive and open a terminal in the extracted directory. No package build, service, agent, or installer is required. For an offline server, copy the reviewed script and documentation from a trusted download medium. Use a commit SHA or reviewed tag for reproducible deployments instead of tracking a mutable branch.

Check your trusted interpreter with `python3 --version` (Linux/macOS) or `py -3 --version` (Windows). Install Python through your OS package manager or from https://www.python.org/downloads/ if it is absent. On production servers do not replace the system Python merely to run this utility; use a supported existing interpreter.

Windows PowerShell, from the extracted folder:

```powershell
py -3 -I -B .\pqc_scan.py --system
py -3 -I -B .\pqc_scan.py --system --root "C:\Projects"
py -3 -I -B .\pqc_scan.py --root "C:\Projects\MyProject" --format json > pqc-report.json
```

If the Python launcher is not present, use your trusted Python interpreter ("python" or its absolute path) instead of "py -3". Replace the example folders with the exact local project roots you intend to inspect. Start with one project. The second example is a broader scan and may stop at its limits.

Linux/macOS terminal or server shell:

```bash
python3 -I -B pqc_scan.py --system
python3 -I -B pqc_scan.py --root /srv/my-project --format json > pqc-report.json
```

Add another `--root` for another local repository or an individual supported config file. Use `--help` for bounds. Both reports go to standard output by default; the optional shell redirection deliberately writes a **new report**, not to the scanned code. Choose a new report filename to avoid overwriting an existing file. Treat reports as confidential: source paths, product names, versions and line numbers may reveal internal architecture.

### Platform support

| OS | Local inventory | Source/config scan |
|---|---|---|
| Windows | Selected HKLM uninstall metadata, Schannel flags, OpenSSH config, Python TLS | Explicit local project roots |
| Linux | Debian-style dpkg inventory where present, selected /etc configuration, Python TLS | Explicit local project roots |
| macOS / other Unix | Selected accessible /etc configuration and Python TLS; no package inventory | Explicit local project roots |

No native container, RPM database, macOS Keychain, certificate trust store,
remote host, or hardware inventory. Use a local copy of authorized container
configuration or source if that is the scope. Run inside each environment you
wish to inspect; the host does not represent every container's libraries.

### Example output

A scan with a classical-only SSH configuration and a PQ marker might report
`C08 RED` and `C01 YELLOW` with a file/line location. The latter is **not**
a pass and a single classical marker may be part of an intentional hybrid.
In JSON, the top-level `scorecard`, `findings`, `coverage`,
`coverage_gap_examples`, `limit_reached` and `uninspected` fields support
local post-processing. Do not automatically fail production on raw marker counts.

## What it checks

- **System mode:** the scanner Python runtime's linked SSL library, known local product metadata from Windows HKLM uninstall inventory or Debian-style Linux package database (when available); explicit Windows Schannel protocol flags and OpenSSH config; selected Unix-style configs for SSH, OpenSSL, web servers, VPN and PostgreSQL. macOS has only limited config/runtime inventory. Windows registry permissions and inconsistent product naming may limit coverage.
- **Project mode:** selected source, manifests, lockfiles, Dockerfiles, IaC and configuration. Includes known crypto library mentions, Cargo locked versions, hybrid KEM markers, classical encryption/signatures, TLS and SSH directives, Go compatibility settings, explicit rustls feature hints, signature key encoding clues, potential custom-primitive wrappers, unknown runtime algorithm selections and advanced privacy primitives.
- Four report tracks: confidentiality (harvest-now/decrypt-later), authentication (future forgery), advanced privacy primitives, and classical transition policy. Each finding includes file/line or local metadata location, fixed evidence ID, interpretation and source. No copied source lines, private keys, secret values, environment variable values or URLs from target files are printed.
- Separate uninspected-surface checklist covers CDNs and origin, mTLS, external integrations, backups, identity, firmware, Wi-Fi, DNS, HSMs, CA chains and deployment validation. Unknown runtime selections are listed as findings. Inventory results are not proof of resolved feature use or of the deployed artifact.

**RED CANDIDATES:** an explicit static configuration looks incompatible with PQ use (for example, TLS 1.2-only or an SSH list with no detected hybrid KEX). Review actual configuration semantics and runtime before confirming. It is not a demonstrated exploit.
**YELLOW / REVIEW:** capability, classical use, ambiguous markers or migration decisions to verify.
**UNKNOWN:** insufficient evidence, not an all-clear.
**GREEN:** intentionally not awarded by this version. A static scanner cannot establish verified runtime PQ security. The presence of ML-KEM/ML-DSA, a package version, or TLS 1.3 alone is insufficient. A scan showing no matches is not proof of readiness.

The 2026 ASD profile is distinct from generic NIST implementation support. For applicable longer-lived systems, ASD's December 2026 ISM calls for support for ML-KEM-1024, ML-DSA-87, SHA-384/512 and AES-256 by 2030. A hybrid ML-KEM-768 marker can be useful evidence but is not a 2030 compliance pass. NIST FIPS 203/204/205 specify cryptographic primitives; FIPS module validation is separate. Check the current guidance for the applicable organization.

## Guardrails and limits

- No subprocess execution in the scanner, no package installation, no sockets or active endpoint probes, no login, no credential extraction, no exploitation, configuration changes or key generation.
- Explicit root selection; entire volume roots, Windows UNC/remote drives, symlinks, reparse points, hardlinked files, mount crossings and non-regular files are rejected/skipped. Do not select network-mounted paths, cloud-on-demand folders, or actively modified/untrusted directories. This is not a sandbox for hostile filesystems. File reads can update access-time metadata or trigger OS/cloud-storage behavior.
- Common private directories, secret-named files, binary files and generated dependency/build trees are excluded. Name-based checks are best-effort; never point it at private key stores or production secret directories. Embedded private-key blocks cause the file to be skipped. Source is processed locally in memory and output avoids raw lines.
- Defaults: 4,000 files, 25,000 entries, 2 MiB per file, 64 MiB total read, 2,000 findings, 45-second cooperative time budget, maximum depth 24. Disk operations can block beyond the time budget. Large one-line minified files, unsupported encodings and access errors are identified as gaps where detected. Limits apply across roots; rerun smaller roots if capped.
- Exit 0 = scan produced some local evidence/inventory, no global cap hit; **not** a pass. Exit 2 = cap reached or no eligible readable evidence/inventory. Skipped or missing paths may remain even on exit 0.
- There are false positives and negatives. This is a lightweight static rule set, not full cryptographic call graph analysis, a complete software inventory, CVE scanner, pentest, full CBOM, certification, or replacement for the original audit prompt. It does not verify installed application binaries or network services. Review the effective provider, negotiated cipher, signing/verifying policy, roots, data retention, interoperability and rollback in an authorized staging test.

## Verify it

```powershell
py -3 -I -B test_scout.py
```

```bash
python3 -I -B test_scout.py
```

Six synthetic tests run the real CLI with dummy files: lockfile and config detection, exclusion and non-disclosure, no-match unknown, bounds, symlink skipping, binary/large-file exclusion and whole-volume rejection. The Linux system-mode smoke test also ran in a cloud environment. Windows-specific registry and filesystem paths have **not** been tested on your MSI; the tests do not require administration or inspect your real projects. The tests themselves create temporary dummy files, not the scanner's normal audit.

## Contributing and licence

Small, focused changes and synthetic regression tests are welcome. Run the
included tests using the same CLI users invoke. Avoid adding network requests,
arbitrary commands, credential handling or write operations to scan mode.
Document evidence rules and their authoritative references. Keep actual scan
reports out of public issues and commits. See [SECURITY.md](SECURITY.md) for
safe reporting.

The original code and documentation in this repository are released under the
[MIT licence](LICENSE), copyright 2026 ThomasThumb. This licence applies to
this independent implementation, **not** to the external audit prompt, its
publisher's materials, standards documents, or other linked resources.
Credit to Cryptography Consulting LLC is preserved in the header, README and
generated reports.

## References

- Cryptography Consulting LLC: https://pq.cryptography.consulting/AUDIT-PROMPT.md
- NIST: https://csrc.nist.gov/Projects/Post-Quantum-Cryptography
- ASD December 2026 ISM: https://www.cyber.gov.au/ism/2026-12/guidelines-for-cryptography
- Go 1.24: https://go.dev/doc/go1.24
- rustls documentation: https://docs.rs/rustls/latest/rustls/ (feature semantics are version-specific)
- OpenSSL 3.5: https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-KEM/
- OpenSSH 10.0: https://www.openssh.com/txt/release-10.0
