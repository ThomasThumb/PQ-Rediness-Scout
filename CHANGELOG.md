# Changelog

## 0.1.0 — 2026-12-28

- Initial dependency-free local PQC-readiness scout.
- Explicit root and selected host-configuration scans; text and JSON output.
- Separate risk/capability/unknown markers and uninspected-surface checklist.
- Bounded file and directory traversal, exclusions for sensitive and generated
  material, no network probes or privileged operations.
- Six synthetic CLI tests and a Linux system-mode smoke test.
- Windows-specific registry checks are implemented but not yet verified on
  physical Windows hosts; macOS has limited metadata/configuration coverage.
- MIT licence for the independently implemented scanner and documentation.
  Inspired by the public audit checklist published by Cryptography Consulting LLC.
