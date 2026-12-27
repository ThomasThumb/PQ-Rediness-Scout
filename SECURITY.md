# Security

This project is a local, read-only readiness inventory, not an exploitation
framework or a managed scanning service. Only scan systems and source trees
you own or have explicit permission to inspect. Use a trusted Python interpreter
and a least-privileged account; do not scan live secret stores or untrusted
network mounts. The scanner does not authenticate to other machines.

## Disclosures

Report software defects via the repository's GitHub issue tracker, using
synthetic examples with all real paths, host names, credentials and scan
results removed. For a sensitive security issue, use a private vulnerability
report **if enabled** on the repository; otherwise do not post confidential
details in a public issue. Describe the affected version, platform, reproduction
steps, expected and observed behaviour, and relevant non-sensitive diagnostics.

The project is an early release; there is no guaranteed security response SLA.
Review changes before running them, especially changes involving file scope,
parsing, command execution or network access. The code does not certify
compliance, validate cryptographic implementations, or establish exploitation.
