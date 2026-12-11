# Security policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.6.x | yes |
| 0.5.x | no (superseded by 0.6.0: the host build failed with E0433 on `embuild::espidf`; no enterprise Wi-Fi) |
| 0.4.x | no (superseded by 0.5.0: no pairing lock-out, bonds persisted, staged values survived reconnects) |
| 0.3.x | no (configuration was changeable after first use) |
| 0.2.x | no |
| 0.1.x | no (see docs/REVIEW-FINDINGS.md) |

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability.

- Use GitHub's private vulnerability reporting for this repository (Security tab > Report a vulnerability), or
- contact: **[repository owner to complete: security contact address]**.

Include the firmware version or commit, the steps to reproduce, and the expected impact. Do not include
real Wi-Fi credentials or production endpoints in reports.

Response targets and disclosure timelines: **[repository owner to define]**.

## Scope notes

This is demo firmware. Known limitations and hardening guidance are in
[docs/SECURITY-AND-COMPLIANCE.md](docs/SECURITY-AND-COMPLIANCE.md); cryptographic gaps against CNSA are in
[docs/CNSA-ALIGNMENT.md](docs/CNSA-ALIGNMENT.md); the hazard analysis is in
[docs/STPA-ANALYSIS.md](docs/STPA-ANALYSIS.md).
