# Security Policy

Smart-IDS is a defensive security research project (an intrusion detection
system for WordPress). It was developed as an end-of-studies project (PFE) at
ISIMa — Institut Supérieur d'Informatique de Mahdia.

## Reporting a vulnerability

If you find a security issue in Smart-IDS itself, please **do not open a public
issue**. Instead, contact the maintainers privately via the GitHub profile
[@NasrallahJomaa](https://github.com/NasrallahJomaa) so it can be triaged and
fixed before disclosure.

## Responsible use

- The `bin/test-*.sh` scripts and any example payloads in this repository are
  **inert** and intended only for testing Smart-IDS against your **own** test
  installation.
- Do not point attack tooling at systems you do not own or are not explicitly
  authorized to test.
- The ML training corpus (real malware samples) is intentionally **not**
  distributed in this repository. Reconstruct it locally for research only —
  see `ml-engine/RETRAIN.md`.
