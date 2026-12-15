## Summary

<!-- What changed and why. Link the requirement ID(s) from docs/REQUIREMENTS-TRACEABILITY.md. -->

## Checklist

- [ ] `cargo test --lib --tests` passes on the host (default and `--features insecure-lab`)
- [ ] New or changed behaviour has a test in `tests/` (no tests inside `src/`)
- [ ] Contract JSON, `src/contract.rs` and docs updated together; contract version bumped if behaviour changed
- [ ] `python3 scripts/validate_contracts.py` passes
- [ ] No secrets, credentials, real hostnames or IP addresses added
- [ ] Cryptographic changes reviewed against docs/CNSA-ALIGNMENT.md (algorithms, key sizes, gaps register)
- [ ] `CHANGELOG.md` updated
- [ ] Security impact considered (BLE surface, TLS, logging, supply chain, factory-reset path)
- [ ] If a controller or control action changed (new characteristic, button function, update path, BLE layer), `docs/STPA-ANALYSIS.md` was updated and its IDs still resolve
- [ ] If `unsafe` changed, every block has a `SAFETY:` comment and a second reviewer has read it
- [ ] No task computes or blocks for longer than a slice without awaiting (REQ-EMB-001); a new task reports to the supervisor (REQ-EMB-004); the lock order is provisioning, vault, store (REQ-EMB-006)
- [ ] A dependency change was resolved into `Cargo.lock`, `cargo tree -d` shows no duplicate HAL or executor crate, and the forbidden-dependency check still passes (REQ-BLD-003, REQ-BLD-004)
- [ ] A new secret is a `SecretString` (never a `String`), a new resource has an owner whose `Drop` releases it, and there is no `Box::leak`, `mem::forget` or global "already done" flag
- [ ] Nothing weakens the key-store gate; `insecure-lab` is not used by the CI release build, and no software fallback for the vault was added
- [ ] If the enterprise credential rules changed, `src/enterprise.rs`, `src/der.rs`, `src/vault.rs`, `src/hmac_vault.rs`, the contract and `scripts/check_enterprise_credentials.py` were changed together (the validator checks limits and OIDs)
- [ ] Nothing stores or logs the enterprise private key, its PEM, its DER or its passphrase; the KEK has no getter; a KEK still encrypts once and dies with its connection (REQ-VAULT-001 to REQ-VAULT-006)
- [ ] A `match` on one of the project's enums covers every variant or has a catch-all (`python3 scripts/validate_contracts.py` checks it without a compiler)
- [ ] Hardware acceptance tests affected by the change were run (docs/OPERATIONS.md)
