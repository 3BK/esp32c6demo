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
- [ ] If the enterprise credential rules changed, `src/enterprise.rs`, `src/der.rs`, the contract and `scripts/check_enterprise_credentials.py` were changed together (the validator checks limits and OIDs)
- [ ] Hardware acceptance tests affected by the change were run (docs/OPERATIONS.md)
