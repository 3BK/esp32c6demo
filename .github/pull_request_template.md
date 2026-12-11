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
