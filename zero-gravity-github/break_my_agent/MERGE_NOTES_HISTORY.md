# Merging the Upgrade Pack into Lean Core v2.4

The pack was built against v2.3 because v2.4 was not in the upload. It only imports
`fortress.canonical / sign_document / verify_document` and `evidence.EvidenceLedger`
(`append`, `checkpoint`, `export`). Check those still exist with the same shape in v2.4.

1. Keep a copy of v2.4 as-is (known-good restore point).
2. Copy the pack folder next to `Zero_Gravity_Lean_Core`.
3. Run the v2.4 suite (expect 140 passing), then the pack with `ZG_CORE` pointing at v2.4.
4. Fix fail-open evidence: in `hardened_gateway20.py` the evidence sink error is swallowed
   (`except Exception: pass`). Make it return `Result('UNCERTAIN')` (fail closed) unless v2.4
   already changed this when it wired evidence into the live path.
5. Retire the gateway's private `audit` hash chain, or ship its head to the witness too, so
   there is one witnessed record.
6. Replace the demo witness in `Guardian` with a remote one: `ExternalWitness(..., store=
   S3ObjectLockStore(...))` running in a separate account. Pass authority: the pack now ships
   `pass_service.RemotePassAuthority`. Pick ONE out-of-process key holder: if v2.4's key custody
   already runs as its own process, have it serve the same JSON ops (current/issue/rotate/revoke)
   so there is a single signing authority, not two.
7. Re-run both suites; cut v2.5 ZIP + changelog.
