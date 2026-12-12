# Failure register — priority order

| Priority | Risk | Acceptance evidence |
|---|---|---|
| P0 | Backend bypasses gateway | direct-backend negative test in isolated deployment |
| P0 | Forged, replayed or mis-scoped approval | adversarial signed-ticket test matrix |
| P0 | Budget double-spend on concurrent calls | multi-process race/crash tests |
| P0 | Untrusted decoy escape into real systems | host isolation + egress-denial tests |
| P1 | Audit rewriting or deletion | external witness or independently signed checkpoints |
| P1 | Shared-lock contention and resource exhaustion | p95/p99 concurrent load profile |
| P1 | Legitimate user lockout | false-denial and recovery SLO tests |
| P1 | Distributed limit inconsistency | multi-instance test and safe degradation |
| P2 | Dynamic decoy sophistication | postpone until core proven |
