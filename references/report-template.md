# Summary shape for the user

Keep it short. The full detail is in `.vuln-hunt/report.md`.

```
Run <id> on <repo>: <N> hunts, <M> findings filed, <C> confirmed, <H> need a human, <R> rejected, <D> duplicates folded.

Confirmed (highest severity first)
- F### <title> | severity | exploitable now / latent | files | PoC path | patch path

Needs a human
- F### <title> | the exact question to answer

Coverage
- Areas and classes covered, shallow hunts requeued, cells not covered and why.
- Environment problems and wishlist items (what the sandbox lacked).

Not claimed
- No false-negative rate. Zero findings in a cell means "not found in this pass".

Next step
- One concrete action (for example: review F003 and F007 patches, then run the quality gate on their branches).
```

Rules:
- Say what was NOT covered.
- Never include secret values, customer data or live endpoints in the report.
- Do not call the code "secure". Say what was tried.
