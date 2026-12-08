# Default attack classes

Pick the ones that apply. Add repo-specific ones from recon. Each hunter gets exactly one class and one area.

## Money movement

- **idempotency-double-spend:** the same payout, transfer, refund or webhook processed twice (retries, replays, client-supplied or missing idempotency keys, key scoped wrongly, key checked after side effects).
- **race-condition-balance:** concurrent requests that overdraw a wallet, double-credit, or break a ledger invariant (read-modify-write without lock or transaction, check-then-act, missing row locks, lost updates).
- **ledger-invariant:** debits and credits not balancing, partial writes on failure, missing rollback, entries posted outside a transaction, status machine that allows illegal transitions (for example a failed payout moving to successful).
- **amount-currency-rounding:** float math on money, truncation vs rounding, fee and FX calculation errors, negative or zero amounts, overflow, currency mismatch between debit and credit legs, decimal precision differences across currencies and stablecoin units.
- **settlement-and-reconciliation:** states that can diverge from a partner or chain (timeouts treated as failure, unconfirmed treated as final, retries that create duplicates, missing reversal handling, stablecoin leg confirmed on partial data).

## Access control

- **bola-idor:** object IDs (merchant, wallet, virtual account, transaction, customer) accepted without checking ownership or tenant. Include list and export endpoints and filters.
- **function-level-authz:** admin, back-office, internal and support endpoints reachable by lower roles, or protected only in the frontend.
- **mass-assignment:** request bodies that set fields the caller should not control (role, status, fee, limit, owner, balance).
- **tenant-isolation:** queries missing the tenant filter, shared caches or queues keyed without tenant, cross-merchant data in reports or webhooks.

## Authentication and secrets

- **authn-session:** weak token validation (algorithm confusion, missing expiry, no audience check), OTP and PIN brute force, no rate limit or lockout, password reset flaws, API key storage and comparison (non-constant-time, logged, stored in plaintext).
- **webhook-integrity:** inbound webhooks without signature verification, signature checked against the parsed instead of raw body, no timestamp or replay protection, outbound webhooks that leak secrets.
- **secrets-in-code:** keys, tokens and credentials in source, config, fixtures, CI files, Dockerfiles or git history. Report the location, never the value.

## Data and injection

- **injection:** SQL, NoSQL, command, template, header and log injection. Include raw queries, query builders with string concatenation, dynamic ORDER BY and filters.
- **pii-exposure:** BVN, NIN, KYC documents, phone, account numbers in logs, error messages, API responses, analytics, exports or URLs. Over-broad response fields.
- **ssrf-and-file-handling:** user-controlled URLs fetched server-side (webhook targets, logo URLs, document fetch), file upload type and path handling, zip and path traversal.
- **deserialization-and-parsing:** unsafe object loading, XML external entities, unbounded payloads, regex denial of service.

## Platform

- **dependency-and-supply-chain:** known vulnerable or unpinned dependencies, install scripts, CI steps that run untrusted input, containers running as root with broad mounts.
- **logic-and-limits:** missing transaction limits and velocity checks, KYC tier limits bypassable, step-skipping in multi-step flows, negative-number tricks, promo or fee waivers that can be abused.
- **error-handling-and-fail-open:** exceptions that skip an authorization or compliance check, default-allow on provider timeout, swallowed errors that leave money in limbo.

## Compliance-adjacent (report, do not exploit)

- **audit-and-monitoring-gaps:** sensitive actions (limit changes, manual credits, role changes, key rotation) without an audit trail, missing transaction-monitoring hooks.
