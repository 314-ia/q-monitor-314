# v0.9.2 — Documentary policy continuity

Original policy snapshots are local, private, content-addressed JSON records. They are not signatures or proof of legal authorization. New documentary intake saves the exact policy it used. Existing archived documents with no snapshot retain their prior fail-closed behavior unless the current policy exactly matches the original hash and an operator explicitly preserves it:

`python -m qmonitor.document_acquisition preserve-policy DOCUMENT_ID --confirm-original`

Run before editing the policy. This action does not create or review an evidence record. Original archive and evidence hashes remain unchanged.

Private documentary metrics may continue counting an already reviewed archive after an unrelated source change, or an addition/removal to the country/host lists, only when the exact document country and host are permitted both under the original policy and current policy. All other terms of the relevant source entry and top-level policy fields must match. Expiry, changed references, changed reviewer, disabled source, removed applicable jurisdiction or host, changed license, invalid original snapshot, or rejected evidence exclude the evidence. Legacy archives lacking the matching original policy fail closed on policy changes. The original exact-policy preparation rule remains unchanged for new claims. Existing behavior evaluates current permissions, not historical policy status; it is not a revocation history or permanent policy revocation mechanism. Restoring an applicable valid policy may restore eligibility, but cannot override a rejected evidence review. A renewal or changed legal terms requires fresh review/rearchiving under the applicable policy. This does not authorize any new source or country, nor change the native TLS measurement scope. Existing public data remain unchanged.

SCI-012 experimental fuzzy matching is not included. CORDIS name matches remain review candidates only. A durable externally verified identity registry and central review queue are deferred. No third-party evidence or live data are bundled.
