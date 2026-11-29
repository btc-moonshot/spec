# zBTC: Bitcoin–Zenon Interoperability Protocol Specification (`v2` / `v3.1.0-rfc`)

> **Public RFC (`v2` / `v3.1.0-rfc` — R8 Hardened)** — Zero-Federation Phased Architecture (**Stage 0 Verify Bitcoin → Stage 1A Right-Sized `BitVMX` Sovereign ZK Rollup | Stage 1B `clArk` Alternative Gate → Stage 2 Zero-TTP Scale**). Pre-implementation technical specification open for adversarial human & AI-agent review. Remediates Consolidated Hostile Review [`R8`](./reviews/HOSTILE_REVIEW_R8_CONSOLIDATED.md) of archived [`v1` (`v3.0.0-rfc`)](./versions/v1/SPEC.md) (redlining directly against `v1`) and supersedes archived [`v0` (`v2.5.0-rfc`)](./versions/v0/SPEC.md).
>
> - **Read Current Spec (`v2`):** <https://btc-moonshot.github.io/spec/>
> - **Changelog & Redline Diffs (`v1 → v2`):** <https://btc-moonshot.github.io/spec/changelog/>
> - **How to Review & LLM Guardrails:** <https://btc-moonshot.github.io/spec/review-guide/>
> - **Archived `v1` (`v3.0.0-rfc`):** <https://btc-moonshot.github.io/spec/v1/>
> - **Archived `v0` (`v2.5.0-rfc`):** <https://btc-moonshot.github.io/spec/v0/>
> - **LLM / Agent Manifest & Review Protocol:** <https://btc-moonshot.github.io/spec/llms.txt>
> - **Single-Fetch Complete Spec Bundle (`v2`):** <https://btc-moonshot.github.io/spec/llms-full.txt>
> - **Vision Essay:** <https://btc-moonshot.github.io/bigidea/>

## Repository Layout

| Path | Description |
|---|---|
| [`SPEC.md`](./SPEC.md) | Master overview, zero-federation phased architecture (Stage 0 → Stage 1A `BitVMX` / Stage 1B `clArk` → Stage 2), Propositions 1–2, honest threat model, verification gates, public claims alignment, and written `R8` (12 Q&A) & `R7` summary |
| [`spec/01-bitcoin-taproot-vault-enforcement.md`](./spec/01-bitcoin-taproot-vault-enforcement.md) | Part 1 (Highest Precedence) — Zero-Federation Bitcoin Custody Enforcement: acyclic `vault_id`, L1 `AdmissionTicketUTXO` cap exclusion, $2^M$ Hall invariant, `n=8` `BitVMX-CPU` wrapped-SNARK verifier (Core `>= 29.0` TRUC v3), native-L1 `Stake_r` verifier payouts, active-op `ExitSlotUTXO`, `clArk` gate, and Track B soft-fork annex |
| [`spec/02-btc-authorization-domain-and-spv.md`](./spec/02-btc-authorization-domain-and-spv.md) | Part 2 — Stage 0 Direct-on-L1 Bitcoin SPV Event Oracle (`>= 65 B`, 1-/2-block coinbase midstate, panic-recovered) & Stage 1A Fail-Closed BIP-141 `wtxid` DA, Full Stripped-`vin` Scan, `K >= 18` Heuristic, Heaviest-Chainwork Check & `DEEP_REORG_HALT` |
| [`spec/03-settlement-minted-zbtc-and-feeless-rails.md`](./spec/03-settlement-minted-zbtc-and-feeless-rails.md) | Part 3 — Stage 0 Erlang-Hardened PTLC (`>= 48h`) / LN (`>= 24h`) Swaps & Stage 1A Sovereign Rollup STF (`V = C+L+E+R+A+B`), L1-Subsidized Feeless Zenon Sequencer vs Bitcoin `0x02` Physical DA Cap, Hard-Partitioned `B_custody`/`B_grief`, `TransferCredit`, and `clArk` Rails |
| [`spec/04-bitcoin-anchoring-and-light-client.md`](./spec/04-bitcoin-anchoring-and-light-client.md) | Part 4 — Zenon 49% DPoS & >33.3% BFT Impossibility Proof, Inverted Bitcoin-L1-First Trust Hierarchy (`0-of-N` Zenon Trust, probabilistic PoW finality), and Optional Non-Custodial Light-Client Infrastructure |
| [`spec/05-go-zenon-upgrade-plan.md`](./spec/05-go-zenon-upgrade-plan.md) | Part 5 — Stage 0 `go-zenon` Gate G6 (`0aa299e`, `PR #138`, `#239`/`#299`/`#312`, `DynamicPlasmaSpork` 5-param pinning), Bitcoin Core `>= 29.0` floor, Stage 1A/1B Zero-Hard-Fork Custody Boundary, and Pre-Mainnet Gates `G1–G7` |
| [`CHANGELOG.md`](./CHANGELOG.md) | Complete 27-finding `R8` remediation (`v1 → v2` / `v3.0.0-rfc → v3.1.0-rfc`, Amendments A1–A11 + verified pushbacks) and historical 31-finding `R7` disposition (`v0 → v1`) without federated multisigs |
| [`scripts/verify_spec_bounds.py`](./scripts/verify_spec_bounds.py) | Pure-stdlib Python 3 Consistency & Bounds Checker (exact Erlang tails, acyclic `vault_id`, native-L1 verifier EV, $2^M$ Hall, `K >= 18` + Budish sensitivity, `0x02` DA ceilings, and 2,000-step `V=C+L+E+R+A+B` simulation w/ reorgs & `k=20` grief burst) |
| [`versions/v1/`](./versions/v1/) | Immutable byte-for-byte archive of `v1` (`v3.0.0-rfc`, commit `6ab3999`, SHA-256 verified in `versions/v1/SHA256SUMS.txt`; redline base for `v2`) |
| [`versions/v0/`](./versions/v0/) | Immutable byte-for-byte archive of `v0` (`v2.5.0-rfc`, commit `7b47b8c`, SHA-256 verified in `versions/v0/SHA256SUMS.txt`) |
| [`reviews/`](./reviews/) | Complete unedited archive of Hostile Peer Reviews Rounds 1–8 (`R7` NO-GO of `v0`; `R8` multi-agent audit of `v1` remediated in `v2`) |
| [`AGENTS.md`](./AGENTS.md) & [`CONTRIBUTING.md`](./CONTRIBUTING.md) | Instructions for human reviewers and AI agents on auditing, filing issues, and opening PRs |
| `src/` & `public/` | Static Astro site deployed to GitHub Pages (with 3-version switcher `v2`/`v1`/`v0` & word-level `v2` vs `v1` redline diffs) |

## Verify the Consistency & Bounds Checker

Zero third-party dependencies (standard library Python 3):

```bash
(cd versions/v0 && shasum -a 256 -c SHA256SUMS.txt)
(cd versions/v1 && shasum -a 256 -c SHA256SUMS.txt)
python3 -I scripts/verify_spec_bounds.py
python3 -I versions/v1/scripts/verify_spec_bounds.py
python3 -I versions/v0/scripts/verify_spec_bounds.py
```

## Build the Specification Site Locally

```bash
npm ci
npm run sync:spec
npm run build
```

## Review, File Issues, or Open a PR

Found a flaw, edge case, or improvement? Open an [Adversarial Finding](https://github.com/btc-moonshot/spec/issues/new?template=adversarial-finding.yml) or [Spec Change Proposal](https://github.com/btc-moonshot/spec/issues/new?template=spec-change-proposal.yml), or submit a PR following [`CONTRIBUTING.md`](./CONTRIBUTING.md) and [`AGENTS.md`](./AGENTS.md).
