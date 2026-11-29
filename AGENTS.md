# AGENTS.md — Instructions for AI Agents & Automated Reviewers

This repository hosts the **zBTC Bitcoin–Zenon Interoperability Protocol Specification (`v1` / `v3.1.0-rfc` — Zero-Federation Phased Architecture, R8 Hardened: Stage 0 Verify Bitcoin → Stage 1A Right-Sized `BitVMX` Sovereign ZK Rollup | Stage 1B `clArk` Gate → Stage 2 Zero-TTP Scale)**, its frozen byte-for-byte `v0` baseline (`versions/v0/`, `v2.5.0-rfc`), its executable Consistency & Bounds Checker (`scripts/verify_spec_bounds.py`), its full adversarial review trail (`reviews/HOSTILE_REVIEW_R1..R8*.md`), and the static site published at **https://btc-moonshot.github.io/spec/**.

## Quick Orientation

1. **Read the normative `v1` (`v3.1.0-rfc`) spec in authority-precedence order (`SPEC.md §2.1`)**:
   - `spec/01-bitcoin-taproot-vault-enforcement.md` (Highest precedence: zero-federation custody law, Propositions 1–2, acyclic `vault_id`, L1 `AdmissionTicketUTXO`, $2^M$ Hall invariant, `n=8` `BitVMX-CPU` wrapped-SNARK verifier on Core `>= 29.0`, native-L1 `Stake_r` verifier payouts, Stage 1B `clArk` gate, Stage 2 zero-TTP upgrade boundary)
   - `SPEC.md` (Master overview, zero-federation architecture, rejection of federated multisigs, honest threat model, Stage 0/1A/1B/2 gates, public claims alignment, and written R8/R7 Q&A)
   - `spec/02-btc-authorization-domain-and-spv.md` (Stage 0 direct-on-L1 Bitcoin SPV Event Oracle with `>= 65 B` filter & 1-/2-block coinbase midstate + Stage 1A fail-closed BIP-141 `wtxid` DA, full stripped-`vin` scan, `K >= 18` heuristic & `DEEP_REORG_HALT`)
   - `spec/03-settlement-minted-zbtc-and-feeless-rails.md` (Stage 0 Erlang-hardened PTLC `>= 48h` / LN `>= 24h` swaps + Stage 1A Sovereign Rollup STF with `V = C+L+E+R+A+B`, L1-subsidized feeless Zenon rails vs Bitcoin `0x02` physical DA cap, hard-partitioned `B_custody`/`B_grief`, `TransferCredit`, and `clArk` VTXO rails)
   - `spec/04-bitcoin-anchoring-and-light-client.md` (Zenon 49% DPoS & >33.3% BFT impossibility proof, inverted Bitcoin-L1-first trust hierarchy giving `0-of-N` Zenon trust with probabilistic PoW finality, optional non-custodial light-client infrastructure)
   - `spec/05-go-zenon-upgrade-plan.md` (Stage 0 `go-zenon` Gate G6 prerequisites — `0aa299e`, `PR #138`, `#239`/`#299`/`#312`, `DynamicPlasmaSpork` 5-param pinning, SPV oracle — plus Bitcoin Core `>= 29.0`, Stage 1A/1B zero-hard-fork custody boundary, and Pre-Mainnet Gates G1–G7)
2. **Always run BOTH the `v1` Consistency & Bounds Checker and the immutable `v0` manifest check before trusting or changing ANY number**:
   ```bash
   (cd versions/v0 && shasum -a 256 -c SHA256SUMS.txt)
   python3 -I scripts/verify_spec_bounds.py
   python3 -I versions/v0/scripts/verify_spec_bounds.py
   ```
3. **Strict Review & Editing Guardrails** (full copy-paste review prompt in `public/llm-review-prompt.txt` / https://btc-moonshot.github.io/spec/review-guide/):
   - **Zero federated signature schemes:** Never introduce or propose custodial `k`-of-`n` multisig / HSM federations or custodial backup committees into `v1`.
   - **Trustless signer-independent recovery & fungibility on Bitcoin:** Every change or proposal must be stress-tested against feeless BTC on Zenon, Bob's partial recovery (`1 -> 0.5 -> recover 0.5 BTC`) under `<=49%` Zenon compromise, and Mike's cross-depositor partial recovery (`Alice 1 + Bob 1 -> Mike 2 -> recover 0.25 BTC`) when Zenon signers refuse to sign.
   - **No waiting for Bitcoin covenants:** Target Bitcoin Mainnet today (`BIP-340/341/342`, `OP_CSV`, `BIP-431` TRUC v3) with zero soft forks; if a property is cryptographically impossible without covenants, prove the exact boundary rigorously rather than hand-waving.
   - **Cross-check Zenon primary sources:** Verify Zenon architecture and consensus claims against `https://github.com/TminusZ/zenon-developer-commons` (`essays/Verify Bitcoin, Don't Bridge It.md`, `docs/specs/spv-event-oracle-spec.md`, `docs/specs/Minimum Verifier Spec.md`, `docs/specs/commitments-and-proofs.md`, `docs/specs/threat-model.md`, `docs/specs/Zenon Portal/Portal V2/zenon_portal_final.md`) and `https://github.com/zenon-network/go-zenon`.
   - **Never edit anything under `versions/v0/`:** `versions/v0/` is frozen byte-for-byte from commit `7b47b8c` and SHA-256 verified in CI.
   - **Never leak local filesystem paths** (machine-specific absolute paths) or soften threat-model disclosures.
   - **Honest provenance:** `scripts/verify_spec_bounds.py` is a *Consistency & Bounds Checker* (never claim "oracle verified"); constants MUST stay explicitly prefixed `SOURCED_`, `POLICY_`, or `PRE_MAINNET_TARGET_` until empirically measured on Signet.

## Submitting Issues & Pull Requests

- **Filing a finding**: Use `.github/ISSUE_TEMPLATE/adversarial-finding.yml` (include severity, exact file/section citations, concrete step-by-step attack trace or Python reproduction, and minimal normative fix).
- **Opening a PR**:
  1. Update ALL affected `v1` spec files (`SPEC.md`, `spec/01..05`, `CHANGELOG.md`) AND `scripts/verify_spec_bounds.py` together so prose and checker never diverge.
  2. Run `npm run sync:spec` to regenerate `public/raw/` and `public/llms-full.txt` from the canonical root files (and verify `versions/v0/SHA256SUMS.txt`).
  3. Run `python3 -I scripts/verify_spec_bounds.py && python3 -I versions/v0/scripts/verify_spec_bounds.py && npm run build` and verify exit code `0`.
  4. Fill out `.github/PULL_REQUEST_TEMPLATE.md` honestly.
