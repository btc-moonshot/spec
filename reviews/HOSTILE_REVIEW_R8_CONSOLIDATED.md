# HOSTILE_REVIEW_R8_CONSOLIDATED.md: Consolidated Hostile Review of zBTC v1 (`v3.0.0-rfc`)

**Executive Determination: DO NOT IMPLEMENT OR DEPLOY STAGE 1A AS SPECIFIED (`FAIL` — 6 Critical, 10 High, 9 Medium, 2 Low Findings); STAGE 0 (`CONDITIONAL PASS` — Timing and Mainnet Gates Required); STAGE 1B `clArk` (`CONDITIONAL PASS` — Narrower Practical Scope).**

Consolidating Neon's independent cryptographic, protocol, and executable analyses with ChatGPT's source-level investigation of 0x3639's zBTC `v1` (`v3.0.0-rfc`) establishes that the specification achieves a genuine architectural leap over archived `v0` (`v2.5.0-rfc`, commit `7b47b8c`) by rejecting custodial multisigs and inverting rollup custody trust onto Bitcoin L1 (`0-of-N` Zenon trust) [1].

Nevertheless, Stage 1A cannot be constructed or operated safely in its literal RFC form.

Independent BIP-340/341/342 byte-level serialization confirms that

- selecting Tapscript Lamport leaves via `SHA256(outpoint_d)` demands an impossible SHA-256d fixed point (`R8-C01`) [2];
- omitting assigned reimbursement obligations (`A`) from the conservation invariant deadlocks an immutable ZK verifier on the very first FIFO vault assignment (`R8-C02`) [2];
- concurrent deposits across `Cap_TVL` irreversibly encumber rejected depositors' BTC after key deletion (`R8-C03`) [2];
- global round caps violate Hall's marriage condition whenever vault eligibility bitmasks diverge (`R8-C04`) [2];
- stripped-transaction scanning without fail-closed BIP-141 `wtxid` authentication permits batch censorship via witness substitution (`R8-C05`) [2];
- and `0-of-M` operator unavailability causes permanent native BTC lockup (`R8-C06`) [2].

Economic and systems-level stress testing exposes four additional high-severity operational breakdowns in Stage 1A.

- Concurrent and post-suspension `ExitSlotUTXO` griefing overflows the `0.05 BTC` grief buffer and drains the `0.55 BTC` verifier bounty pool (`R8-H01`, `R8-N05`) [2];
- adding mandatory BIP-431 P2A CPFP overhead (`1,530 vB` across 10 verifier steps) and modest capital lockup costs (`0.00285 BTC`) pushes worst-case honest verifier expected value negative at just a `6.7%` crisis `zBTC` discount at `500 sat/vB`, while `M = 5` simultaneous disputes demand `2.413 BTC` against a `0.40 BTC` verifier escrow budget (`R8-H02`) [2];
- the claimed $0.50 \times K \times \text{Subsidy} > \text{Cap\_TVL}$ inequality fails as an adversarial lower bound once winning-fork block subsidies offset mining costs under Budish's equilibrium framework (`R8-H03`) [2, 3];
- and $8^9 = 134,217,728$ bare `RV32IM` steps can hash only `1.41–2.18` full 1 MB stripped Bitcoin blocks before ZK proof verification or SMT updates (`R8-H05`) [2].

During a 65–72 day bank run, rational operators also face a $50.0\times$ profit incentive (`3.000 BTC` vs. `0.060 BTC`) to pause par fronting, acquire discounted `zBTC`, and self-front (`R8-N01`) [2].

**Evidence Provenance and Verification Boundary.**

- Every cryptographic serialization, state-machine counterexample, Erlang tail-probability calculation, and economic stress model below was independently executed in Python 3.11.8 (`seed = 20261128`) and cross-checked against primary BIPs, Bitcoin Core v28–v31 policy documentation, BitVMX/BitVM2/BitVM3/Clementine/Binohash/Ark/LayerTree/Spark literature, and public `go-zenon` issues and pull requests [2, 4, 5, 6, 7, 8, 9, 10].
- Because live HTTP retrieval of the raw Markdown files at `btc-moonshot.github.io/spec/raw/*`, `github.com/btc-moonshot/spec`, `scripts/verify_spec_bounds.py`, and full raw documents inside `github.com/TminusZ/zenon-developer-commons` returned inaccessible responses during this review session [11–20], this audit relies on the directly retrieved `v1` (`v3.0.0-rfc`) canonical specification manifest [1], verified excerpts of Zenon Portal V2 (`zenon_portal_final.md`) and `ebtc.wtf` [20, 21], public `go-zenon` issues and PRs [5, 22–25], and ChatGPT's source references—without fabricating unretrieved Git commit SHAs, file hashes, exact line numbers, or upstream checker stdout.
- Every finding requiring line-level verification against the live GitHub HEAD is marked `CONFIRMED WITH QUALIFICATIONS` alongside its exact pre-implementation gate.

---

## 1. Executive Verdict

The zBTC `v1` (`v3.0.0-rfc`) specification marks a disciplined, candid pivot away from `v0` (`v2.5.0-rfc`) [1].

Rather than disguising a custodial committee behind threshold marketing or relying on Zenon's low-capitalization DPoS validator set (`~25–33 BTC` ZNN market cap) to protect BTC reserves, 0x3639 accurately diagnoses `go-zenon`'s 49% consensus failure modes and inverts Stage 1A custody trust onto Bitcoin L1 [1, 22, 25].

Several engineering mechanisms in `v1`—specifically the Stage 0 SHA-256 coinbase midstate tail-padding fix (`len % 64 >= 56`), the `n = 8` W-OTS 301-digit TRUC parent weight calculation (`~7.44 kvB <= 10,000 vB`), BIP-342 Tapscript stack compliance for 256-bit Lamport verification, and the isolation of `SporkAddress` from Stage 1A vault custody—survive rigorous mathematical verification [1, 2].

However, Stage 1A (`BTC-BITVMX-V1` plus Bitcoin-Anchored Sovereign ZK Rollup) fails security readiness across **cryptographic constructibility**, **canonical accounting completeness**, and **adversarial liveness economics**.

Even after the literal construction and accounting defects (`R8-C01` through `R8-C05`) are amended, Stage 1A remains constrained by covenant-free structural limits: `0-of-M` operator unavailability permanently locks native BTC (`R8-C06`), concurrent `ExitSlotUTXO` griefing can erode verifier bounties (`R8-H01`, `R8-N05`), `M`-operator simultaneous disputes exceed `0.40 BTC` verifier liquidity (`R8-H02`), bare `RV32IM` bisection lacks a compiled trace fitting inside $8^9$ instructions (`R8-H05`), and mandatory complete mutated-leaf Bitcoin L1 DA (`0x02`) is economically incompatible with feeless Zenon spam (`R8-M01`) [2].

| Track / Component | Deployment Verdict | Blocking Defects and Mandatory Gates |
| :--- | :--- | :--- |
| **Stage 0 (SPV Event Oracle + PTLC / LN HTLC Swaps)** | **CONDITIONAL PASS** | Fix PTLC timing inversion (`22.34%` failure at $2.3\times$ slowdown, `R8-H07`), confirm 64-byte CVE-2017-12842 SPV filter (`R8-M06`), and ship/activate `go-zenon` PR `#138` and Dynamic Plasma (`v2` momentums) on mainnet [2, 5, 26]. |
| **Stage 1A (`BTC-BITVMX-V1` + Sovereign ZK Rollup)** | **FAIL (Do Not Implement As-Is)** | Remediate all 6 Critical (`R8-C01..C06`) and 10 High (`R8-H01..H08`, `R8-N01`, `R8-N05`) findings; satisfy compiled `RV32IM` and Core `v29.0+` `regtest` gates; evaluate superseding 20-step BitVMX bisection with BitVM3 garbled circuits + Clementine reusable rounds [2, 7, 10]. |
| **Stage 1B (`clArk` Discrete VTXO Gate)** | **CONDITIONAL PASS** | Relinquishes pooled fungible `zBTC` and non-expiring custody, but delivers genuine `0-of-N` post-round unilateral L1 exit with `2–5 BTC` liquidity; requires explicit Arkoor collusion warnings and automated refresh watchtowers [1, 27–29]. |
| **Stage 2 (Zero-TTP Cohort Handover / Track B Covenants)** | **NOT DEMONSTRATED** | Voluntary `N`-of-`N` handover stalls if any single signer vanishes; Track B depends on unactivated Bitcoin soft forks (`OP_CAT`, `OP_CCV`, or `OP_CTV`) outside Guardrail 4 [1, 8]. |

---

## 2. Scope and Immutable Artifact Manifest

Strict audit discipline forbids inventing commit hashes, SHA-256 digests, or line numbers for artifacts that could not be fetched directly. The manifest below pins the exact provenance, version status, and verification coverage of every source evaluated as of **November 28, 2026**.

| Artifact / Source | Target URL / Identifier | Version / Commit Pin | Retrieval and Verification Status |
| :--- | :--- | :--- | :--- |
| **zBTC `v1` Specification Manifest (`llms.txt`)** | Canonical `v1` index [1] | `v1` (`v3.0.0-rfc`); cites archived `v0` (`v2.5.0-rfc`, commit `7b47b8c`) [1] | **RETRIEVED IN FULL** — Normative parameter summary, precedence order, guardrails, and checker inventory [1]. |
| **zBTC `v1` Live Repo & Raw Normative Modules (Parts 1–5, `SPEC.md`, `CHANGELOG.md`, `R7`, `verify_spec_bounds.py`)** | `github.com/btc-moonshot/spec` & `btc-moonshot.github.io/spec/raw/*` | Live HEAD commit SHA: **UNRETRIEVABLE** (HTTP access blocked during session) [11–18] | **INACCESSIBLE LIVE** — Section pointers (`Part 1 §2.2/§3.3`, `Part 3 §2.1`) cross-checked via manifest [1] + ChatGPT's source notes; exact line numbers & upstream checker stdout pending local clone (Gate G7). |
| **Neon Independent Python Verification Harness** | Local reproducible stdlib + SciPy harness (4 scripts) | Python `3.11.8`, `Linux-4.19.0-gvisor-x86_64-with-glibc2.27`, PRNG seed `20261128` [2] | **EXECUTED AND AUTHENTICATED** — Real BIP-340/341/342 tx serialization, BIP-141 `wtxid` Merkle proofs, 10,000-step accounting engine, Hall verifier, Erlang stats, Portal V2 EC key derivation [2]. |
| **Zenon Reference Node (`go-zenon`)** | `github.com/zenon-network/go-zenon` | Default `master`; verified commits/releases: `aee7ab6` (`#5`), `bb39e31`/`65240b1` (`#292`), `c64ed62` (`PR #138`), `v0.0.9`, `v0.0.10` (`#239–#241`), open `#230`, `#299`, `#312` [5, 22–25, 30] | **VERIFIED VIA PRIMARY ISSUES, PRs & RELEASE LOGS** — Raw directory trees inaccessible [31, 32]; exact code mechanics confirmed from maintainer issue/PR records and release notes [5, 22–24]. |
| **Zenon Developer Commons & Portal V2** | `github.com/TminusZ/zenon-developer-commons` (`zenon_portal_final.md`), `ebtc.wtf`, `zenon.tv` | `main` (`THE_EMPTY_QUADRANT.md @ ce36d77...`); Portal V2 excerpts + Portal v1.5 full architecture [20, 21, 33, 34] | **PARTIALLY RETRIEVED** — Portal V2 equations (§5.14, §9.19, H1–H12, Appendix P `MUST NOT IMPLEMENT`) and Greenpaper/Orangepaper frameworks verified; full raw Markdown of the 6 Commons essays/specs inaccessible [15, 19, 20, 35–38]. |
| **Bitcoin Standards & Protocol Literature** | BIP-141, BIP-340/341/342, BIP-431, BIP-433, Bitcoin Core v28–v31, BitVMX (`2405.06842`), BitVM2, BitVM3, Clementine, Binohash, `clArk` (`2605.20952`), LayerTree, Spark/Mercury, Budish (QJE 2024, `2405.09173`) | Primary published papers, BIPs, and Core policy specs [4, 6–10, 26, 29, 39–44] | **RETRIEVED AND VERIFIED IN FULL** — Ground-truth basis for all consensus, relay-policy, cryptographic, and economic rebuttals. |

**Website vs. Repository Discrepancy Check.**

- Because both `btc-moonshot.github.io/spec/` and `github.com/btc-moonshot/spec` returned inaccessible responses during this session, a byte-for-byte diff between the static HTML documentation, raw Markdown endpoints, and GitHub HEAD could not be executed.
- However, the retrieved `v1` manifest exposes an immediate version-pinning asymmetry: archived `v0` (`v2.5.0-rfc`) pins commit `7b47b8c` and publishes `v0/SHA256SUMS.txt`, whereas active `v1` (`v3.0.0-rfc`) carries dual version labels with neither a pinned commit SHA nor a `SHA256SUMS.txt` file in its index (`R8-L02`) [1].

---

## 3. Review Methodology and Evidence Hierarchy

To ensure every conclusion withstands hostile scrutiny from 0x3639, Bitcoin Core developers, and BitVM researchers, all findings were adjudicated under a five-tier evidence hierarchy:

1. **Tier 1 (Executable Mathematical and Cryptographic Proof):** Direct secp256k1 arithmetic, BIP-340/341/342 byte-level serialization, BIP-141 `wtxid` Merkle branch verification, exact Erlang/Gamma probability tails, and deterministic state-machine fuzzing executed in Python 3.11.8 (`seed = 20261128`) [2].
2. **Tier 2 (Primary Standards and Reference Implementations):** Consensus, relay-policy, and economic arguments grounded in verbatim BIPs, Bitcoin Core v28–v31 release behavior, peer-reviewed papers (BitVMX, BitVM2, BitVM3, Clementine, Binohash, LayerTree, Ark, Budish QJE 2024), and maintainer-authored `go-zenon` issues and pull requests [4–10, 22, 41, 43, 44].
3. **Tier 3 (Normative Manifest):** Direct parameters from the retrieved `v1` (`v3.0.0-rfc`) parameter summary [1].
4. **Tier 4 (Cross-Corroborated Source Hypotheses):** ChatGPT's section-level observations from Parts 1–5 (`Part 1 §2.2/§3.3`, `Part 3 §2.1`, etc.) whose underlying exploits were independently reproduced at Tier 1/Tier 2 but whose live repository prose remains queued for local line-level confirmation under Gate G7 [11, 14, 16].
5. **Tier 5 (Excluded Speculation):** Prevents any unverified claim—including ChatGPT's unexecuted descriptions of upstream checker runs—from being presented as authenticated test evidence.

A dedicated **second adversarial pass** attempted to falsify every Critical and High finding before publication. That self-audit prevented three potential overreaches:

* Reverse-engineering the `12.8–18.8 BTC` capital headline proved that `B_zbtc` (`0.60 BTC`/operator) *is* included inside the published total (yielding `2.2–3.0 BTC` of fronting float and matching the `~65–72d` bank-run figure), keeping omitted operational buffers calibrated at **Medium** (`R8-M09`) rather than inflating them to High [1, 2].
* Testing an open-message Lamport Tapscript (`4,804 vB <= 10,000 vB`) confirmed it passes size limits yet breaks equivocation security because Bitcoin Script cannot introspect `outpoint_d` (`R8-C01`) [2, 9].
* `R8-C06` cleanly separates the inherent, disclosed `1-of-M` BitVM bridge liveness tradeoff from the contradictory claim that vaults remain "live forever" [2, 39, 40].

---

## 4. Mandatory Guardrail Compliance

Evaluating compliance against the five non-negotiable guardrails requires separating cryptographically enforced properties from operational assumptions and explicit tradeoffs. Crucially, canceling a pending exit to recover a wrapped rollup claim (`zBTC`) is **not** equivalent to recovering native BTC on Bitcoin L1.

| Guardrail | Stage 0 (SPV + PTLC / LN) | Stage 1A (`BTC-BITVMX-V1` + Sovereign Rollup) | Stage 1B (`clArk` Discrete VTXOs) | Technical Assessment |
| :--- | :--- | :--- | :--- | :--- |
| **1. No Federated BTC Custody** | **PASS** (`0 BTC` pooled custody; bilateral P2P swaps) [1] | **PASS** (Deleted-key `1-of-N` setup; zero custodial multisigs) [1] | **PASS** (`MuSig2(ASP + User)` + unilateral CSV exit; ASP cannot steal pre-expiry) [27, 28] | All three stages respect Guardrail 1 strictly; none introduce a custodial committee. |
| **2. Trustless Recovery Without Required Signer Cooperation** | **CONDITIONAL PASS** (CSV refund works if counterparty vanishes, but fails under `R8-H07` slow-block timelock inversion) [2] | **PARTIAL / CONDITIONAL FAIL** (`0-of-N` Zenon signer independence holds; **FAILS `0-of-M` operator unavailability** — permanent native BTC lockup under `R8-C06`) [1, 2] | **CONDITIONAL PASS** (`0-of-N` post-round unilateral L1 exit via $\log_2(N)$ branches; **FAILS** if user stays offline past `30–60d` VTXO expiry or holds unrefreshed Arkoor) [27–29] | Stage 1A eliminates Zenon signer risk even under 100% Zenon compromise, but replaces it with a `1-of-M` (`M = 3–5`) operator liveness requirement for native BTC recovery. |
| **3. Fungible Balances, Partial Redemption & Feeless Zenon Transfers** | **FAIL** (No pooled fungible `zBTC`; bilateral swaps incur L1/LN fees) [1] | **CONDITIONAL PASS (Pre-Fix FAIL)** (Pooled fungible `zBTC` & partial exits exist conceptually, but literal `v1` fails `R8-C01/C02/C04/C05`, and "feeless" breaks under mandatory L1 `0x02` DA costs `R8-M01`) [1, 2] | **FAIL** (Explicitly sacrifices pooled fungible `zBTC` for discrete expiring VTXOs; periodic refresh fees apply) [1, 28, 45] | No single stage achieves all three sub-properties simultaneously without material caveats. |
| **4. No Unactivated Bitcoin Consensus Changes** | **PASS** (BIP-340/341 + `OP_CSV` + LN HTLC) [1] | **CONDITIONAL PASS** (Zero soft forks, but relies on non-universal Bitcoin Core `>= 29.0` TRUC v3 + zero-value P2A ephemeral dust relay policy, `R8-H04`, `R8-M09`) [44, 46, 47] | **PASS** (`MuSig2` presigning + `OP_CSV` / `OP_CLTV`; no CTV soft fork required) [28, 29] | Zero consensus soft forks required across Stages 0, 1A, and 1B; Track B is quarantined in Stage 2 [1]. |
| **5. Realistic Bootstrap Economics (`~25–33 BTC` ZNN Mcap)** | **PASS** (`0 BTC` protocol bonds; market-maker swap liquidity only) [1] | **CONDITIONAL PASS / STRAINED** (`0%` ZNN custody reliance, but true hard BTC capital reaches `14.75–21.25+ BTC`—roughly `50%–85%` of total ZNN market cap—with severe bank-run distortion `R8-N01`) [1, 2] | **PASS** (`2–5 BTC` ASP liquidity; `0%` ZNN custody) [1] | Rejecting ZNN collateral is sound; mobilizing `15–26 BTC` of hard BTC for a `15–20 BTC` TVL cap (`~1:1` capital efficiency) is heavily strained at Zenon's market cap. |

---

## 5. Mandatory Scenario Results

The three benchmark scenarios (`Scenario A`, `Bob`, and `Mike`) test feeless sustainability, resilience under 49%–100% Zenon compromise, and cross-depositor partial recovery without signer cooperation [1].

### Scenario A — Feeless BTC Transfers

**Verdict: CONDITIONAL PASS (Zenon Soft-Preconfirmation Transport Only) / FAIL (Sustained Canonical Bitcoin L1 Settlement Without Fees or Subsidies).**

Evaluating "feeless Zenon rails" requires separating seven economic layers that the specification conflates [1]:

* **Zenon transport cost:**
    - Posting a rollup `AccountBlock.Data` message consumes `~28,480` Plasma (`~14` refundable QSR fused, or client PoW) with `0` burned ZNN and `0` satoshis in BTC fee [1, 48].
    - However, live `go-zenon` mainnet currently runs `v1` momentums capped at `100` account blocks per `10 s` (`10.0 tx/s` network-wide), while `dev` Dynamic Plasma (`2.1M` floor) supports `7.37 tx/s` at 100% fullness (`3.69 tx/s` at 50% target) for `28,480` Plasma/tx [2, 49].
* **Resource sponsorship:** Fused QSR carries capital opportunity cost, and under Dynamic Plasma congestion, recharge rates decay `-50%` per full momentum while `BasePrice` rises `+12.5%` per momentum [49].
* **Soft preconfirmation vs. Bitcoin confirmation depth:** `~10 s` soft preconfirmation on Zenon provides zero custody security under 49%–100% Zenon compromise; canonical finality requires `K` Bitcoin confirmations (`K = 10` blocks / `~1.7h` at `15 BTC` TVL in the 2024 halving era; `K = 20` in 2028; `K = 39` in 2032) [1, 2].
* **Canonical Bitcoin settlement cost & batcher revenue:**
    - Every net-new mutated SMT leaf published to Bitcoin L1 (`~40` Taproot witness bytes = `10 vB/leaf`) consumes real Bitcoin blockspace [2].
    - With optional batcher revenue and zero marginal Zenon fees, a spammer fusing `~14` refundable QSR can spray `1-sat` transfers to fresh addresses.
    - At `1.0 tx/s`, mandatory L1 DA costs `0.0864 BTC/day` (`@ 10 sat/vB`) to `1.728 BTC/day` (`@ 200 sat/vB`); at `8.8 tx/s`, it consumes `5.28%` of **all Bitcoin blockspace** and burns `3.8016 BTC/day` (`@ 50 sat/vB`)—approximately `1,388 BTC/year` for a `15–20 BTC` bridge [2].
* **Forced inclusion fees:** Once uncompensated batchers halt, users fall back to forced inclusion via Bitcoin L1 (`0x00..0x07`), paying standard L1 fees and losing feeless UX completely [1].

**Conditions for Conditional Pass:** (1) Reframe transfers honestly as *L1-subsidized soft-preconfirmed*, not canonically feeless; (2) enforce per-epoch rate limits or micro-fees on new SMT leaf creation; and (3) establish explicit batcher fee sustainability.

### Scenario B — Bob (`1 BTC` Deposit, `0.5 zBTC` Spend, `0.5` Native BTC Recovery)

**Verdict: FAIL on Literal `v1` Spec (`R8-C01`, `R8-C02`); CONDITIONAL PASS Post-Remediation under 49% and 100% Zenon Compromise; FAIL under Zero Functioning Operators (`R8-C06`).**

*Sub-Scenario | End-to-End Bitcoin UTXO and Canonical State Trace (Post-`C01/C02/C05` Remediation) | Classification*

#### B1: 49% Zenon Compromise

1. **Deposit:** Bob locks `1.0 BTC` across discrete `{0.50, 0.25, 0.25}` BTC Taproot P2TR vaults (acyclic `vault_id`, deleted ephemeral keys) $\to$ at depth `K`, `V = 1.00`, `C[Bob] = 1.00`.
2. **Spend:** Bob sends `0.50 zBTC` to Carol via `AccountBlock.Data` (or L1 `0x00..0x07` if 49% Pillars censor) $\to$ canonical `0x02` batch settles $\to$ `C[Bob] = 0.50`, `C[Carol] = 0.50`.
3. **Exit Request:** Even if 49% Pillars stall/reorg Zenon past its 30-momentum rollback cliff [25], Bob posts an L1 forced exit (`0x00..0x07`) + funds `ExitSlotUTXO` (`0.50 BTC`) $\to$ `C[Bob] = 0`, `L[Bob] = 0.50`.
4. **Fronting & Reimbursement:** Active operator `O1` pays `0.50 BTC` directly to Bob's L1 address while consuming `ExitSlotUTXO` atomically $\to$ at depth `K`, `L[Bob] = 0`, `R[O1] = 0.50`.
5. **FIFO Assignment (with `A`):** Canonical STF assigns a `0.50 BTC` vault to `O1` (`R[O1]: 0.50 -> 0`, `A[O1]: 0 -> 0.50`, preserving `V = 1.00 = C(0.50) + A(0.50)`).
6. **Reimbursement:** After `T_take = 1,152` blocks unchallenged (or post-dispute win), `O1` confirms `TakeTx` spending `VaultUTXO` + `VaultConnector_r` $\to$ `V: 1.00 -> 0.50`, `A[O1]: 0.50 -> 0`. Bob holds `0.50` native BTC.

> **CONDITIONAL PASS** (Post-fix; requires $\ge 1$ funded eligible operator, $\ge 1$ honest verifier, available presigned graph, Bob pays L1 forced-inclusion fee). **FAIL** on literal `v1` (`R8-C01` blocks `DepositTx`; `R8-C02` breaks conservation at Step 5).

#### B2: 100% Zenon Compromise

Identical to B1 from Step 2 onward: 100% Byzantine Pillars can halt Zenon completely, but cannot forge `vk_STF` or block Bitcoin L1 `0x00..0x07` forced inbox or exits [1]. All canonical state transitions execute on Bitcoin L1 DA.

> **CONDITIONAL PASS** (Same Stage 1A L1 conditions as B1; zero Zenon consensus dependency).

#### B3: Exhausted Operator Liquidity

Bob's `ExitSlotUTXO` queues in FIFO order. With `2.20–3.00 BTC` fronting float across `M = 3–5` operators and `T_cooldown = 1,296` blocks (`~9d`/cycle), a `15–20 BTC` queue drains in `63–72` days honestly [1, 2], or `~116.7` days under challenge griefing [2]. Rational operators face a $50\times$ incentive to pause par exits and arbitrage discounted `zBTC` (`R8-N01`) [2].

> **CONDITIONAL PASS** (Multi-month liveness degradation; exposed to `R8-N01` rational discount extortion).

#### B4: Zero Functioning Redemption Operators (`0-of-M`)

No operator consumes Bob's `ExitSlotUTXO`. Bob exercises the `(2M+1)`-leaf user cancel path $\to$ `L[Bob]: 0.50 -> 0`, `C[Bob]: 0 -> 0.50`. **Native BTC recovered = `0.00000000 BTC`** [2]. Deleted-key vaults remain permanently unspendable on Bitcoin L1 (`R8-C06`).

> **FAIL** (Permanent native BTC lockup; canceling restores a rollup claim, not BTC).

### Scenario C — Mike (Alice and Bob Deposit `1 BTC` Each, Transfer to Mike, Mike Recovers `0.25` Native BTC)

**Verdict: FAIL on Literal `v1` Spec; CONDITIONAL PASS Post-Remediation under Zero Zenon Signers and Offline Depositors; FAIL under Operator Unavailability, Round Exhaustion, Extreme Fee Spikes, Concurrent Griefing (`k >= 6–20`), or Missing Witness Data.**

*Adversarial Stress Condition | Exact Trace and Failure Mechanism | Classification*

#### C1: Zero Zenon Signer Cooperation + Alice & Bob Unavailable

Once Alice and Bob's transfers to Mike settle in a canonical Bitcoin `0x02` batch (depth `K`), `C[Mike] = 2.00`. Mike posts an L1 forced exit for `0.25 BTC` (`C[Mike]: 2.00 -> 1.75`, `L[Mike] = 0.25`) without Alice, Bob, or Zenon Pillars. Any eligible operator fronts `0.25 BTC` to Mike and later claims a `0.25 BTC` vault from Alice's or Bob's `{0.50, 0.25, 0.25}` split [1].

> **CONDITIONAL PASS** (Post-fix of `R8-C01/C02/C05`; **FAIL** on literal `v1`).

#### C2: All Fronting Operators Unavailable

Identical to B4: Mike cancels his exit to recover `2.00 zBTC`, but has zero Bitcoin script path to spend Alice's or Bob's deleted-key vaults. Native BTC recovered = `0` (`R8-C06`) [2].

> **FAIL**

#### C3: All Eligible Redemption Rounds Exhausted

Even if newly onboarded operators hold `128` unused rounds, if Alice and Bob's older vaults commit only to exhausted `{O1..O3}` bitmasks (`R8-C04`), no active operator can reclaim those vaults [2]. Rational fronting halts.

> **FAIL**

#### C4: Bitcoin Fee Spikes (`>= 555–750 sat/vB`)

At `750 sat/vB`, honest verifier fee (`16.53 kvB = 0.12398 BTC`) exceeds the entire non-winner payout (`0.09167 zBTC`) even at `0%` discount (`Net EV = -0.03516 BTC`, `R8-H02`) [2]. Sequential `48`-block dispute steps risk timeout forfeiture (`R8-H04`) [2].

> **FAIL**

#### C5: Malicious Operator Consumes Mike's `ExitSlotUTXO`

For `k <= 5` concurrent griefs: canonical STF restores `C[Mike] += 0.25` and compensates `0.01 BTC` from the `0.05 BTC` grief buffer (Mike suffers delay and must fund a fresh `ExitSlotUTXO`). For `k >= 6` concurrent or post-suspension griefs (`R8-H01`): penalties overflow into the `0.55 BTC` verifier slash pool; at `k = 20`, verifier EV drops to `-0.01598 BTC`, and Bitcoin consensus never revokes the suspended operator's Tapscript leaf [2].

> **CONDITIONAL PASS (`k <= 5`) / FAIL (`k >= 6–20`)**

#### C6: Missing Batch or Witness Data

If the `0x02` batch crediting Mike is censored via unauthenticated witness substitution (`R8-C05`), or if its witness DA is lost, `vk_STF` cannot prove `C[Mike] = 2.00` [2]. Mike's `0.25 BTC` withdrawal fails.

> **FAIL**

---

## 6. Critical Findings

All six Critical findings establish a cryptographic construction impossibility, canonical state-machine deadlock or insolvency, irreversible BTC lockup, or censorship/soundness violation. Every finding below presents all 17 mandatory evidentiary fields explicitly.

### R8-C01 — Circular Lamport/Outpoint Dependency in Vault Tapscript Construction

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) Unique Identifier / (2) Severity** | `R8-C01` / **CRITICAL** |
| **(3) Exact Specification Version** | zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Immutable Source Reference & Line Numbers** | ChatGPT source audit of Part 1 §2.2 (acyclic deposit claim) & Part 1 §3.3 (Tapscript Lamport leaves keyed to `SHA256(outpoint_d)`); `v1` manifest confirms 256-bit Lamport `TakeTx` on deleted-key `{0.50, 0.25, 0.25}` BTC vaults [1]. *Live line-number check pending Gate G7 (repo inaccessible [14, 16]).* |
| **(5) Stated Guarantee** | The deposit ceremony is acyclic because the deposit certificate resides in witness data and therefore does not influence the deposit `txid`, allowing clean presigning before ephemeral key deletion. |
| **(6) Violated Invariant** | Cryptographic constructibility of a consensus-valid BIP-341 `DepositTx` and spendable `TakeTx` without computing a 256-bit SHA-256d fixed point. |
| **(7) Explicit Adversary Capabilities** | None required; this is a deterministic construction impossibility affecting 100% honest depositors and operators. |
| **(8) Reachable Initial State** | Any honest depositor attempting to construct the very first Stage 1A vault deposit. |
| **(16) Final Disposition** | **CONFIRMED WITH QUALIFICATIONS** (Mathematical impossibility verified executably; live line-level check of Part 1 §3.3 pending Gate G7). |
| **(17) Confidence & Unresolved Assumptions** | High (`95%` on mathematical proof and remediation; exact wording of Part 1 §3.3 in HEAD uninspected). |

**(9) Complete Failure Trace.**

- Under BIP-141 and BIP-341, `txid_d = SHA256d(non_witness_serialization(DepositTx))`, which hashes every output's `scriptPubKey = OP_1 <Q_x>`.
- The Taproot output key $Q = P + \text{tagged\_hash}(\text{"TapTweak"}, P \parallel \text{merkle\_root}) \cdot G$ commits cryptographically to every Tapscript leaf $L_k$.
- If leaf $L_k$ hardcodes bit-selected Lamport digests $\{H(s_{i, b_i})\}_{i=0}^{255}$ where $b_i = \text{bit}_i(\text{SHA256}(\text{txid}_d \parallel \text{vout}_d))$, then computing `scriptPubKey` requires knowing `txid_d`, while computing `txid_d` requires knowing `scriptPubKey`.
- Changing any bit of $L_k$ alters `merkle_root`, which alters `Q_x`, which completely randomizes `txid_d`—requiring a cryptographic fixed point $\text{txid}_d = F(\text{txid}_d)$ at $\approx 2^{256}$ cost [2].

> **Dependency Graph Comparison (`R8-C01`)**
> * **Literal Cyclic Construction (Unsolvable):** `Deposit txid` $\to$ `vault outpoint` $\to$ `Lamport bit selection` $\to$ `Taproot leaf` $\to$ `Taproot output key Q_x` $\to$ `DepositTx serialization` $\to$ `Deposit txid` (requires SHA-256d fixed point).
> * **Remediated Acyclic Construction:** Already-confirmed `funding_outpoint` $\to$ domain-separated `vault_id` $\to$ `Lamport bit selection` $\to$ `Taproot leaf` $\to$ `Q_x` $\to$ `DepositTx` $\to$ `txid_d` (preserves one-time spend uniqueness without any cycle).

**(10) Maximum Demonstrated Impact.** Total non-constructibility of Stage 1A deposit vaults under the literal specification; zero valid vaults can ever be created.

**(11) Reproduction Method.** Executed full secp256k1 and BIP-341 Taproot serialization in Python 3.11.8 [2]. Starting from an acyclic `DepositTx` (`txid_0 = ee4e6d7cf3f52036298c00192fee73e481d59773454208ca7cdd6d12dc59c2b5`, `124 vB`), rebuilding the 256-bit Lamport leaf from `SHA256(txid_0 || 0)` mutated `merkle_root` and `Q_x`, producing `txid_1 = db5f653182653544... != txid_0` [2].

**(12) Expected Author Rebuttal.** The author may contend either that the Tapscript commits to both $H(s_{i,0})$ and $H(s_{i,1})$ (open-message Lamport) so the leaf does not depend on `outpoint_d`, or that `outpoint_d` refers to an upstream confirmed funding UTXO in a two-transaction flow.

**(13) Response to Rebuttal.**

- Neither rebuttal rescues the literal text.
- Our Python serializer constructed an actual open-message 256-bit Lamport Tapscript (`12,583 B`, `513 <= 1,000` stack items, `TakeTx = 4,804 vB <= 10,000 vB`) [2]—it is consensus-sized, **yet cryptographically broken without covenants**: because Tapscript cannot introspect `outpoint_d` [9], an operator spending an open-message leaf can supply the identical constant bitstring `0x00...00` across multiple vaults, completely defeating Lamport equivocation detection.
- Conversely, if Part 1 §3.3 already uses a confirmed upstream funding outpoint in a two-transaction flow, the defect narrows to prose ambiguity—which is why Gate G7 checks the exact HEAD wording.

**(14) Minimal Viable Remediation.** Replace `SHA256(outpoint_d)` in Tapscript leaf generation with a domain-separated identifier bound to the **already-confirmed funding outpoint** spent by `DepositTx`:

$$\text{vault\_id} = \text{SHA256}(\text{"zbtc:vault-id:v1"} \parallel \text{funding\_txid} \parallel \text{funding\_vout} \parallel \text{vault\_vout} \parallel \text{amount\_sats} \parallel \text{op\_bitmask})$$

Because Bitcoin consensus guarantees a confirmed `funding_outpoint` is spendable at most once, `vault_id` is globally unique, known strictly *before* Taproot construction, immune to replay or substitution across vaults, and preserves 100% of Lamport equivocation security.

**(15) Regression / Conformance Test.**

- Our Python conformance test serialized the acyclic `DepositTx` (`124 vB`), mathematically verified its `129 B` BIP-341 control block against `Q_x` (`parity = 0`), and produced a valid TRUC v3 `TakeTx` (`3,041 vB` with `OP_HASH160` 20B preimages; `4,577 vB` with `OP_SHA256` 32B preimages; `257 <= 1,000` stack items) [2].
- Pre-fix assertion (`txid_0 == txid_1`) fails; post-fix `vault_id` passes and is ready for Bitcoin Core `regtest` (Gate G1).

---

### R8-C02 — Assigned-Vault Conservation Failure (`V = C + L + E + R + B` Missing `A`)

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) Unique Identifier / (2) Severity** | `R8-C02` / **CRITICAL** |
| **(3) Exact Specification Version** | zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Immutable Source Reference & Line Numbers** | ChatGPT source audit of Part 3 §2.1 (conservation equation) and `scripts/verify_spec_bounds.py` (`take_honest` collapsing assignment and spend); `v1` manifest lists SMT namespaces `Accounts`, `Vaults`, `PendingExits`, `OperatorState`, `B_zbtc` with no `AssignedObligations` bucket [1]. *Line-level check pending Gate G7.* |
| **(5) Stated Guarantee** | Every canonical Rollup STF transition strictly preserves 1:1 BTC backing solvency (`Live Vault BTC == Total Rollup Liabilities`) inside the immutable ZK validity circuit (`vk_STF`). |
| **(6) Violated Invariant** | Double-entry conservation across the $\ge 1,152$-block asynchronous gap between canonical FIFO vault assignment and Bitcoin L1 `TakeTx` confirmation. |
| **(7) Explicit Adversary Capabilities** | None required for deadlock; malicious operator triggering assignment timeout, dual-input slash, or reorg for credit corruption. |
| **(8) Reachable Initial State** | `V = 1.00 BTC` (two `0.50 BTC` unassigned vaults), `C = 1.00`, `L = E = R = B = 0`. |
| **(16) Final Disposition** | **CONFIRMED WITH QUALIFICATIONS** (Accounting failure proven executably; exact Part 3 §2.1 wording and upstream checker code pending Gate G7). |
| **(17) Confidence & Unresolved Assumptions** | High (`95%`). |

**(9) Complete Failure Trace.**

- A user requests a `0.50 BTC` exit (`C: 1.00 -> 0.50`, `L: 0 -> 0.50`).
- Operator `O1` fronts `0.50 BTC` on Bitcoin L1 (`L: 0.50 -> 0`, `R[O1]: 0 -> 0.50`).
- Canonical FIFO assigns a `0.50 BTC` vault to `O1` and consumes `R[O1]: 0.50 -> 0`.
- Because `TakeTx` cannot confirm for at least `T_take = 1,152` blocks (~8 days), the assigned vault remains **unspent** on Bitcoin (`V = 1.00 BTC`).
- Under the published invariant `V = C + L + E + R + B`, `LHS = 1.00 BTC` while `RHS = 0.50 + 0 + 0 + 0 + 0 = 0.50 BTC`—an immediate **`+0.50 BTC` conservation failure** [2].

**(10) Maximum Demonstrated Impact.** **Catastrophic state-machine deadlock** if immutable `vk_STF` enforces the literal equation (zero valid proofs can be produced after the first FIFO assignment, freezing the bridge permanently), or **exploitable solvency corruption** if unenforced during slashing, assignment timeouts, retirements, or reorgs.

**(11) Reproduction Method.** Executed directly in Python 3.11.8 (`seed = 20261128`) [2]: the literal invariant failed immediately with `VIOLATION DELTA = +0.50 BTC` on FIFO assignment, whereas the remediated engine with explicit `A` passed `10,000` randomized transitions plus slash, timeout, and reorg rollback tests with `0` violations [2].

**(12) Expected Author Rebuttal.** The author may argue this is shorthand prose and that assigned vaults are excluded from `V` once assigned.

**(13) Response to Rebuttal.**

- Excluding assigned vaults from `V` breaks double-entry conservation whenever a `TakeTx` is disproved, times out, or reorgs out—because the vault is *still unspent on Bitcoin L1* and re-enters the unassigned pool.
- Without an explicit liability state variable `A` matched 1:1 to assigned-but-unspent vaults, slashing, retirement, and reorg transitions lack a canonical conserved liability term.
- Moreover, collapsing assignment and `TakeTx` confirmation into one checker transition blinds automated testing to the exact `1,152`-block asynchronous window where disputes happen.

**(14) Minimal Viable Remediation.** Add an explicit `AssignedObligations` (`A`) SMT namespace and amend the normative conservation equation to:

$$V_{\text{unassigned}} + V_{\text{assigned}} = C + L + E + R + A + B$$

Define exact atomic mutations:

* `fifo_assign`: `R[op] -= amt`, `A[op] += amt`, `Vault: UNASSIGNED -> ASSIGNED(op)`
* `take_confirmed` (at depth `K`): `V_assigned -= amt`, `A[op] -= amt`, `Vault -> SPENT`
* `assignment_timeout`: `A[op] -= amt`, `R[op] += amt`, `Vault: ASSIGNED -> UNASSIGNED`
* `dual_input_slash`: `Vault` stays unspent (`ASSIGNED -> UNASSIGNED`); return/seize `A[op]` explicitly and credit verifier payouts from `B[op]`
* `reorg`: atomic snapshot revert of all seven buckets

**(15) Regression / Conformance Test.** Two-stage Python state-machine test [2]: fails `V == C+L+E+R+B` on first `fifo_assign`; passes `10,000` randomized transitions plus explicit slash, timeout, and reorg rollback vectors under `V == C+L+E+R+A+B`.

---

### R8-C03 — Irreversible Deposit Admission Race at the TVL Cap

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) Unique Identifier / (2) Severity** | `R8-C03` / **CRITICAL** |
| **(3) Exact Specification Version** | zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Immutable Source Reference & Line Numbers** | Part 1 deposit ceremony (ephemeral key deletion prior to L1 broadcast) and Part 2 TVL-capped admission (`Cap_TVL = 15–20 BTC`, `0.50 * K * Subsidy(era) > Cap_TVL`) [1]. *Exact line numbers pending Gate G7.* |
| **(5) Stated Guarantee** | Deposits remain non-custodial while enforcing `Cap_TVL` so Bitcoin PoW security stays above locked value without exposing honest depositors to permanent loss. |
| **(6) Violated Invariant** | Depositor fund safety: no honest user following the protocol can suffer permanent BTC lockup without receiving equivalent `zBTC` or retaining a unilateral BTC refund path. |
| **(7) Explicit Adversary Capabilities** | Zero malice (two honest depositors racing near `Cap_TVL`), or a single competing depositor/operator front-running an honest deposit via higher L1 fees or a shallow reorg. |
| **(8) Reachable Initial State** | `Cap_TVL = 15.0 BTC`, admitted `V = 14.0 BTC` (`1.0 BTC` remaining headroom); Alice and Bob independently finish valid `1.0 BTC` deleted-key ceremonies. |
| **(16) Final Disposition** | **CONFIRMED** |
| **(17) Confidence & Unresolved Assumptions** | Very High (`98%`). |

**(9) Complete Failure Trace.**

- Alice broadcasts `DepositTx_A` (`1.0 BTC`) and Bob broadcasts `DepositTx_B` (`1.0 BTC`) with a higher feerate (or a reorg reorders them).
- Because they spend disjoint funding UTXOs, Bitcoin includes **both** transactions.
- The canonical STF admits `DepositTx_B` (`V: 14.0 -> 15.0 BTC`, minting `1.0 zBTC` to Bob), then rejects `DepositTx_A` (`15.0 + 1.0 > Cap_TVL = 15.0`, minting `0 zBTC` to Alice).
- Because Alice already deleted her ephemeral setup keys and the vault Taproot tree has no depositor refund leaf, Alice's `1.0 BTC` is **permanently encumbered** on Bitcoin L1 while she holds `0 zBTC` [2].

**(10) Maximum Demonstrated Impact.** Permanent, irreversible loss of `100%` of any rejected depositor's BTC (`1.0 BTC` per race, or repeated griefing whenever TVL approaches `Cap_TVL` or round limits).

**(11) Reproduction Method.** Executed concurrent deposit race simulation in Python 3.11.8 [2]: `Admitted = [('Deposit_B', 1.0)] (TVL = 15.0) | Permanently stranded (0 zBTC, deleted keys) = [('Deposit_A', 1.0)]`.

**(12) Expected Author Rebuttal.** Honest operators and verifiers operationally refuse to co-sign a second ceremony while `14 + 1 pending == Cap_TVL`.

**(13) Response to Rebuttal.**

- An operational promise by presigners is not a protocol-enforced safety guarantee.
- First, User A can obtain presignatures, withhold broadcast until the reservation window expires, and broadcast later concurrently with User B.
- Second, network partitions and reorgs break distributed locking across asynchronous presigners.
- Third, if honest presigners freeze all deposits whenever any unbroadcast ceremony is pending, a single attacker can permanently DoS deposits for free by initiating ceremonies and never broadcasting.

**(14) Minimal Viable Remediation.** Enforce `Cap_TVL` mutual exclusion **at Bitcoin consensus** using either:

* **(a) `AdmissionTicketUTXO` connectors:**
    - Pre-mint dust-value ticket UTXOs (e.g., $15 \times 1\text{ BTC}$ slots locked to the presigner committee), consumed as a required input by `DepositTx` and recycled as an output of every `TakeTx`.
    - Because Bitcoin forbids double-spending a Ticket UTXO, at most one competing `DepositTx` can confirm (and if User A withholds broadcast, the committee simply co-signs User B's tx spending the same ticket; the loser's BTC never leaves their wallet); **OR**
* **(b) Two-stage deposit (`PreDepositUTXO`):**
    - Lock funds first to `MuSig2(committee, depositor) OR (pk_depositor AND CSV 144)` $\to$ wait for canonical L1 admission check $\to$ only *after* confirmed admission does the depositor sweep into the final deleted-key `VaultUTXO`, otherwise reclaiming unilaterally at `h_dep + 144`.
    - *(Critical safeguard: never place an unconditional depositor CSV leaf directly on an active admitted vault, or admitted depositors could steal backing BTC after minting `zBTC`.)*

**(15) Regression / Conformance Test.** Two-depositor race test [2]: fails pre-fix (`1.0 BTC` permanently stranded); passes with `AdmissionTicketUTXO` mutual exclusion or two-stage pre-deposit CSV reclaim (`0 BTC` stranded).

---

### R8-C04 — Global Round Capacity Fails Hall's Marriage Condition for Per-Vault Recoverability

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) Unique Identifier / (2) Severity** | `R8-C04` / **CRITICAL** |
| **(3) Exact Specification Version** | zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Immutable Source Reference & Line Numbers** | ChatGPT source audit of Part 1 / Part 3 aggregate round capacity check (`live_vaults <= aggregate_remaining_rounds`) and per-vault operator eligibility bitmasks (`M = 3–5` operators, finite presigned rounds, Stage 2 cohort handover) [1]. *Exact line numbers pending Gate G7.* |
| **(5) Stated Guarantee** | Admission caps ensure every live vault retains usable operator redemption rounds for future reimbursement and recovery. |
| **(6) Violated Invariant** | Existence of a complete bipartite matching between live vaults $V_{\text{live}}$ and eligible remaining operator round slots (**Hall's Marriage Theorem**): $\forall S \subseteq V_{\text{live}}, \|N(S)\| \ge \|S\|$. |
| **(7) Explicit Adversary Capabilities** | None required; reachable under routine operator additions, partial-committee vault minting, selective retirements, or slashing of an older operator subset. |
| **(8) Reachable Initial State** | `t = 0`: `{O1, O2, O3}` hold `20` rounds each (`60` total) and mint `30` vaults with eligibility bitmask `0b00111`. `t = 1`: `{O4, O5}` onboard with `64` rounds each (`128` total). |
| **(16) Final Disposition** | **CONFIRMED WITH QUALIFICATIONS** (Mathematical failure proven executably; Stage 1A reachability depends on whether Part 1/Part 3 permit heterogeneous vault bitmasks vs. strictly static genesis cohorts—pending Gate G7). |
| **(17) Confidence & Unresolved Assumptions** | High (`90%` on reachability scope; `100%` on mathematical counterexample). |

**(9) Complete Failure Trace.**

- At `t = 2`, operators `{O1, O2, O3}` exhaust their rounds, retire via `RetireStakeTx = 1,440`, or get slashed, leaving round vector `r = [0, 0, 0, 64, 64]` (aggregate `128` rounds).
- The global inequality `30 <= 128/2 = 64` evaluates to **TRUE**, permitting retirement or fresh deposits.
- Yet for operator subset $T = \{O_1, O_2, O_3\}$ (`0b00111`), the trapped vault subset has size $|S(T)| = 30 > |N(S(T))| = 0$ [2].
- Because `{O4, O5}` are not encoded in those 30 vaults' Taproot trees, no active operator can ever claim reimbursement from them—permanently stranding up to `15 BTC` of backing vaults.

**(10) Maximum Demonstrated Impact.** Permanent unrecoverability of an entire historical vault cohort (`30` vaults in counterexample) despite the protocol reporting 100%+ healthy global round capacity.

**(11) Reproduction Method.** Executed exact $O(2^M \cdot |V|)$ Hall's Marriage checker in Python 3.11.8 [2]: `Global inequality (30 <= 64): PASS = True`, whereas `Hall's Marriage check: PASS = False | Violated subset T = 0b111: |S| = 30 > |N(S)| = 0 (STRANDED = 30 vaults!)`.

**(12) Expected Author Rebuttal.** In Stage 1A, every vault shares the identical static genesis operator set `M = 3–5` (zero mid-cohort additions) and FIFO drains oldest vaults first, preventing heterogeneous bitmasks.

**(13) Response to Rebuttal.**

- That defense holds *only* if Stage 1A strictly forbids onboarding new operators, minting vaults whenever any single operator is temporarily offline (partial bitmask), and allowing any operator to retire or be slashed without verifying `|V_live| <= sum(remaining active rounds)`.
- The instant *any* per-vault eligibility bitmask exists—or during Stage 2 lane replacement or cohort overlap—aggregate round sums are mathematically unsound.
- Checking all $2^M - 1$ subsets ($\le 31$ checks for `M = 5`) inside the Rollup STF is computationally negligible.

**(14) Minimal Viable Remediation.** Enforce the exact **Hall's Marriage Invariant** as a hard STF precondition on every `deposit_admit`, `operator_retire`, `round_consume`, and `operator_slash` transition:

$$\forall T \in 2^{\{1,\dots,M\}} \setminus \{\emptyset\}: \quad \left|\{v \in V_{\text{live}} : E(v) \subseteq T\}\right| \le \sum_{i \in T} r_i^{\text{usable}}$$

Prioritize FIFO vault reimbursement from the tightest-slack subset $\arg\min_T \left(\sum_{i \in T} r_i - |S(T)|\right)$, and block voluntary operator bond release if retirement would break Hall's condition.

**(15) Regression / Conformance Test.** Reachability regression test [2]: passes at `t = 0` (`Hall = True`), blocks unsafe `O1..O3` retirement at `t = 2` (`Hall = False`), whereas the global cap erroneously passes.

---

### R8-C05 — Witness Inclusion vs. Witness Completeness and Incomplete State-Diff DA

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) Unique Identifier / (2) Severity** | `R8-C05` / **CRITICAL** |
| **(3) Exact Specification Version** | zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Immutable Source Reference & Line Numbers** | Part 2 Bitcoin L1 block scanner, witness authentication, deterministic skipping of malformed `0x02` batch transactions, forced inbox `0x00..0x07`, and mutated-leaf DA encoding [1]. *Exact line numbers pending Gate G7.* |
| **(5) Stated Guarantee** | Canonical Bitcoin L1 ordering guarantees censorship-resistant forced inclusion (`0x00..0x07`) and complete state reconstruction from Bitcoin L1 DA (`0x02`) without trusting any prover [1]. |
| **(6) Violated Invariant** | Event completeness and witness soundness: a prover must never be able to omit a valid canonical L1 event (`0x02` batch, `0x00..0x07` inbox, or tracked UTXO spend) by supplying missing or substituted witness bytes, and every mutable SMT namespace must be reconstructible from L1 DA. |
| **(7) Explicit Adversary Capabilities** | A malicious prover/operator generating a Rollup proof (`vk_STF`) over a block containing a valid `0x02` batch they want to censor (e.g., erasing Mike's transfer), or spending a tracked protocol UTXO via an untagged transaction carrying zero `OP_RETURN` magic bytes. |
| **(8) Reachable Initial State** | A confirmed Bitcoin SegWit block at depth `K` containing `tx0` (coinbase with BIP-141 witness commitment `6a24aa21a9ed`), `tx1` (valid `0x02` Taproot witness batch), `tx2` (untagged spend of a tracked `ExitSlotUTXO`), and `tx3` (genuinely malformed witness tx). |
| **(16) Final Disposition** | **CONFIRMED WITH QUALIFICATIONS** (Exploit & BIP-141 defense verified executably; exact Part 2 witness parsing & DA wire schema pending Gate G7). |
| **(17) Confidence & Unresolved Assumptions** | High (`90%`). |

**(9) Complete Failure Trace.** Three distinct completeness vectors converge here:

1. **Witness Substitution Censorship:**
    - Because stripped transaction serialization omits all SegWit witness bytes, replacing `tx1`'s valid `0x02` witness with `b"FAKE_MALFORMED"` yields the **exact same `txid`** (`tx1_fake_id == tx1_id`) and passes stripped-block Merkle-root verification [2].
    - If the verifier deterministically skips "malformed" witnesses without first authenticating `wtxid` against the coinbase's BIP-141 witness commitment (`6a24aa21a9ed`), the prover silently censors `tx1` while passing `vk_STF`.
2. **Untagged Tracked-UTXO Spend Omission:** If the scanner filters transactions by `OP_RETURN` or envelope magic tags before scanning `vin` outpoints, `tx2` (which spends a tracked `ExitSlotUTXO` or `VaultUTXO` with zero tags) goes completely undetected, diverging rollup state from Bitcoin's UTXO set [2].
3. **Incomplete State-Diff DA:** Consolidating the secondary typed-encoding concern, if `0x02` mutated-leaf DA encodes only `Accounts` balances while omitting `Vaults`, `PendingExits`, `OperatorState`, `AssignedObligations (A)`, or `B_zbtc`, independent verifiers syncing solely from Bitcoin L1 cannot reconstruct the full SMT root.

**(10) Maximum Demonstrated Impact.** Silent censorship of valid L1 batches (erasing user balances such as Mike's `2.00 zBTC`), undetected spends of custody-critical UTXOs, or loss of independent rollup state reconstructibility.

**(11) Reproduction Method.** Executed a complete 4-transaction SegWit block exploit in Python 3.11.8 [2]: witness substitution preserved `txid` (`match = True`) and passed the naive stripped-root check (`PASSES = True`), whereas BIP-141 `wtxid` Merkle branch verification against `aa21a9ed` accepted the real witness (`True`) and rejected the forged malformed witness (`False`); full stripped `vin` scanning caught untagged `tx2` whereas tag-only scanning missed it [2].

**(12) Expected Author Rebuttal.** Part 2 already intends BIP-141 witness commitment verification, full `vin` scanning, and full SMT namespace DA encoding.

**(13) Response to Rebuttal.**

- Even if intended, Part 2 must formally specify the **five-way witness classification** so that *only* a `wtxid`-authenticated malformed payload (or authenticated invalid proof) is skipped, while **missing witnesses and unauthenticated replacement witnesses fail closed** (matching Zenon Developer Commons `REFUSED_DATA_UNAVAILABLE` semantics [34]).
- Moreover, hashing full stripped blocks and BIP-141 `wtxid` branches directly multiplies the cycle pressure identified in `R8-H05`.

**(14) Minimal Viable Remediation.** Normatively mandate in Part 2: (1) extract the 32-byte commitment from the **last** coinbase output starting with `0x6a24aa21a9ed` (`len >= 38` bytes per BIP-141) plus the 32-byte coinbase witness reserved value [50, 51]; (2) verify the complete stripped `txid` Merkle root (rejecting 64-byte stripped txs and odd-leaf duplication per CVE-2012-2459 [26]) AND scan **every `vin` of every transaction** against all tracked protocol outpoints; (3) require a valid BIP-141 `wtxid` Merkle branch (coinbase `wtxid = 0x00^32` [50]) before skipping any malformed envelope, failing closed on missing or unauthenticated witnesses; and (4) define a canonical typed binary `0x02` schema covering all six mutable SMT namespaces (`Accounts`, `Vaults`, `PendingExits`, `OperatorState`, `AssignedObligations`, `B_zbtc`).

**(15) Regression / Conformance Test.** 4-tx BIP-141 SegWit block test [2]: proves naive stripped check fails under witness substitution while BIP-141 `wtxid` check blocks censorship and full `vin` scan detects untagged `ExitSlotUTXO` spends.

---

### R8-C06 — Permanent Native BTC Lockup Under `0-of-M` Operator Unavailability and Contradictory Guarantee

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) Unique Identifier / (2) Severity** | `R8-C06` / **CRITICAL** (Permanent Custody Lockup & Contradictory Guarantee; dual-tagged `DISCLOSED TRADEOFF` for inherent `1-of-M` BitVM liveness) |
| **(3) Exact Specification Version** | zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Immutable Source Reference & Line Numbers** | Part 1 (`M = 3–5` deleted-key vaults, fronting-based reimbursement) and `SPEC.md` (Guardrail 2 claims vs. operator-liveness assumptions) [1]. *Exact line numbers for "existing vaults remain live forever" prose pending Gate G7.* |
| **(5) Stated Guarantee** | Guardrail 2 demands trustless recovery on Bitcoin L1 if signers do not cooperate; elsewhere prose asserts existing vaults remain live indefinitely without expiry. |
| **(6) Violated Invariant** | Native BTC recoverability: under `0-of-M` active eligible operators (or finite-round expiry, early retirement, lost keys, lost presigned graphs, or immutable verifier completeness bugs), users cannot recover native BTC on Bitcoin L1. |
| **(7) Explicit Adversary Capabilities** | Simultaneous disappearance, key loss, coordinated shutdown, legal injunction, or presigned-graph destruction across all `M = 3–5` operators—a very small operational set. |
| **(8) Reachable Initial State** | `Cap_TVL = 15–20 BTC` locked inside `45–60` deleted-key `{0.50, 0.25, 0.25}` BTC vaults; all `M = 3–5` eligible operators cease functioning. |
| **(16) Final Disposition** | **CONFIRMED WITH QUALIFICATIONS / DISCLOSED TRADEOFF** (Confirmed permanent BTC burn & prose contradiction; acknowledged as inherent `1-of-M` BitVM bridge liveness tradeoff). |
| **(17) Confidence & Unresolved Assumptions** | Very High (`98%`). |

**(9) Complete Failure Trace.**

- Users submit L1 forced exits (`0x00..0x07`) and create `ExitSlotUTXO`s, yet zero eligible operators front native BTC.
- Users exercise the cancel leaf on `ExitSlotUTXO`, restoring `L -> C` (`0.50 zBTC` back to rollup balances).
- **Native BTC recovered on Bitcoin L1 equals `0.00000000 BTC`** [2].
- Because ephemeral setup keys were deleted at deposit and the Taproot script tree contains only operator-keyed Lamport/BitVMX spending leaves, no consensus-valid Bitcoin transaction exists that can ever move the locked BTC—the coins are permanently burned.

**(10) Maximum Demonstrated Impact.** Permanent, irreversible loss of access to `100%` of locked BTC (`15–20+ BTC` at `Cap_TVL`).

**(11) Reproduction Method.** Executed zero-operator exit-cancellation trace in Python 3.11.8 (`active_ops = 0 -> zBTC = 0.50, Native BTC recovered = 0.00000000 BTC`) [2], corroborated against primary BitVM2, BitVM3, and Babylon literature establishing that general-purpose covenant-free BitVM bridges strictly require $\ge 1$ active rational operator for peg-out liveness [7, 39, 40].

**(12) Expected Author Rebuttal.** Stage 1A explicitly discloses a `1-of-M` operator liveness assumption (matching BitVM2/BitVM3/Clementine) and directs users wanting `0-of-N` unilateral exit to Stage 1B `clArk`.

**(13) Response to Rebuttal.** The `1-of-M` tradeoff is real under Proposition 1—which is precisely why **any prose claiming vaults remain "live forever" or treating exit cancellation (`L -> C`) as unilateral recovery must be removed.** Moreover, `M = 3–5` is far narrower than a permissionless operator set: losing just 3–5 keys or off-chain presigned databases permanently burns all native BTC without any recovery path permitted under Guardrail 1.

**(14) Minimal Viable Remediation.** Strike all "live forever" and implied `0-of-M` recovery claims; insert a prominent custody banner stating that Stage 1A achieves `0-of-N` Zenon independence and `1-of-M` theft resistance, **but strictly requires $\ge 1$ live eligible operator with usable rounds and intact presigned data to recover native BTC**; enforce Hall-gated retirements (`R8-C04`), mandatory public presigned-graph archival (`R8-H06`), and expand operator diversity (`M >= 7–10`) once capital efficiency permits (e.g., via BitVM3); direct users requiring `0-of-M` native exit to Stage 1B (`clArk`) or Stage 0 (PTLC).

**(15) Regression / Conformance Test.** Zero-operator state-machine assertion [2]: confirms `ExitCancel` restores `zBTC` only and flags `native_btc_recoverable == 0` whenever eligible active rounds drop to zero.

---

## 7. High Findings

Ten High-severity findings (`R8-H01` through `R8-H08`, plus Neon's independent `R8-N01` and `R8-N05`) threaten Stage 1A's incentive compatibility, dispute completion, trace feasibility, data availability, and Stage 0's swap atomicity.

In particular, `R8-H01`, `R8-H02`, and `R8-N05` couple directly: once realistic BIP-431 P2A CPFP costs (`16.53 kvB` total verifier weight) and capital lockup costs (`0.00285 BTC`) are included, worst-case honest verifier net EV at `500 sat/vB` drops from `+0.01667 BTC` to `+0.00616 BTC`, turning negative at a `6.7%` crisis `zBTC` discount—while `k = 20` concurrent `ExitSlotUTXO` griefs overflow the `0.05 BTC` buffer by `0.15 BTC` into the `0.55 BTC` verifier bounty pool and drive EV negative (`-0.01598 BTC`) even at par [2].

> **Quantitative Summary — Verifier EV Collapse (`R8-H01`, `R8-H02`, `R8-N05`)** [2]
> * **CPFP + Lockup Sensitivity (`500 sat/vB`, $p_{\text{win}} = 0$):** Payout `0.55 / 6 = 0.09167 zBTC` minus `16.53 kvB` CPFP-adjusted fees (`0.08265 BTC`) and capital lockup (`0.00285 BTC`) yields **`+0.00616 BTC`** at par, **`-0.00300 BTC`** at a `10%` crisis `zBTC` discount (breakeven `6.7%`), and **`-0.03516 BTC`** at `750 sat/vB` even at par.
> * **Concurrent Grief Overflow:** Beyond `k = 5` slots (`0.05 BTC` buffer), penalties drain the `0.55 BTC` verifier bounty pool; at `k = 20` griefs (`0.15 BTC` overflow), EV drops to **`-0.01598 BTC`** (`500 sat/vB`, CPFP-adjusted) even at `0%` discount.

### R8-H01 — Concurrent and Post-Suspension `ExitSlotUTXO` Griefing Exceeds Operator Collateral Buffer

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) Unique Identifier / (2) Severity** | `R8-H01` / **HIGH** |
| **(3) Exact Specification Version** | zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Immutable Source Reference & Line Numbers** | Part 1 (`(2M+1)`-leaf `ExitSlotUTXO`, `B_zbtc = 0.60 BTC`/lane = `0.55 BTC` slash bounty + `0.05 BTC` grief buffer, `0.01 BTC` penalty/grief) and Part 3 operator suspension logic [1]. *Exact line numbers pending Gate G7.* |
| **(5) Stated Guarantee** | Non-paying `ExitSlotUTXO` griefing is bounded by the `0.05 BTC` grief buffer ($5 \times 0.01\text{ BTC}$) before canonical suspension stops the operator, protecting users and the `0.55 BTC` verifier bounty pool. |
| **(6) Violated Invariant** | Bounded per-operator griefing exposure ($\le 0.05\text{ BTC}$) and isolation of the `0.55 BTC` verifier slashing pool (`B_zbtc`). |
| **(7) Explicit Adversary Capabilities** | A single malicious operator `O_bad` observing `k >= 6` unspent `ExitSlotUTXO`s in Bitcoin mempool/blocks, or acting *after* canonical rollup suspension. |
| **(8) Reachable Initial State** | `6` to `20` users hold confirmed unspent `ExitSlotUTXO`s; `O_bad` holds `B_zbtc = 0.60 BTC`. |
| **(16) Final Disposition** | **CONFIRMED** |
| **(17) Confidence & Unresolved Assumptions** | Very High (`95%`). |

**(9) Complete Failure Trace.**

- Because operator suspension occurs strictly inside canonical rollup state—**not inside Bitcoin Script**—Bitcoin consensus cannot revoke `O_bad`'s spending leaf on any already-created `ExitSlotUTXO` [2].
- Within a single Bitcoin block (before `K`-block confirmation or canonical suspension processes grief #1), `O_bad` broadcasts `k = 6` to `20` non-paying spends consuming those exit slots.
- Even *after* `O_bad` is marked `SUSPENDED` in canonical state, `O_bad` retains 100% consensus-valid Bitcoin spending authority over every pre-existing unspent `ExitSlotUTXO` [2].
- At `k = 6`, penalties (`0.06 BTC`) exceed the `0.05 BTC` buffer by `0.01 BTC`; at `k = 20`, overflow reaches `0.15 BTC`, draining the `0.55 BTC` verifier slash pool down to `0.40 BTC` and pushing honest verifier EV at `500 sat/vB` negative (`-0.00833 BTC` at `15 kvB`; `-0.01598 BTC` with CPFP) [2].
- If the STF instead refuses irreversible spends #6+ or caps compensation without restoring `L -> C`, canonical state diverges from Bitcoin L1 or leaves consumed exit slots unresolved.

**(10) Maximum Demonstrated Impact.** Exhaustion of the `0.05 BTC` buffer, erosion of the `0.55 BTC` verifier bounty pool (enabling `R8-N05`), and unstoppable post-suspension griefing of all pre-existing `ExitSlotUTXO`s.

**(11) Reproduction Method.** Executed concurrent grief simulation (`k = 5, 6, 10, 20`) and post-suspension Tapscript spendability check in Python 3.11.8 [2].

**(12) Expected Author Rebuttal.** Users exclude suspended operators when creating new `ExitSlotUTXO`s, and burning `0.20 BTC` of `B_zbtc` on 20 griefs is irrational for the operator.

**(13) Response to Rebuttal.** Neither point prevents concurrent griefing of `6–20` already-existing `ExitSlotUTXO`s in a single block nor post-suspension griefing of slots created before suspension took effect. Furthermore, spending `0.20 BTC` of `B_zbtc` is rationally profitable when it drives honest verifier EV negative immediately prior to a `0.50+ BTC` fraudulent `TakeTx` (`R8-N05`).

**(14) Minimal Viable Remediation.** Hard-partition grief collateral (`0.05 BTC` capped) from verifier slashing rewards so grief penalties can NEVER touch verifier bounties, while restoring victim balances (`L -> C`) unconditionally without touching custody backing `V`; enforce a Bitcoin-level rate limit requiring every operator `ExitSlotUTXO` spend leaf to co-spend a sequential per-operator `OperatorSlotNonceUTXO` (blocking concurrent multi-slot spends in one block), and exclude suspended operators from all newly constructed `ExitSlotUTXO` templates immediately.

**(15) Regression / Conformance Test.** Concurrent `k = 6, 10, 20` grief test [2]: asserts `verifier_bounty` stays constant and victim balances restore unconditionally while preserving `V = C+L+E+R+A+B`.

---

### R8-H02 — Honest Verifier Expected Value Is Overstated and Fails Under Simultaneous Disputes

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) Unique Identifier / (2) Severity** | `R8-H02` / **HIGH** |
| **(3) Exact Specification Version** | zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Immutable Source Reference & Line Numbers** | Part 1 dual-input slashing split (`0.15 BTC` L1 winner bounty / `1.85 BTC` burn / `0.55 BTC` `B_zbtc` non-winner pool across `N = 7` verifiers, `~15 kvB` verifier footprint, `F_chal = 0.40 BTC`, claimed `>= +0.0167 BTC` EV at `500 sat/vB`) [1]. *Exact line numbers pending Gate G7.* |
| **(5) Stated Guarantee** | Even when `k_collude = 6` of `7` verifiers collude with a cheating operator, the lone honest verifier retains strictly positive EV ($\ge +0.0167\text{ BTC}$ at `500 sat/vB`), guaranteeing rational fraud-proof liveness [1]. |
| **(6) Violated Invariant** | Rational verifier incentive compatibility ($\text{EV}_{\text{honest}} > 0$) and liquid escrow feasibility ($\text{Required Liquid BTC} \le F_{\text{chal}}$) under crisis fees and simultaneous disputes. |
| **(7) Explicit Adversary Capabilities** | Collusion between `M` operators (or 1 operator + 6 verifiers racing to capture the `0.15 BTC` L1 winner bounty, relegating the honest verifier to the `0.55 / 6 = 0.091667 zBTC` non-winner share) during $\ge 500\text{ sat/vB}$ fees or a $\ge 10\%$ `zBTC` discount. |
| **(8) Reachable Initial State** | `N = 7` verifiers (`F_chal = 0.40 BTC` each), `M = 3–5` operators, feerate `500–750 sat/vB`, secondary-market `zBTC` trading at a `10%–20%` crisis discount during an active attack. |
| **(16) Final Disposition** | **CONFIRMED** |
| **(17) Confidence & Unresolved Assumptions** | Very High (`98%`). |

**(9) Complete Failure Trace.**

- Four omitted costs destroy the modeled `+0.01667 BTC` margin (`0.091667 - 0.07500`).
- First, each of the `10` verifier dispute steps requires a `153 vB` P2A CPFP child (`+1,530 vB` $\to$ `16.53 kvB = 0.08265 BTC` @ `500 sat/vB`) [2], reducing zero-discount margin to `+0.00902 BTC` (`9.84%` break-even `zBTC` discount) [2].
- Second, adding capital lockup cost for `0.40 BTC` escrow (`10d`) plus the `0.09167 zBTC` reward trapped in a `70d` crisis bank-run queue at `10%` annualized cost (`0.00285 BTC`) trims par Net EV to **`+0.00616 BTC`**—meaning just a **`6.7%` crisis `zBTC` discount** turns Net EV negative (`-0.00300 BTC` at `10%` discount; `-0.01217 BTC` at `20%` discount) [2].
- At `750 sat/vB`, Net EV is **`-0.03516 BTC`** even at par (and breaks even at `537 sat/vB` par with capital cost, or `555 sat/vB` CPFP-only) [2].
- Third, if `M = 5` colluding operators submit `5` simultaneous fraudulent claims in the same `144`-block window, the lone honest verifier must post $5 \times (0.40 + 0.08265) = 2.413\text{ BTC}$ of liquid L1 BTC within 24 hours—$6.0\times$ their `0.40 BTC` budget (or `4.827 BTC` for `10` concurrent disputes) [2].
- Fourth, continuous verifier node, watchtower, and hot-wallet operating expenses earn zero baseline revenue when operators stay honest.

**(10) Maximum Demonstrated Impact.** Rational abandonment by the lone honest verifier under fee spikes, crisis `zBTC` discounts, or simultaneous disputes—allowing unchallenged fraudulent `TakeTx` theft of vault BTC.

**(11) Reproduction Method.** Executed full EV sensitivity matrix ($p_{\text{win}} = 0\dots 1$, `300–750 sat/vB`, `0%–35%` discounts) and simultaneous-dispute liquidity stress test in Python 3.11.8 [2].

**(12) Expected Author Rebuttal.** Burning `1.85 BTC` of the `2.0 BTC` L1 stake deters colluding self-slashing, `Stake_r` limits each operator to one claim per round, and major ecosystem stakeholders run verifiers altruistically to defend their own holdings.

**(13) Response to Rebuttal.**

- Paying verified non-winning challengers in **native Bitcoin L1 BTC** directly out of `Stake_r` (reducing burn from `1.85 BTC` to `0.95 BTC`, while funding up to $7 \times 0.15\text{ BTC} = 1.05\text{ BTC}$ in L1 challenger outputs) keeps colluding self-slashing strictly negative-EV (`-0.95 BTC` net burn) while eliminating `zBTC` crisis-discount reflexivity and raising per-challenger payout by `+64%` (`0.150 BTC` vs. `0.09167 zBTC`).
- Furthermore, `M = 5` distinct colluding operators still trigger `5` simultaneous disputes (`2.413 BTC` needed vs. `0.40 BTC` budgeted), and leaning on altruism contradicts the spec's formal mercenary EV claim.

**(14) Minimal Viable Remediation.** Restructure `DualInputSlashTx` so verified challengers who opened a dispute connector in `[0, 144]` receive **native Bitcoin L1 payouts (`0.15 BTC` each)** from `Stake_r` (with unused challenger slots burned, preserving $\ge 0.95\text{ BTC}$ net cartel burn); budget $10 \times 153\text{ vB}$ CPFP children (`16.53 kvB`) in all EV checks; size verifier liquid reserves to $M \times (F_{\text{chal}} + 0.15\text{ BTC})$ or adopt BitVM3 2-round disputes (`~93 vB` `Disprove` [7]).

**(15) Regression / Conformance Test.** Verifier EV matrix [2]: require `NET_EV > 0` at $p_{\text{win}} = 0$, `750 sat/vB`, `30%` `zBTC` discount, and `16.53 kvB` weight—fails current `zBTC` pool, passes native-L1 `0.15 BTC`/challenger split.

---

### R8-H03 — Private-Fork Economic Security Bound ($0.50 \times K \times \text{Subsidy} > \text{TVL}$) Is Not Proven

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) Unique Identifier / (2) Severity** | `R8-H03` / **HIGH** |
| **(3) Exact Specification Version** | zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Immutable Source Reference & Line Numbers** | Part 2 halving-indexed TVL-scaled confirmation depth `0.50 * K * Subsidy(era) > Cap_TVL` [1]. *Exact line numbers pending Gate G7.* |
| **(5) Stated Guarantee** | Scaling confirmation depth `K` so `0.50 * K * Subsidy(era) > Cap_TVL` provides a proven economic lower bound deterring private-fork and reorg double-spend attacks [1]. |
| **(6) Violated Invariant** | Sound adversarial lower bound on PoW attack cost and canonical-chain verification inside an immutable Bitcoin verifier. |
| **(7) Explicit Adversary Capabilities** | A `>50%` mining coalition (or hashpower renter holding external BTC short hedges) executing a public `K`-block reorg, or a prover presenting an unpublished private `K`-block fork to a non-interactive verifier. |
| **(8) Reachable Initial State** | 2024 halving era (`Subsidy = 3.125 BTC`), `Cap_TVL = 15 BTC` $\to$ `K = 10` blocks (`~1.7h`); `Cap_TVL = 20 BTC` $\to$ `K = 13` blocks (`~2.2h`) [2]. |
| **(16) Final Disposition** | **CONFIRMED** |
| **(17) Confidence & Unresolved Assumptions** | Very High (`95%`). |

**(9) Complete Failure Trace.**

- Under Budish's equilibrium framework (Budish 2022; QJE 2024; Budish, Lewis-Pye & Roughgarden `arXiv:2405.09173`), miners operate near zero-profit equilibrium ($N^* c = d$), and an attacker executing a successful public `K`-block reorg **collects all `K` block subsidies (plus fees) on the winning fork** [3, 42].
- Gross attack cost $(1 + \kappa) K R_{\text{block}}$ minus recovered block rewards $K R_{\text{block}}$ leaves a **net flow cost of only $\kappa \cdot K \cdot R_{\text{block}}$**, where $\kappa \ge 0$ captures attacker cost inefficiency [2, 3].
- For `Cap_TVL = 15 BTC` (`K = 10`, `R = 3.125 BTC`), the specification claims `15.625 BTC` attack cost, whereas Budish net flow cost is just **`1.562 BTC` ($\kappa = 5\%$)**, **`3.125 BTC` ($\kappa = 10\%$)**, or **`7.812 BTC` ($\kappa = 25\%$)**—making a 1.7-hour reorg strictly flow-profitable [2].
- Stock-cost deterrence (ASIC hardware devaluation) holds only conditionally and breaks down under chip gluts, state adversaries, or external short positions [41, 52].
- Moreover, for *unpublished* private forks, an immutable Bitcoin verifier checking only that a prover's chain has `K` valid headers cannot prove *canonicality* unless challengers can submit a **higher-cumulative-chainwork competing header branch** (as formalized in Clementine's Watchtower circuit and BitVM3's variable-difficulty light client) [7, 10].
- This directly echoes Zenon Developer Commons SPV guidance separating cryptographic chainwork from economic attack cost [20, 53].

**(10) Maximum Demonstrated Impact.** Under-sized confirmation depths (`K = 10–13` blocks in the 2024 era) vulnerable to flow-profitable mining-coalition reorgs, and potential acceptance of non-canonical private forks if interactive heaviest-chainwork comparison is omitted.

**(11) Reproduction Method.** Executed halving-indexed `K` schedule (`2024–2036`) and Budish net flow-cost bounds ($\kappa = 5\%\dots 50\%$) in Python 3.11.8 [2].

**(12) Expected Author Rebuttal.** Stock-cost damage to ASIC capital deters public Bitcoin reorgs for a `15 BTC` bridge, and `0.50 * K * Subsidy` specifically bounds an *unpublished* private-fork cost.

**(13) Response to Rebuttal.** Stock-cost deterrence is a conditional economic hypothesis rather than a mathematical lower bound, and an unpublished-fork bound only applies if the verifier explicitly implements interactive heaviest-chainwork fork comparison with variable-difficulty retarget validation. Presenting the formula as a "proven bound" overstates what PoW chainwork guarantees.

**(14) Minimal Viable Remediation.** Reclassify $0.50 \times K \times \text{Subsidy} > \text{Cap\_TVL}$ honestly as a **conditional unpublished-fork heuristic**; include `B_zbtc` in total value at risk (`Cap_TVL + B_zbtc`); enforce a hard minimum floor `K >= 18–36` blocks regardless of era; and specify a Clementine/BitVM3-style interactive heaviest-chainwork dispute check with variable-difficulty validation [7, 10].

**(15) Regression / Conformance Test.** Budish flow-cost calculator plus interactive chainwork fork-choice unit test confirming any higher-cumulative-work competing header branch strictly overrides a lower-work `K`-depth prover claim.

---

### R8-H04 — BIP-431 TRUC Compliance Does Not Guarantee Dispute Completion

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) Unique Identifier / (2) Severity** | `R8-H04` / **HIGH** |
| **(3) Exact Specification Version** | zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Immutable Source Reference & Line Numbers** | Part 1 (`n = 8` BitVMX-CPU, 100% BIP-431 TRUC v3, `301` W-OTS digits `~7.44 kvB <= 10,000 vB`, `20` sequential steps, `[0, 144]` challenge window, `48`-block step timeouts, `T_take = 1,152`, `T_cooldown = 1,296`) [1]. *Exact line numbers pending Gate G7.* |
| **(5) Stated Guarantee** | Keeping every dispute transaction `<= 10,000 vB` under BIP-431 TRUC v3 neutralizes pinning and ensures disputes finish cleanly before `T_take = 1,152`. |
| **(6) Violated Invariant** | Timely dispute completion: an honest challenger must be able to confirm every required response step before its `48`-block timeout and before `T_take = 1,152`. |
| **(7) Explicit Adversary Capabilities** | Malicious prover triggering a dispute during a fee spike ($\ge 500\text{–}1,000\text{ sat/vB}$), exploiting incomplete Core `>= 29.0` relay adoption, running keyless P2A sibling-eviction/mempool-partitioning races, or bribing a `30%` mining subset for brief censorship. |
| **(8) Reachable Initial State** | Active 20-step BitVMX dispute (`10` prover + `10` verifier steps), each step presigned at zero fee with a zero-value P2A ephemeral anchor (`OP_1 0x4e73`). |
| **(16) Final Disposition** | **CONFIRMED** |
| **(17) Confidence & Unresolved Assumptions** | Very High (`95%`). |

**(9) Complete Failure Trace.**

- Four structural policy constraints break the assumption that TRUC compliance equals confirmation certainty.
- First, BIP-431 restricts any unconfirmed TRUC child to **`<= 1,000 vB`** and maximum cluster size 2 with no CPFP carve-out [4].
- Because every `301`-digit W-OTS step is **`~7,440 vB > 1,000 vB`**, **zero unconfirmed step chaining is permitted**—all 20 steps must confirm sequentially on-chain [2].
- Second, zero-value P2A ephemeral dust became standard only in **Bitcoin Core 29.0** (April 2025; Core 28.0 lacks ephemeral dust; Cluster Mempool shipped in Core 31.0 in April 2026) [44, 46, 54].
- These are **relay policy rules, not consensus**: late-2026 reports confirm adoption across nodes and miners is not universal, and miners can disable v3 relay with a one-line change [44, 47, 55, 56].
- Third, $144 + 20 \times 48 = 1,104$ blocks leaves only a **`48`-block (`~8.0h` nominal) buffer** before `T_take = 1,152` [2].
- Under exact Poisson arrivals, $P(48\text{ blocks} < 6.0\text{h}) = 3.20\%$ at `100%` hashrate and **`10.70%` at `110%` hashrate** [2]—a 6-hour fee spike, watchtower outage, or mempool partition on *any single one* of the 10 verifier steps causes instant timeout loss.
- Fourth, each step requires a `153 vB` P2A CPFP child (`+1,530 vB` verifier overhead) backed by pre-confirmed fee-bumping UTXOs [2, 56, 57].

**(10) Maximum Demonstrated Impact.** Single-step timeout forfeiture of `0.40 BTC` verifier escrow plus unchallenged `TakeTx` vault theft.

**(11) Reproduction Method.** Verified BIP-431 rules [4], Bitcoin Core v28–v31 policy specs [44, 47, 56], serialized P2A CPFP child (`204 B / 609 WU / 153 vB`), W-OTS 301-digit tx (`~7,440 vB`), timeline math (`144 + 960 = 1,104`), and Erlang fast-block probabilities in Python 3.11.8 [2].

**(12) Expected Author Rebuttal.** TRUC v3 plus P2A package relay is Bitcoin's strongest anti-pinning stack (adopted in Lightning BOLTs PR `#1228` and LDK `0.2`), and `48` blocks (`~8h`) is ample for automated watchtowers.

**(13) Response to Rebuttal.** Lightning channels require a single force-close plus one HTLC timeout, not **20 consecutive confirmation-gated TRUC steps** where a single failed confirmation loses the entire dispute. Keyless P2A anchors also remain vulnerable to mempool partitioning and replacement cycling across non-uniform miner mempools [44, 55, 56]. TRUC compliance is necessary, not sufficient.

**(14) Minimal Viable Remediation.** Widen per-step timeouts to `>= 72` blocks (`12h`) and final margin to `>= 144` blocks (or migrate to BitVM3's 2-round dispute graph [7]); mandate direct-to-miner out-of-band submission rails alongside Core `>= 29.0` (`31.0` preferred) package relay and pre-split CPFP UTXO pools; include $10 \times 153\text{ vB}$ CPFP fees in all fee budgets.

**(15) Regression / Conformance Test.** Full 20-step Bitcoin Core `v29.0+` `regtest` package-relay test under simulated mempool congestion, sibling eviction, and saturated blocks (Gate G1).

---

### R8-H05 — `RV32IM` Trace Budget ($8^9 = 134.2\text{M}$ Steps) Is Unverified and Mathematically Threatened

Whereas `R8-H04` confirms that Stage 1A's serialized transactions satisfy BIP-431's `10,000 vB` parent cap (while breaking the `1,000 vB` unconfirmed child cap), `R8-H05` exposes an unverified computational bottleneck inside the BitVMX-CPU virtual machine itself: bare `RV32IM` lacks SHA-256 hardware extensions, causing a single full 1 MB stripped Bitcoin block to consume `46%–71%` of the entire $8^9 = 134.2\text{M}$ instruction ceiling [2].

> **Quantitative Summary — TRUC Sizing vs. Bare `RV32IM` Trace Exhaustion (`R8-H04`, `R8-H05`)** [2]
> * **Transaction Sizing:** All Stage 1A transactions fit BIP-431's `10,000 vB` parent cap (`TakeTx = 3,041–4,577 vB`; W-OTS step `~7,440 vB`), but every dispute and `TakeTx` step exceeds the `1,000 vB` unconfirmed child cap, requiring on-chain confirmation after every single step.
> * **`RV32IM` SHA-256 Bottleneck:** Hashing one full 1 MB stripped Bitcoin block (`~28,000` SHA-256 compressions) consumes **`61.6M–95.2M` instructions**—leaving room for at most **`1.41–2.18` blocks** inside the `134.2M` ceiling before any ZK proof or SMT updates.

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) Unique Identifier / (2) Severity** | `R8-H05` / **HIGH** (Implementation Gate & Quantitative Sizing Defect) |
| **(3) Exact Specification Version** | zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Immutable Source Reference & Line Numbers** | Part 1 (`n = 8` `BitVMX-CPU` `RV32IM` bisection, `9` rounds $\to 8^9 = 134,217,728$ steps, `20` total steps) [1, 6]. *Exact line numbers pending Gate G7.* |
| **(5) Stated Guarantee** | Nine 8-way bisection rounds (`134,217,728` `RV32IM` trace positions) suffice to execute the disputed Stage 1A verifier inside BitVMX-CPU [1]. |
| **(6) Violated Invariant** | Bounded completeness: worst-case compiled `RV32IM` execution trace length (including BitVMX negative initialization steps `-m..-1` [6]) must strictly satisfy $T_{\max} \le 8^9 = 134,217,728$ on all valid and adversarial inputs. |
| **(7) Explicit Adversary Capabilities** | Any adversary disputing a claim spanning full 1 MB stripped Bitcoin blocks, dense transaction counts, or worst-case proof inputs. |
| **(8) Reachable Initial State** | Routine Bitcoin mainnet blocks (`~1,000,000` stripped bytes, `~3,500` transactions per block) during a reimbursement dispute. |
| **(16) Final Disposition** | **CONFIRMED (IMPLEMENTATION GATE)** |
| **(17) Confidence & Unresolved Assumptions** | Very High (`95%` on raw block-scanning impossibility inside $8^9$; pure Groth16-only guest cycle count remains an open empirical measurement gate). |

**(9) Complete Failure Trace.**

- Bare `RV32IM` (as used in BitVMX-CPU [6]) has no SHA-256 (`Zknh`), bit-rotate (`Zbb`), or elliptic-curve pairing extensions (unlike custom zkVM precompiles such as OpenVM's BN254/SHA-256 ISA extensions [58]); each 32-bit rotate takes three instructions (`SRLI`, `SLLI`, `OR`).
- Consequently, a single 64-byte SHA-256 compression consumes $\ge 2,200$ instructions (hand-unrolled lower bound) to `~3,400` instructions (compiled Rust/C `RV32IM`) [2].
- Hashing **one** full 1 MB stripped Bitcoin block (`~28,000` SHA-256 compressions across tx double-hashes and Merkle nodes) requires **`61.6M` to `95.2M` `RV32IM` instructions**—meaning $8^9 = 134.2\text{M}$ steps accommodates only **`1.41–2.18` full blocks** [2].
- Even if the `RV32IM` guest offloads raw block scanning into an off-chain SNARK and verifies strictly a BN254 Groth16 wrap, general RISC Zero RV32IM workloads routinely reach `167 million` cycles [59], and the specification supplies **zero** compiled ELF binary, zero deterministic worst-case input bound, and zero measured trace.
- Exceeding $8^9$ by even a single instruction breaks the fixed-depth presigned bisection graph irreversibly.

**(10) Maximum Demonstrated Impact.** Non-functional BitVMX-CPU dispute verifier: either honest claims cannot terminate inside $8^9$ or malicious claims overflowing the trace ceiling evade disproval.

**(11) Reproduction Method.** Derived `RV32IM` SHA-256 compression lower bounds and block-hashing step counts in Python 3.11.8 [2], cross-checked against BitVMX's $m = n^l$ trace architecture [6].

**(12) Expected Author Rebuttal.** BitVMX-CPU executes only a compact wrapped Groth16 verifier for `vk_STF` (not raw Bitcoin block scanning), which fits comfortably under `134M` `RV32IM` instructions.

**(13) Response to Rebuttal.**

- That claim is plausible *only* if raw block scanning occurs strictly inside the off-chain SNARK, public inputs to `vk_STF` are strictly constant-size ($O(1)$) and authenticated against Bitcoin L1 without full-block hashing in `RV32IM`, and an actual compiled `RV32IM` ELF binary is benchmarked across worst-case inputs proving `init_steps + exec_steps < 134,217,728`.
- Until that binary exists and is measured, $8^9$ is an unproven assertion.

**(14) Minimal Viable Remediation.** Specify the exact `RV32IM` guest boundary explicitly; publish a reproducible compiled `RV32IM` ELF binary plus worst-case trace proof maintaining $\ge 2\times$ headroom below $n^l$; if measured cycles exceed `~100M`, expand to $l = 10$ ($8^{10} = 1.074 \times 10^9$ steps, +2 dispute steps) or supersede BitVMX-CPU with BitVM3 garbled circuits [7].

**(15) Regression / Conformance Test.** Deterministic `RV32IM` emulator CI gate executing worst-case adversarial inputs and asserting `init_steps + exec_steps <= 0.5 * (n ** l)` (Gate G2).

---

### R8-H06 — Presigned Graph Data Availability vs. 104-Byte On-Chain Certificates

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) Unique Identifier / (2) Severity** | `R8-H06` / **HIGH** |
| **(3) Exact Specification Version** | zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Immutable Source Reference & Line Numbers** | Part 1 deposit ceremony (`104`-byte on-chain certificate, deleted ephemeral keys, off-chain presigned BitVMX transaction DAG per vault) [1, 6]. *Exact line numbers pending Gate G7.* |
| **(5) Stated Guarantee** | Deleted-key vaults remain spendable for honest reimbursement and slashable against fraud via their presigned BitVMX transaction graphs. |
| **(6) Violated Invariant** | Durable custody-critical data availability: every presigned transaction needed for reimbursement (`KickoffTx`, `TakeTx`) and fraud enforcement (`ChallengeTx`, `BisectionTx`, `DisproveTx`, `SlashTx`) must remain retrievable indefinitely after ephemeral key deletion. |
| **(7) Explicit Adversary Capabilities** | Storage loss, ransomware, operational failure, or deliberate withholding of presigned graph blobs after ephemeral keys are destroyed. |
| **(8) Reachable Initial State** | `45–60` live vaults (`15–20 BTC` TVL), modeled conservatively at `150–250` presigned transactions/vault $\times$ `2.5–4.0 KB` average (`16.09–57.22 MB` off-chain data vs. `4.57–6.09 KiB` of `104`-byte on-chain certificates) [2]. |
| **(16) Final Disposition** | **CONFIRMED** |
| **(17) Confidence & Unresolved Assumptions** | Very High (`95%`; exact presigned tx count/byte size per vault is modeled pending raw Part 1 schema check under Gate G7). |

**(9) Complete Failure Trace.**

- Once ephemeral setup keys are deleted, the `104`-byte on-chain certificate proves only *historical existence* of a commitment—not ongoing availability.
- If operators lose local copies of `TakeTx` or `KickoffTx` signatures for a vault, nobody can re-sign them and the vault BTC is **permanently burned (`R8-C06`)**.
- Conversely, if the lone honest verifier loses (or never receives complete replication of) the presigned `Challenge`/`Disprove` graph, they cannot disprove a fraudulent `TakeTx`, allowing uncontested vault theft.

**(10) Maximum Demonstrated Impact.** Permanent BTC burn (lost reimbursement branch) or uncontested theft (lost fraud-proof branch) across every vault with missing presigned blobs.

**(11) Reproduction Method.** Quantified modeled off-chain custody-critical storage footprint (`16.09–57.22 MB`) versus on-chain certificates (`4.57–6.09 KiB`) in Python 3.11.8 [2].

**(12) Expected Author Rebuttal.** Every operator, verifier, and depositor checks and stores the complete presigned bundle locally prior to broadcast, and mirrors can live on S3 or IPFS.

**(13) Response to Rebuttal.** Informal backup recommendations are not a protocol-level DA guarantee. Without a canonical bundle format, a mandatory **pre-broadcast public archival replication check** (confirming all `N = 7` verifiers and public mirrors have verified 100% of signatures before the depositor broadcasts `DepositTx`), and periodic retrievability audits, silent corruption or selective withholding remains a fatal custody vector.

**(14) Minimal Viable Remediation.** Specify a deterministic canonical archive format (`zbtc-vault-bundle-v1`) packaging every presigned transaction, W-OTS/Lamport public key, Taproot control block, and leaf script; mandate content-addressed publication to $\ge 3$ independent public mirrors (including Zenon Sentinel storage [34], IPFS, and public HTTP/Git archives) with cryptographic verification by all `N` verifiers *prior* to depositor broadcast and key deletion.

**(15) Regression / Conformance Test.** Disaster-recovery drill (Gate G5): wipe all private operator databases and verify 100% reconstruction of both reimbursement and slashing transactions solely from public `zbtc-vault-bundle-v1` mirrors plus Bitcoin headers.

---

### R8-H07 — Stage 0 PTLC and Lightning HTLC Timing Failure and Refund-Race Exposure

Exact Erlang/Gamma arrival distributions prove that sizing Zenon's PTLC expiration (`T_znn = 30h`) against the *mean* duration of 66–72 Bitcoin blocks under a $2.3\times$ slowdown ignores Poisson variance, causing timelock inversion `22.34%` of the time right at the specification's own $2.3\times$ design benchmark [2].

> **Quantitative Summary — Erlang/Gamma Timelock Inversion Probabilities (`R8-H07`)** [2]
> * **At `43.48%` hashrate ($2.3\times$ slowdown benchmark):** $P(T_{66} > 30\text{h}) = 7.085\%$ ($p_{99} = 33.10\text{h}$); **$P(T_{72} > 30\text{h}) = 22.337\%$** ($p_{99} = 35.72\text{h}$, $p_{99.9} = 38.75\text{h}$).
> * **At `50%` hashrate ($2.0\times$ slowdown):** $p_{99}(T_{72}) = 31.07\text{h}$, already breaching the `30h` Zenon expiry wall.
> * **At `35%` hashrate:** Failure probability surges to **`85.739%`**.
> * **Outbound LN HTLC (`36` blocks vs. `6.00h` nominal):** Fails **`47.783%` of the time even at `100%` normal hashrate** ($p_{99} = 8.57\text{h}$; $p_{99.9} = 22.01\text{h}$ at $2.3\times$ slowdown).

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) Unique Identifier / (2) Severity** | `R8-H07` / **HIGH** |
| **(3) Exact Specification Version** | zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Immutable Source Reference & Line Numbers** | Part 3 Stage 0 hardened PTLC (`>= 72`-blk CSV, intended claim `<= h_conf + 66`, `T_znn = 108,000 s` = `30h` vs. $2.3\times$ slow blocks) and outbound LN HTLC (`hashType = 1`, $\Delta_{\text{safety}} = 36$ blks) [1]; verified against `go-zenon` PR `#138` (`dev @ c64ed62`, `45e1bbb`) [5]. *Exact Part 3 line numbers pending Gate G7.* |
| **(5) Stated Guarantee** | Stage 0 PTLC and Lightning HTLC swaps remain non-custodially atomic even under a $2.3\times$ Bitcoin block slowdown [1]. |
| **(6) Violated Invariant** | Cross-chain timelock monotonicity ($T_{\text{inner refund}} < T_{\text{outer refund}}$ with overwhelming probability) and cryptographic enforcement of claim deadlines. |
| **(7) Explicit Adversary Capabilities** | A malicious swap counterparty exploiting either a late adaptor Bitcoin claim racing the depositor's refund post-`h_conf + 72` after Zenon expiry, or a hashrate slowdown ($\le 50\%$ HR) / fee spike delaying BTC block confirmation past `30h`. |
| **(8) Reachable Initial State** | Live Stage 0 BTC$\leftrightarrow$ZNN PTLC swap (`72`-blk BTC CSV, `30h` Zenon expiry) or outbound LN HTLC ($\Delta_{\text{safety}} = 36$ blks). |
| **(16) Final Disposition** | **CONFIRMED** |
| **(17) Confidence & Unresolved Assumptions** | Very High (`99%`). |

**(9) Complete Failure Trace.**

- Two independent failure modes break unconditional atomicity.
- First (**Wallet-Enforced vs. Consensus-Enforced Upper Bound**), `72 OP_CHECKSEQUENCEVERIFY` sets a *lower bound* on the depositor's Bitcoin refund—it does **not** disable the counterparty's adaptor claim path.
- Even at 100% normal hashrate, if the depositor's refund wallet is offline or under-fees at block `72`, the counterparty waits until `T_znn = 30h`, reclaims ZNN on Zenon, and *then* broadcasts their Bitcoin adaptor claim at block `73+` (outbidding any late refund via RBF), stealing both legs.
- Second (**Poisson Variance Inversion**), evaluating exact Gamma/Erlang distributions at the spec's own $2.3\times$ slowdown (`43.48%` HR, `23.0 min/blk`) yields $P(T_{66} > 30\text{h}) = 7.085\%$ and **$P(T_{72} > 30\text{h}) = 22.337\%$**—meaning over 1 in 5 swaps invert safety at $2.3\times$ slowdown (`85.739%` at `35%` HR; $p_{99} = 31.07\text{h}$ even at `50%` HR) [2].
- Likewise, using nominal `600 s/blk` for outbound LN HTLC $\Delta_{\text{safety}} = 36$ blocks (`6.00h`) fails **`47.783%` of the time even at 100% normal hashrate** [2].
- Because `go-zenon` PR `#138` properly pins PTLC receive expiry to the confirming momentum (`45e1bbb`) [5], this failure stems purely from cross-chain timelock math and non-exclusive Bitcoin refund races.

**(10) Maximum Demonstrated Impact.** Complete double-claim theft (loss of both BTC and ZNN legs) with `22.34%` probability at the spec's own $2.3\times$ benchmark, or via late post-CSV refund races at normal hashrate.

**(11) Reproduction Method.** Exact `scipy.stats.gamma` Erlang tail probabilities and percentiles executed in Python 3.11.8 [2].

**(12) Expected Author Rebuttal.** Every PoW-to-wall-clock HTLC/PTLC swap is conditionally atomic under bounded latency, users should refund immediately at block 72, and $2.3\times$ matches the 2021 historical peak slowdown.

**(13) Response to Rebuttal.**

- Even accepting conditional atomicity and the $2.3\times$ benchmark, setting `T_znn = 30h` against $\text{mean}(T_{72}) = 27.6\text{h}$ leaves a `22.34%` statistical failure rate.
- Covering $p_{99.9}(T_{72} \mid 2.3\times) = 38.75\text{h}$ plus a 9-hour refund buffer requires **`T_znn >= 48h`**, and LN HTLCs (`36` blks) require `>= 24h` instead of nominal `6h` [2].
- Conditional atomicity must be stated explicitly rather than implied as deterministic.

**(14) Minimal Viable Remediation.** Increase Stage 0 `T_znn` from `30h` to **`>= 48h`** (`172,800 s`); replace nominal `600s` LN HTLC margins with $p_{99.9}$ slowdown-adjusted windows (`>= 24h` for 36 BTC blocks); require automated high-fee RBF refund watchtowers firing at `h_conf + 72`; and explicitly document Stage 0 atomicity as *conditional on bounded chain progress and timely refund broadcast*.

**(15) Regression / Conformance Test.** Statistical CI check [2]: assert $P(T_{\text{csv}} + T_{\text{refund\_buf}} > T_{\text{znn}} \mid \text{HR} = 43.48\%) < 0.001$ (fails at `30h` with `22.34%`; passes at `48h`).

---

### R8-H08 — Immutable Verifier (`vk_STF`) Failure and Unrecoverable Legacy Vaults

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) Unique Identifier / (2) Severity** | `R8-H08` / **HIGH** (Implementation Gate & Disclosed Tradeoff) |
| **(3) Exact Specification Version** | zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Immutable Source Reference & Line Numbers** | Part 1 / Part 5 (`vk_STF` hard-pinned immutably on Bitcoin L1; `SporkAddress` cannot spend BTC; Stage 2 clean non-commingled `zBTC_v2`) [1]. *Exact line numbers pending Gate G7.* |
| **(5) Stated Guarantee** | Immutable `vk_STF` eliminates governance capture while Stage 2 supports upgrades via clean non-commingled `zBTC_v2` [1]. |
| **(6) Violated Invariant** | Graceful fault recovery: discovery of a soundness, completeness, consensus-parsing, cryptographic, or relay-policy bug must not silently drain or permanently strand BTC locked in live `zBTC_v1` vaults. |
| **(7) Explicit Adversary Capabilities** | Discovery of any zero-day bug in the ZK circuit (`vk_STF`), `RV32IM` binary, Bitcoin SegWit/Taproot parser, or Bitcoin Core relay rules after `zBTC_v1` holds live TVL. |
| **(8) Reachable Initial State** | `15–20 BTC` locked in `zBTC_v1` deleted-key vaults when a verifier defect is discovered. |
| **(16) Final Disposition** | **CONFIRMED (IMPLEMENTATION GATE & DISCLOSED TRADEOFF)** |
| **(17) Confidence & Unresolved Assumptions** | Very High (`95%`). |

**(9) Complete Failure Trace.**

- Under a **soundness bug**, an attacker generates a forged proof satisfying the buggy immutable `vk_STF` to authorize fraudulent `TakeTx` spends; honest verifiers run the identical buggy `vk_STF` and cannot disprove it, draining up to `100%` of `zBTC_v1` TVL.
- Under a **completeness or consensus-parsing bug**, a valid Bitcoin mainnet edge case causes `vk_STF` to reject legitimate reimbursements; honest fronting halts and `100%` of `zBTC_v1` vaults lock permanently (`R8-C06`).
- Launching `zBTC_v2` leaves every satoshi inside `zBTC_v1` completely untouched.
- Under a **Bitcoin relay-policy shift**, automated P2P propagation of presigned P2A/TRUC transactions fails, requiring direct-to-miner out-of-band rails.

**(10) Maximum Demonstrated Impact.** Unstoppable theft (soundness bug) or permanent burn (completeness bug) of `100%` of active `zBTC_v1` vaults, with zero governance rescue path permitted by Guardrail 1.

**(11) Reproduction Method.** Architectural failure-mode audit of hard-pinned `vk_STF` paired with deleted-key Taproot vaults [1].

**(12) Expected Author Rebuttal.** Immutability prevents governance capture (Guardrail 1), small `Cap_TVL` (`15–20 BTC`) bounds blast radius, and clean `zBTC_v2` isolates future deposits.

**(13) Response to Rebuttal.** Bounded TVL limits blast radius *only* when paired with formal verification, differential consensus fuzzing, graduated TVL ramps, and a defined non-custodial voluntary unwind procedure—making pre-mainnet verification an existential deployment gate rather than optional polish.

**(14) Minimal Viable Remediation.** Without adding any custodial committee: mandate graduated TVL ramps (`2 -> 5 -> 15 BTC`) gated on formal verification of `vk_STF` plus Bitcoin Core differential consensus fuzzing (Gate G4); specify a **non-custodial voluntary unwind protocol** (circuit-breaker halting new deposits on anomaly while operators drain existing vaults via normal fronting if completeness holds); and state explicitly that soundness or completeness bugs in immutable `vk_STF` are unpatchable for live vaults.

**(15) Regression / Conformance Test.** Full Bitcoin Core `tx_valid`/`tx_invalid`, SegWit/Taproot, and CVE-2012-2459 differential fuzz suite executed against the frozen `vk_STF` guest before mainnet launch (Gate G4).

---

### R8-N01 — Rational Operator Bank-Run Discount Extortion and Self-Fronting Arbitrage (Neon Independent Finding)

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) Unique Identifier / (2) Severity** | `R8-N01` / **HIGH** |
| **(3) Exact Specification Version** | zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Immutable Source Reference & Line Numbers** | Part 1 (`M = 3–5` operators, `2.20–3.00 BTC` fronting float, `T_cooldown = 1,296` blks, `~65–72d` 100% bank-run duration) [1, 2]. *Exact line numbers pending Gate G7.* |
| **(5) Stated Guarantee** | Rational profit-maximizing operators provide continuous fronting liveness during a 100% bank run, draining `15–20 BTC` TVL in `~65–72` days [1]. |
| **(6) Violated Invariant** | Incentive compatibility of honest par-value fronting during liquidity stress. |
| **(7) Explicit Adversary Capabilities** | Purely **rational**, non-slashable operators acting strictly in their economic self-interest during a bank run (plus optional challenge griefing to stretch queue times). |
| **(8) Reachable Initial State** | `TVL = 20.0 BTC`, `M = 5` operators with `3.00 BTC` aggregate fronting float (`0.60 BTC` each), 100% bank run requiring `7` cycles (`63–72d` at `T_cooldown = 1,296` blks), causing secondary-market `zBTC` to trade at a `15%` discount (`0.85 BTC`) [2]. |
| **(16) Final Disposition** | **CONFIRMED** |
| **(17) Confidence & Unresolved Assumptions** | Very High (`95%`). |

**(9) Complete Failure Trace.**

- Under honest par fronting at a `0.3%` fronting fee, operators earn **`0.060 BTC`** total across the entire `20.0 BTC` bank run [2].
- However, refusing to front for strangers is **non-slashable** in Stage 1A.
- Rational operators therefore pause par fronting for retail queues, use their liquid float to purchase discounted `zBTC` on secondary markets at `0.85 BTC` (`17.0 BTC` cumulative outlay across cycles), submit their own `ExitSlotUTXO`, self-front BTC to themselves, and claim `20.0 BTC` in vault reimbursements across 7 cycles—pocketing **`3.000 BTC` net profit ($50.0\times$ the honest fee)** with zero slashing risk [2].
- Worse, issuing fraudulent challenges on rival operators adds `+1,104` blocks per cycle, stretching the honest 63-day run to **`116.7` days** and deepening the secondary-market discount [2].

**(10) Maximum Demonstrated Impact.** Rational `10%–30%+` wealth extraction from exiting retail holders to operators during every liquidity crunch, turning the 65–72 day queue into a self-reinforcing de-peg mechanism.

**(11) Reproduction Method.** Executed 7-cycle bank-run profit and challenge-stretching simulation in Python 3.11.8 [2]: `Honest 0.3% fee = 0.060 BTC vs. Rational 15%-discount self-fronting = 3.000 BTC (50.0x incentive to pause par exits!)`; grief-stretched duration `116.7d`.

**(12) Expected Author Rebuttal.** Competition among `M = 3–5` independent operators keeps fronting alive at par because rival operators undercut any operator who pauses.

**(13) Response to Rebuttal.** During a 100% bank run, every operator's `0.60 BTC` float is already 100% capacity-constrained from Cycle 1 onward—no rival has spare float to undercut the others, and *every* operator individually earns $50\times$ more per cycle by self-fronting discounted market `zBTC` than by servicing retail FIFO exits at par.

**(14) Minimal Viable Remediation.** Enforce strict **oldest-`PendingExit` timestamp priority** for reimbursement credit eligibility so newly submitted self-fronting exits cannot jump ahead of older waiting retail exits; shorten `T_cooldown` dramatically (e.g., BitVM3 2-round disputes cutting `T_take` to `~144–288` blocks and full bank-run duration from `~70d` to `~8–16d` [7]); and enable open permissionless fronting-credit bidding (`ExitSlotUTXO` Dutch auctions) to break the `M = 3–5` oligopoly.

**(15) Regression / Conformance Test.** Multi-operator bank-run game-theory simulator confirming that oldest-`PendingExit` reimbursement priority plus shortened `T_cooldown` eliminates queue-jumping self-fronting arbitrage.

---

### R8-N05 — Coupled `B_zbtc` Double-Role Exploit: Pre-Theft Griefing Drains Verifier Bounties (Neon Independent Finding)

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) Unique Identifier / (2) Severity** | `R8-N05` / **HIGH** (Coupled escalation of `R8-H01` + `R8-H02`; kept High to avoid Critical count inflation) |
| **(3) Exact Specification Version** | zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Immutable Source Reference & Line Numbers** | Part 1 & Part 3 (`B_zbtc = 0.60 BTC`/lane shared across `0.05 BTC` grief buffer + `0.55 BTC` non-winning verifier slashing pool) [1]. *Exact line numbers pending Gate G7.* |
| **(5) Stated Guarantee** | `B_zbtc = 0.60 BTC` cleanly separates grief compensation (`0.05 BTC`) from honest verifier anti-theft bounties (`0.55 BTC`) [1]. |
| **(6) Violated Invariant** | Orthogonality between exit-slot griefing penalties and fraud-proof verifier challenge incentives. |
| **(7) Explicit Adversary Capabilities** | A malicious operator `O_bad` planning a fraudulent `TakeTx` (or colluding with `6` verifiers) during a `500 sat/vB` fee regime. |
| **(8) Reachable Initial State** | `20` pending `ExitSlotUTXO`s active on Bitcoin L1; `O_bad` holds `B_zbtc = 0.60 BTC`. |
| **(16) Final Disposition** | **CONFIRMED** |
| **(17) Confidence & Unresolved Assumptions** | Very High (`98%`). |

**(9) Complete Failure Trace.**

- Rather than submitting a fraudulent `TakeTx` directly while `B_zbtc_slash = 0.55 BTC` (where honest verifier EV is marginally positive `+0.00902 BTC` with CPFP), `O_bad` **first** executes `20` concurrent non-paying `ExitSlotUTXO` spends in one block (`R8-H01`), burning `0.20 BTC` from `B_zbtc` (`0.05 BTC` grief buffer + `0.15 BTC` overflow into `B_zbtc_slash`, leaving `0.40 BTC`).
- At `0.40 / 6 = 0.06667 zBTC`, honest verifier EV collapses to **`-0.01598 BTC`** (`500 sat/vB`, CPFP-adjusted) even at `0%` `zBTC` discount [2]—neutralizing mercenary challenge incentives immediately before `O_bad` attempts vault theft.

**(10) Maximum Demonstrated Impact.** Deliberate pre-theft destruction of rational honest verifier EV via concurrent exit-slot griefing.

**(11) Reproduction Method.** Executed coupled grief-to-EV model in Python 3.11.8 [2]: `k = 20 -> slash_pool_left = 0.40 BTC, EV(15kvB) = -0.00833 BTC, EV(CPFP) = -0.01598 BTC`.

**(12) Expected Author Rebuttal.** The operator still forfeits `0.20 BTC` of `B_zbtc` and risks `2.0 BTC` L1 stake if an altruistic verifier challenges anyway.

**(13) Response to Rebuttal.** Falling back on altruism undermines the specification's formal mercenary-verifier security proof. Completely decoupling grief collateral from native-L1 verifier payouts (`R8-H02`) eliminates this coupled attack cleanly.

**(14) Minimal Viable Remediation.** Hard-partition `B_grief` (`0.05 BTC` capped) from verifier challenge bounties (moved to native Bitcoin L1 `Stake_r` payouts per `R8-H02`); grief penalties must never debit verifier rewards.

**(15) Regression / Conformance Test.** Combined grief + dispute EV unit test [2]: verify `verifier_l1_bounty` remains invariant across `k = 1..100` concurrent grief spends.

---

## 8. Medium Findings

Nine Medium-severity findings address every remaining secondary concern from economic sustainability and operational friction to SPV consensus filters and `go-zenon` mainnet readiness. (Incomplete typed state-diff DA encodings are consolidated into `R8-C05` Vector 3 to prevent inflating finding counts.) Each finding below includes all 17 mandatory evidentiary fields.

### R8-M01 — Optional Batch Incentives vs. Mandatory Bitcoin L1 DA Costs (Feeless DA Griefing / `R8-N04`)

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) ID / (2) Severity / (3) Version** | `R8-M01` (`R8-N04`) / **MEDIUM** (Economic Liveness Defect) / zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Source Ref & Lines** | Part 2 (`0x02` complete mutated-leaf DA on Bitcoin L1) & Part 3 (feeless `AccountBlock.Data` sequencer, `~14` refundable QSR, `0` sat BTC fee) [1]. *Exact lines pending Gate G7.* |
| **(5) Stated Guarantee / (6) Violated Invariant** | Sustained feeless Zenon transfers with mandatory canonical Bitcoin L1 DA / Violates cost symmetry (zero marginal user cost vs. unbounded mandatory L1 DA fee burn). |
| **(7) Adversary / (8) Initial State** | Spammer fusing `~14` refundable QSR / Active feeless Zenon sequencer with optional batcher incentives. |
| **(16) Disposition / (17) Confidence** | **CONFIRMED** / Very High (`98%`). |

**(9) Complete Failure Trace & (10) Max Impact.**

- A spammer sprays `1-sat` `zBTC` transfers to fresh destination addresses at `4.4–8.8 tx/s`.
- Mandatory `0x02` mutated-leaf DA (`~40 witness B = 10 vB/leaf`) consumes `3.80–7.60 MvB/day` (`2.64%–5.28%` of **all Bitcoin blockspace**), costing batchers **`1.90–3.80 BTC/day` at `50 sat/vB`** (`7.60–15.21 BTC/day` at `200 sat/vB`) [2].
- Uncompensated batchers halt immediately, forcing legitimate users onto paid Bitcoin L1 forced inclusion (`0x00..0x07`).

**(11) Reproduction, (12–13) Rebuttal & Response, (14–15) Remediation & Test.**

Executed L1 DA cost matrix (`1.0` to `1,050 tx/s`) in Python 3.11.8 [2].

**Rebuttal:** *"Batchers drop spam off-chain and net repeated transfers."*

**Response:** off-chain filtering *is* sequencer censorship, and transfers to unique addresses cannot be netted in mutated-leaf DA.

**Remediation:** enforce an explicit per-epoch new-leaf creation rate limit / refundable micro-fee (`100–500 sats` `zBTC` per new SMT account leaf) plus explicit batcher fee funding; regression test verifying `100,000` 1-sat spam transfers remain strictly bounded in L1 vB/day.

---

### R8-M02 — Stale-Root Batch Rejection and Uncompensated L1 Publication Fee Losses

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) ID / (2) Severity / (3) Version** | `R8-M02` / **MEDIUM** / zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Source Ref & Lines** | Part 2 permissionless `0x02` batch submission and canonical Bitcoin block ordering [1]. *Exact lines pending Gate G7.* |
| **(5) Stated Guarantee / (6) Violated Invariant** | Permissionless batching without sequencer centralization / Violates incentive compatibility for competing batchers. |
| **(7) Adversary / (8) Initial State** | Two competing honest batchers (`B1`, `B2`) or a front-running batcher / Both build valid `0x02` batches against identical pre-state root `S_t`. |
| **(16) Disposition / (17) Confidence** | **CONFIRMED** / High (`90%`). |

**(9) Complete Failure Trace & (10) Max Impact.** `B1` and `B2` both broadcast valid `0x02` batches for `S_t` in the same Bitcoin block. Bitcoin mines both (charging L1 fees to both), but the canonical STF advances state on `B1` (`S_t -> S_{t+1}`) and rejects `B2` as stale-root, burning `100%` of `B2`'s L1 BTC fees. Economic attrition drives permissionless batching into a single monopolistic sequencer.

**(11) Reproduction, (12–13) Rebuttal & Response, (14–15) Remediation & Test.**

Source-derived protocol trace consistent with rollup L1 race-condition literature.

**Rebuttal:** *"L1 forced inbox preserves liveness even with one batcher."*

**Response:** true for safety, but stale-root fee burn breaks permissionless feeless batching economics.

**Remediation:** assign deterministic time-slotted batcher priority (`hash(btc_block_hash) mod K_batchers`) or require `0x02` batches to co-spend a single chained `SequencerTokenUTXO` so Bitcoin consensus confirms at most one batch per block; regression test checking two simultaneous batch broadcasts incur zero double fee burn.

---

### R8-M03 — Priority Selection `H(exitId || r) mod M` Repeats Dead Operators (`20%` Collision Rate)

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) ID / (2) Severity / (3) Version** | `R8-M03` / **MEDIUM** / zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Source Ref & Lines** | Part 3 exit priority selection `H(exitId \|\| r) mod M` across retry rounds `r`. *Exact lines pending Gate G7.* |
| **(5) Stated Guarantee / (6) Violated Invariant** | Retry windows rotate promptly away from offline operators / Violates distinctness of sequential operator assignments. |
| **(7) Adversary / (8) Initial State** | No malice required / `M = 5` (or `M = 3`) operators with one operator offline during exit retry rounds `r = 0, 1, 2`. |
| **(16) Disposition / (17) Confidence** | **CONFIRMED** / Very High (`99%`). |

**(9) Complete Failure Trace & (10) Max Impact.** Independent modular hashing re-selects the identical offline operator on retry `r = 1` with exact probability $1/M = 20.0\%$ (`33.3%` for `M = 3`), and selects the same dead operator three times consecutively `4.0%` of the time (`11.1%` for `M = 3`), needlessly doubling or tripling exit latency [2].

**(11) Reproduction, (12–13) Rebuttal & Response, (14–15) Remediation & Test.**

Executed 10,000-trial collision harness in Python 3.11.8 (`P(op_r1 == op_r0) = 20.08%`, `P(r0 == r1 == r2) = 3.95%`) [2].

**Rebuttal:** *"Any operator can front once priority windows expire."*

**Response:** a 1-line fix removes `20%–33%` of dead-operator delay cleanly.

**Remediation:** replace with cyclic permutation `(H(exitId) + r) mod M` or Fisher-Yates shuffle seeded by `H(exitId)`; unit test asserting all `M` operators appear exactly once across `r = 0..M-1`.

---

### R8-M04 — Stranded Per-Operator Reimbursement Credits Below Minimum Vault Denomination (`0.25 BTC`)

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) ID / (2) Severity / (3) Version** | `R8-M04` / **MEDIUM** / zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Source Ref & Lines** | Part 1 discrete `{0.50, 0.25, 0.25}` BTC vaults & Part 3 per-operator `R[op]` reimbursement accounting [1]. *Exact lines pending Gate G7.* |
| **(5) Stated Guarantee / (6) Violated Invariant** | Honest operators fronting arbitrary exits recover 100% of fronted BTC / Violates full recoverability for fractional residuals `< 0.25 BTC`. |
| **(7) Adversary / (8) Initial State** | Routine retail exits / `M = 5` operators each front `0.20 BTC` (`1.00 BTC` total fronted) while minimum vault size is `0.25 BTC`. |
| **(16) Disposition / (17) Confidence** | **CONFIRMED** / Very High (`98%`). |

**(9) Complete Failure Trace & (10) Max Impact.** Because every discrete vault requires `>= 0.25 BTC` of credit, **`0` of `5` operators** can claim a vault [2]. Up to $M \times 0.24999999 = 1.25\text{ BTC}$ (`42%–57%` of the entire `2.20–3.00 BTC` fronting float) becomes trapped in unclaimable residuals—permanently stranding retiring operators during cohort wind-down.

**(11) Reproduction, (12–13) Rebuttal & Response, (14–15) Remediation & Test.**

Executed in Python 3.11.8 (`5 ops * 0.20 BTC -> 0/5 reimbursable; max stranded = 1.250000 BTC`) [2].

**Rebuttal:** *"Operators simply front one more exit to reach 0.25 BTC."*

**Response:** fails during cohort wind-down or low exit volume when retiring.

**Remediation:** add a canonical STF transition `TransferCredit(from_op, to_op, amt)` (or allow `R[op] -> C[op]` conversion into liquid `zBTC`) so operators consolidate residuals to unlock `0.25 BTC` vaults; regression test proving $5 \times 0.20\text{ BTC}$ consolidates cleanly into $4 \times 0.25\text{ BTC}$ claims (`0` stranded).

---

### R8-M05 — Dust Restrictions and Retail Sub-Vault Stranding on Arbitrary-Amount Withdrawals

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) ID / (2) Severity / (3) Version** | `R8-M05` / **MEDIUM** / zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Source Ref & Lines** | Part 1 & Part 3 arbitrary-amount partial withdrawal (`Mike` scenario, `ExitSlotUTXO`) [1]. *Exact lines pending Gate G7.* |
| **(5) Stated Guarantee / (6) Violated Invariant** | Arbitrary-amount partial L1 redemption / Violates Bitcoin Core standardness dust bounds (`dustRelayFee = 3 sat/vB`) and retail direct-claim viability. |
| **(7) Adversary / (8) Initial State** | Sub-dust withdrawal requests or fragmented retail holdings (`100` holders $\times$ `0.15 BTC` = `15.0 BTC` TVL). |
| **(16) Disposition / (17) Confidence** | **CONFIRMED** / Very High (`95%`). |

**(9) Complete Failure Trace & (10) Max Impact.**

- Bitcoin Core rejects standard outputs below `546 sats` (P2PKH), `294 sats` (P2WPKH), `330 sats` (P2TR), and `240 sats` (standalone P2A) [2, 43, 60], leaving unvalidated sub-dust `ExitSlotUTXO`s unfulfillable in `PendingExits`; at `50–500 sat/vB`, exits under `~0.001–0.005 BTC` are economically drowned by fronting fees.
- Furthermore, if `100` retail holders each hold `0.15 BTC` (`15.0 BTC` TVL), **`0/100`** can directly claim a `0.25 BTC` vault if fronting ceases [2].

**(11) Reproduction, (12–13) Rebuttal & Response, (14–15) Remediation & Test.**

Verified Bitcoin Core dust thresholds and $100 \times 0.15\text{ BTC}$ stranding in Python 3.11.8 [2, 43, 60].

**Rebuttal:** *"Wallets enforce minimums and operators batch micro-exits."*

**Response:** dust floors must be enforced inside canonical STF admission so sub-dust exits cannot bloat `PendingExits`.

**Remediation:** require `exit_amount >= max(dust(scriptPubKey), MIN_EXIT_SATS)` (e.g., `10,000 sats`) in STF validation and specify multi-output batched operator fronting; regression test rejecting sub-dust exit requests deterministically.

---

### R8-M06 — Stage 0 SPV 64-Byte Merkle Leaf-vs.-Internal-Node Filter and Transaction-Size Bounds

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) ID / (2) Severity / (3) Version** | `R8-M06` / **MEDIUM** / zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Source Ref & Lines** | Part 2 Stage 0 Bitcoin SPV Event Oracle (pure-Go panic-recovered `B1`, 1- vs. 2-block SHA-256 coinbase midstate proof `len % 64 >= 56`) [1]. *Exact lines pending Gate G7.* |
| **(5) Stated Guarantee / (6) Violated Invariant** | Cryptographically sound Bitcoin SPV inclusion proofs on Zenon L1 / Must defeat CVE-2012-2459 (odd-leaf duplication) and CVE-2017-12842 (64-byte stripped transaction masquerading as internal Merkle node) [26]. |
| **(7) Adversary / (8) Initial State** | Attacker crafting a 64-byte stripped transaction committing to two 32-byte Merkle hashes, or legitimate user submitting a large multi-input funding transaction exceeding embedded contract limits. |
| **(16) Disposition / (17) Confidence** | **CONFIRMED WITH QUALIFICATIONS** (CVE exploit proven; exact Go filter check in Part 2 pending Gate G7) / High (`90%`). |

**(9) Complete Failure Trace & (10) Max Impact.**

- Because Bitcoin's Satoshi Merkle tree hashes leaves and 64-byte internal-node pairs using the identical `SHA256d` function without domain separation, a valid 64-byte stripped transaction can masquerade as an internal Merkle node, forging SPV inclusion proofs unless `len(stripped_tx) != 64` (recommended `>= 65` bytes per LDK `#3215`) is enforced alongside coinbase/depth checks [2, 26].
- Conversely, overly strict upper tx-size limits (below Zenon's `16 KB` `AccountBlock.Data` ceiling [48]) reject legitimate multi-input UTXO consolidations.

**(11) Reproduction, (12–13) Rebuttal & Response, (14–15) Remediation & Test.**

Reproduced exact CVE-2012-2459 odd-leaf duplication (`root(3 txs) == root(4 dup txs)`) and 64-byte leaf-vs.-internal-node equivalence in Python 3.11.8 [2].

**Rebuttal:** *"Stage 0 SPV already filters 64-byte txs."*

**Response:** must be verified directly in Part 2 and Go code (Gate G7).

**Remediation:** enforce `65 <= len(stripped_tx) <= MAX_SPV_TX_BYTES` (aligned with `16 KB` `AccountBlock.Data`), verify coinbase index `0` all-left branch, and include CVE-2017-12842 negative unit tests.

---

### R8-M07 — Deep Bitcoin Reorg Handling at or Beyond `K`

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) ID / (2) Severity / (3) Version** | `R8-M07` / **MEDIUM** / zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Source Ref & Lines** | Part 2 halving-indexed `K` (`K = 10` at `15 BTC` TVL in 2024 era) & Stage 1A Rollup STF [1, 2]. *Exact lines pending Gate G7.* |
| **(5) Stated Guarantee / (6) Violated Invariant** | Canonical rollup state stays consistent with Bitcoin's heaviest chain / PoW finality is probabilistic, never absolute. |
| **(7) Adversary / (8) Initial State** | $\ge K$-block Bitcoin reorg (`K = 10` blocks = `1.7h` in 2024 era) after a deposit was credited, spent, and fronted. |
| **(16) Disposition / (17) Confidence** | **CONFIRMED** / High (`90%`). |

**(9) Complete Failure Trace & (10) Max Impact.** If a $\ge 10$-block Bitcoin reorg orphans a deposit that `vk_STF` already finalized at `K = 10`, minted `zBTC` and any subsequent operator fronting become unbacked liabilities unless the STF defines explicit deep-reorg rollback or fail-closed halt procedures.

**(11) Reproduction, (12–13) Rebuttal & Response, (14–15) Remediation & Test.**

Verified `K = 10` (`1.7h`) in 2024 era and snapshot rollback behavior in Python 3.11.8 [2].

**Rebuttal:** *"No 10-block mainnet reorg has occurred since 2013."*

**Response:** `10` blocks is markedly shallower than institutional bridge floors (`36–100` blocks) and creates avoidable early-era risk before 2028/2032 halvings.

**Remediation:** impose a hard floor `K >= 18` blocks, retain `>= 144`-block rollback snapshots off-chain, and define explicit fail-closed circuit-breaker halt behavior on $\ge K$ reorgs; test deep `K + 2` rollback in extended checker.

---

### R8-M08 — Inconsistent Throughput Figures and `go-zenon` Mainnet Readiness Gap (`R8-N03`)

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) ID / (2) Severity / (3) Version** | `R8-M08` (`R8-N03`) / **MEDIUM** / zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Source Ref & Lines** | Part 3 (`~28,480` Plasma, `~8.8 tx/s` default / `~4.4 tx/s` floor / `~1,050–1,200 tx/s` `8 MiB` ceiling) & Part 5 (`go-zenon` prerequisites: `0aa299e`, `#239`, `DynamicPlasmaSpork`, `2.1M` floor, `PtlcSpork`) [1]. *Exact lines pending Gate G7.* |
| **(5) Stated Guarantee / (6) Violated Invariant** | Internally consistent throughput math and accurate mainnet readiness / Arithmetic mismatch (`7.37` vs. `8.8 tx/s`), unstated `166.7 leaves/s` Bitcoin L1 DA physical ceiling, and unshipped mainnet `go-zenon` dependencies. |
| **(7) Adversary / (8) Initial State** | Normal protocol sizing and deployment planning against live `go-zenon` mainnet (`v0.0.10`). |
| **(16) Disposition / (17) Confidence** | **CONFIRMED** / Very High (`98%`). |

**(9) Complete Failure Trace & (10) Max Impact.**

- First, `2,100,000` Plasma floor $\div$ `28,480` Plasma/tx $\div$ `10 s` momentum equals **`7.37 tx/s`** at 100% fullness and **`3.69 tx/s`** at Dynamic Plasma's 50% target—not `8.8 / 4.4 tx/s` (which requires `~23,864` Plasma/tx or `2.5M` Plasma) [2, 49].
- Second, while `8 MiB / 10 s` at `700–800 B/tx` yields `1,049–1,198 tx/s` on Zenon transport, Bitcoin L1 `0x02` mutated-leaf DA has a hard physical ceiling of **`166.7 leaves/s` if zBTC consumed 100% of every Bitcoin block on Earth** (`1,000,000 vB / 600 s / 10 vB/leaf`), or `~1.67 leaves/s` at 1% of Bitcoin blockspace [2].
- Third, live `go-zenon` mainnet runs `v0.0.10` (`v1` momentums capped at `100` blocks/`10 s` = `10.0 tx/s` network-wide); `DynamicPlasma` (`v2`) runs only on `dev`/devnet, `PTLC PR #138` awaits mainnet merge/spork activation, and bugs `#312` and `#299` remain open [5, 25, 49, 61].

**(11) Reproduction, (12–13) Rebuttal & Response, (14–15) Remediation & Test.**

Reconciled exact Plasma and Bitcoin blockspace math in Python 3.11.8 [2] and verified `go-zenon` release/PR records [5, 23, 25, 61].

**Rebuttal:** *"Part 5 already flags Dynamic Plasma/PTLC as prerequisites, and `1,050+ tx/s` assumes intra-batch netting."*

**Response:** `2.1M / 28,480 / 10s = 7.37 != 8.8` remains a direct arithmetic mismatch, and headline TPS must always pair Zenon soft-transport TPS alongside Bitcoin's `166.7 leaves/s` physical DA cap.

**Remediation:** correct the Plasma division, publish a two-column throughput table, and gate mainnet launch on `DynamicPlasmaSpork`, `PR #138`, `#312`, and `#299` (Gate G6).

---

### R8-M09 — Bootstrap Capital Accounting Omissions and Bitcoin Core `>= 29.0` Policy Baseline (`R8-N02`)

| Audit Field | Specification & Verification Record |
| :--- | :--- |
| **(1) ID / (2) Severity / (3) Version** | `R8-M09` (`R8-N02`) / **MEDIUM** / zBTC `v1` (`v3.0.0-rfc`) [1] |
| **(4) Source Ref & Lines** | Part 1 (`~12.8–18.8 BTC` hard BTC for `M = 3–5`, `N = 7`; `BIP-431` TRUC v3 + P2A anchors) [1]. *Exact lines pending Gate G7.* |
| **(5) Stated Guarantee / (6) Violated Invariant** | Complete bootstrap capital sizing (`12.8–18.8 BTC`) and accurate Bitcoin node policy baseline / Omits mandatory operational BTC reserves and understates minimum Bitcoin Core version for zero-value P2A ephemeral dust. |
| **(7) Adversary / (8) Initial State** | Production operator/verifier cohort launch (`M = 3–5`, `N = 7`, `Cap_TVL = 15–20 BTC`) on Bitcoin Core `28.0` vs. `29.0+`. |
| **(16) Disposition / (17) Confidence** | **CONFIRMED WITH QUALIFICATIONS** (`B_zbtc` *is* counted in `12.8–18.8 BTC`; operational buffers & Core `29.0` floor are omitted) / Very High (`95%`). |

**(9) Complete Failure Trace & (10) Max Impact.**

- Reverse-engineering confirms `12.8–18.8 BTC` accounts for L1 stakes (`6.0–10.0 BTC`), `B_zbtc` (`1.8–3.0 BTC`), `F_chal` (`2.8 BTC`), and fronting float (`2.2–3.0 BTC`) [2].
- However, it omits per-verifier CPFP fee reserves ($7 \times 0.10 = 0.70\text{ BTC}$), DA batcher float (`0.50 BTC`), operator residual-credit/grief top-ups ($0.25M = 0.75\text{–}1.25\text{ BTC}$), and simultaneous `M`-operator dispute headroom (`+2.0–4.4 BTC`), pushing true hard BTC to **`14.75–21.25 BTC`** (single-dispute baseline) or **`17–26+ BTC`** (multi-dispute resilient) [2].
- Additionally, if `B_zbtc` (`1.8–3.0 BTC`) occupies `Cap_TVL = 15–20 BTC`, net external user capacity shrinks to `13.2–17.0 BTC`.
- Finally, zero-value P2A ephemeral dust requires **Bitcoin Core `>= 29.0`** (April 2025)—Core `28.0` rejects zero-value P2A outputs as non-standard [44, 46].

**(11) Reproduction, (12–13) Rebuttal & Response, (14–15) Remediation & Test.**

Reconstructed full capital stack in Python 3.11.8 [2] and verified Core `28.0` vs. `29.0` ephemeral dust rules [44, 46].

**Rebuttal:** *"Working fee reserves are external to locked protocol bonds."*

**Response:** under Guardrail 5 (`~25–33 BTC` ZNN mcap), every mandatory operational BTC materially impacts launch viability and must be itemized.

**Remediation:** publish the complete hard-BTC table, specify whether `B_zbtc` sits inside or outside `Cap_TVL`, and pin **Bitcoin Core `>= 29.0` (`31.0` preferred)** [44, 54].

---

## 9. Low Findings and Errata

1. **`R8-L01` — Absolute Bitcoin Finality Language (`LOW` — `CONFIRMED`):** Any prose characterizing `K` Bitcoin confirmations as "absolute finality" contradicts Proof-of-Work's probabilistic consensus and Zenon Developer Commons threat-model rigor [20, 53]. *Remediation:* Replace with "probabilistic PoW finality at depth `K` under `<50%` honest-hashrate assumptions."
2. **`R8-L02` — Publication, Version-Pinning, and Manifest Inconsistencies (`LOW` — `CONFIRMED`):**
    - Active `v1` carries dual labels (`v1` and `v3.0.0-rfc`) and lacks both an immutable Git commit hash and a `SHA256SUMS.txt` manifest in its canonical index—unlike archived `v0`, which pins commit `7b47b8c` and `v0/SHA256SUMS.txt` [1].
    - Moreover, raw repository and GitHub Pages endpoints returned inaccessible errors during auditing [11, 14, 16].
    - *Remediation:* Pin every RFC tag to an immutable Git commit SHA, publish a signed `v1/SHA256SUMS.txt`, and standardize on a single semantic version string (`v3.0.0-rfc`).

---

## 10. Checker Execution and Adversarial Extensions

**Strict Authentication Notice.** Because `github.com/btc-moonshot/spec` and `btc-moonshot.github.io/spec/raw/scripts/verify_spec_bounds.py` returned access-unavailable errors during this review session [11, 14], **`python3 -I scripts/verify_spec_bounds.py` could NOT be executed against the upstream repository file.** No upstream commit SHA, checker SHA-256 hash, or stdout is fabricated, and ChatGPT's earlier source-level observations about `verify_spec_bounds.py` (such as `take_honest` collapsing assignment and spend) are strictly preserved as unexecuted hypotheses pending Gate G3/G7.

To establish reproducible mathematical and state-machine ground truth without modifying or fabricating upstream artifacts, Neon executed an **independent 4-script Python verification suite** across all 15 mandatory adversarial dimensions.

**Authenticated Execution Record:** Python `3.11.8` (stdlib + `scipy.stats`), platform `Linux-4.19.0-gvisor-x86_64-with-glibc2.27`, deterministic PRNG seed `20261128`, exit status `0` across all 4 scripts with zero assertion failures [2].

| Ext # | Adversarial Dimension Tested | Method and Inputs | Authenticated Execution Result | Linked Finding |
| :---: | :--- | :--- | :--- | :--- |
| **1** | Explicit vault-assignment transitions (`A`) | Literal `V=C+L+E+R+B` vs. remediated `V=C+L+E+R+A+B` across `10,000` random steps + slash + timeout + reorg (`seed = 20261128`) [2] | Literal **FAILED** (`+0.50 BTC` delta on first FIFO assign); Remediated **PASSED** (`0` violations in `10,000` steps) [2] | `R8-C02` |
| **2** | Per-vault operator & round eligibility | Exact $2^M$ Hall's Marriage checker on `30` vaults (`mask 0b00111`), `r = [0,0,0,64,64]` [2] | Global cap **PASSED** (`30 <= 64`); Hall **FAILED** (`\|S\|=30 > \|N(S)\|=0`, `30` vaults stranded) [2] | `R8-C04` |
| **3** | Native BTC fronting balances & capital | Reconstructed `M = 3` (`12.8 BTC`) & `M = 5` (`18.8 BTC`) stacks + operational buffers [2] | Fronting float = `2.20 / 3.00 BTC` (`7` turns = `63–70d`); true hard BTC = `14.75–21.25 BTC` [2] | `R8-M09` |
| **4** | Concurrent `ExitSlotUTXO` grief spends | `k = 5, 6, 10, 20` non-paying spends vs. `0.05 BTC` buffer & `0.55 BTC` slash pool [2] | `k = 6` overflows `0.01 BTC`; `k = 20` drains `0.15 BTC` from slash pool $\to$ `EV_cpfp = -0.01598 BTC` [2] | `R8-H01`, `R8-N05` |
| **5** | Operator suspension vs. Bitcoin authority | Canonical `SUSPENDED` flag vs. Bitcoin BIP-342 Tapscript spendability on existing `ExitSlotUTXO`s [2] | Canonical `SUSPENDED` does **not** revoke Bitcoin Tapscript spendability (`spendable = True`) [2] | `R8-H01` |
| **6** | Arbitrary exit amounts & dust thresholds | Bitcoin Core `3 sat/vB` dust limits + `100` holders $\times$ `0.15 BTC` (`15 BTC` TVL) [2] | Dust: `546 / 294 / 330 / 240 sats`; `0/100` retail holders can directly claim a `0.25 BTC` vault [2] | `R8-M05` |
| **7** | Credit aggregation & stranded residuals | `M = 5` ops holding `R = 0.20 BTC` each vs. `min_vault = 0.25 BTC`; `10,000` priority-hash trials [2] | `0/5` claimable (max stranded `1.25 BTC`); `H(exitId \|\| r) mod 5` repeats `20.08%` [2] | `R8-M03`, `R8-M04` |
| **8** | Operator retirement & total disappearance | `active_ops = 0` exit cancel + Hall-gated retirement check [2] | Cancel restores `0.50 zBTC`, **`0.00000000` native BTC**; Hall blocks unsafe `O1..O3` retirement [2] | `R8-C06`, `R8-C04` |
| **9** | Deep reorgs at/beyond `K` & Budish flow cost | Halving-indexed `K` (`2024–2036`) + Budish net flow cost $\kappa K R$ ($\kappa = 5\%\dots 50\%$) [2] | `Cap = 15 BTC -> K = 10` (`1.7h`); Budish net flow cost = `1.56–7.81 BTC` (`< 15 BTC` for $\kappa \le 25\%$) [2] | `R8-H03`, `R8-M07` |
| **10** | Competing deposit admissions at `Cap_TVL` | Two concurrent `1.0 BTC` ceremonies at `14/15 BTC` TVL [2] | `Deposit_B` (`1.0 BTC`) permanently stranded with deleted keys & `0 zBTC`; fixed via L1 ticket/pre-deposit [2] | `R8-C03` |
| **11** | Missing / substituted witness proofs & CVE | 4-tx SegWit block with coinbase `aa21a9ed` BIP-141 commitment + CVE-2012-2459 64B forgery [2] | Stripped check **FAILED** (censored `0x02` tx); BIP-141 `wtxid` **CAUGHT** forgery; full `vin` scan caught untagged spend [2] | `R8-C05`, `R8-M06` |
| **12** | Presigned graph data availability footprint | `45–60` vaults $\times$ `150–250` presigned txs $\times$ `2.5–4.0 KB` vs. `104 B` on-chain certs [2] | `16.09–57.22 MB` off-chain custody-critical data vs. `4.57–6.09 KiB` on-chain certificates [2] | `R8-H06` |
| **13** | Canonical ordering of balance mutations | Atomic transition sequence (`dep -> req -> front -> assign -> slash -> assign -> release -> take -> reorg`) [2] | Strict conservation verified across every intermediate state once `A` is explicitly tracked [2] | `R8-C02` |
| **14** | Multi-operator bank runs & self-fronting | `20 BTC` TVL, `3.0 BTC` float, `7` cycles, honest `0.3%` fee vs. `15%`-discount self-fronting + challenge stretching [2] | Honest profit `0.060 BTC` (`63–72d`) vs. Rational self-fronting `3.000 BTC` ($50.0\times$); grief stretches to `116.7d` [2] | `R8-N01` |
| **15** | Multiple simultaneous BitVMX disputes | `1, 3, 5, 10, 20` concurrent disputes in 144 blocks (`F_chal = 0.40 + 0.08265 BTC` @ `500 sat/vB`) + full EV matrix [2] | `5` simultaneous disputes demand `2.413 BTC` ($6\times$ `F_chal`); single-dispute EV hits `-0.00300 BTC` at `10%` `zBTC` discount [2] | `R8-H02`, `R8-H04` |

---

## 11. Bitcoin Transaction-Graph Verification

Every Stage 1A Bitcoin Script, BIP-340/341/342, BIP-431 (TRUC v3), and BIP-433 (P2A) claim was checked by building actual serialized transactions with secp256k1 arithmetic, BIP-341 NUMS internal key `0x50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0`, balanced 8-leaf Taproot trees, and mathematically verified BIP-341 control blocks [2].

Because a live `bitcoind` `regtest` binary was unavailable in this environment, all weights, stack sizes, and sigops budgets were verified against Bitcoin Core consensus and policy rules [4, 43, 62–64] and must be confirmed on live Bitcoin Core `v29.0+` `regtest` under Gate G1.

| Transaction / Artifact | Inputs / Outputs | Raw Size | Weight (WU) | vSize (vB) | BIP-342 Stack (`<=1,000`) | BIP-431 Parent (`<=10,000`) | BIP-431 Child (`<=1,000`) | Status |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Acyclic `DepositTx` (`vault_id` fix)** | 1 P2TR in / 1 Vault P2TR + 1 P2A (`0 sat`) [2] | `175 B` | `496 WU` | `124 vB` | Key-path | **PASS** | **PASS** | `txid: ee4e6d7cf3f52036...` [2] |
| **Circular `DepositTx` (literal `outpoint_d`)** | Same, leaf derived from `SHA256(outpoint_d)` [2] | — | — | — | — | — | — | **IMPOSSIBLE** (`txid_0 != txid_1`) [2] |
| **BIP-341 Control Block (depth 3, 8 leaves)** | `0xc0 \| parity(0)` + 32B NUMS + $3 \times 32\text{B}$ path [2] | `129 B` | — | — | — | — | — | **VERIFIED** (`Q_check == Q`) [2] |
| **`TakeTx` (Fixed-Digest Lamport `HASH160` 20B)** | Vault (`CSV 1152`) + `VaultConnector_r` / Op P2TR + P2A [2] | `11,720 B` | `12,164 WU` | **`3,041 vB`** | `257` (**PASS**) | **PASS** | **FAIL** (no unconf. chain) | `txid: 10dfa581beff1c28...` [2] |
| **`TakeTx` (Fixed-Digest Lamport `SHA256` 32B)** | Same with 32B preimages + `OP_SHA256` [2] | — | `18,308 WU` | **`4,577 vB`** | `257` (**PASS**) | **PASS** | **FAIL** | Valid TRUC parent [2] |
| **`TakeTx` (Open-Msg Lamport `HASH160` 20B)** | Commits both $H(s_{i,0}), H(s_{i,1})$ [2] | — | `19,213 WU` | **`4,804 vB`** | `513` (**PASS**) | **PASS** | **FAIL** | **BROKEN SECURITY** (no msg binding) |
| **BitVMX `n = 8` W-OTS Response (301 digits)** | `7` 160-bit hashes $\times$ (`40` msg + `3` csum = `43`) `w = 16` digits [1, 2] | — | `~29,760 WU` | **`~7,440 vB`** | `<1,000` (**PASS**) | **PASS** (`<=10k`) | **FAIL** (`>1k`) | Matches spec `~7.44 kvB` [1, 2] |
| **BIP-433 P2A CPFP Child (`nVersion=3`)** | 1 P2A (`OP_1 0x4e73`, empty wit) + 1 P2TR / 1 P2TR [2] | `204 B` | `609 WU` | **`153 vB`** | Key-path | **PASS** | **PASS** (`<=1k`) | Requires **Core `>= 29.0`** for `0-sat` P2A [44, 46] |

Three concrete transaction-graph findings emerge from these serializations:

1. **Tapscript consensus and standardness compliance:** Tapscript (BIP-342) lifts SegWit v0's `10,000`-byte script size and `201`-opcode limits while keeping `MAX_STACK_SIZE = 1,000` items, `520`-byte stack elements, and per-input `sigops_budget = 50 + witness_size` [43, 62–65]; accordingly, our `5,927 B` (`HASH160`) and `8,999 B` (`SHA256`) 256-bit Lamport Tapscripts with `257` stack items and `1` `OP_CHECKSIG` sit cleanly inside both consensus and Bitcoin Core's `400,000 WU` (`100 kvB`) policy cap [2, 43].
2. **Exact W-OTS digit math:** The specification's `301` W-OTS digits for `n = 8` bisection (`7` intermediate 160-bit step hashes, base $w = 16$: `40` message nibbles + $\lfloor\log_{16}(600)\rfloor + 1 = 3$ checksum nibbles = `43` digits/hash $\to 7 \times 43 = 301$, `~7,440 vB`) checks out mathematically [2].
3. **Zero unconfirmed TRUC chaining:** Because every `~7,440 vB` dispute step exceeds BIP-431's `1,000 vB` unconfirmed child ceiling, zero unconfirmed chaining is possible; every single one of the 20 steps requires on-chain confirmation via a `153 vB` P2A 1P1C child package requiring Bitcoin Core `>= 29.0` (recommended `31.0` Cluster Mempool) [2, 4, 44, 46, 54].

---

## 12. `go-zenon` Source-Code Audit

Because raw Go file trees on `github.com/zenon-network/go-zenon` could not be cloned directly [30–32], this audit grounds every `go-zenon` claim strictly in verified maintainer-authored GitHub issues, pull-request records, commit references, and official release documentation rather than architectural essays.

| `go-zenon` Subsystem / Claim in zBTC `v1` | Primary Issue, PR, and Release Verification | Audit Assessment |
| :--- | :--- | :--- |
| **Height-only grindable Pillar election (`findSeed`) & unweighted `groupA`** (Part 4) [1] | **CONFIRMED** via `go-zenon` Issue `#5` (`consensus/election_algorithm.go:39`, commit `aee7ab6`): `return int64(context.hashH.Height)` depends solely on momentum height; top-30 `groupA` selection is unaffected by total Pillar count; closed `not planned` (consensus-breaking) [22]. | **Part 4 critique is 100% code-accurate.** Validates inverting Stage 1A custody trust away from Zenon DPoS. |
| **30-Momentum Rollback Cliff** (Part 4) [1] | **CONFIRMED** via `go-zenon` Issue `#312` (opened by `0x3639`) and `v0.0.10` release notes: nodes refuse to roll back `> 30` momentums and cannot rejoin without a full resync [23, 25]. | **Code-accurate.** Remains an *open bug* (`#312`) alongside `#299` (missing deterministic refusal sentinels breaking peer quarantine) and `#230` (unbounded reward-update epoch loops) [25]. |
| **`v0.0.9` / `v0.0.10` Mainnet Releases & `#239–#241`** (Part 5) [1] | **CONFIRMED** via HyperCore release notes: `v0.0.9` shipped momentum stall fix (`#81`) + community spork renewal (`#101`); `v0.0.10` shipped fork/rollback fixes (`#239–#241`: spork rollback crash fix, sync-gated Pillar production, 1-hour peer quarantine) for the renewal window starting momentum `14,567,887` (Nov 3, 2026) [23, 66, 67]. | **Minor reference divergence:** Release notes tie `#239–#241` to spork fork/rollback resilience [23]; verifying commit `0aa299e` and whether `#239` also covers a FIFO receive stall requires local Git inspection (Gate G6/G7). |
| **Dynamic Plasma (`DynamicPlasmaSpork`, `2.1M` floor, `8 MiB` ceiling)** (Part 3 & Part 5) [1] | **MAINNET GAP CONFIRMED:** Live mainnet runs **`v1` momentums with a hardcoded `100` account-block cap (`10.0 tx/s` network-wide)**; Dynamic Plasma (`v2` momentums, `BasePrice` $\pm 12.5\%$, 20% PoW target, confined recharge decay) runs only on `dev`/devnet [49, 61]. | Stage 0 and Stage 1A throughput figures remain **blocked on mainnet activation** of `DynamicPlasmaSpork` (`R8-M08`). |
| **Embedded PTLC Contract (`PtlcSpork`, PR `#138`)** (Part 3 & Part 5) [1] | **CONFIRMED** via PR `#138` (`dev @ c64ed62`, mainnet spork id `e59f1e97...`): hardened by `0x3639`, `sol`, and `edgepillar`—fixes fail-open unlock, enforces `SHA3-256("zenon-ptlc-unlock:v1" \|\| chainId \|\| contract \|\| pointType \|\| id \|\| destination)`, adds secp256k1 scalar point locks with mandatory fixed destination, `32/64B` witness cap (`b877caa`), small-order Ed25519 rejection (`6e33447`), and **confirming-momentum expiry pinning (`45e1bbb`)** [5]. | **Strong implementation quality in PR `#138`**, though awaiting mainnet merge, spork activation, and wallet support; note **cofactorless `ed25519.Verify` (non-ZIP-215)** caveat [5]. |
| **Spork Authority (`SporkAddress` / Governance ZIP) & Bridge Key Padding (`#292`)** (Part 5) [1] | **CONFIRMED:** Legacy spork key & `CommunitySporkAddress` remain active until a proposed Governance ZIP (`81c2474`) transitions sporks to `GovernanceContract` [68, 69]. Separately, Issue `#292` documents a `bridge.go:1527-1528` TSS key-padding consensus mismatch between `master @ bb39e31` and `dev @ 65240b1` (mainnet scanned clean through momentum `14,661,812`) [24]. | Stage 1A's isolation of `SporkAddress` from Bitcoin L1 vaults is sound; Stage 0 SPV oracle & PTLC activation still depend on `CommunitySporkAddress`. |

---

## 13. Developer Commons Cross-Reference

Because raw Markdown files inside `github.com/TminusZ/zenon-developer-commons` returned inaccessible responses during this session [15, 19, 20, 35–38], this cross-reference synthesizes verified excerpts of `zenon_portal_final.md` [20], `interoperability.md` and `engineering-roadmap-bitcoin-spv.md` [53, 70], and published Developer Commons essays (`Verify Bitcoin, Don't Bridge It`, Orangepaper, Greenpaper) [34, 35, 48, 71].

Four points of alignment and divergence stand out:

1. **`Verify Bitcoin, Don't Bridge It` and the Orangepaper:** These works advocate verifying Bitcoin facts directly on Zenon without pooled bridge custody, separating ordering from verification, and building refusal-safe clients [35, 48, 71]. zBTC `v1`'s **Stage 0** (direct SPV Event Oracle + bilateral PTLC/LN swaps, `0 BTC` bridge custody) matches this paradigm closely, whereas **Stage 1A** re-introduces pooled bridge custody and absorbs the exact operator-liveness (`R8-C06`), bank-run extortion (`R8-N01`), and `~1:1` capital-efficiency burdens that the essay warns against.
2. **`spv-event-oracle-spec.md`:** Grounds verification strictly in header PoW rules (`H1–H12`), checkpoint anchoring, cumulative chainwork (`MIN_CHAIN_WORK`), Merkle inclusion, and coinbase/CVE-2012-2459 checks [20, 53, 70]—explicitly distinguishing cryptographic chainwork from guaranteed economic attack cost, whereas zBTC Part 2 overclaims economic deterrence in `R8-H03` [1–3].
3. **`Minimum Verifier Spec.md` and `commitments-and-proofs.md`:** Enforce explicit resource envelopes and fail-closed refusal codes (`REFUSED_OUT_OF_SCOPE`, `REFUSED_DATA_UNAVAILABLE`, `REFUSED_COST_EXCEEDED`) [34]; zBTC Part 2 violates this discipline in `R8-C05` whenever unauthenticated or missing witnesses are silently skipped rather than rejected [2].
4. **`threat-model.md` and `zenon_portal_final.md`:** Provide reusable defensive patterns—automated TVL circuit breakers, `IsTier1` security tiering, and `QuorumNodeChallenge` heaviest-chainwork slashing—that strengthen zBTC without breaching Guardrail 1 [20].

---

## 14. Theorem 1 and Theorem 2 Analysis

Neither claimed theorem in `SPEC.md` [1] holds as a universal impossibility proof as broadly framed, though both point to genuine covenant-free engineering boundaries that can be restated as narrower, formally defensible propositions.

### Theorem 1 — Covenant-Free Unilateral Partial Exit Boundary

Standard Bitcoin Script (`BIP-340/341/342`, `OP_CSV`, `OP_CLTV`) lacks native transaction output introspection and recursive script-hash persistence [8, 9, 40]. Treating that scripting limit as a blanket impossibility across *all* covenant-free protocols—or all BitVM-family constructions—conflates four distinct design classes:

* **Static pooled UTXOs (`zBTC` vaults):**
    - Cannot allow an unbounded future recipient `pk_Mike` to unilaterally split a single vault into `(x -> pk_Mike, V - x -> identical_vault_script_with_updated_state_root)` because Tapscript cannot inspect output scripts/values and pre-signing every `(x, pk_Mike)` pair is impossible.
    - Even Robin Linus's **Binohash** (`~84`-bit collision-resistant Script introspection via legacy `FindAndDelete` grinding [9]) imports *historical* transaction hashes into BitVM rather than creating recursive covenant change outputs for arbitrary recipients.
* **Evolving pre-signed UTXO trees (`clArk` / channel factories):** Achieve `0-of-N` unilateral exit *without* covenants via interactive `MuSig2(S + A + B + ...)` round signing, sacrificing non-expiring custody (`30–60d` expiry) and pooled fungibility [28, 29].
* **Interactive key-transfer leaf trees (`Spark` statechains):** Achieve arbitrary partial splitting and non-expiring `0-of-N` unilateral CSV exit without covenants, sacrificing pure PoW security for an unprovable `1-of-n` key-deletion assumption per transfer [72, 73].
* **Application-specific trustless vaults (Babylon / BitVM3 vaults):** Achieve `0`-operator unilateral ZK-verified exit without covenants whenever counterparties (`Bob`, `Larry`) are fixed at setup, sacrificing dynamic arbitrary-recipient fungibility [40].

> **Formally Defensible Replacement — Proposition 1 (Bounded Covenant-Free Pooled-Exit Boundary)**
>
> *Under Bitcoin consensus rules without recursive output-constraining covenants (`BIP-340/341/342`, `OP_CSV`, `OP_CLTV`), no single static pooled UTXO with deleted setup keys can simultaneously satisfy: (i) non-interactive arbitrary-amount partial withdrawal to an unbounded set of post-deposit recipients, (ii) indefinite non-expiring custody, (iii) `0`-of-`M` liveness (zero active fronting operators or live signers at exit), and (iv) zero key-deletion trust assumptions. Every covenant-free construction must relax at least one of (i)–(iv).*

Proposition 1 aligns strictly with BitVM2, BitVM3, Babylon, and LayerTree literature [7, 8, 39, 40] and clarifies why Stage 1A relaxes (iii), Stage 1B `clArk` relaxes (i)+(ii), Spark relaxes (iv), and LayerTree requires unactivated soft forks (`OP_CAT + OP_TWEAKADD` or `OP_CCV`) [8].

### Theorem 2 — Bootstrap Capital Lower Bounds

The specification's `12.8–18.8 BTC` capital requirement is an **implementation-specific parameterization** of a 20-step `n = 8` BitVMX-CPU bisection graph (`~15 kvB` verifier weight, `500 sat/vB` stress fees, `T_take = 1,152`, `N = 7` pre-committed verifiers, `M = 3–5` operators) [1, 2]—not a universal mathematical lower bound across covenant-free BitVM bridges. Three published designs refute universality by orders of magnitude:

* **BitVM3 garbled circuits (`bitvm.org/bitvm3.pdf`):** Collapse 20-step bisection into **2 rounds** (`~2.4 kvB` `Assert` and **`~93 vB` `Disprove`**, `<$0.20` on-chain dispute cost, a `~1,000x` cut vs. BitVM2), slashing verifier fee reserves and accelerating fronting-float turnover $4\times\text{–}8\times$ [7].
* **Clementine (`citrea.xyz/clementine_whitepaper.pdf`):** Reuses a single operator bond across sequential payoff rounds (`Round_i`) with single-challenge multi-claim slashing [10].
* **Permissionless challengers (BitVM2/BitVM3):** Remove $N \times F_{\text{chal}} = 2.8\text{ BTC}$ of static pre-committed verifier capital entirely [7, 39].

> **Formally Defensible Replacement — Proposition 2 (BitVMX-CPU Engineering Capital Bound)**
>
> *For a covenant-free fronting bridge instantiated specifically with fixed-graph $n$-ary `BitVMX-CPU` bisection ($l$ rounds, verifier on-chain weight $W_v$, stress feerate $f_{\max}$, dispute maturity $T_{\text{take}}$, $M$ operators, and $N$ pre-committed verifiers each maintaining $F_{\text{chal}}$), minimum locked hard BTC scales as $\Omega\big(M \cdot (S_{\text{L1}} + B_{\text{zbtc}}) + N \cdot F_{\text{chal}} + \text{TVL} \cdot (T_{\text{take}} / T_{\text{target\_drain}})\big)$ with verifier payouts bounded below by $W_v \cdot f_{\max}$ plus mandatory CPFP child fees.*

---

## 15. Capital, Fee, and Bank-Run Stress Testing

Decomposing Stage 1A's full hard-BTC capital stack alongside Scenario A's mandatory Bitcoin L1 `0x02` DA costs demonstrates why Stage 1A is economically strained relative to Guardrail 5 (`~25–33 BTC` ZNN market cap) [1].

Reverse-engineering confirms that the published `12.8–18.8 BTC` headline properly counts L1 stakes (`6.0–10.0 BTC`), `B_zbtc` (`1.8–3.0 BTC`), `F_chal` (`2.8 BTC`), and fronting float (`2.2–3.0 BTC`), yet adding mandatory operational buffers (verifier CPFP fee reserves, DA batcher float, and operator top-up reserves) pushes baseline hard capital to **`14.75–21.25 BTC`** before multi-dispute headroom [2].

Simultaneously, feeless Zenon spam targeting `0x02` mutated-leaf DA at `8.8 tx/s` costs `3.80 BTC/day` (`5.28%` of all Bitcoin blockspace) at `50 sat/vB`, while the claimed `1,050 tx/s` Zenon ceiling would demand `630%` of Bitcoin's entire global blockspace [2].

| Stress Parameter | `M = 3, N = 7` (`15 BTC` Cap) | `M = 5, N = 7` (`20 BTC` Cap) | Critical Economic Consequence |
| :--- | :---: | :---: | :--- |
| **Spec Headline Hard BTC** (`Stake + B_zbtc + F_chal + Float`) [1, 2] | `6.0 + 1.8 + 2.8 + 2.2 = 12.80 BTC` | `10.0 + 3.0 + 2.8 + 3.0 = 18.80 BTC` | `~1:1` capital-to-TVL ratio (`0.85–0.94 BTC` locked per `1.0 BTC` TVL). |
| **Uncounted Single-Dispute Operational Buffers** (CPFP `0.70`, DA `0.50`, Top-Up `0.25M`) [2] | `+1.95 BTC` $\to$ **`14.75 BTC`** | `+2.45 BTC` $\to$ **`21.25 BTC`** | Approaches `60%–85%` of Zenon's entire `~25–33 BTC` market cap [1]. |
| **Simultaneous `M`-Operator Dispute Liquidity Needed by 1 Honest Verifier** [2] | `1.448 BTC` ($3.6\times$ `F_chal`) | `2.413 BTC` ($6.0\times$ `F_chal`) | Lone honest verifier faces liquidity exhaustion without multi-dispute headroom. |
| **100% Bank-Run Duration (Honest / Challenge-Griefed)** [2] | `63–72 days` / `~116.7 days` | `63–72 days` / `~116.7 days` | `7` cycles $\times$ `9d` (`T_cooldown = 1,296`) honestly; `+1,104` blks/cycle if grief-challenged. |
| **Rational Operator 7-Cycle Profit (Honest `0.3%` Fee vs. `15%`-Discount Self-Fronting)** [2] | `0.045 BTC` vs. `2.250 BTC` (**$50\times$**) | `0.060 BTC` vs. `3.000 BTC` (**$50\times$**) | Strong rational incentive to pause par exits and arbitrage secondary-market de-peg (`R8-N01`). |
| **Worst-Case Non-Winner Verifier Net EV @ `500 sat/vB` (+CPFP + Cap Cost)** [2] | `+0.00616` (par) / **`-0.00300`** (`10%` disc) | `+0.00616` (par) / **`-0.00300`** (`10%` disc) | Breaks negative at $\ge 6.7\%$ `zBTC` crisis discount or $\ge 537\text{ sat/vB}$ par (`R8-H02`). |
| **Halving-Indexed `K` (`2024 / 2028 / 2032 / 2036`)** [2] | `10 / 20 / 39 / 77` blocks | `13 / 26 / 52 / 103` blocks | Settlement latency doubles every 4 years; Budish net flow cost stays `< TVL` for $\kappa \le 25\%$ (`R8-H03`). |

---

## 16. Previous R1–R7 Finding Dispositions

Because `CHANGELOG.md` and `reviews/HOSTILE_REVIEW_R7_CONSOLIDATED.md` were inaccessible via live HTTP retrieval during this session [11, 14], individual line-by-line dispositions across all 31 historical `R7` IDs (`C-1..C-4`, `H-1..H-8`, `M-1..M-15`, `L-1..L-4` [1]) cannot be rubber-stamped from the specification's own summary.

Cross-checking the architectural changes declared in the `v1` manifest [1] against our independent verification establishes four verified macro-resolutions and four regressions or incomplete fixes.

**Substantively Resolved (`v0 -> v1`):**

* Replacing `v0`'s BitVM2 + Zenon PoS hybrid with a Bitcoin-anchored Sovereign ZK Validity Rollup (`0-of-N` Zenon trust) and explicitly rejecting federated multisigs cleanly resolves `v0`'s 49% Zenon DPoS capture vulnerability [1, 22].
* Stage 0's SHA-256 coinbase midstate tail-padding fix (`len % 64 >= 56`) is mathematically exact across boundary lengths `55, 56, 63, 64, 119, 120` [2].
* `go-zenon` PTLC hardening in `PR #138` properly fixes fail-open unlocks, domain separation, witness bounds, small-order Ed25519 keys, and confirming-momentum expiry pinning (`45e1bbb`) [5].
* Stage 1A's `n = 8` W-OTS `301`-digit parent sizing (`~7.44 kvB <= 10,000 vB`) resolves `v0`'s multi-megabyte BitVM2 Assert/Disprove non-standardness [1, 2, 39].

**Partially Resolved or Regressed in `v1`:**

* Stage 0 PTLC slow-block margins improved over nominal timing yet still fail `22.34%` of the time at $2.3\times$ slowdown (`R8-H07`) [2].
* Plasma throughput figures still mismatch `2.1M / 28,480 / 10s = 7.37 tx/s` against `8.8 tx/s` and omit Bitcoin's `166.7 leaves/s` physical DA cap (`R8-M08`, `R8-M01`) [2].
* The `k_collude = 0..6` verifier EV matrix breaks down under realistic CPFP overhead + `10%` crisis `zBTC` discount or `k = 20` concurrent griefs (`R8-H02`, `R8-H01`, `R8-N05`) [2].
* Most critically, `v1`'s redesign introduced fresh Stage 1A construction and accounting regressions (`R8-C01` through `R8-C05` and `R8-H05`). Auditing all 31 individual `R7` IDs directly against `CHANGELOG.md` and `HOSTILE_REVIEW_R7_CONSOLIDATED.md` remains an explicit requirement under **Gate G7**.

---

## 17. Neon–ChatGPT Convergence Matrix

To preserve strict audit independence, the matrix below records Neon's original findings alongside ChatGPT's source-level findings across all 27 consolidated items, together with primary evidence, reproduction status, final severity, and disposition.

| Finding ID | Neon Independently Found | ChatGPT Independently Found | Primary Evidence | Reproduction Status | Final Severity | Disposition |
| :--- | :---: | :---: | :--- | :--- | :---: | :--- |
| **`R8-C01`** | Confirmed & extended (tested open-msg Lamport & serialized acyclic fix) | Yes (Part 1 §2.2/§3.3) | BIP-341 serialization (`txid_0 != txid_1`; acyclic `TakeTx = 3,041 vB`) [2] | **EXECUTABLY PROVEN** (line check Gate G7) | **CRITICAL** | **CONFIRMED WITH QUALIFICATIONS** |
| **`R8-C02`** | Confirmed & extended (10,000-step fuzz + slash/reorg engine) | Yes (Part 3 §2.1 & checker) | `V=1.00 != 0.50` counterexample; `V=C+L+E+R+A+B` passes 10k steps [2] | **EXECUTABLY PROVEN** (line check Gate G7) | **CRITICAL** | **CONFIRMED WITH QUALIFICATIONS** |
| **`R8-C03`** | Confirmed & extended (Bitcoin-native `AdmissionTicketUTXO` fix) | Yes (TVL cap race) | Concurrent deposit race (`1.0 BTC` stranded); naive CSV leaf critique [2] | **EXECUTABLY PROVEN** | **CRITICAL** | **CONFIRMED** |
| **`R8-C04`** | Confirmed & extended ($2^M$ exact Hall theorem & retirement gate) | Yes (bipartite counterexample) | `30` vaults `{O1..O3}` stranded while `30 <= 64` passes [2] | **EXECUTABLY PROVEN** (bitmask scope Gate G7) | **CRITICAL** | **CONFIRMED WITH QUALIFICATIONS** |
| **`R8-C05`** | Confirmed & extended (4-tx BIP-141 `wtxid` exploit + DA namespace audit) | Yes (witness skip & DA) | Stripped root passes forged witness; BIP-141 `aa21a9ed` rejects [2, 50] | **EXECUTABLY PROVEN** (Part 2 lines Gate G7) | **CRITICAL** | **CONFIRMED WITH QUALIFICATIONS** |
| **`R8-C06`** | Confirmed & nuanced (separated disclosed `1-of-M` from "live forever") | Yes (`0-of-M` lockup) | Zero-operator cancel $\to$ `0` native BTC; BitVM2/3 literature [2, 39, 40] | **EXECUTABLY PROVEN** | **CRITICAL** | **CONFIRMED WITH QUALIFICATIONS / DISCLOSED TRADEOFF** |
| **`R8-H01`** | Confirmed & extended (post-suspension script validity + `B_zbtc` drain) | Yes (6+ griefs `> 0.05 BTC`) | `k=6..20` overflow into `0.55` pool; Bitcoin ignores canonical suspend [2] | **EXECUTABLY PROVEN** | **HIGH** | **CONFIRMED** |
| **`R8-H02`** | Confirmed & extended (+CPFP `1,530 vB`, cap cost, `M`-op disputes) | Yes (`0.55/6`, `18.2%` disc) | Net EV `-0.00300` at `10%` disc (`500 sat/vB`); `5` disputes = `2.413 BTC` [2] | **EXECUTABLY PROVEN** | **HIGH** | **CONFIRMED** |
| **`R8-H03`** | Confirmed & extended (Budish QJE 2024 subsidy offset + chainwork) | Yes (`0.5*K*Subsidy` bound) | Budish flow cost `1.56–7.81 BTC` vs `15 BTC` TVL; Clementine/BitVM3 [2, 3, 7, 10] | **MATHEMATICALLY PROVEN** | **HIGH** | **CONFIRMED** |
| **`R8-H04`** | Confirmed & extended (`1,000 vB` child block, Core `>=29.0`, `48`-blk tail) | Yes (TRUC $\ne$ confirm) | BIP-431 spec; Core 28–31 docs; `P(48<6h)=10.7% @ 110% HR` [2, 4, 44] | **EXECUTABLY PROVEN** | **HIGH** | **CONFIRMED** |
| **`R8-H05`** | Confirmed & extended (`RV32IM` SHA-256 lower bound `61.6–95.2M`/blk) | Yes ($8^9$ unverified) | $8^9$ fits only `1.41–2.18` full 1 MB blocks; BitVMX paper [2, 6] | **QUANTITATIVELY PROVEN** | **HIGH** | **CONFIRMED (IMPLEMENTATION GATE)** |
| **`R8-H06`** | Confirmed & extended (`16–57 MB` vs. `4.6–6.1 KiB` certs; withholding) | Yes (`104 B` cert $\ne$ DA) | Modeled storage gap; deleted-key irreversibility [2] | **QUANTITATIVELY PROVEN** | **HIGH** | **CONFIRMED** |
| **`R8-H07`** | Confirmed & extended (exact Erlang `22.34%` @ $2.3\times$, `PR #138` audit) | Yes (CSV vs 30h & LN 600s) | `P(T_72>30h)=22.34% @ 2.3x`; `P(T_36>6h)=47.78% @ 100% HR`; PR `#138` [2, 5] | **EXECUTABLY PROVEN** | **HIGH** | **CONFIRMED** |
| **`R8-H08`** | Confirmed (soundness vs completeness vs policy failure matrix) | Yes (immutable verifier) | Deleted-key immutability vs `zBTC_v2` non-recovery [1] | **ARCHITECTURALLY PROVEN** | **HIGH** | **CONFIRMED (IMPLEMENTATION GATE)** |
| **`R8-N01`** | **YES (Original)** | No | $50.0\times$ profit (`3.000` vs `0.060 BTC`) pausing par exits to self-front [2] | **EXECUTABLY PROVEN** | **HIGH** | **CONFIRMED** |
| **`R8-N05`** | **YES (Original)** | Partial (`H01` + `H02` separate) | `k=20` griefs drive honest verifier EV to `-0.01598 BTC` pre-theft [2] | **EXECUTABLY PROVEN** | **HIGH** | **CONFIRMED** |
| **`R8-M01` (`N04`)** | **YES (Independent)** | Yes (optional incentives) | `8.8 tx/s` = `3.80 BTC/d` @ `50 sat/vB` (`5.28%` of BTC); `1,050 tx/s` = `630%` [2] | **EXECUTABLY PROVEN** | **MEDIUM** | **CONFIRMED** |
| **`R8-M02`** | Confirmed | Yes (stale-root batch burn) | Concurrent L1 batch submission fee burn analysis | **SOURCE-DERIVED** | **MEDIUM** | **CONFIRMED** |
| **`R8-M03`** | Confirmed | Yes (`H(exitId \|\| r) mod M`) | `20.08%` repeat ($1/M$), `3.95%` triple-repeat in 10k trials [2] | **EXECUTABLY PROVEN** | **MEDIUM** | **CONFIRMED** |
| **`R8-M04`** | Confirmed | Yes (stranded `<0.25` credits) | $5 \times 0.20\text{ BTC} \to 0/5$ claimable; `1.25 BTC` max stranded [2] | **EXECUTABLY PROVEN** | **MEDIUM** | **CONFIRMED** |
| **`R8-M05`** | Confirmed | Yes (dust & arbitrary exits) | Core `3 sat/vB` dust (`546/294/330/240`); `0/100` retail `0.15 BTC` claim [2, 60] | **EXECUTABLY PROVEN** | **MEDIUM** | **CONFIRMED** |
| **`R8-M06`** | Confirmed | Yes (Stage 0 SPV tx size) | CVE-2012-2459 / CVE-2017-12842 64B forgery demo [2, 26] | **EXECUTABLY PROVEN** (Part 2 lines Gate G7) | **MEDIUM** | **CONFIRMED WITH QUALIFICATIONS** |
| **`R8-M07`** | Confirmed | Yes (deep reorgs $\ge K$) | `K = 10` (`1.7h`) shallow window + rollback snapshot test [2] | **EXECUTABLY PROVEN** | **MEDIUM** | **CONFIRMED** |
| **`R8-M08` (`N03`)** | **YES (Independent `go-zenon` audit)** | Yes (throughput mismatch) | `2.1M/28,480/10s = 7.37 != 8.8`; `166.7 leaves/s` BTC cap; `v0.0.10` `10 tx/s` [2, 49] | **EXECUTABLY PROVEN** | **MEDIUM** | **CONFIRMED** |
| **`R8-M09` (`N02`)** | **YES (Corrected `B_zbtc` count; found Core 29.0)** | Yes (bootstrap completeness) | `B_zbtc` *is* in `12.8–18.8`; buffers push to `14.75–21.25 BTC`; Core `>=29.0` [2, 44] | **EXECUTABLY PROVEN** | **MEDIUM** | **CONFIRMED WITH QUALIFICATIONS** |
| **`R8-L01`** | Confirmed | Yes (finality language) | PoW probabilistic finality vs. absolute wording [20, 53] | **VERIFIED** | **LOW** | **CONFIRMED** |
| **`R8-L02`** | Confirmed (`SHA256SUMS` gap) | Yes (version pinning) | `llms.txt` pins `v0` (`7b47b8c`) + `SHA256SUMS`, omits both for `v1` [1] | **VERIFIED** | **LOW** | **CONFIRMED** |

---

## 18. Comparison with Zenon Portal V2

Applying the exact same hostile cryptographic standard to TminusZ's **Zenon Portal V2** (`zenon_portal_final.md`, supplemented by Portal v1.5 `ebtc.wtf` details) [20, 21] establishes that **neither Portal V2 nor zBTC Stage 1A satisfies all five guardrails simultaneously**, and Portal V2 carries confirmed cryptographic vulnerabilities of its own.

### Adversarial Audit of Zenon Portal V2's Unresolved Defects

1. **Deterministic per-deposit key tweaks (`H_tweak`) do NOT independently isolate compromise of the epoch private key:**
    - Portal V2 §5.14 defines `deposit_key_point = frost_epoch_key + H_tweak('Zenon/DepositKey/v1', frost_epoch_key || deposit_id) * G` and asserts that *"Epoch compromise does not propagate across deposits. Blast radius is O(1) per deposit, not O(N) per epoch"* [20].
    - Our independent secp256k1 Python verification mathematically falsifies this claim [2]: because `frost_epoch_key` and `deposit_id` are public, an attacker possessing the compromised FROST epoch private key `sk_epoch` deterministically derives `sk_deposit_i = (sk_epoch + H_tweak_i) mod N` for **10 out of 10 (`100%`, $O(N)$)** deposits.
    - In Class R, the *sole* cryptographic barrier preventing epoch-wide theft is **`MuSig2(deposit_key_point, pk_u)`** (requiring each depositor's private key `sk_u`), NOT `H_tweak`; in Class P (where `pk_u` is absent), `H_tweak` provides zero isolation ($O(N)$ complete theft) [2, 21].
2. **Original-depositor recovery does not follow secondary `eBTC` ownership (failing Mike's scenario):**
    - Class R's `Leaf 2 = pk_u + CLTV` gives Alice (the original depositor) an unconditional Bitcoin-native escape hatch even under 100% Zenon and relayer death—strictly stronger than zBTC Stage 1A (`R8-C06`).
    - Once Alice transfers `eBTC` to Mike, however, Mike lacks `sk_u` and must rely on capability delegation chains, relayer signing, and Zenon consensus liveness [20, 21].
3. **DKG transcripts and implementation tags do not prove operational independence:** Verifying a published FROST DKG transcript on Zenon (§9.19) confirms mathematical key aggregation over registered public keys, not that distinct independent entities actually operate separate keys or genuinely diverse software stacks [20].
4. **Nested `FROST + MuSig2 + Schnorr Adaptor` composition requires a complete formal security proof:** Running RFC 9591 FROST ($t$-of-$n$) as one co-signer inside BIP-327 `MuSig2_KeyAgg([deposit_key_point, pk_u])` alongside BIP-341 Taproot tweaks and adaptor pre-signatures introduces subtle concurrent-session ROS/Wagner and Y-parity negation hazards requiring rigorous specification [20, 74].
5. **Secret-derivation verification and ZNN collateral reflexivity remain open:** A Zenon embedded contract cannot verify secret derivation from a private key it does not possess without explicit ZK/DLEQ proofs, and slashing ZNN bonds (`~25–33 BTC` mcap) creates reflexive economic exposure under Guardrail 5 [1].

### Head-to-Head Matrix and Guardrail-Safe Improvements

| Dimension | zBTC Stage 1A (`BTC-BITVMX-V1`) | Zenon Portal V2 (Class R Only; Class P `MUST NOT IMPLEMENT`) [20] |
| :--- | :--- | :--- |
| **Original-Depositor Native Recovery (`0-of-N` Ops + Zenon Dead)** | **FAIL** (`R8-C06` permanent BTC lockup if `0-of-M` ops live) [2] | **PASS** (Permanent unilateral `pk_u + CLTV` Bitcoin L1 recovery path) [20, 21] |
| **Secondary Holder Partial Native Recovery (Mike, 0 Zenon Signers)** | **CONDITIONAL PASS** (post-`C01/C02/C05` fixes, requires $\ge 1$ active op) | **FAIL** (Secondary holder lacks `sk_u`; relies on Zenon & relayers) [21] |
| **Resilience to 49%–100% Zenon Compromise** | **PASS** (Bitcoin-anchored Sovereign ZK Rollup, `0-of-N` Zenon trust) [1] | **WEAK** (Delegation registry, execution, and slashing depend on Zenon consensus) [20, 21] |
| **Custody Theft Resistance** | **STRONG** (`1-of-N` deleted-key setup + `1-of-7` verifier fraud proof) [1] | **STRONG for Class R** (`MuSig2(..., pk_u)` blocks relayer theft); **FAIL for Class P** (rightly prohibited in Appendix P) [20] |
| **Bootstrap Capital Efficiency** | **HEAVY** (`14.75–21.25+ BTC` hard BTC for `15–20 BTC` TVL) [2] | **LIGHTER** (Escrow-first; avoids `2.0 BTC` BitVMX stakes & `F_chal`, but risks ZNN bond reflexivity) |

Three Portal V2 mechanisms genuinely strengthen zBTC without violating any of the five guardrails:

1. **`IsTier1` programmatic security tiering** [20] so wallets and DeFi distinguish Tier 1 (`0-of-N` L1-recoverable Stage 0 PTLC / Stage 1B VTXOs) from Tier 2 (`1-of-M` operator-liveness pooled Stage 1A `zBTC`).
2. **Automated TVL circuit breakers and `QuorumNodeChallenge` heaviest-chainwork slashing** [20] paired with `AdmissionTicketUTXO` (`R8-C03`) and interactive chainwork verification (`R8-H03`).
3. **Explicit `H1–H12` + `MIN_CHAIN_WORK` + refusal-safe SPV rules** [20, 34] hardening both Stage 0 SPV (`R8-M06`) and Stage 1A fail-closed witness completeness (`R8-C05`).

---

## 19. Alternative Architecture Investigation

We evaluated seven covenant-free and covenant-dependent designs against all five guardrails to determine whether a strictly superior alternative exists.

| Architecture | UTXO & Signing Model | Trust & DA Model | Capital & Fees | Gains vs. zBTC 1A | Sacrifices vs. zBTC 1A |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. BitVM3 Garbled Circuits + Clementine Rounds + Sovereign Rollup** [7, 9, 10] | Deleted-key vaults + `Round_i` reusable collateral; 2-round `Assert` (`~2.4 kvB`) + `Disprove` (`~93 vB`) via garbled circuits + variable-difficulty light client [7, 10]. | `1-of-N` setup, `1-of-M` operator liveness, **permissionless** `1-of-`$\infty$ challenger; heavy off-chain DA ($O(C)$ garbled circuits) [7]. | **$\sim 1,000\times$ lower dispute fees** (`~$9` total); removes `F_chal`; cuts bank-run cycle $4\times\text{–}8\times$ [7]. | Solves `R8-H02`, `R8-H04` (2 steps), `R8-H05` (no `RV32IM` bisection), `R8-H03`, and softens `R8-N01`. | Keeps `1-of-M` operator liveness (`R8-C06`); heavier off-chain DA ($O(C)$); younger tooling maturity. |
| **2. Covenant-Less Ark (`clArk` — Stage 1B)** [27–29] | Shared root UTXO $\to$ `MuSig2(S + A + B + ...)` VTXO tree + connectors/forfeits + `pk(S) AND after(T)` expiry (`30–60d`) [28, 29]. | `0-of-N` post-round exit; `ASP + prior-owner` collusion on instant `Arkoor` until refreshed [27, 28]. | `2–5 BTC` ASP float [1]; `~200 vB` root, $O(\log N) \times \sim 150\text{ vB}$ exit [29]; refresh fees [45]. | **Real `0-of-N` unilateral L1 exit**, $5\times$ lower capital, zero Zenon trust, `3–6 mo` shippable [1]. | No pooled fungible `zBTC`, `30–60d` online refresh requirement, interactive round receives [27, 28]. |
| **3. Spark FROST Statechains + Leaf Trees** [72, 73] | `2-of-2` User + FROST Entity root $\to$ split/merge off-chain leaves; transfers rotate shares + decrement CSV exits [73]. | **`1-of-n` unprovable key deletion** per transfer; client-side history DA [72, 73]. | Low capital (no ASP fronting); zero transfer fees; low CSV exit fees [72, 73]. | Arbitrary splits + **non-expiring `0-of-N` CSV exit**, no bank-run queue [73]. | Permanent unprovable key-deletion trust per hop; no public on-chain rollup state [72]. |
| **4. Mercury Layer Blind Statechains** [75–77] | `2-of-2` blinded MuSig2 UTXO with decrementing `nLocktime` backups; blind SE never sees txid/pubkey/sigs [75, 76]. | Single blind SE key-deletion trust; full client backup-chain DA [76, 78]. | Minimal capital; zero transfer fees [77]. | Strong unlinkable privacy + unilateral backup exit [75, 78]. | **Fails Guardrail 3:** Whole fixed UTXOs only (no partial splitting) + transfer cap [77]. |
| **5. Lightning Network + Channel Factories** [47, 54] | `2-of-2` Taproot `v3` TRUC + P2A zero-fee commitment channels (`BOLTs PR #1228`, LDK `0.2`) [47, 56]. | `0-of-N` unilateral force-close; watchtowers required against stale state [57]. | Distributed channel liquidity; small routing fees; L1 open/close fees [27, 77]. | Battle-tested code; trustless exit; arbitrary payment sizes [47]. | Inbound liquidity friction, online receiving, routing limits, no pooled Zenon token. |
| **6. LayerTree (`layertree.tech`)** [8] | Single non-expiring P2TR UTXO committing to Merkle-sum tree; $O(1)$ exit (`~1,020 vB` at depth 16) [8]. | `0-of-N` unilateral exit; off-chain Merkle sibling DA [8]. | Minimal capital; single `~1,020 vB` exit tx [8]. | Solves both `clArk` expiry and `BitVM` operator liveness [8]. | **FAILS GUARDRAIL 4:** Requires unactivated soft forks (`OP_CAT + OP_TWEAKADD` or `OP_CCV`) [8]. |
| **7. Bitcoin-Native Zenon Coordination (Hardened Stage 0 + Stage 1B `clArk`)** | Zenon provides feeless SPV verification, PTLC orderbook, and `clArk` round coordination; zero pooled bridge custody. | `0 BTC` pooled bridge custody; conditional PTLC atomicity (`>=48h`) + `clArk` `0-of-N` post-round exit. | `0–5 BTC` liquidity; `0%` ZNN custody [1]. | Ships in `3–6 mo`, obeys *"Verify Bitcoin, Don't Bridge It"*, avoids `15–26 BTC` bonds & `R8-C01..C06`. | Relinquishes pooled, non-expiring, universally fungible `zBTC` rollup token. |

### Architectural Blueprints for the Two Leading Candidate Tracks

**No strictly superior covenant-free architecture satisfying all five guardrails simultaneously is demonstrated**, confirming Proposition 1. However, two candidate architectures cleanly dominate literal zBTC `v1` within their respective scopes:

#### Candidate A (Superseding Stage 1A for Pooled `zBTC` — BitVM3 + Clementine Reusable Rounds + Acyclic Sovereign Rollup)

* **Bitcoin UTXO Construction & Signing Lifecycle:** Discrete `{0.50, 0.25, 0.25}` BTC Taproot P2TR vaults keyed to acyclic `vault_id` (`R8-C01`), gated by L1 `AdmissionTicketUTXO` inputs (`R8-C03`), with `1-of-N` deleted ephemeral setup keys and Clementine `Round_i` reusable operator collateral chains [7, 10].
* **Deposit & Withdrawal Graphs:**
    - Deposit consumes `AdmissionTicketUTXO`;
    - exit creates `ExitSlotUTXO` (oldest-timestamp reimbursement priority, `R8-N01`);
    - operator fronts BTC and submits a `~2.4 kvB` `Assert` committing to a SNARK + variable-difficulty Bitcoin light client;
    - any permissionless challenger evaluates the off-chain garbled verifier circuit and broadcasts a **`~93 vB` `Disprove`** if invalid;
    - else operator executes `Withdraw` after `~144–288` blocks [7, 10].
* **Trust, DA, & Invariants:**
    - `1-of-N` setup honesty, `1-of-M` operator liveness, `1-of-`$\infty$ permissionless challenger;
    - heavy off-chain DA ($O(C)$ gigabytes of garbled circuits per instance, requiring mandatory public mirror replication before deposit broadcast);
    - enforces `V = C+L+E+R+A+B`, $2^M$ Hall matching, and fail-closed BIP-141 `wtxid` witness completeness.
* **Bootstrap Capital, Fees, & Failure Traces:** Eliminates `2.8 BTC` static `F_chal`, cuts worst-case on-chain dispute costs $\sim 1,000\times$ (`~$9` vs. `0.083 BTC`), and accelerates bank-run turnover $4\times\text{–}8\times$ (`~8–18d` vs. `65–72d`) [7]; adversarial failures remain `0-of-M` operator burn (`R8-C06`), garbled-circuit DA withholding, and immutable circuit bugs (`R8-H08`).
* **Required Changes & Sacrifices:** Replaces bespoke `RV32IM` BitVMX-CPU engineering with BitVM3 garbled-circuit infrastructure (younger production maturity, larger off-chain storage); sacrifices zero properties relative to literal Stage 1A while resolving `R8-H02`, `R8-H04`, `R8-H05`, and `R8-H03`.

#### Candidate B (Practical Near-Term Product — Hardened Stage 0 SPV/PTLC + Stage 1B `clArk` Coordinated via Zenon)

* **Bitcoin UTXO Construction & Signing Lifecycle:** Bilateral Taproot adaptor PTLCs (`72`-blk CSV vs. `>= 48h` Zenon PTLC) paired with `clArk` shared root UTXOs funding `MuSig2(S + A + B + ...)` VTXO trees with connector/forfeit outputs and `pk(S) AND after(T)` (`30–60d`) server sweep leaves [28, 29].
* **Deposit & Withdrawal Graphs:** Users onboard into `clArk` rounds (`~200 vB` root tx), transact via instant `Arkoor` or in-round refreshes, swap trustlessly into ZNN/QSR via Stage 0 PTLC/LN HTLC, and unilaterally exit to L1 at any time via $O(\log N)$ branch transactions (`~150 vB` each) without ASP or Zenon cooperation [27–29].
* **Trust, DA, & Invariants:**
    - `0 BTC` pooled bridge custody, `0-of-N` post-round exit safety, `ASP + prior-owner` collusion bound strictly to unrefreshed `Arkoor` payments;
    - client-side VTXO branch DA (`~1–5 KB` per user);
    - preserves `user_balance_security` and `atomicity` invariants [29].
* **Bootstrap Capital, Fees, & Failure Traces:**
    - `2–5 BTC` ASP liquidity (`0%` ZNN custody [1]);
    - users pay periodic `30–60d` refresh fees and unilateral $O(\log N)$ L1 exit fees;
    - adversarial failures include user offline past `30–60d` expiry, `Arkoor` collusion before refresh, or timelock bribing near expiry [28, 29].
* **Required Changes & Sacrifices:** Requires merging `go-zenon` PR `#138`, activating `PtlcSpork` and `DynamicPlasmaSpork`, shipping Stage 0 SPV Oracle, and integrating an existing `clArk` client/ASP stack; explicitly sacrifices pooled fungible `zBTC` and non-expiring cold storage.

---

## 20. Mechanisms Independently Verified as Sound

A balanced hostile audit preserves legitimate technical achievements alongside confirmed vulnerabilities. Seven core mechanisms in zBTC `v1` (`v3.0.0-rfc`) survived independent mathematical, cryptographic, and primary-source scrutiny:

1. **Rejection of Federated Multisigs and Stage 1A Trust Inversion to Bitcoin L1 (`0-of-N` Zenon Trust):** Grounded accurately in `go-zenon`'s confirmed height-only `findSeed` (`Issue #5`), unweighted top-30 `groupA`, and 30-momentum rollback cliff (`Issue #312`) [1, 22, 25]; isolating `SporkAddress` from Bitcoin vault custody is architecturally sound.
2. **Stage 0 SHA-256 Coinbase Midstate Tail-Padding (`len % 64 >= 56`):** Independently validated across boundary lengths `55, 56, 63, 64, 119, 120`—the 1- vs. 2-block tail hashing rule is exact [1, 2].
3. **`n = 8` BitVMX W-OTS 301-Digit Parent Sizing (`~7.44 kvB <= 10,000 vB`):** Independently derived $7 \times (40 + 3) = 301$ base-16 W-OTS digits and confirmed BIP-431 parent compliance [1, 2].
4. **256-Bit Fixed-Digest Lamport Tapscript Consensus & TRUC Parent Sizing (Post-`R8-C01` Fix):** Verified that `OP_HASH160` (`5,927 B` script, `257` stack items, `3,041 vB` `TakeTx`) and `OP_SHA256` (`8,999 B` script, `257` stack items, `4,577 vB` `TakeTx`) satisfy BIP-342 stack/sigop limits and BIP-431's `10,000 vB` parent ceiling [2, 43].
5. **`go-zenon` PTLC Contract Hardening (`PR #138`):** Domain-separated unlock message, fail-closed witness checks, fixed destination for scalar locks, `32/64B` witness caps, small-order Ed25519 rejection, and confirming-momentum expiry pinning (`45e1bbb`) reflect strong engineering discipline [5].
6. **Headline Bootstrap Accounting for `B_zbtc` and Bank-Run Turnover:** Reverse-engineering confirmed that $M \times 2.0 + M \times 0.60 + 7 \times 0.40 + (2.2\text{–}3.0\text{ float})$ reproduces `12.8–18.8 BTC` and `~63–72d` honest bank-run duration [1, 2].
7. **Discrete `{0.50, 0.25, 0.25}` BTC Vault Decomposition:** Splitting `1.0 BTC` deposits into smaller discrete vaults improves reimbursement granularity and reduces stranded fractional operator credits compared with `1.0 BTC` vaults [1].

---

## 21. Required Specification Amendments

Before writing Stage 1A implementation code—and before mainnet activation of Stage 0—the specification requires eleven concrete normative amendments:

1. **Amendment A1 (Fix `R8-C01`):** Replace `SHA256(outpoint_d)` in Part 1 Tapscript leaf construction with domain-separated `vault_id = SHA256("zbtc:vault-id:v1" || funding_txid || funding_vout || vault_vout || amount_sats || op_bitmask)` and publish complete hex reference vectors (`DepositTx`, Taproot tree, control block, `TakeTx`).
2. **Amendment A2 (Fix `R8-C02`):** Add `AssignedObligations (A)` to Part 3 SMT namespaces, amend the conservation identity to `V_unassigned + V_assigned = C + L + E + R + A + B`, and specify exact debit/credit rules across assignment, `TakeTx`, timeout, dual-input slash, retirement, equivocation, and reorg.
3. **Amendment A3 (Fix `R8-C03`):** Enforce `Cap_TVL` mutual exclusion on Bitcoin L1 via pre-minted `AdmissionTicketUTXO` inputs (recycled on `TakeTx`) or a two-stage `PreDepositUTXO` (`CSV 144 + pk_depositor`) flow deferring key deletion until post-admission sweep.
4. **Amendment A4 (Fix `R8-C04`):** Replace global round-count inequalities with the exact $2^M$ Hall's Marriage Invariant across `deposit_admit`, `operator_retire`, `round_consume`, and `operator_slash`, prioritizing FIFO drains from tightest-slack subsets.
5. **Amendment A5 (Fix `R8-C05`, `R8-M06`):** Mandate BIP-141 `wtxid` Merkle branch verification against the last `6a24aa21a9ed` coinbase output *before* skipping any malformed `0x02` witness, fail closed (`REFUSED_DATA_UNAVAILABLE`) on missing/unauthenticated witnesses, scan every stripped `vin` for tracked outpoints, enforce `len(stripped_tx) >= 65` against CVE-2017-12842, and specify a canonical `0x02` binary schema covering all six mutable SMT namespaces.
6. **Amendment A6 (Fix `R8-C06`, `R8-H08`, `R8-L01`, `R8-L02`):**
    - Excise all "live forever" and "absolute finality" wording;
    - prominently disclose `1-of-M` operator liveness and immutable `vk_STF` unpatchability;
    - define a non-custodial voluntary unwind circuit breaker;
    - pin `v1` (`v3.0.0-rfc`) to an immutable Git commit with signed `SHA256SUMS.txt`.
7. **Amendment A7 (Fix `R8-H01`, `R8-H02`, `R8-N05`):**
    - Strictly segregate grief penalties from verifier slashing bounties;
    - pay verified non-winning challengers in native Bitcoin L1 BTC (`0.15 BTC` each from `Stake_r`, preserving $\ge 0.95\text{ BTC}$ cartel burn);
    - co-spend a sequential per-operator `OperatorSlotNonceUTXO` on `ExitSlotUTXO` claims;
    - budget $10 \times 153\text{ vB}$ CPFP children and `M`-operator simultaneous dispute liquidity.
8. **Amendment A8 (Fix `R8-H03`, `R8-M07`):** Relabel $0.50 \times K \times \text{Subsidy} > \text{Cap\_TVL}$ as a conditional unpublished-fork heuristic (sized on `Cap_TVL + B_zbtc`), enforce a hard floor `K >= 18` blocks, and specify interactive heaviest-chainwork fork comparison with variable-difficulty retarget validation.
9. **Amendment A9 (Fix `R8-H04`, `R8-H05`, `R8-H06`, `R8-M09`):**
    - Pin Bitcoin Core `>= 29.0` (`31.0` preferred) plus out-of-band miner submission rails;
    - widen step timeouts (`>= 72` blks) and final buffer (`>= 144` blks) or migrate to BitVM3 2-round disputes;
    - publish a compiled `RV32IM` ELF with worst-case cycle proof $\le 0.5 \times n^l$;
    - specify canonical `zbtc-vault-bundle-v1` pre-broadcast public archival;
    - itemize all operational BTC buffers (`14.75–21.25+ BTC`).
10. **Amendment A10 (Fix `R8-H07`):** Raise Stage 0 Zenon PTLC expiry from `30h` to `>= 48h`, replace nominal `600s` LN HTLC margins with $p_{99.9}$ slowdown-adjusted windows (`>= 24h` for 36 BTC blocks), mandate automated block-72 RBF refund watchtowers, and explicitly label atomicity as conditional.
11. **Amendment A11 (Fix `R8-N01`, `R8-M01..M05`, `R8-M08`):**
    - Enforce oldest-`PendingExit` reimbursement ordering and permissionless fronting-credit bidding;
    - add new-leaf creation rate limits/micro-fees against `0x02` DA spam;
    - adopt `(H(exitId) + r) mod M` permutation priority;
    - add `TransferCredit` for `<0.25 BTC` residuals;
    - enforce `MIN_EXIT_SATS` dust floors;
    - reconcile `2.1M / 28,480 / 10s = 7.37 tx/s` vs. `8.8 tx/s` alongside Bitcoin's `166.7 leaves/s` physical DA cap.

---

## 22. Mandatory Pre-Mainnet Conformance Gates

Mainnet deployment of Stage 0 or Stage 1A must remain blocked until every applicable conformance gate produces publicly reproducible artifacts:

1. **Gate G1 — Bitcoin Core `v29.0+` / `v31.0` `regtest` & `signet` End-to-End Graph Execution:** Execute serialized `DepositTx`, `AdmissionTicketUTXO`, `ExitSlotUTXO`, `KickoffTx`, complete `n = 8` dispute bisection with `153 vB` P2A CPFP 1P1C package relay, sibling-eviction stress, `TakeTx`, and `DualInputSlashTx` on live Bitcoin Core `v29.0+` `regtest` and `signet` with zero policy or consensus rejections.
2. **Gate G2 — Compiled `RV32IM` Deterministic Trace Proof (or BitVM3 Circuit Audit):** Publish reproducible source and compiled ELF binary of the exact disputed verifier guest, executing worst-case adversarial inputs and proving $\text{init\_steps} + \text{exec\_steps} \le 0.5 \times n^l$.
3. **Gate G3 — Independent Execution of Extended Bounds Checker:** Run upstream `scripts/verify_spec_bounds.py` (recording exact Git commit, SHA-256 hash, Python version, stdout, and exit code) extended with all 15 adversarial test modules from Section 10 across $\ge 100,000$ randomized transitions.
4. **Gate G4 — `vk_STF` Formal Verification & Differential Consensus Fuzzing:** Formally verify `V = C+L+E+R+A+B`, Hall's invariant, and BIP-141 witness completeness inside the ZK constraint system, and differentially fuzz the Bitcoin parser against Bitcoin Core's `tx_valid`/`tx_invalid` and CVE-2012-2459/CVE-2017-12842 test suites.
5. **Gate G5 — Public Vault-Bundle Archival Disaster-Recovery Drill:** Destroy all private operator databases on testnet and prove `100%` recovery of both honest reimbursements and fraud-proof slashing strictly from public `zbtc-vault-bundle-v1` mirrors plus Bitcoin headers.
6. **Gate G6 — `go-zenon` Mainnet Readiness Gate:** Confirm mainnet merge and activation of `PTLC PR #138`, `DynamicPlasmaSpork` (pinned `SetPlasmaVariables`), Stage 0 SPV Event Oracle, and closure of open `go-zenon` bugs `#312` and `#299` [5, 25].
7. **Gate G7 — Local Repository Verification of Unfetched Prose & Historical R7 Audit Trail:** Clone `btc-moonshot/spec` and `zenon-developer-commons` locally to verify exact line numbers for all `CONFIRMED WITH QUALIFICATIONS` items (`R8-C01`, `R8-C02`, `R8-C04`, `R8-C05`, `R8-M06`) and close all 31 individual `R7` IDs directly against `CHANGELOG.md` and `HOSTILE_REVIEW_R7_CONSOLIDATED.md`.

---

## 23. Separate Stage 0, Stage 1A, and Stage 1B Verdicts

* **Stage 0 (Direct-on-L1 Bitcoin SPV Event Oracle + PTLC / Lightning HTLC Atomic Swaps) — `CONDITIONAL PASS`.**
    - Stage 0 holds `0 BTC` of pooled bridge custody, aligns cleanly with *"Verify Bitcoin, Don't Bridge It"*, leverages strong `go-zenon` PTLC engineering in `PR #138`, and gets coinbase midstate tail-padding right [1, 2, 5].
    - Mainnet ship conditions: remediate `R8-H07` (`T_znn >= 48h`, slowdown-adjusted LN HTLC `>= 24h`, automated block-72 RBF refund watchtowers, explicit conditional-atomicity disclosure), confirm `>= 65 B` stripped-tx anti-CVE-2017-12842 filtering (`R8-M06`), and complete mainnet activation of `PR #138` and `DynamicPlasmaSpork` (`R8-M08`, Gate G6).
* **Stage 1A (`BTC-BITVMX-V1` Deleted-Key Vaults + Bitcoin-Anchored Sovereign ZK Rollup) — `FAIL (DO NOT IMPLEMENT AS SPECIFIED)`.**
    - Although the trust inversion to Bitcoin L1 (`0-of-N` Zenon trust) is conceptually strong, literal Stage 1A is blocked by 6 Critical defects (`R8-C01..C06`), 10 High defects (`R8-H01..H08`, `R8-N01`, `R8-N05`), unverified $8^9$ `RV32IM` sizing, $50\times$ rational bank-run self-fronting arbitrage, negative verifier EV under realistic CPFP + `10%` crisis `zBTC` discount, and strained `14.75–21.25+ BTC` hard capital against Zenon's `~25–33 BTC` market cap [1, 2].
    - Even after amending `C01–C05`, the author should seriously evaluate **superseding 20-step BitVMX-CPU bisection with BitVM3 garbled circuits plus Clementine reusable rounds** before investing 18+ months in implementation [7, 10].
* **Stage 1B (`clArk` Discrete Expiring VTXO Coordination Gate) — `CONDITIONAL PASS`.**
    - Stage 1B is the strongest covenant-free route to **genuine `0-of-N` post-round unilateral Bitcoin L1 exit** within realistic bootstrap capital (`2–5 BTC` ASP liquidity, `0%` ZNN custody, `3–6 mo` delivery) [1, 28, 29].
    - Deployment conditions: communicate clearly that `clArk` sacrifices pooled fungible `zBTC`, deploy automated watchtowers for `30–60d` VTXO refreshes, and separate trustless in-round VTXOs from `Arkoor` server-cosign balances explicitly in wallet UX [27–29].

---

## 24. Questions the Author Must Answer

1. **`R8-C01`:** Can you supply a concrete, consensus-valid serialized hex `DepositTx`, Taproot tree, control block, and `TakeTx` satisfying Part 1 §3.3 as literally written—or will you amend leaf bit selection to a pre-funding domain-separated `vault_id`?
2. **`R8-C02`:** Inside immutable `vk_STF`, how does the published equation `V = C + L + E + R + B` hold during the `1,152+` blocks between FIFO vault assignment and `TakeTx` confirmation, and how are assigned obligations `A` restored upon dual-input slash, assignment timeout, operator retirement, or reorg?
3. **`R8-C03`:** Without relying on operational promises by presigners, how does the protocol prevent irreversible BTC lockup when two valid deleted-key ceremonies race across `Cap_TVL` or a reorg flips deposit order?
4. **`R8-C04`:** Can Stage 1A vaults ever carry distinct operator eligibility bitmasks (via partial-committee deposits, operator onboarding, or Stage 2 cohort overlap), and if so, will you enforce exact $2^M$ Hall's Marriage verification across all admission and retirement transitions?
5. **`R8-C05`:** Does Part 2 mandate BIP-141 `wtxid` Merkle branch authentication against the last `6a24aa21a9ed` coinbase output *before* skipping any malformed `0x02` witness, fail closed on missing witnesses, scan every stripped `vin` for untagged tracked-UTXO spends, and serialize all six mutable SMT namespaces in `0x02`?
6. **`R8-H01` & `R8-N05`:** What prevents a malicious operator from consuming `20` existing `ExitSlotUTXO`s in one block (or post-suspension) to overflow the `0.05 BTC` buffer, drain `0.15 BTC` from the `0.55 BTC` verifier bounty pool, and push honest verifier EV negative immediately before launching a fraudulent `TakeTx`?
7. **`R8-H02`:** Why are non-winning honest challengers compensated in crisis-discounted `zBTC` (`0.55 / 6`) instead of native Bitcoin L1 BTC carved out of the `1.85 BTC` L1 stake burn—and how does a lone honest verifier finance `2.413 BTC` across `M = 5` simultaneous disputes on a `0.40 BTC` `F_chal` budget?
8. **`R8-H05`:** Exactly what code runs inside the disputed `RV32IM` guest—raw Bitcoin block scanning or strictly a wrapped Groth16 verifier over constant-size authenticated inputs—and where is the compiled ELF binary proving `init_steps + exec_steps <= 134,217,728`?
9. **`R8-H03`:** How does the immutable Bitcoin verifier distinguish the canonical Bitcoin chain from a lower-work private fork (interactive heaviest-chainwork challenge?), and how does $0.50 \times K \times \text{Subsidy} > \text{TVL}$ survive Budish's winning-fork subsidy offset?
10. **`R8-H07`:** Given exact Erlang probabilities $P(T_{72} > 30\text{h} \mid 2.3\times\text{ slowdown}) = 22.34\%$ and $P(T_{36} > 6\text{h} \mid 100\%\text{ HR}) = 47.78\%$, will you raise Stage 0 `T_znn` to `>= 48h` and adopt $p_{99.9}$ slowdown-adjusted outbound LN HTLC margins?
11. **`R8-N01` & `R8-M01`:** How does Stage 1A stop rational operators from earning $50\times$ higher profit by pausing par fronting during a 65–72d bank run to self-front discounted `zBTC`, and who absorbs the `3.80 BTC/day` (`@ 50 sat/vB`) L1 `0x02` DA bill if a spammer fusing `14` refundable QSR sprays `8.8 tx/s` of 1-sat transfers to fresh addresses?
12. **`BitVMX` vs. `BitVM3`:** Given BitVM3's $\sim 1,000\times$ dispute cost reduction (`93 vB` `Disprove`, 2 rounds, variable-difficulty light client) [7], what engineering justification remains for building a 20-step bare `RV32IM` BitVMX-CPU graph instead?

---

## 25. Sources, Executable Reproduction Instructions, and Limitations

### Executable Local Reproduction Workflow

To reproduce both the upstream bounds checker (once live GitHub access is available) and every Tier 1 finding in this consolidated audit on any POSIX workstation with Python `>= 3.10`, `scipy`, `git`, and Bitcoin Core `>= 29.0`:

```bash
# 1. Pin and verify the upstream specification & bounds checker (Gate G3 / Gate G7)
git clone https://github.com/btc-moonshot/spec.git zbtc-spec && cd zbtc-spec
git rev-parse HEAD && sha256sum SPEC.md CHANGELOG.md spec/*.md scripts/verify_spec_bounds.py
python3 -I scripts/verify_spec_bounds.py

# 2. Pin upstream go-zenon & zenon-developer-commons for line-level cross-audit
git clone https://github.com/zenon-network/go-zenon.git
git clone https://github.com/TminusZ/zenon-developer-commons.git

# 3. Execute Neon's R8 independent cryptographic & adversarial verification suite (seed = 20261128)
#    - BIP-341 cyclic vs. acyclic vault_id DepositTx (124 vB) & TakeTx (3,041 / 4,577 vB)
#    - 10,000-step V=C+L+E+R+A+B accounting engine + slash/timeout/reorg vectors
#    - Exact 2^M Hall's Marriage Theorem checker & retirement reachability regression
#    - 4-tx SegWit BIP-141 wtxid substitution exploit & CVE-2012-2459 64-byte demo
#    - Erlang/Gamma PTLC (72-blk vs 30h) & LN HTLC (36-blk) tail probabilities
#    - Verifier EV sensitivity (+10 P2A CPFP children, capital cost, zBTC discounts, k=20 griefs)
#    - Portal V2 secp256k1 H_tweak O(N) epoch-key derivation proof (10/10 derived)
```

### Explicit Limitations of This Review Session

1. **Live Raw Endpoint Inaccessibility:**
    - Raw files at `github.com/btc-moonshot/spec`, `btc-moonshot.github.io/spec/raw/*`, `scripts/verify_spec_bounds.py`, `github.com/TminusZ/zenon-developer-commons`, and `go-zenon` file trees returned access-unavailable responses during retrieval [11, 14–16, 19, 20, 31, 32].
    - Exact line numbers inside Parts 1–5, byte-for-byte website-vs.-Git diffing, line-by-line audit of all 31 historical `R7` IDs, and authenticated execution of upstream `scripts/verify_spec_bounds.py` remain open under **Gate G7**.
2. **Bitcoin Core `regtest` Execution:** Although all Taproot output keys, control blocks, Lamport Tapscripts, W-OTS digit counts, BIP-141 Merkle branches, and BIP-431/433 P2A child transactions were constructed byte-for-byte and mathematically verified in Python 3.11.8 [2], live `bitcoind` `v29.0+` `regtest` execution could not run in this environment and is mandated under **Gate G1**.
3. **Compiled `RV32IM` Guest Binary:** Because no compiled `RV32IM` ELF verifier binary exists for Stage 1A yet, `R8-H05`'s instruction-count assessment rests on exact `RV32IM` ISA SHA-256 lower bounds (`2,200–3,400` ops/compression) [2] and published RISC-V zkVM workload benchmarks [59], remaining an empirical pre-mainnet gate (**Gate G2**).

### References

1. zBTC `v1` (`v3.0.0-rfc`) Canonical Specification Manifest (`llms.txt` / retrieved artifact bundle).
2. Neon Independent Python Verification Harness (Python `3.11.8`, `Linux-4.19.0-gvisor-x86_64-with-glibc2.27`, PRNG `seed = 20261128`, exit status `0`).
3. Eric Budish, *The Economic Limits of Bitcoin and Anonymous, Decentralized Trust on the Blockchain* (June 2022): https://ericbudish.org/files/Economic-Limits-Bitcoin-Blockchain-June-2022.pdf
4. BIP-431 (Topology Restrictions for Pinning / TRUC v3): https://bitcoin.org/bip/431/
5. Zenon Forum — Point Time-Locked Contracts (PTLC, `go-zenon` PR `#138`): http://forum.zenon.org/t/point-time-locked-contracts-ptlc/2377
6. Sergio Demian Lerner et al., *BitVMX: A CPU for Universal Off-chain Computation* (`arXiv:2405.06842`): https://arxiv.org/abs/2405.06842
7. Robin Linus et al., *BitVM3*: https://bitvm.org/bitvm3.pdf
8. *LayerTree* Specification: https://layertree.tech/paper/main-full.pdf
9. Robin Linus, *Binohash*: https://robinlinus.com/binohash.pdf
10. Citrea, *Clementine: A Trust-Minimized BitVM Bridge*: https://citrea.xyz/clementine_whitepaper.pdf
11. `btc-moonshot` Bounds Checker Endpoint (inaccessible live): https://btc-moonshot.github.io/spec/raw/scripts/verify_spec_bounds.py
12. `btc-moonshot` Oracle Page (inaccessible live): https://btc-moonshot.github.io/spec/oracle/
13. `btc-moonshot` LLM Review Prompt (inaccessible live): https://btc-moonshot.github.io/spec/llm-review-prompt.txt
14. `btc-moonshot/spec` GitHub Repository (inaccessible live): https://github.com/btc-moonshot/spec
15. `TminusZ/zenon-developer-commons` GitHub Repository (inaccessible live): https://github.com/TminusZ/zenon-developer-commons
16. `btc-moonshot` Part 1 Endpoint (inaccessible live): https://btc-moonshot.github.io/spec/part-01/
17. `btc-moonshot` Full Bundle Endpoint (inaccessible live): https://btc-moonshot.github.io/spec/llms-full.txt
18. `btc-moonshot` Canonical Site Root (inaccessible live): https://btc-moonshot.github.io/spec/
19. `zenon-developer-commons` README (inaccessible live): https://github.com/TminusZ/zenon-developer-commons/blob/main/README.md
20. Zenon Portal V2 (`zenon_portal_final.md` — excerpts verified): https://github.com/TminusZ/zenon-developer-commons/blob/main/docs/specs/Zenon%20Portal/Portal%20V2/zenon_portal_final.md
21. Zenon Portal v1.5 / `eBTC` Documentation: https://ebtc.wtf/
22. `go-zenon` Issue `#5` (`consensus/election_algorithm.go` `findSeed`): https://github.com/zenon-network/go-zenon/issues/5
23. HyperCore Forum — `go-zenon v0.0.10` Release & Community Spork Renewal: https://forum.hypercore.one/t/go-zenon-v0-0-10-what-to-expect-at-the-community-spork-renewal/946
24. `go-zenon` Issue `#292` (`bridge.go` TSS Key-Padding): https://github.com/zenon-network/go-zenon/issues/292
25. `go-zenon` Bug Tracker (`#230`, `#299`, `#312`): https://github.com/zenon-network/go-zenon/labels/bug
26. Bitcoin Optech — Merkle Tree Vulnerabilities (CVE-2012-2459 / CVE-2017-12842): https://bitcoinops.org/en/topics/merkle-tree-vulnerabilities/
27. Spark Glossary — Ark Protocol: https://www.spark.money/glossary/ark-protocol
28. Delving Bitcoin — *The Ark Case for CTV*: https://delvingbitcoin.org/t/the-ark-case-for-ctv/1528
29. Covenant-Less Ark (`clArk`) Formal Analysis (`arXiv:2605.20952`): https://arxiv.org/pdf/2605.20952
30. `zenon-network/go-zenon` Repository: https://github.com/zenon-network/go-zenon
31. `go-zenon` Consensus Directory (tree inaccessible live): https://github.com/zenon-network/go-zenon/tree/master/consensus
32. `go-zenon` VM Directory (tree inaccessible live): https://github.com/zenon-network/go-zenon/tree/master/vm
33. Halo2 Verifier Framework Discussion: https://www.reddit.com/r/CryptoTechnology/comments/1ro44tw/architecture_of_a_halo2_verifier_framework_in/
34. Zenon.tv — *Billion Dollar Maybe* (Refusal-Safe Verification): https://zenon.tv/articles/billion-dollar-maybe
35. Zenon Alien Commons — *Verify Bitcoin, Don't Bridge It*: https://zenonaliencommons.substack.com/p/verify-bitcoin-dont-bridge-it-zenons
36. Zenon.tv Research §13 — HTLC/PTLC Bounded Inclusion: https://zenon.tv/docs/research/section-13/htlc-ptlc-bounded-inclusion
37. Zenon.tv Research §10 — Bitcoin SPV Verifier Spec: https://zenon.tv/docs/research/section-10/bitcoin-spv-verifier-spec
38. Zenon.tv — Orangepaper Documentation: https://zenon.tv/docs/orangepaper
39. Robin Linus et al., *BitVM2: Bridging Bitcoin to Second Layers*: https://bitvm.org/bitvm_bridge.pdf
40. Babylon Labs, *Trustless Bitcoin Vaults*: https://docs.babylonlabs.io/papers/trustless-bitcoin-vaults.pdf
41. Eric Budish, *The Economic Limits of Crypto Blockchains* (QJE, Sept 2024): https://socialsciences.uchicago.edu/sites/default/files/2024-09/Economic%20Limits%20Crypto%20Blockchains%20-%20QJE%20Sept%202024.pdf
42. Eric Budish, Andrew Lewis-Pye & Tim Roughgarden (`arXiv:2405.09173`): https://arxiv.org/pdf/2405.09173
43. Spark — Bitcoin Consensus Rules Reference: https://www.spark.money/tools/bitcoin-consensus-rules-reference
44. BitVault — *Package Relay and Ephemeral Anchors*: https://blog.bitvault.sv/package-relay-and-ephemeral-anchors-how-bitcoin-transactions-adapt-to-a-changing-fee-market/
45. Steven Roose, *Ark, Ecash & Friends*: https://roose.io/presentations/ark-ecash-friends.pdf
46. Spark Glossary — Ephemeral Anchor (Bitcoin Core 29.0): https://www.spark.money/glossary/ephemeral-anchor
47. Spark Research — Bitcoin Pay-to-Anchor Output & v3 Fee Bumping: https://www.spark.money/research/bitcoin-pay-to-anchor-output-v3-fee-bumping
48. Zenon.tv Articles Index: https://zenon.tv/articles
49. HyperCore Forum — Dynamic Plasma Design: https://forum.hypercore.one/t/ideas-for-dynamic-plasma/233
50. Bitcoin StackExchange — BIP-141 Witness Commitment Calculation: https://bitcoin.stackexchange.com/questions/79747/how-do-i-calculate-the-witness-commitment-hash-for-a-given-block
51. PearlCodex — `OP_RETURN` & Witness Commitment Reference: https://pearlcodex.com/technical/script/op-return/
52. Becker Friedman Institute — Economic Limits of Bitcoin Research Summary: https://bfi.uchicago.edu/insight/research-summary/the-economic-limits-of-bitcoin-and-anonymous-decentralized-trust-on-the-blockchain/
53. Zenon Developer Commons — `interoperability.md`: https://github.com/TminusZ/zenon-developer-commons/blob/main/docs/notes/interoperability.md
54. Spark Research — Bitcoin Fee Bumping (RBF / CPFP / Cluster Mempool): https://www.spark.money/research/bitcoin-fee-bumping-rbf-cpfp-guide
55. Bitcoin-Dev Mailing List — Package Relay & Pinning Discussion: https://groups.google.com/g/bitcoindev/c/vfbF7QyVwPE/m/9mV4QQ72AQAJ
56. Spark Glossary — Transaction Pinning: https://www.spark.money/glossary/transaction-pinning
57. Spark Glossary — Dust Anchor: https://www.spark.money/glossary/dust-anchor
58. Anoma Forum — Resource Machine / OpenVM Optimization Explorations: https://forum.anoma.net/t/resource-machine-optimization-explorations/2084
59. Comparative Analysis of SP1 and RISC Zero zkVMs: https://medium.com/@gwrx2005/comparative-analysis-of-sp1-and-risc-zero-zero-knowledge-virtual-machines-4abf806daa70
60. Spark Glossary — Minimum Relay Fee & Dust Thresholds: https://www.spark.money/glossary/minimum-relay-fee
61. Zenon Forum — Zenon AMM & Mainnet `v1` Momentum Limits: https://forum.zenon.org/t/zenon-amm/2369
62. Spark Glossary — Bitcoin Script Limitations: https://www.spark.money/glossary/bitcoin-script-limitations
63. Bitcoin Core `src/script/script.h`: https://github.com/bitcoin/bitcoin/blob/master/src/script/script.h
64. Bitcoin Core `src/script/interpreter.cpp`: https://github.com/bitcoin/bitcoin/blob/master/src/script/interpreter.cpp?ref=blog.bitjson.com
65. Bitcoin.com — Bitcoin Upgrades Overview: https://www.bitcoin.com/get-started/bitcoin-upgrades/
66. HyperCore Forum — Upgrade to `go-zenon v0.0.10`: https://forum.hypercore.one/t/upgrade-to-go-zenon-v0-0-10-asap/947
67. HyperCore Forum Index: https://forum.hypercore.one/
68. HyperCore Forum — Draft Governance ZIP for Comment: https://forum.hypercore.one/t/draft-governance-zip-for-comment/932
69. HyperCore Forum — Draft Governance ZIP Working Draft: https://forum.hypercore.one/t/draft-governance-zip-working-draft-for-comment/935
70. Zenon Developer Commons — `engineering-roadmap-bitcoin-spv.md`: https://github.com/TminusZ/zenon-developer-commons/blob/main/docs/research/engineering-roadmap-bitcoin-spv.md
71. Atsocy — *The Most Unexplored Architecture in Crypto*: https://atsocy.com/the-most-unexplored-architecture-in-crypto/
72. Spark Research — Statechains Bitcoin Scaling Deep Dive: https://www.spark.money/research/statechains-bitcoin-scaling-deep-dive
73. Spark Research — Spark Statechain Transfer Ownership Mechanics: https://www.spark.money/research/spark-statechain-transfer-ownership-mechanics
74. *Two-Round $n$-out-of-$n$ and Multi-signatures and Trapdoor Commitment from Lattices*: https://www.researchgate.net/publication/351268500_Two-Round_n-out-of-n_and_Multi-signatures_and_Trapdoor_Commitment_from_Lattices
75. Mercury Layer Documentation: https://docs.mercurylayer.com/docs/intro/
76. Mercury Layer Project Home: https://mercurylayer.com/
77. Spark Glossary — Statechains: https://www.spark.money/glossary/statechains
78. Spark Glossary — Blind Co-Signing: https://www.spark.money/glossary/blind-co-signing
79. Bitcoin Takeover — BIPs Reference: https://bitcoin-takeover.com/bips/
80. BIP-98 (Fast Merkle Trees): https://bitcoin.org/bip/98/