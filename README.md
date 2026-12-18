# Aegis-402 — ZK-Policy Agent Firewall on Stellar

**Built for Stellar Hacks: Full Orbit (2026 Year in Review Hackathon)**

Aegis-402 lets an autonomous AI agent pay for APIs over **x402 (`@x402/stellar`)** **without exposing its private vendor allowlist, per-transaction cap, or total budget policy onchain**. Every payment requires a real **Noir UltraHonk zero-knowledge proof** bound to the exact invoice, nonce, and anchored `policy_root` before any Stellar transaction is signed or settled.

---

## Why It Matters ('26 Mixtape Integration)

Stellar shipped **ZK-friendly cryptography (X-Ray)**, **Noir verifiers**, **Smart Account delegation**, and **x402 agent payments** in 2026. Aegis-402 connects them into a single guardrail:

1. **Private Policy Circuit (`circuits/agent_policy/src/main.nr`)**:
   - Proves the target merchant is inside a private depth-3 BLAKE2s Merkle allowlist (`merkle_root`).
   - Proves `0 < spend_amount_stroops <= per_tx_cap_stroops`.
   - Proves `spent_so_far_stroops + spend_amount_stroops <= budget_cap_stroops`.
   - Binds the proof to the public `policy_root`, invoice `vendor_commitment`, anti-replay `nonce`, and monotonic `new_spend_commitment`.
2. **Real UltraHonk Proving & Verification (`src/zk/policy-prover.mjs`)**:
   - Compiles the Noir 1.0 circuit directly via `@noir-lang/noir_wasm`, solves witnesses with `@noir-lang/noir_js`, and proves/verifies real ~14.6 KB UltraHonk proofs with `@aztec/bb.js` (Barretenberg).
3. **`@x402/stellar` + ZK-Policy Firewall (`src/x402/firewall-server.mjs`, `src/agent/agent-client.mjs`)**:
   - HTTP `402 Payment Required` endpoint using `ExactStellarScheme` (client + facilitator) over native Testnet XLM SAC (`$0` Friendbot funding).
   - Rejects missing proofs, wrong-policy proofs, vendor mismatches, over-cap spends, and replayed nonces (`403 Forbidden`) with `0 stroops` moved.
4. **Soroban Custom Smart Account Contract (`contracts/zk-policy-firewall/src/lib.rs`)**:
   - Rust Soroban `__check_auth` contract enforcing delegated Ed25519 agent signatures, session expiry ledgers, replay nonces, emergency revocation, and an `rs-soroban-ultrahonk` cross-contract verification hook.

---

## Who It Is For

- **Treasury & Ops Teams deploying AI agents** who want cryptographic spending guardrails without leaking proprietary vendor lists, pricing tiers, or remaining budgets on a public ledger.
- **x402 API Providers & Facilitators** who want replay-protected, policy-verified agent micropayments settling in ~5 seconds on Stellar.

---

## How to Run (1-Command Verification)

**Prerequisites:** Node.js `>= 22.12` (tested on `v24.21.0`) and internet access for Stellar Testnet Friendbot/RPC. No funded wallet, API keys, or paid credits required.

```bash
git clone https://github.com/Moh-dakai/stellar-zk-policy-firewall.git
cd stellar-zk-policy-firewall
npm install
npm run demo
```

### Other Commands

- **Run Automated Test Suite (Noir + UltraHonk + Firewall HTTP Guard):**
  ```bash
  npm test
  ```
- **Launch Interactive Browser Dashboard (`http://127.0.0.1:4020`):**
  ```bash
  npm run ui
  ```
- **Force-Recompile Noir Circuit (`circuits/agent_policy/src/main.nr`):**
  ```bash
  npm run compile:circuit -- --force
  ```

### Environment Variables
See `.env.example`:
- `PORT` (optional, default `4020` for `npm run ui`).
- `npm run demo` and `npm run ui` automatically generate ephemeral Testnet keypairs in `.testnet-wallets.json` (gitignored) and fund them via `https://friendbot.stellar.org`.

---

## Verified Stellar Testnet Proof (Latest Run)

- **Network:** `stellar:testnet` (Native XLM SAC)
- **Onchain Policy Root Anchor (`ManageData`):** [`62e14cfb18071adc45a7fecbd58944403ea5c0818521bdeba8c578d0b8932bdb`](https://stellar.expert/explorer/testnet/tx/62e14cfb18071adc45a7fecbd58944403ea5c0818521bdeba8c578d0b8932bdb)
- **Scenario 1 — Compliant `x402` Settlement (0.1 XLM):** [`c5bd209106abef2ee72c15d7715385c009110f051606d042f4eaff56ebd97f8e`](https://stellar.expert/explorer/testnet/tx/c5bd209106abef2ee72c15d7715385c009110f051606d042f4eaff56ebd97f8e)
  - Real Noir UltraHonk proof (`14,656` bytes, `98` public inputs) proved in `~2.4s`, verified in `~0.7s`, settled via `@x402/stellar` facilitator.
- **Scenario 2 — Unauthorized Vendor Attack:** Blocked by Noir Merkle allowlist constraint before signing (`0 stroops` moved).
- **Scenario 3 — Over-Cap Spend Attack (3.0 XLM > private 0.2 XLM cap):** Blocked by Noir constraint before signing (`0 stroops` moved).
- **Scenario 4 — Replay Attack (Reusing Nonce #1):** Blocked by Firewall (`HTTP 403`, `0 stroops` moved).

---

## Honest Implementation Status

- **Working end-to-end right now (`npm run demo`, `npm run ui`, `npm test`):**
  - Noir 1.0 circuit compilation (`@noir-lang/noir_wasm`)
  - Real Barretenberg UltraHonk proof generation & cryptographic verification (`@noir-lang/noir_js` + `@aztec/bb.js`)
  - Real `402 Payment Required` negotiation, Soroban `transfer()` auth-entry signing, and live Stellar Testnet settlement (`@x402/stellar`)
  - Onchain `zk_policy_root` `ManageData` anchoring on Stellar Testnet
  - Interactive browser dashboard + automated test suite
- **Source included, not yet compiled/deployed to a Testnet contract ID on this machine:**
  - `contracts/zk-policy-firewall/src/lib.rs` (Soroban Custom Smart Account `__check_auth` contract + `scripts/deploy-soroban.ps1`) is written and structured for Soroban SDK 23 / `rs-soroban-ultrahonk`, pending a local Rust (`wasm32v1-none`) + Stellar CLI toolchain to build and deploy its WASM contract ID.
