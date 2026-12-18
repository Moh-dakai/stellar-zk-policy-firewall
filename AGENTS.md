# AGENTS.md — Quick Verification Guide for Judges & Agents

## One-Command Live Stellar Testnet Demo
```bash
npm install
npm run demo
```

## Automated Test Suite (Noir Compilation + UltraHonk Prover/Verifier + Firewall HTTP Tests)
```bash
npm test
```

## Interactive Browser Dashboard
```bash
npm run ui
# Open http://127.0.0.1:4020
```

## Architecture Summary
- `circuits/agent_policy/src/main.nr` — Noir 1.0 circuit verifying private BLAKE2s vendor Merkle allowlist, per-tx cap, cumulative budget cap, invoice/nonce binding, and monotonic spend commitment.
- `src/zk/policy-prover.mjs` — Compiles the circuit with `@noir-lang/noir_wasm`, executes witnesses with `@noir-lang/noir_js`, and proves/verifies real UltraHonk proofs via `@aztec/bb.js`.
- `src/x402/firewall-server.mjs` & `src/agent/agent-client.mjs` — Real HTTP `402 Payment Required` API + agent client built on `@x402/stellar` (`ExactStellarScheme`), settling real XLM SAC transfers on Stellar Testnet only after ZK proof + nonce verification passes.
- `contracts/zk-policy-firewall/src/lib.rs` — Soroban Custom Smart Account (`__check_auth`) contract implementing delegated agent authorization, session expiry, replay nonces, and UltraHonk verifier cross-contract hook.
